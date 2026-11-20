// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

// multiWriter routes records to separate JSONL files based on module names.
// It creates a timestamped directory and organizes files by module hierarchy.
// When archive is set, Close packs that directory into one tar archive (split
// into parts of splitSize bytes when splitSize is above 0) and removes it.
// When uploader is set, Close then uploads the archive.
type multiWriter struct {
	mu        sync.Mutex
	baseDir   string
	compress  bool
	archive   bool
	splitSize int64
	uploader  Uploader                // sends the archive after Close makes it; nil means no upload
	keepLocal bool                    // keep the archive after a successful upload
	outcomes  []Outcome               // output files or directory, set by Close
	writers   map[string]moduleOutput // keyed by module name
}

type moduleOutput struct {
	writer *jsonWriter
	path   string
}

var _ Writer = (*multiWriter)(nil)

// newMultiWriter creates a new multi-file writer with a base directory named
// by baseDirName. A zero startedAt means the current time. archive and
// splitSize control the final archive; see multiWriter.
func newMultiWriter(host string, startedAt time.Time, compress, archive bool, splitSize int64) (*multiWriter, error) {
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	baseDir, err := reserveBaseDir(baseDirName(startedAt, host))
	if err != nil {
		return nil, err
	}

	return &multiWriter{
		baseDir:   baseDir,
		compress:  compress,
		archive:   archive,
		splitSize: splitSize,
		writers:   make(map[string]moduleOutput),
	}, nil
}

// maxBaseDirAttempts bounds the numeric suffixes tried for a base directory.
const maxBaseDirAttempts = 100

// reserveBaseDir creates a new, empty base directory for one run. Two runs
// started in the same second in the same working directory must not share a
// directory: archiving deletes the directory, which would lose the records
// that the other run still writes. The first free name of name, name-2,
// name-3, ... is used. A name is not free when its directory or its archive
// (<name>.tar or <name>.tar.001) already exists.
func reserveBaseDir(name string) (string, error) {
	for attempt := 1; attempt <= maxBaseDirAttempts; attempt++ {
		candidate := name
		if attempt > 1 {
			candidate = fmt.Sprintf("%s-%d", name, attempt)
		}
		if archiveExists(candidate) {
			continue
		}
		err := os.Mkdir(candidate, 0700)
		if err == nil {
			return candidate, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("failed to create base directory: %w", err)
		}
	}
	return "", fmt.Errorf("failed to create base directory: %s and %d numbered alternatives already exist", name, maxBaseDirAttempts-1)
}

func archiveExists(dir string) bool {
	for _, path := range []string{dir + ".tar", dir + ".tar.001"} {
		if _, err := os.Lstat(path); err == nil {
			return true
		}
	}
	return false
}

// getWriterForModule returns or creates a writer for the given module and category.
// Module names like "safari_downloads" with category "browser" become
// "browser/safari-downloads.json.gz" when compression is enabled. Without
// compression, the suffix is ".json".
func (mw *multiWriter) getWriterForModule(moduleName, category string) (*jsonWriter, error) {
	mw.mu.Lock()
	defer mw.mu.Unlock()

	if output, ok := mw.writers[moduleName]; ok {
		return output.writer, nil
	}

	// Determine the category directory and filename
	// Use the category from the record (e.g., "browser", "thirdparty")
	categoryDir := category
	if categoryDir == "" {
		// Fallback: use "misc" if no category is provided
		categoryDir = "misc"
	}

	// Convert module name underscores to hyphens for filename
	// safari_downloads -> safari-downloads
	// npm_packages -> npm-packages
	filename := strings.ReplaceAll(moduleName, "_", "-") + ".json"
	if mw.compress {
		filename += ".gz"
	}

	fullDir := filepath.Join(mw.baseDir, categoryDir)
	if err := os.MkdirAll(fullDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create category directory: %w", err)
	}

	fullPath := filepath.Join(fullDir, filename)

	w, err := newJSONWriter(fullPath, mw.compress)
	if err != nil {
		return nil, fmt.Errorf("failed to create writer for module %s: %w", moduleName, err)
	}

	mw.writers[moduleName] = moduleOutput{
		writer: w,
		path:   fullPath,
	}
	return w, nil
}

func (mw *multiWriter) Write(ctx context.Context, r types.Record) error {
	w, err := mw.getWriterForModule(r.Module, r.Category)
	if err != nil {
		return err
	}
	if err := w.Write(ctx, r); err != nil {
		return fmt.Errorf("write record for module %s: %w", r.Module, err)
	}
	return nil
}

// Flush flushes all module files.
func (mw *multiWriter) Flush() error {
	mw.mu.Lock()
	defer mw.mu.Unlock()
	var flushErr error
	for moduleName, output := range mw.writers {
		if err := output.writer.Flush(); err != nil {
			flushErr = errors.Join(flushErr, fmt.Errorf("flushing output for module %s: %w", moduleName, err))
		}
	}
	return flushErr
}

func (mw *multiWriter) Close() error {
	mw.mu.Lock()
	defer mw.mu.Unlock()

	moduleNames := make([]string, 0, len(mw.writers))
	for moduleName := range mw.writers {
		moduleNames = append(moduleNames, moduleName)
	}
	sort.Strings(moduleNames)

	var closeErr error
	for _, moduleName := range moduleNames {
		output := mw.writers[moduleName]
		if err := output.writer.Close(); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("closing output for module %s at %s: %w", moduleName, output.path, err))
		}
	}
	if closeErr != nil || !mw.archive {
		// Keep the directory when a module file did not close cleanly: an
		// incomplete file must stay on disk for review, not be archived and
		// deleted.
		mw.outcomes = []Outcome{{Path: mw.baseDir}}
		if closeErr != nil && mw.uploader != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("upload skipped; output kept at %s", mw.baseDir))
		}
		return closeErr
	}

	parts, archiveErr := archiveDir(mw.baseDir, mw.splitSize, mw.uploader != nil)
	defer closeArchiveParts(parts)
	if archiveErr != nil {
		archiveErr = fmt.Errorf("archiving output directory: %w", archiveErr)
	}
	if len(parts) == 0 {
		mw.outcomes = []Outcome{{Path: mw.baseDir}}
		if mw.uploader == nil {
			return archiveErr
		}
		return errors.Join(archiveErr, fmt.Errorf("upload skipped; output kept at %s", mw.baseDir))
	}
	if mw.uploader == nil {
		mw.outcomes = partOutcomes(parts)
		return archiveErr
	}
	// archiveDir returns parts only for a complete archive, also when only
	// the removal of the source directory failed. Upload it in both cases.
	return errors.Join(archiveErr, mw.uploadArchive(parts))
}

// Path returns the timestamped output directory.
func (mw *multiWriter) Path() string { return mw.baseDir }

// Outcomes reports the output directory, or each archive file with its
// upload result, after Close.
func (mw *multiWriter) Outcomes() []Outcome {
	mw.mu.Lock()
	defer mw.mu.Unlock()
	return slices.Clone(mw.outcomes)
}

var _ OutcomeReporter = (*multiWriter)(nil)

// partOutcomes names each archive part, without an upload.
func partOutcomes(parts []archivePart) []Outcome {
	outcomes := make([]Outcome, 0, len(parts))
	for _, part := range parts {
		outcomes = append(outcomes, Outcome{Path: part.path})
	}
	return outcomes
}

// uploadArchive sends the one archive file, which archiveDir kept open, to
// the uploader.
func (mw *multiWriter) uploadArchive(parts []archivePart) error {
	if len(parts) != 1 || parts[0].file == nil {
		mw.outcomes = partOutcomes(parts)
		return fmt.Errorf("upload skipped: an upload takes one open archive file, and there are %d parts; output kept at %s.tar*", len(parts), mw.baseDir)
	}
	outcome, err := uploadPart(mw.uploader, parts[0], mw.keepLocal)
	mw.outcomes = []Outcome{outcome}
	return err
}
