// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

// multiWriter routes records to separate JSONL files based on module names.
// It creates a timestamped directory and organizes files by module hierarchy.
type multiWriter struct {
	mu       sync.Mutex
	baseDir  string
	compress bool
	writers  map[string]moduleOutput // keyed by module name
}

type moduleOutput struct {
	writer *jsonWriter
	path   string
}

var _ Writer = (*multiWriter)(nil)

// newMultiWriter creates a new multi-file writer with a timestamped base directory.
func newMultiWriter(compress bool) (*multiWriter, error) {
	// Create timestamped directory in UTC
	timestamp := time.Now().UTC().Format("20060102-150405")
	baseDir := fmt.Sprintf("%s-kangal", timestamp)

	// Create the base directory
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create base directory: %w", err)
	}

	return &multiWriter{
		baseDir:  baseDir,
		compress: compress,
		writers:  make(map[string]moduleOutput),
	}, nil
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
	return closeErr
}
