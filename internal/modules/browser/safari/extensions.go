// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

type extensionsModule struct{}

const extensionsModuleName = "safari_extensions"

func (extensionsModule) Name() string { return extensionsModuleName }
func (extensionsModule) Description() string {
	return "Safari extensions (Extensions.plist + directory)"
}
func (extensionsModule) Category() string { return "browser" }

func (extensionsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(extensionsModule{}) }

// testAfterDirLstat is a test hook. When it is set, Stream calls it after
// the Lstat of the Extensions directory, before the open. Production leaves
// it nil.
var testAfterDirLstat func(path string)

// safariOpenDirSame opens the Extensions directory. Tests replace it.
var safariOpenDirSame = safefile.OpenDirSame

// Stream implements the registry.Module streaming contract by calling fn for
// each record. It ends with one collection_status record.
func (extensionsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("safari_extensions: starting collection")

	iter := newUserIterator()
	r := newSafariRun(ctx, run, extensionsModuleName, iter.Hostname, fn)
	r.st.Add("extensions_emitted", 0)
	r.st.Add("directory_entries_emitted", 0)
	r.st.Add("metadata_emitted", 0)
	r.st.Add(unparsedPlistCounter, 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add(browser.SymlinksExcludedCounter, 0)
	r.st.Add("entry_stat_errors", 0)
	r.st.Add("homes_count", len(iter.Homes))
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_extensions: built home list")

	streamErr := iter.ForEach(ctx, func(home, username, _ string) error {
		// An Extensions directory that is a symbolic link is excluded by
		// design (R6, R18). Kangal reads neither the plist below it nor
		// its listing.
		dir := filepath.Join(home, "Library", "Safari", "Extensions")
		fi, err := safariLstat(dir)
		if testAfterDirLstat != nil {
			testAfterDirLstat(dir)
		}
		if err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return browser.ExcludeSymlinkPath(r.st, dir, username, fi, nil, func(err error) error {
				return r.sourceFailed(dir, "stat", err)
			})
		}
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Neither Extensions.plist nor the directory exists.
				r.st.Add("artifacts_excluded", 2)
				return nil
			}
			return r.protectedFailure(home, dir, username, "stat", err)
		}
		// Kangal opens the directory once and checks it against the
		// Lstat. It reads Extensions.plist and the listing through the open
		// directory, so a later change of the path has no effect (R18). A
		// directory that changes after the Lstat is an opened_file_mismatch
		// failure.
		d, err := safariOpenDirSame(dir, fi)
		if err != nil {
			return r.protectedFailure(home, dir, username, "read_dir", err)
		}
		defer func() { _ = d.Close() }()
		// 1) Structured data from Extensions.plist.
		if err := streamExtensionsPlist(r, home, d, username); err != nil {
			return err
		}
		// 2) The directory listing as filesystem context.
		return streamExtensionsDirectory(r, d, username)
	})
	return r.st.Finish(ctx, streamErr)
}

// streamExtensionsPlist processes the Extensions.plist file of the open
// Extensions directory dir. A stat, open or read failure is a failed
// source. When the bytes do not decode, or the root is not a dictionary, a
// metadata record keeps them (R16). Only sink errors are returned.
func streamExtensionsPlist(r *safariRun, home string, dir *os.File, username string) error {
	const name = "Extensions.plist"
	plistPath := filepath.Join(dir.Name(), name)
	fi, ok, err := r.statArtifactAt(home, dir, name, username)
	if !ok {
		return err
	}
	root, raw, err := decodePlistAt(dir, name, fi)
	if err != nil {
		return r.plistFailure(plistPath, err, func(add func(data map[string]any)) error {
			rec := newRecordBuilder(extensionsModuleName).buildMetadataRecord(plistPath, r.hostname, username, collection.FileSourceFstatat, fi)
			add(rec.Data)
			return r.emitCounted("metadata_emitted", rec)
		})
	}
	log.Debug().Str("plist", plistPath).Msg("safari_extensions: decoded plist successfully")

	dict, ok := root.(map[string]any)
	if !ok {
		r.unsupportedSchema(plistPath, fmt.Sprintf("the plist root is %T, want a dictionary", root))
		rec := newRecordBuilder(extensionsModuleName).buildMetadataRecord(plistPath, r.hostname, username, collection.FileSourceFstatat, fi)
		browser.AddUnparsedBytes(rec.Data, "plist", raw, nil)
		return r.emitCounted("metadata_emitted", rec)
	}

	proc := newPlistProcessor(extensionsModuleName, plistPath, r.hostname, username)

	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickBestTime(flat, time.Now().UTC()), "extension metadata time"
	}

	return proc.streamArrayWithContainer(dict, "Installed Extensions", timePicker, r.counted("extensions_emitted"))
}

// streamExtensionsDirectory emits one record for each entry of the open
// Extensions directory dir. A directory read failure is a failed source.
// The metadata of each entry comes from an Lstat relative to dir. An entry
// whose metadata cannot be read is still emitted, with stat_error and
// evidence_partial. Only sink errors are returned.
func streamExtensionsDirectory(r *safariRun, dir *os.File, username string) error {
	ents, err := dir.ReadDir(-1)
	if err != nil {
		return r.sourceFailed(dir.Name(), "read_dir", err)
	}

	builder := newRecordBuilder(extensionsModuleName)
	for _, e := range ents {
		p := filepath.Join(dir.Name(), e.Name())
		info, err := safefile.LstatAt(dir, e.Name())
		if err != nil {
			log.Debug().Err(err).Str("path", p).Msg("safari_extensions: stat failed")
			r.st.Add("entry_stat_errors", 1)
			r.st.Issue(collection.Issue{Kind: "stat", Path: p, Error: err.Error()})
			data := map[string]any{
				"name":             e.Name(),
				"is_dir":           e.IsDir(),
				"file":             collection.FileObjectNotObserved(p),
				"stat_error":       err.Error(),
				"evidence_partial": true,
			}
			rec := builder.buildRecord(p, r.hostname, username, time.Now().UTC(), "collection time", data)
			if err := r.emitCounted("directory_entries_emitted", rec); err != nil {
				return err
			}
			continue
		}

		mt := info.ModTime().UTC()

		// A link entry keeps its link text. The module does not follow it.
		var options collection.FileObjectOptions
		if info.Mode()&os.ModeSymlink != 0 {
			target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, e.Name(), info)
			options.SymlinkTarget = target
			options.SymlinkTargetError = collection.SymlinkTargetErrorText(readlinkErr, changed)
		}
		data := map[string]any{
			"name":   e.Name(),
			"is_dir": e.IsDir(),
			"file":   collection.FileObjectFromInfo(p, collection.FileSourceFstatat, info, options),
		}

		rec := builder.buildRecord(p, r.hostname, username, mt, "artifact file mtime", data)
		if err := r.emitCounted("directory_entries_emitted", rec); err != nil {
			return err
		}
	}
	return nil
}
