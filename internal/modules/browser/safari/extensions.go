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

// Stream implements the registry.Module streaming contract by calling fn for
// each record. It ends with one collection_status record.
func (extensionsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("safari_extensions: starting collection")

	iter := newUserIterator()
	r := newSafariRun(run, extensionsModuleName, iter.Hostname, fn)
	r.st.Add("extensions_emitted", 0)
	r.st.Add("directory_entries_emitted", 0)
	r.st.Add("metadata_emitted", 0)
	r.st.Add(unparsedPlistCounter, 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add("entry_stat_errors", 0)
	r.st.Add("homes_count", len(iter.Homes))
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_extensions: built home list")

	streamErr := iter.ForEach(ctx, func(home, username, _ string) error {
		// 1) Structured data from Extensions.plist.
		if err := streamExtensionsPlist(r, home, username); err != nil {
			return err
		}
		// 2) The directory listing as filesystem context.
		return streamExtensionsDirectory(r, home, username)
	})
	return r.st.Finish(ctx, streamErr)
}

// streamExtensionsPlist processes the Extensions.plist file. A stat, open or
// read failure is a failed source. When the bytes do not decode, or the root
// is not a dictionary, a metadata record keeps them (R16). Only sink errors
// are returned.
func streamExtensionsPlist(r *safariRun, home, username string) error {
	plistPath := filepath.Join(home, "Library", "Safari", "Extensions", "Extensions.plist")
	fi, ok, err := r.statArtifact(plistPath)
	if !ok {
		return err
	}
	root, raw, err := decodePlist(plistPath)
	if err != nil {
		return r.plistFailure(plistPath, err, func(raw []byte, parseErr error) error {
			rec := newRecordBuilder(extensionsModuleName).buildMetadataRecord(plistPath, r.hostname, username, fi)
			browser.AddUnparsedBytes(rec.Data, "plist", raw, parseErr)
			return r.emitCounted("metadata_emitted", rec)
		})
	}
	log.Debug().Str("plist", plistPath).Msg("safari_extensions: decoded plist successfully")

	dict, ok := root.(map[string]any)
	if !ok {
		r.unsupportedSchema(plistPath, fmt.Sprintf("the plist root is %T, want a dictionary", root))
		rec := newRecordBuilder(extensionsModuleName).buildMetadataRecord(plistPath, r.hostname, username, fi)
		browser.AddUnparsedBytes(rec.Data, "plist", raw, nil)
		return r.emitCounted("metadata_emitted", rec)
	}

	proc := newPlistProcessor(extensionsModuleName, plistPath, r.hostname, username)

	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickBestTime(flat, time.Now().UTC()), "extension metadata time"
	}

	return proc.streamArrayWithContainer(dict, "Installed Extensions", timePicker, r.counted("extensions_emitted"))
}

// streamExtensionsDirectory emits one record for each entry of the
// Extensions directory. A directory read failure is a failed source. An
// entry whose metadata cannot be read is still emitted, with stat_error and
// evidence_partial. Only sink errors are returned.
func streamExtensionsDirectory(r *safariRun, home, username string) error {
	dir := filepath.Join(home, "Library", "Safari", "Extensions")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			r.st.Add("artifacts_excluded", 1)
			return nil
		}
		return r.sourceFailed(dir, "read_dir", err)
	}

	builder := newRecordBuilder(extensionsModuleName)
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			log.Debug().Err(err).Str("path", p).Msg("safari_extensions: stat failed")
			r.st.Add("entry_stat_errors", 1)
			r.st.Issue(collection.Issue{Kind: "stat", Path: p, Error: err.Error()})
			data := map[string]any{
				"name":             e.Name(),
				"is_dir":           e.IsDir(),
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

		data := map[string]any{
			"name":       e.Name(),
			"is_dir":     e.IsDir(),
			"size_bytes": info.Size(),
			"mod_time":   mt.Format(time.RFC3339Nano),
		}

		rec := builder.buildRecord(p, r.hostname, username, mt, "artifact file mtime", data)
		if err := r.emitCounted("directory_entries_emitted", rec); err != nil {
			return err
		}
	}
	return nil
}
