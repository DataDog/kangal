// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type downloadsModule struct{}

const downloadsModuleName = "safari_downloads"

func (downloadsModule) Name() string        { return downloadsModuleName }
func (downloadsModule) Description() string { return "Safari Downloads history (Downloads.plist)" }
func (downloadsModule) Category() string    { return "browser" }

func (downloadsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(downloadsModule{}) }

// pickDownloadTime returns the most relevant download time and a human-readable description.
// Preference order:
// 1) DownloadEntryDateFinishedKey => "download finished time"
// 2) DownloadEntryDateAddedKey => "download added time"
// Otherwise falls back to pickBestTime(...) with description "download time".
func pickDownloadTime(flat map[string]any, fallback time.Time) (time.Time, string) {
	// Determine if an error/interruption was recorded for this entry
	hasErrorCode := false
	for k := range flat {
		if hasKeySuffix(k, "DownloadEntryErrorCodeDictionaryKey") {
			hasErrorCode = true
			break
		}
	}

	// Finished time preferred
	for k, v := range flat {
		if hasKeySuffix(k, "DownloadEntryDateFinishedKey") {
			if tt, ok := v.(time.Time); ok {
				if hasErrorCode {
					return tt.UTC(), "download interrupted time"
				}
				return tt.UTC(), "download finished time"
			}
		}
	}
	// Added time fallback
	for k, v := range flat {
		if hasKeySuffix(k, "DownloadEntryDateAddedKey") {
			if tt, ok := v.(time.Time); ok {
				return tt.UTC(), "download added time"
			}
		}
	}
	// Generic heuristic fallback
	return pickBestTime(flat, fallback), "download time"
}

func hasKeySuffix(key, suffix string) bool {
	if key == suffix {
		return true
	}
	if strings.HasSuffix(key, "."+suffix) {
		return true
	}
	return false
}

// Stream implements the registry.Module streaming contract by calling fn for
// each record. It ends with one collection_status record.
func (downloadsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("safari_downloads: starting collection")

	iter := newUserIterator()
	r := newSafariRun(ctx, run, downloadsModuleName, iter.Hostname, fn)
	r.st.Add("downloads_emitted", 0)
	r.st.Add("metadata_emitted", 0)
	r.st.Add(unparsedPlistCounter, 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add(browser.SymlinksExcludedCounter, 0)
	r.st.Add("homes_count", len(iter.Homes))
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_downloads: built home list")

	streamErr := iter.ForEach(ctx, func(home, username, _ string) error {
		p := filepath.Join(home, "Library", "Safari", "Downloads.plist")
		return streamPlistFile(r, home, p, username)
	})
	return r.st.Finish(ctx, streamErr)
}

// streamPlistFile processes a single Downloads.plist file. A stat, open or
// read failure is a failed source, and the module still emits a metadata
// record for the file. When the bytes do not decode, the metadata record
// keeps them (R16). Only sink errors are returned.
func streamPlistFile(r *safariRun, home, path, username string) error {
	fi, ok, err := r.statArtifact(home, path, username)
	if !ok {
		return err
	}

	builder := newRecordBuilder(downloadsModuleName)
	metadata := func(add func(data map[string]any)) error {
		rec := builder.buildMetadataRecord(path, r.hostname, username, collection.FileSourceLstat, fi)
		if add != nil {
			add(rec.Data)
		}
		return r.emitCounted("metadata_emitted", rec)
	}
	root, raw, err := decodePlist(path)
	if err != nil {
		if !plistKeepsBytes(err) {
			if err := r.sourceFailed(path, plistStage(err), err); err != nil {
				return err
			}
			return metadata(nil)
		}
		return r.plistFailure(path, err, metadata)
	}
	log.Debug().Str("plist", path).Msg("safari_downloads: decoded plist successfully")

	emit := r.counted("downloads_emitted")
	switch rv := root.(type) {
	case []any:
		return streamArrayItems(rv, path, r.hostname, username, fi, emit)
	case map[string]any:
		return streamDictItems(r, rv, path, username, fi, emit)
	default:
		r.unsupportedSchema(path, fmt.Sprintf("the plist root is %T, want an array or a dictionary", root))
		return metadata(func(data map[string]any) { browser.AddUnparsedBytes(data, "plist", raw, nil) })
	}
}

// streamArrayItems processes plist array items by calling fn for each record.
func streamArrayItems(items []any, path, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	proc := newPlistProcessor(downloadsModuleName, path, hostname, username)
	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickDownloadTime(flat, fi.ModTime().UTC())
	}
	return proc.streamArray(items, timePicker, fn)
}

// streamDictItems processes plist dictionary items by calling fn for each
// record. It uses the first known container key. A container that is not an
// array gives an unsupported_schema issue, and the module then emits the
// whole dictionary as one flat record.
func streamDictItems(r *safariRun, dict map[string]any, path, username string, fi os.FileInfo, fn func(types.Record) error) error {
	candidates := []string{"DownloadHistory", "History", "Root"}
	proc := newPlistProcessor(downloadsModuleName, path, r.hostname, username)
	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickDownloadTime(flat, fi.ModTime().UTC())
	}

	for _, containerKey := range candidates {
		value, ok := dict[containerKey]
		if !ok {
			continue
		}
		if _, isArray := value.([]any); !isArray {
			r.unsupportedSchema(path, fmt.Sprintf("the %s value is %T, want an array", containerKey, value))
			break
		}
		return proc.streamArrayWithContainer(dict, containerKey, timePicker, fn)
	}

	// No usable container; flatten the entire dict as one record.
	flat := map[string]any{}
	flattenAny("", dict, flat)
	return fn(proc.processFlattened(flat, timePicker))
}
