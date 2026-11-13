// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type downloadsModule struct{}

func (downloadsModule) Name() string        { return "safari_downloads" }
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

// Stream implements the registry.Module streaming contract by calling fn for each record.
func (downloadsModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	log.Debug().
		Msg("safari_downloads: starting collection")

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_downloads: built home list")

	usersProcessed := 0
	streamErr := iter.ForEach(ctx, func(home, username, hostname string) error {
		usersProcessed++
		p := filepath.Join(home, "Library", "Safari", "Downloads.plist")
		if err := streamPlistFile(p, hostname, username, fn); err != nil {
			log.Debug().Err(err).Str("plist", p).Str("user", username).Msg("safari_downloads: user collection failed")
			return err
		}
		log.Debug().Str("plist", p).Str("user", username).Msg("safari_downloads: processed downloads plist")
		return nil
	})

	log.Debug().Int("users_processed", usersProcessed).Msg("safari_downloads: finished iterating users")
	return streamErr
}

// streamPlistFile processes a single Downloads.plist file by calling fn for each record.
func streamPlistFile(path, hostname, username string, fn func(types.Record) error) error {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}

	builder := newRecordBuilder("safari_downloads")
	root, err := decodePlist(path)
	if err != nil {
		log.Debug().Err(err).Str("plist", path).Msg("safari_downloads: decode failed; emitting metadata only")
		return fn(builder.buildMetadataRecord(path, hostname, username, fi))
	}
	log.Debug().Str("plist", path).Msg("safari_downloads: decoded plist successfully")

	switch rv := root.(type) {
	case []any:
		return streamArrayItems(rv, path, hostname, username, fi, fn)
	case map[string]any:
		return streamDictItems(rv, path, hostname, username, fi, fn)
	default:
		return fn(builder.buildMetadataRecord(path, hostname, username, fi))
	}
}

// streamArrayItems processes plist array items by calling fn for each record.
func streamArrayItems(items []any, path, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	proc := newPlistProcessor("safari_downloads", path, hostname, username)
	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickDownloadTime(flat, fi.ModTime().UTC())
	}
	return proc.streamArray(items, timePicker, fn)
}

// streamDictItems processes plist dictionary items by calling fn for each record.
func streamDictItems(dict map[string]any, path, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	candidates := []string{"DownloadHistory", "History", "Root"}

	for _, containerKey := range candidates {
		if err := tryStreamContainer(dict, containerKey, path, hostname, username, fi, fn); err != nil {
			return err
		}
		// If container was found and processed, we're done
		if _, ok := dict[containerKey]; ok {
			return nil
		}
	}

	// No container found; flatten the entire dict as one record
	return streamFlatDict(dict, path, hostname, username, fi, fn)
}

// tryStreamContainer attempts to process items from a container key by calling fn for each record.
func tryStreamContainer(dict map[string]any, containerKey, path, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	proc := newPlistProcessor("safari_downloads", path, hostname, username)
	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickDownloadTime(flat, fi.ModTime().UTC())
	}
	return proc.streamArrayWithContainer(dict, containerKey, timePicker, fn)
}

// streamFlatDict processes a flat dictionary by calling fn for the single record.
func streamFlatDict(dict map[string]any, path, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	flat := map[string]any{}
	flattenAny("", dict, flat)

	proc := newPlistProcessor("safari_downloads", path, hostname, username)
	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickDownloadTime(flat, fi.ModTime().UTC())
	}

	rec := proc.processFlattened(flat, timePicker)
	return fn(rec)
}
