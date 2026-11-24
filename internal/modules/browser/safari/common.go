// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package safari implements kangal collection modules for Safari.
package safari

import (
	"fmt"
	"os"
	"strings"
	"time"

	plist "howett.net/plist"

	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

// --- Plist Utilities (Safari-specific) ---

// maxPlistFileBytes is the largest plist file that Kangal reads.
const maxPlistFileBytes = 8 << 20 // BOUNDS: bytes read from one plist file

// decodePlist reads a plist file and decodes it into a generic Go value. It
// opens the file without following a symbolic link, checks that it is a
// regular file, and reads at most maxPlistFileBytes (R18). It also returns
// the bytes it read. A larger file is a *browser.TruncatedError that keeps
// the bytes read. A decode failure is a *browser.UnparsedError that keeps
// the bytes (R16).
func decodePlist(path string) (any, []byte, error) {
	return decodeRead(browser.ReadRegularNoFollow(path, maxPlistFileBytes))
}

// decodePlistAt is decodePlist for the entry name of the open directory
// dir. baseline is the caller's Lstat of the entry: the file must be that
// file before Kangal reads a byte.
func decodePlistAt(dir *os.File, name string, baseline os.FileInfo) (any, []byte, error) {
	return decodeRead(safefile.ReadRegularAt(dir, name, baseline, maxPlistFileBytes))
}

// decodeRead decodes the bytes of a read.
func decodeRead(raw []byte, _ os.FileInfo, err error) (any, []byte, error) {
	if err != nil {
		return nil, raw, err
	}
	var v any
	if _, err := plist.Unmarshal(raw, &v); err != nil {
		return nil, raw, &browser.UnparsedError{Raw: raw, Err: err}
	}
	return v, raw, nil
}

// unparsedPlistCounter counts the plist files that did not decode. The
// record of the file keeps all the bytes, so the count does not set partial
// (R4).
const unparsedPlistCounter = "plist_unparsed_count"

// flattenAny flattens arbitrarily nested plist structures into dot-notated keys.
func flattenAny(prefix string, v any, out map[string]any) {
	switch t := v.(type) {
	case map[string]any:
		for k, vv := range t {
			nk := k
			if prefix != "" {
				nk = prefix + "." + k
			}
			flattenAny(nk, vv, out)
		}
	case []any:
		for i, vv := range t {
			nk := fmt.Sprintf("%s.%d", prefix, i)
			if prefix == "" {
				nk = fmt.Sprintf("%d", i)
			}
			flattenAny(nk, vv, out)
		}
	default:
		out[prefix] = t
	}
}

// pickBestTime scans a flattened map and returns the most relevant time.
func pickBestTime(flat map[string]any, fallback time.Time) time.Time {
	if flat == nil {
		return fallback
	}
	candidates := []string{"dateadded", "start", "added", "lastupdated", "timestamp", "time", "date"}
	for _, want := range candidates {
		for k, v := range flat {
			if !strings.Contains(strings.ToLower(k), want) {
				continue
			}
			if tt, ok := v.(time.Time); ok {
				return tt.UTC()
			}
		}
	}
	for _, v := range flat {
		if tt, ok := v.(time.Time); ok {
			return tt.UTC()
		}
	}
	return fallback
}

// --- User Iterator ---

// safariHomesOverride is an unexported seam for tests that need to redirect
// home discovery. Production code leaves it empty.
var safariHomesOverride string

// newUserIterator creates a new iterator over user home directories.
func newUserIterator() browser.UserIterator {
	return browser.NewUserIterator(safariHomesOverride)
}

// --- Record Builder (wraps shared) ---

// recordBuilder wraps browser.RecordBuilder for Safari modules.
type recordBuilder struct {
	browser.RecordBuilder
}

// newRecordBuilder creates a new record builder for a Safari module.
func newRecordBuilder(moduleName string) recordBuilder {
	return recordBuilder{
		RecordBuilder: browser.NewRecordBuilder(moduleName, "browser"),
	}
}

// buildRecord creates a Record with common fields populated.
func (rb recordBuilder) buildRecord(sourcePath, hostname, username string, eventTime time.Time, eventTimeDesc string, data map[string]any) types.Record {
	return rb.RecordBuilder.BuildRecord(sourcePath, hostname, username, eventTime, eventTimeDesc, data)
}

// buildMetadataRecord creates a metadata-only record. source names the stat
// that gave fi (a collection.FileSource value).
func (rb recordBuilder) buildMetadataRecord(sourcePath, hostname, username, source string, fi os.FileInfo) types.Record {
	return rb.RecordBuilder.BuildMetadataRecord(sourcePath, hostname, username, source, fi)
}

// --- Plist Processor ---

// plistProcessor provides helpers for common plist processing patterns.
type plistProcessor struct {
	recordBuilder recordBuilder
	sourcePath    string
	hostname      string
	username      string
}

// newPlistProcessor creates a plist processor for a given file and context.
func newPlistProcessor(moduleName, sourcePath, hostname, username string) plistProcessor {
	return plistProcessor{
		recordBuilder: newRecordBuilder(moduleName),
		sourcePath:    sourcePath,
		hostname:      hostname,
		username:      username,
	}
}

// streamArray processes an array of plist items by calling fn for each record.
func (pp plistProcessor) streamArray(items []any, timePicker func(map[string]any) (time.Time, string), fn func(types.Record) error) error {
	for i, item := range items {
		flat := map[string]any{}
		flattenAny("", item, flat)

		eventTime, eventTimeDesc := timePicker(flat)

		fields := map[string]any{"plist_index": i}
		for k, v := range flat {
			fields[k] = v
		}

		rec := pp.recordBuilder.buildRecord(pp.sourcePath, pp.hostname, pp.username, eventTime, eventTimeDesc, fields)
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// streamArrayWithContainer processes items from a specific container key.
func (pp plistProcessor) streamArrayWithContainer(dict map[string]any, containerKey string, timePicker func(map[string]any) (time.Time, string), fn func(types.Record) error) error {
	arr, ok := dict[containerKey].([]any)
	if !ok {
		return nil
	}

	for i, item := range arr {
		flat := map[string]any{}
		flattenAny("", item, flat)

		eventTime, eventTimeDesc := timePicker(flat)

		fields := map[string]any{"plist_index": i, "container": containerKey}
		for k, v := range flat {
			fields[k] = v
		}

		rec := pp.recordBuilder.buildRecord(pp.sourcePath, pp.hostname, pp.username, eventTime, eventTimeDesc, fields)
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// processFlattened processes a single flattened dict into a record.
func (pp plistProcessor) processFlattened(flat map[string]any, timePicker func(map[string]any) (time.Time, string)) types.Record {
	eventTime, eventTimeDesc := timePicker(flat)

	return pp.recordBuilder.buildRecord(pp.sourcePath, pp.hostname, pp.username, eventTime, eventTimeDesc, flat)
}

// defaultTimePicker returns a time picker that uses pickBestTime with file mtime fallback.
func defaultTimePicker(fi os.FileInfo, desc string) func(map[string]any) (time.Time, string) {
	return func(flat map[string]any) (time.Time, string) {
		return pickBestTime(flat, fi.ModTime().UTC()), desc
	}
}
