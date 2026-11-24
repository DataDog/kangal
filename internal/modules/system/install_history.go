// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	installHistoryName     = "install_history"
	installHistoryCategory = "system"
	installHistoryTool     = "kangal"

	installHistoryFileKind    = "install_history_file"
	installHistoryEntryKind   = "install_history_entry"
	installHistoryReceiptKind = "package_receipt"

	installHistoryPlistExt = ".plist"
	installHistoryBOMExt   = ".bom"
)

// installHistoryReceiptDir is one store of package receipts.
type installHistoryReceiptDir struct {
	Path       string
	SourceType string
}

// Test seams (ACQ-8). The paths are non-symlink forms: /var is a symlink, and
// the ACQ-2 component walk refuses symlinked ancestors.
var (
	installHistoryPath         = "/Library/Receipts/InstallHistory.plist"
	installHistoryReceiptDirs  = []installHistoryReceiptDir{{Path: "/private/var/db/receipts", SourceType: "var_db_receipts"}, {Path: "/Library/Apple/System/Library/Receipts", SourceType: "library_apple_receipts"}}
	installHistoryReadAt       = safefile.ReadRegularAt
	installHistoryCounterNames = []string{
		"history_files_emitted", "history_entries_emitted", "package_receipts_emitted",
		"history_unparsed_count", "receipts_unparsed_count", "receipt_errors",
		"receipt_entry_errors", "receipt_entries_excluded", "artifacts_excluded",
	}
)

type installHistoryModule struct{}

var _ registry.Module = installHistoryModule{}

func init() { registry.Register(installHistoryModule{}) }

func (installHistoryModule) Name() string     { return installHistoryName }
func (installHistoryModule) Category() string { return installHistoryCategory }
func (installHistoryModule) Description() string {
	return "Collect the macOS install history, with every entry in file order, and the package receipts with their BOM file metadata."
}
func (installHistoryModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

// installHistoryRun holds what every record of one run shares.
type installHistoryRun struct {
	st          *collection.Status
	collectedAt time.Time
	hostname    string
}

func (m installHistoryModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg(installHistoryName + ": starting collection")
	r := &installHistoryRun{collectedAt: time.Now().UTC(), hostname: run.Snapshot().Hostname()}
	r.st = collection.NewStatus(collection.StatusEnvelope{
		Module:      installHistoryName,
		Category:    installHistoryCategory,
		Hostname:    r.hostname,
		CollectedAt: r.collectedAt,
	}, fn)
	for _, counter := range installHistoryCounterNames {
		r.st.Add(counter, 0)
	}
	err := r.collectHistory(ctx)
	for _, dir := range installHistoryReceiptDirs {
		if err != nil {
			break
		}
		err = r.collectReceipts(ctx, dir)
	}
	return r.st.Finish(ctx, err)
}

// emit builds one record and sends it through the status helper. counter is
// the counter that counts records of this kind.
func (r *installHistoryRun) emit(counter, source string, eventTime time.Time, eventDesc string, data map[string]any) error {
	rec := newRecord(installHistoryName, installHistoryCategory, installHistoryTool, r.collectedAt, eventTime, eventDesc, source, r.hostname, "", data)
	if err := r.st.Emit(rec); err != nil {
		return err
	}
	r.st.Add(counter, 1)
	return nil
}

// openFailure handles a failed open of a source. An absent source is counted
// and is not a failure. A cancellation is returned as it is. Any other open
// failure is a source failure, with symlink_target when a component is a
// symbolic link.
func (r *installHistoryRun) openFailure(ctx context.Context, path string, err error) error {
	if collection.CancelledFailure(ctx, err) {
		return err
	}
	var link *collection.FileSymlinkError
	if errors.As(err, &link) {
		return r.st.SourceFailureWith(path, path, "open", err, map[string]any{"symlink_target": link.Target})
	}
	if errors.Is(err, unix.ENOENT) {
		r.st.Add("artifacts_excluded", 1)
		return nil
	}
	return r.st.SourceFailure(path, path, "open", err)
}

// =============================================================================
// InstallHistory.plist
// =============================================================================

func (r *installHistoryRun) collectHistory(ctx context.Context) error {
	path := installHistoryPath
	file, err := openPluginPath(ctx, path, false)
	if err != nil {
		return r.openFailure(ctx, path, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return r.readFailure(ctx, path, "stat", err)
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return r.readFailure(ctx, path, "read", err)
	}

	data := map[string]any{"record_kind": installHistoryFileKind}
	modified := installHistoryFileObject("file", path, collection.FileSourceFstat, info, data)
	setFileObjectSHA1(data, "file", sha1Sum(raw))
	object, decodeMode, decodeErr := decodePluginPlist(raw)
	var entries []any
	if decodeErr == nil {
		// Only a plist array has entries. Any other root keeps its bytes.
		var isArray bool
		if entries, isArray = object.([]any); !isArray {
			decodeErr = fmt.Errorf("root is %T, not an array", object)
		}
	}
	switch {
	case decodeErr != nil:
		safefile.AddUnparsedBytes(data, "install_history", raw, decodeErr)
		r.st.Add("history_unparsed_count", 1)
	case decodeMode != "":
		data["plist_normalized"] = true
		safefile.AddUnparsedBytes(data, "install_history", raw, nil)
	default:
		data["install_history_sha1"] = sha1Sum(raw)
		data["install_history_original_length"] = len(raw)
	}
	if decodeErr == nil {
		data["entry_count"] = len(entries)
	}
	if err := r.emit("history_files_emitted", path, modified, "InstallHistory.plist modification time; usually the last recorded install, not proven", data); err != nil {
		return err
	}
	for index, element := range entries {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		if err := r.emitEntry(path, index, element); err != nil {
			return err
		}
	}
	return nil
}

// readFailure records a failed read of the one history file. A cancellation
// is returned as it is.
func (r *installHistoryRun) readFailure(ctx context.Context, path, stage string, err error) error {
	if collection.CancelledFailure(ctx, err) {
		return err
	}
	return r.st.SourceFailure(path, path, stage, err)
}

func (r *installHistoryRun) emitEntry(path string, index int, element any) error {
	data := map[string]any{"record_kind": installHistoryEntryKind, "entry_index": index}
	eventTime, eventDesc := r.collectedAt, "collection_time (InstallHistory entry has no valid date)"
	if fields, ok := element.(map[string]any); ok {
		if date, ok := installHistoryDate(fields["date"], "date", data); ok {
			eventTime, eventDesc = date, "InstallHistory entry date: when macOS recorded this install (UTC)"
		}
	}
	values := map[string]any{}
	data["entry"] = installHistoryStandIns(element, "", values)
	if len(values) > 0 {
		data["entry_values"] = values
	}
	return r.emit("history_entries_emitted", path, eventTime, eventDesc, data)
}

// =============================================================================
// Package receipts
// =============================================================================

// installHistoryStem is the observed files of one receipt stem: the plist
// and the BOM. plistExcluded and bomExcluded are the excluded_entry reasons
// of a .plist or a .bom that Kangal did not collect.
type installHistoryStem struct {
	plist, bom                 fs.FileInfo
	plistExcluded, bomExcluded string
}

func (r *installHistoryRun) collectReceipts(ctx context.Context, store installHistoryReceiptDir) error {
	dir, err := openPluginPath(ctx, store.Path, true)
	if err != nil {
		return r.openFailure(ctx, store.Path, err)
	}
	defer func() { _ = dir.Close() }()
	// A failed listing can still return the names read before the failure.
	// Those names stay in scope.
	names, listErr := dir.Readdirnames(-1)
	if listErr != nil {
		if collection.CancelledFailure(ctx, listErr) {
			return listErr
		}
		if err := r.st.SourceFailure(store.Path, store.Path, "read", listErr); err != nil {
			return err
		}
	}
	slices.Sort(names)

	stems := map[string]*installHistoryStem{}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		if err := r.classifyReceiptFile(dir, store, name, stems); err != nil {
			return err
		}
	}
	for _, stem := range slices.Sorted(maps.Keys(stems)) {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		if err := r.emitReceipt(dir, store, stem, stems[stem]); err != nil {
			return err
		}
	}
	return nil
}

// classifyReceiptFile records the file name in stems when it is a regular
// .plist or .bom file. Any other entry is an excluded_entry record. An entry
// that cannot be examined has no record, because its type is unknown.
func (r *installHistoryRun) classifyReceiptFile(dir *os.File, store installHistoryReceiptDir, name string, stems map[string]*installHistoryStem) error {
	path := filepath.Join(store.Path, name)
	info, err := safefile.LstatAt(dir, name)
	if err != nil {
		r.st.Add("receipt_entry_errors", 1)
		r.st.Issue(collection.Issue{Kind: "stat", Path: path, Error: err.Error()})
		return nil
	}
	switch ext := filepath.Ext(name); {
	case info.Mode()&fs.ModeSymlink != 0:
		fields := map[string]any{}
		target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, name, info)
		if err := errors.Join(readlinkErr, changed); err != nil {
			r.st.Add("receipt_entry_errors", 1)
			r.st.Issue(collection.Issue{Kind: "read", Path: path, Error: err.Error()})
		} else {
			fields["symlink_target"] = target
		}
		installHistoryMarkExcluded(stems, name, "symbolic link; not followed")
		return r.st.ExcludedWith("receipt_entries_excluded", path, "symbolic link; not followed", fields)
	case !info.Mode().IsRegular():
		installHistoryMarkExcluded(stems, name, "not a regular file")
		return r.st.Excluded("receipt_entries_excluded", path, "not a regular file")
	case ext != installHistoryPlistExt && ext != installHistoryBOMExt:
		return r.st.Excluded("receipt_entries_excluded", path, "not a .plist or .bom receipt file")
	default:
		stem := installHistoryStemFor(stems, name)
		if ext == installHistoryPlistExt {
			stem.plist = info
		} else {
			stem.bom = info
		}
	}
	return nil
}

// installHistoryStemFor returns the stem entry of name, and adds it when it
// is new.
func installHistoryStemFor(stems map[string]*installHistoryStem, name string) *installHistoryStem {
	key := strings.TrimSuffix(name, filepath.Ext(name))
	if stems[key] == nil {
		stems[key] = &installHistoryStem{}
	}
	return stems[key]
}

// installHistoryMarkExcluded records the exclusion reason of an excluded
// .plist or .bom on its stem, so that the receipt record of the other file
// does not show the excluded file as absent.
func installHistoryMarkExcluded(stems map[string]*installHistoryStem, name, reason string) {
	switch filepath.Ext(name) {
	case installHistoryPlistExt:
		installHistoryStemFor(stems, name).plistExcluded = reason
	case installHistoryBOMExt:
		installHistoryStemFor(stems, name).bomExcluded = reason
	}
}

func (r *installHistoryRun) emitReceipt(dir *os.File, store installHistoryReceiptDir, stem string, files *installHistoryStem) error {
	if files.plist == nil && files.bom == nil {
		// Only excluded files: their excluded_entry records are the records.
		return nil
	}
	data := map[string]any{"record_kind": installHistoryReceiptKind, "source_type": store.SourceType, "receipt_stem": stem}
	if files.bomExcluded != "" {
		data["bom_excluded"] = files.bomExcluded
	}
	source := filepath.Join(store.Path, stem+installHistoryBOMExt)
	// A record has a regular .plist or .bom, so one of the branches below
	// sets the event time.
	var eventTime time.Time
	var eventDesc string
	if files.bom != nil {
		// Kangal does not read the BOM: the object is the lstat of the
		// directory entry.
		modified := installHistoryFileObject("bom_file", source, collection.FileSourceFstatat, files.bom, data)
		if files.plist == nil {
			eventTime, eventDesc = modified, "BOM modification time; receipt plist absent; not proven install time"
			if files.plistExcluded != "" {
				eventDesc = "BOM modification time; receipt plist not collected (" + files.plistExcluded + "); not proven install time"
			}
		} else {
			eventTime, eventDesc = modified, "BOM modification time; receipt has no valid InstallDate; not proven install time"
		}
	}
	if files.plist != nil {
		name := stem + installHistoryPlistExt
		source = filepath.Join(store.Path, name)
		date, modified, ok := r.readReceipt(dir, name, source, files.plist, data)
		switch {
		case ok:
			eventTime, eventDesc = date, "receipt InstallDate: when the installer wrote this package receipt (UTC)"
		case files.bom == nil:
			eventTime, eventDesc = modified, "receipt plist modification time; receipt has no valid InstallDate; not proven install time"
		}
	}
	return r.emit("package_receipts_emitted", source, eventTime, eventDesc, data)
}

// readReceipt reads and decodes one receipt plist into data. It reports the
// receipt InstallDate when it is valid, and always the receipt modification
// time. A read failure keeps the record with read_error and evidence_partial,
// and counts in receipt_errors.
func (r *installHistoryRun) readReceipt(dir *os.File, name, path string, lstat fs.FileInfo, data map[string]any) (installDate, modified time.Time, ok bool) {
	// The file is read whole. A file that grew after the Lstat is a changed
	// file (DEC-07).
	raw, info, err := installHistoryReadAt(dir, name, lstat, lstat.Size())
	issueKind := "read"
	var truncated *safefile.TruncatedError
	switch {
	case errors.As(err, &truncated):
		// The record holds no bytes, so the message says the file changed.
		err, issueKind = fmt.Errorf("the receipt grew after Kangal listed it: %w", safefile.ErrFileChanged), "integrity"
	case errors.Is(err, safefile.ErrFileChanged), errors.Is(err, safefile.ErrLinkChanged):
		issueKind = "integrity"
	case err == nil && !safefile.SameFile(info, lstat):
		err, issueKind = safefile.ErrFileChanged, "integrity"
	}
	// The object is the fstat of the descriptor that Kangal read. When the
	// read gave no descriptor information, it is the lstat of the entry.
	source := collection.FileSourceFstat
	if info == nil {
		info, source = lstat, collection.FileSourceFstatat
	}
	modified = installHistoryFileObject("receipt_file", path, source, info, data)
	if err != nil {
		data["read_error"] = err.Error()
		data["evidence_partial"] = true
		r.st.Add("receipt_errors", 1)
		r.st.Issue(collection.Issue{Kind: issueKind, Path: path, Error: err.Error()})
		return time.Time{}, modified, false
	}
	// The read is whole and of the same file as the object.
	setFileObjectSHA1(data, "receipt_file", sha1Sum(raw))

	object, decodeMode, decodeErr := decodePluginPlist(raw)
	switch {
	case decodeErr != nil:
		safefile.AddUnparsedBytes(data, "receipt", raw, decodeErr)
		r.st.Add("receipts_unparsed_count", 1)
		return time.Time{}, modified, false
	case decodeMode != "":
		data["plist_normalized"] = true
		safefile.AddUnparsedBytes(data, "receipt", raw, nil)
	default:
		data["receipt_sha1"] = sha1Sum(raw)
		data["receipt_original_length"] = len(raw)
	}
	values := map[string]any{}
	data["receipt"] = installHistoryStandIns(object, "", values)
	if len(values) > 0 {
		data["receipt_values"] = values
	}
	if fields, isDict := object.(map[string]any); isDict {
		installDate, ok = installHistoryDate(fields["InstallDate"], "install_date", data)
	}
	return installDate, modified, ok
}

// =============================================================================
// Values
// =============================================================================

// installHistoryFileObject writes the shared file object of info to
// data[key] and returns the modification time. source names the stat that
// gave info.
func installHistoryFileObject(key, path, source string, info fs.FileInfo, data map[string]any) time.Time {
	data[key] = collection.FileObjectFromInfo(path, source, info, collection.FileObjectOptions{})
	return info.ModTime().UTC()
}

// installHistoryDate writes <prefix>_time and <prefix>_raw for a plist date
// (DEC-09: the raw value is the decoded date as an RFC 3339 string). A date
// outside years 0-9999 keeps the raw value and has <prefix>_error. It
// reports the date when it is valid. A value that is not a date writes
// nothing.
func installHistoryDate(value any, prefix string, data map[string]any) (time.Time, bool) {
	date, ok := value.(time.Time)
	if !ok {
		return time.Time{}, false
	}
	date = date.UTC()
	text := date.Format(time.RFC3339Nano)
	data[prefix+"_raw"] = text
	if year := date.Year(); year < 0 || year > 9999 {
		data[prefix+"_error"] = "out of range"
		return time.Time{}, false
	}
	data[prefix+"_time"] = text
	return date, true
}

// installHistoryStandIns returns a copy of a decoded plist value that JSON
// can carry (FIELD stand-in rule). Bytes become base64 text, a NaN or
// infinite real becomes its text, and a date becomes its UTC RFC 3339 text.
// values receives the details of each stand-in, keyed by JSON Pointer.
func installHistoryStandIns(value any, pointer string, values map[string]any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			out[key] = installHistoryStandIns(child, pointer+"/"+jsonPointerEscaper.Replace(key), values)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for index, child := range v {
			out[index] = installHistoryStandIns(child, pointer+"/"+strconv.Itoa(index), values)
		}
		return out
	case []byte:
		values[pointer] = map[string]any{"value_type": "bytes", "sha1": sha1Sum(v), "original_length": len(v)}
		return base64.StdEncoding.EncodeToString(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			values[pointer] = map[string]any{"value_type": "float", "error": "out of range"}
			return strconv.FormatFloat(v, 'g', -1, 64)
		}
	case float32:
		if f := float64(v); math.IsNaN(f) || math.IsInf(f, 0) {
			values[pointer] = map[string]any{"value_type": "float", "error": "out of range"}
			return strconv.FormatFloat(f, 'g', -1, 32)
		}
	case time.Time:
		date := v.UTC()
		if year := date.Year(); year < 0 || year > 9999 {
			values[pointer] = map[string]any{"value_type": "date", "error": "out of range"}
		}
		return date.Format(time.RFC3339Nano)
	}
	return value
}
