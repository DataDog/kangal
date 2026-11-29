// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

var errEmondStop = errors.New("stop emond collection")

// setEmondDirs points the module at fixture directories for both target sets so
// no real system path is ever scanned during tests.
func setEmondDirs(t *testing.T, rulesDir, clientsDir string) {
	t.Helper()
	original := emondTargetsResolver
	emondTargetsResolver = func() emondTargets {
		return emondTargets{RulesDirs: []string{rulesDir}, ClientsDirs: []string{clientsDir}}
	}
	t.Cleanup(func() { emondTargetsResolver = original })
}

func collectEmond(t *testing.T) []types.Record {
	t.Helper()
	recs, err := collectSystemTestModule(t.Context(), emondModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return recs
}

// splitEmondRecords separates the single status record from file records.
func splitEmondRecords(t *testing.T, recs []types.Record) (status types.Record, files []types.Record) {
	t.Helper()
	var statusCount int
	for _, r := range recs {
		if r.Data["record_kind"] == collection.StatusRecordKind {
			status = r
			statusCount++
			continue
		}
		files = append(files, r)
	}
	if statusCount != 1 {
		t.Fatalf("expected exactly 1 status record, got %d (total %d)", statusCount, len(recs))
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status record: %v", err)
	}
	return status, files
}

func writeEmondPlist(t *testing.T, dir, name string, value any) string {
	t.Helper()
	path := filepath.Join(dir, name)
	var buf bytes.Buffer
	enc := plist.NewEncoder(&buf)
	if err := enc.Encode(value); err != nil {
		t.Fatalf("encoding plist %q: %v", name, err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("writing plist %q: %v", name, err)
	}
	return path
}

func findEmondRecord(t *testing.T, files []types.Record, path string) types.Record {
	t.Helper()
	for _, r := range files {
		if r.Data["path"] == path {
			return r
		}
	}
	t.Fatalf("no record found for path %q", path)
	return types.Record{}
}

func verifyRecordFields(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != emondModuleName {
		t.Errorf("record %q: module = %q, want %q", rec.SourcePath, rec.Module, emondModuleName)
	}
	if rec.Category != emondCategory {
		t.Errorf("record %q: category = %q, want %q", rec.SourcePath, rec.Category, emondCategory)
	}
	if rec.Hostname == "" {
		t.Errorf("record %q: hostname should not be empty", rec.SourcePath)
	}
	if rec.Collected.IsZero() {
		t.Errorf("record %q: collected time should not be zero", rec.SourcePath)
	}
	if rec.EventTime.IsZero() {
		t.Errorf("record %q: event_time should not be zero", rec.SourcePath)
	}
	if rec.Tool != "kangal" {
		t.Errorf("record %q: tool = %q, want %q", rec.SourcePath, rec.Tool, "kangal")
	}
	if rec.ToolVersion != types.Version {
		t.Errorf("record %q: tool_version = %q, want %q", rec.SourcePath, rec.ToolVersion, types.Version)
	}
	if rec.Data == nil {
		t.Errorf("record %q: data should not be nil", rec.SourcePath)
	}
}

func TestEmondHappyPath(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()

	rule := []any{
		map[string]any{
			"name":       "sample_rule",
			"enabled":    true,
			"eventTypes": []any{"startup"},
			"actions": []any{
				map[string]any{
					"command":   "/bin/bash",
					"type":      "RunCommand",
					"arguments": []any{"-c", "echo persisted"},
					"user":      "root",
				},
			},
		},
	}
	rulePath := writeEmondPlist(t, rulesDir, "sample.plist", rule)

	markerPath := filepath.Join(clientsDir, "com.apple.startupItemHandler")
	if err := os.WriteFile(markerPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	setEmondDirs(t, rulesDir, clientsDir)
	recs := collectEmond(t)
	status, files := splitEmondRecords(t, recs)

	if len(files) != 2 {
		t.Fatalf("expected 2 file records, got %d", len(files))
	}

	ruleRec := findEmondRecord(t, files, rulePath)
	verifyRecordFields(t, ruleRec)
	if ruleRec.Data["source_type"] != string(emondSourceRuleFile) {
		t.Errorf("rule source_type = %v, want %q", ruleRec.Data["source_type"], emondSourceRuleFile)
	}
	if ruleRec.Data["rule_name"] != "sample.plist" {
		t.Errorf("rule_name = %v, want sample.plist", ruleRec.Data["rule_name"])
	}
	if ruleRec.Data["content_raw"] == nil {
		t.Error("expected content_raw for rule file")
	}
	if ruleRec.Data["content_sha1"] == nil {
		t.Error("expected content_sha1 for rule file")
	}
	if file, _ := ruleRec.Data["file"].(map[string]any); file["sha1"] == nil || file["sha1"] != ruleRec.Data["content_sha1"] {
		t.Errorf("file.sha1 = %v, want content_sha1 %v", file["sha1"], ruleRec.Data["content_sha1"])
	}
	assertRecordFileObject(t, "rule file", ruleRec.Data, "file", rulePath, "sha1")
	if got := ruleRec.Data["rule_count"]; got != 1 {
		t.Errorf("rule_count = %v, want 1", got)
	}
	parsed, ok := ruleRec.Data["plist"].([]any)
	if !ok {
		t.Fatalf("plist should be []any, got %T", ruleRec.Data["plist"])
	}
	dict, ok := parsed[0].(map[string]any)
	if !ok {
		t.Fatalf("plist[0] should be map, got %T", parsed[0])
	}
	if dict["name"] != "sample_rule" {
		t.Errorf("parsed rule name = %v, want sample_rule", dict["name"])
	}
	if dict["enabled"] != true {
		t.Errorf("parsed enabled = %v, want true", dict["enabled"])
	}

	markerRec := findEmondRecord(t, files, markerPath)
	verifyRecordFields(t, markerRec)
	if markerRec.Data["source_type"] != string(emondSourceClientMarker) {
		t.Errorf("marker source_type = %v, want %q", markerRec.Data["source_type"], emondSourceClientMarker)
	}
	if markerRec.Data["client_name"] != "com.apple.startupItemHandler" {
		t.Errorf("client_name = %v, want %q", markerRec.Data["client_name"], "com.apple.startupItemHandler")
	}
	if markerRec.Data["content_size"] != 0 {
		t.Errorf("marker content_size = %v, want 0", markerRec.Data["content_size"])
	}

	// Status record documents what was scanned.
	if status.Data["rule_files_emitted"] != 1 {
		t.Errorf("status rule_files_emitted = %v, want 1", status.Data["rule_files_emitted"])
	}
	if status.Data["client_markers_emitted"] != 1 {
		t.Errorf("status client_markers_emitted = %v, want 1", status.Data["client_markers_emitted"])
	}
	if status.Data["dirs_scanned_count"] != 2 {
		t.Errorf("status dirs_scanned = %v, want 2", status.Data["dirs_scanned_count"])
	}
}

func TestEmondPlistDataAndDateNormalization(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()

	when := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	blob := []byte("binary-payload")
	rule := []any{
		map[string]any{
			"name": "with_data",
			"blob": blob,
			"when": when,
		},
	}
	rulePath := writeEmondPlist(t, rulesDir, "data.plist", rule)

	setEmondDirs(t, rulesDir, clientsDir)
	_, files := splitEmondRecords(t, collectEmond(t))

	rec := findEmondRecord(t, files, rulePath)
	parsed, ok := rec.Data["plist"].([]any)
	if !ok {
		t.Fatalf("plist should be []any, got %T", rec.Data["plist"])
	}
	dict, ok := parsed[0].(map[string]any)
	if !ok {
		t.Fatalf("plist[0] should be map[string]any, got %T", parsed[0])
	}

	dataField, ok := dict["blob"].(map[string]any)
	if !ok {
		t.Fatalf("blob should normalize to a map, got %T", dict["blob"])
	}
	if dataField["length"] != len(blob) {
		t.Errorf("blob length = %v, want %d", dataField["length"], len(blob))
	}
	if got, want := dataField["base64"], base64.StdEncoding.EncodeToString(blob); got != want {
		t.Errorf("blob base64 = %v, want %v", got, want)
	}
	if got, want := dataField["sha1"], sha1Sum(blob); got != want {
		t.Errorf("blob sha1 = %v, want %v", got, want)
	}

	if dict["when"] != when.Format(time.RFC3339Nano) {
		t.Errorf("date normalization = %v, want %v", dict["when"], when.Format(time.RFC3339Nano))
	}
}

func TestEmondMalformedPlistCapturesRaw(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()

	rulePath := filepath.Join(rulesDir, "broken.plist")
	if err := os.WriteFile(rulePath, []byte("this is not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}

	setEmondDirs(t, rulesDir, clientsDir)
	_, files := splitEmondRecords(t, collectEmond(t))

	rec := findEmondRecord(t, files, rulePath)
	if rec.Data["plist_error"] == nil {
		t.Error("expected plist_error for malformed plist")
	}
	if rec.Data["plist"] != nil {
		t.Error("plist should be absent when decode fails")
	}
	if rec.Data["content_raw"] != "this is not a plist" {
		t.Errorf("content_raw = %v, want raw text preserved", rec.Data["content_raw"])
	}
}

// A rule plist whose top level is neither an array nor a dict still decodes:
// its full value is preserved in data.plist (complete parsing), no plist_error
// is set, and rule_count is absent (setEmondRuleCount's default branch).
func TestEmondRuleCountAbsentForUnexpectedRoot(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()
	rulePath := writeEmondPlist(t, rulesDir, "scalar.plist", "not-an-array-or-dict")

	setEmondDirs(t, rulesDir, clientsDir)
	_, files := splitEmondRecords(t, collectEmond(t))

	rec := findEmondRecord(t, files, rulePath)
	if rec.Data["plist"] != "not-an-array-or-dict" {
		t.Errorf("plist = %v, want the decoded scalar preserved", rec.Data["plist"])
	}
	if v, ok := rec.Data["rule_count"]; ok {
		t.Errorf("rule_count should be absent for a non-array/dict top-level plist, got %v", v)
	}
	if rec.Data["plist_error"] != nil {
		t.Errorf("plist_error should be absent (decode succeeded), got %v", rec.Data["plist_error"])
	}
	if rec.Data["content_raw"] == nil {
		t.Error("content_raw should be captured")
	}
}

func TestEmondBinaryContentBase64(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()

	// Invalid UTF-8 bytes: must be captured as base64, never lost.
	content := []byte{0xff, 0xfe, 0x00, 0x01}
	rulePath := filepath.Join(rulesDir, "binary.plist")
	if err := os.WriteFile(rulePath, content, 0o644); err != nil {
		t.Fatal(err)
	}

	setEmondDirs(t, rulesDir, clientsDir)
	_, files := splitEmondRecords(t, collectEmond(t))

	rec := findEmondRecord(t, files, rulePath)
	if rec.Data["content_binary"] != true {
		t.Error("expected content_binary=true for non-UTF8 content")
	}
	if got, want := rec.Data["content_base64"], base64.StdEncoding.EncodeToString(content); got != want {
		t.Errorf("content_base64 = %v, want %v", got, want)
	}
	if rec.Data["content_raw"] != nil {
		t.Error("content_raw should be absent for binary content")
	}
}

func TestEmondSymlinkMetadataOnly(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()

	target := filepath.Join(t.TempDir(), "real_rule.plist")
	if err := os.WriteFile(target, []byte("<plist></plist>"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(rulesDir, "link.plist")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	setEmondDirs(t, rulesDir, clientsDir)
	_, files := splitEmondRecords(t, collectEmond(t))

	rec := findEmondRecord(t, files, link)
	if rec.Data["read_error"] == nil {
		t.Error("expected read_error for symlink")
	}
	issues, ok := rec.Data["integrity_issues"].([]string)
	if !ok || len(issues) == 0 || issues[0] != "symbolic_link" {
		t.Errorf("expected symbolic_link integrity issue, got %v", rec.Data["integrity_issues"])
	}
	if rec.Data["content_raw"] != nil {
		t.Error("symlink content must not be read")
	}
}

// A configured root that is itself a symlink must not be followed (os.ReadDir
// would otherwise traverse the link target and mislabel its files as emond
// rules). It is one excluded_entry record (R6), it gives no file records,
// and it does not set partial.
func TestEmondSymlinkedRootNotFollowed(t *testing.T) {
	clientsDir := t.TempDir()

	// A real directory containing a rule, reached only via a symlink used as the
	// configured rules root.
	realRulesDir := filepath.Join(t.TempDir(), "real_rules")
	if err := os.MkdirAll(realRulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeEmondPlist(t, realRulesDir, "r.plist", []any{map[string]any{"name": "r"}})
	linkRoot := filepath.Join(t.TempDir(), "rules_link")
	if err := os.Symlink(realRulesDir, linkRoot); err != nil {
		t.Fatal(err)
	}

	setEmondDirs(t, linkRoot, clientsDir)
	status, files := splitEmondRecords(t, collectEmond(t))

	if len(files) != 1 || files[0].Data["record_kind"] != collection.ExcludedRecordKind {
		t.Fatalf("symlinked root must not be followed; got %d records, want 1 excluded_entry", len(files))
	}
	if reason, _ := files[0].Data["reason"].(string); files[0].Data["path"] != linkRoot || !strings.Contains(reason, "not followed") {
		t.Errorf("excluded_entry = %v, want the not-followed reason for %q", files[0].Data, linkRoot)
	}
	if status.Data["symlink_dirs_excluded"] != 1 || status.Data["source_issue_count"] != 0 {
		t.Errorf("symlink_dirs_excluded = %v source_issue_count = %v, want 1 and 0", status.Data["symlink_dirs_excluded"], status.Data["source_issue_count"])
	}
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false: a symbolic link that is not followed loses no evidence", status.Data["partial"])
	}
	// The symlinked root is not counted as scanned or as a clean absent root.
	if status.Data["dirs_scanned_count"] != 1 {
		t.Errorf("dirs_scanned = %v, want 1 (only the real clients root)", status.Data["dirs_scanned_count"])
	}
	if status.Data["dirs_excluded"] != 0 {
		t.Errorf("dirs_absent = %v, want 0", status.Data["dirs_excluded"])
	}
}

func TestEmondRecursesSubdirectories(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()

	sub := filepath.Join(rulesDir, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedPath := writeEmondPlist(t, sub, "deep.plist", []any{map[string]any{"name": "deep"}})

	setEmondDirs(t, rulesDir, clientsDir)
	status, files := splitEmondRecords(t, collectEmond(t))

	findEmondRecord(t, files, nestedPath) // fatal if missing
	if status.Data["subdirs_recursed_count"] != 1 {
		t.Errorf("subdirs_recursed = %v, want 1", status.Data["subdirs_recursed_count"])
	}
	// dirs_scanned counts the two configured roots only, never the recursed subdir.
	if status.Data["dirs_scanned_count"] != 2 {
		t.Errorf("dirs_scanned = %v, want 2 (configured roots only, excluding subdirs)", status.Data["dirs_scanned_count"])
	}
}

func TestEmondMissingDirsNoError(t *testing.T) {
	base := t.TempDir()
	rulesDir := filepath.Join(base, "no-rules-here")
	clientsDir := filepath.Join(base, "no-clients-here")

	setEmondDirs(t, rulesDir, clientsDir)
	status, files := splitEmondRecords(t, collectEmond(t))

	if len(files) != 0 {
		t.Fatalf("expected 0 file records for absent dirs, got %d", len(files))
	}
	if status.Data["dirs_excluded"] != 2 {
		t.Errorf("dirs_absent = %v, want 2", status.Data["dirs_excluded"])
	}
	if status.Data["dirs_scanned_count"] != 0 {
		t.Errorf("dirs_scanned = %v, want 0", status.Data["dirs_scanned_count"])
	}
}

func TestEmondEmitsFileAndStatus(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()
	writeEmondPlist(t, rulesDir, "r.plist", []any{map[string]any{"name": "r"}})
	setEmondDirs(t, rulesDir, clientsDir)

	status, files := splitEmondRecords(t, collectEmond(t))
	if len(files) == 0 {
		t.Fatal("expected file records")
	}
	if status.Data["record_kind"] != collection.StatusRecordKind {
		t.Fatalf("status record kind = %v, want %s", status.Data["record_kind"], collection.StatusRecordKind)
	}
}

func TestEmondStreamCallsCallback(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()
	writeEmondPlist(t, rulesDir, "r.plist", []any{map[string]any{"name": "r"}})
	setEmondDirs(t, rulesDir, clientsDir)

	var count int
	err := emondModule{}.Stream(t.Context(), newTestCollectionRun(emondModule{}), func(types.Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if count == 0 {
		t.Error("stream should call callback at least once")
	}
}

func TestEmondStreamStopsOnCallbackError(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()
	writeEmondPlist(t, rulesDir, "r.plist", []any{map[string]any{"name": "r"}})
	setEmondDirs(t, rulesDir, clientsDir)

	err := emondModule{}.Stream(t.Context(), newTestCollectionRun(emondModule{}), func(types.Record) error {
		return errEmondStop
	})
	if !errors.Is(err, errEmondStop) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
}

func TestEmondContextCancellation(t *testing.T) {
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()
	writeEmondPlist(t, rulesDir, "r.plist", []any{map[string]any{"name": "r"}})
	setEmondDirs(t, rulesDir, clientsDir)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	recs, err := collectSystemTestModule(ctx, emondModule{}, nil)
	if err == nil {
		t.Fatalf("expected cancellation error, got nil (records=%d)", len(recs))
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	status, _ := splitEmondRecords(t, recs)
	if status.Data["termination"] != collection.TerminationCancelled || status.Data["partial"] != true {
		t.Errorf("status termination = %v partial = %v, want cancelled and partial", status.Data["termination"], status.Data["partial"])
	}
}

// An unreadable rules directory is one collection_error record and one
// source_errors entry, and the status is partial. A clean run with no rules keeps
// partial false.
func TestEmondUnreadableDirIsCollectionError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode 000 directory")
	}
	rulesDir := t.TempDir()
	clientsDir := t.TempDir()
	if err := os.Chmod(rulesDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(rulesDir, 0o755) })
	setEmondDirs(t, rulesDir, clientsDir)

	status, others := splitEmondRecords(t, collectEmond(t))
	if len(others) != 1 {
		t.Fatalf("records = %v, want 1 collection_error", others)
	}
	if text, _ := others[0].Data["error"].(string); others[0].Data["record_kind"] != collection.ErrorRecordKind ||
		others[0].Data["source"] != rulesDir || !strings.HasPrefix(text, "read_dir: ") {
		t.Fatalf("records = %v, want 1 collection_error for %s with the read_dir stage", others, rulesDir)
	}
	if status.Data["partial"] != true || status.Data["termination"] != collection.TerminationCompleted {
		t.Errorf("status termination = %v partial = %v, want completed and partial", status.Data["termination"], status.Data["partial"])
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if status.Data["error_records_emitted"] != 1 || sourceErrors[rulesDir] != others[0].Data["error"] {
		t.Errorf("error_records_emitted = %v source_errors = %v, want 1 and the error of %s", status.Data["error_records_emitted"], sourceErrors, rulesDir)
	}
	if status.Data["dirs_scanned_count"] != 1 {
		t.Errorf("dirs_scanned_count = %v, want 1", status.Data["dirs_scanned_count"])
	}
}

// A rule file deeper than the old 16-level limit is collected: the walk does
// not follow symbolic links, so it needs no depth limit.
func TestEmondDeepRuleFileCollected(t *testing.T) {
	rulesDir := t.TempDir()
	deep := rulesDir
	for range 17 {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	path := writeEmondPlist(t, deep, "r.plist", []any{map[string]any{"name": "r"}})
	setEmondDirs(t, rulesDir, t.TempDir())

	status, others := splitEmondRecords(t, collectEmond(t))
	if len(others) != 1 || others[0].Data["path"] != path || others[0].Data["evidence_partial"] != nil {
		t.Fatalf("records = %v, want one complete record for %s", others, path)
	}
	if _, ok := status.Data["depth_limit_skipped"]; ok || status.Data["partial"] != false {
		t.Errorf("status = %v, want no depth_limit_skipped and partial false", status.Data)
	}
}

// A rule file that Kangal cannot read is one failed item: its record keeps
// read_error and evidence_partial, and the status gets a read issue (R2).
func TestEmondUnreadableFileIsAnItemError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode 000 file")
	}
	rulesDir := t.TempDir()
	path := writeEmondPlist(t, rulesDir, "r.plist", []any{map[string]any{"name": "r"}})
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	setEmondDirs(t, rulesDir, t.TempDir())

	status, files := splitEmondRecords(t, collectEmond(t))
	if len(files) != 1 || files[0].Data["read_error"] == nil || files[0].Data["evidence_partial"] != true {
		t.Fatalf("records = %v, want one file record with read_error and evidence_partial", files)
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if status.Data["read_errors"] != 1 || status.Data[collection.EvidencePartialCounter] != 1 ||
		len(issues) != 1 || issues[0]["kind"] != "read" || issues[0]["path"] != path {
		t.Errorf("read_errors = %v evidence_partial_emitted = %v source_issues = %v, want 1, 1 and one read issue",
			status.Data["read_errors"], status.Data[collection.EvidencePartialCounter], issues)
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
}

// A file larger than the old 4 MiB limit is kept whole, with its file
// SHA-1, and the run is not partial.
func TestEmondLargeFileKeptWhole(t *testing.T) {
	rulesDir := t.TempDir()
	path := filepath.Join(rulesDir, "big.plist")
	content := bytes.Repeat([]byte("a"), 4<<20+1)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	setEmondDirs(t, rulesDir, t.TempDir())

	status, files := splitEmondRecords(t, collectEmond(t))
	if len(files) != 1 || files[0].Data["content_raw"] != string(content) || files[0].Data["content_truncated"] != nil {
		t.Fatalf("records = %d, want one file record with all of the content", len(files))
	}
	if file, _ := files[0].Data["file"].(map[string]any); file["sha1"] != sha1Sum(content) {
		t.Errorf("file.sha1 = %v, want the whole-file SHA-1", file["sha1"])
	}
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false", status.Data["partial"])
	}
}

// TestEmondStatusContract checks the standard collection_status record on an
// empty fixture: both configured directories are absent.
func TestEmondStatusContract(t *testing.T) {
	base := t.TempDir()
	setEmondDirs(t, filepath.Join(base, "rules"), filepath.Join(base, "clients"))
	m := emondModule{}
	statustest.Completed(t, "emond", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}

// A rule plist with NaN and infinite reals still encodes: the values become
// their text, and the record is not partial.
func TestEmondNaNRuleEncodes(t *testing.T) {
	rulesDir := t.TempDir()
	path := filepath.Join(rulesDir, "nan.plist")
	content := []byte(`<?xml version="1.0"?><plist version="1.0"><array><dict><key>name</key><string>r</string>` +
		`<key>weight</key><real>nan</real><key>limit</key><real>-inf</real></dict></array></plist>`)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	setEmondDirs(t, rulesDir, t.TempDir())

	status, files := splitEmondRecords(t, collectEmond(t))
	if len(files) != 1 {
		t.Fatalf("records = %v, want one", files)
	}
	if _, err := files[0].JSONLine(); err != nil {
		t.Fatalf("record does not encode: %v", err)
	}
	rules, _ := files[0].Data["plist"].([]any)
	rule, _ := rules[0].(map[string]any)
	if rule["weight"] != "NaN" || rule["limit"] != "-Inf" || status.Data["partial"] != false {
		t.Fatalf("rule = %v partial = %v, want the float text and partial false", rule, status.Data["partial"])
	}
}

// A rule plist <data> blob larger than 1 MiB keeps its whole base64.
func TestEmondLargeDataBlobKeptWhole(t *testing.T) {
	rulesDir := t.TempDir()
	blob := bytes.Repeat([]byte{0x01, 0xfe}, 1<<19+3)
	writeEmondPlist(t, rulesDir, "blob.plist", []any{map[string]any{"name": "r", "payload": blob}})
	setEmondDirs(t, rulesDir, t.TempDir())

	_, files := splitEmondRecords(t, collectEmond(t))
	if len(files) != 1 {
		t.Fatalf("records = %v, want one", files)
	}
	rules, _ := files[0].Data["plist"].([]any)
	rule, _ := rules[0].(map[string]any)
	field, _ := rule["payload"].(map[string]any)
	if field["base64"] != base64.StdEncoding.EncodeToString(blob) || field["length"] != len(blob) || field["sha1"] != sha1Sum(blob) {
		t.Fatalf("payload = length %v, want the whole %d-byte blob", field["length"], len(blob))
	}
	if _, ok := field["truncated"]; ok {
		t.Error("truncated present, want absent")
	}
}
