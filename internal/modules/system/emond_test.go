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
	"testing"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/types"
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
		if r.Data["record_kind"] == emondKindStatus {
			status = r
			statusCount++
			continue
		}
		files = append(files, r)
	}
	if statusCount != 1 {
		t.Fatalf("expected exactly 1 status record, got %d (total %d)", statusCount, len(recs))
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
	if status.Data["rule_files"] != 1 {
		t.Errorf("status rule_files = %v, want 1", status.Data["rule_files"])
	}
	if status.Data["client_markers"] != 1 {
		t.Errorf("status client_markers = %v, want 1", status.Data["client_markers"])
	}
	if status.Data["dirs_scanned"] != 2 {
		t.Errorf("status dirs_scanned = %v, want 2", status.Data["dirs_scanned"])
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
// rules). It is surfaced in dir_errors and contributes no file records.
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

	if len(files) != 0 {
		t.Fatalf("symlinked root must not be followed; got %d file records", len(files))
	}
	dirErrors, ok := status.Data["dir_errors"].([]map[string]any)
	if !ok || len(dirErrors) != 1 {
		t.Fatalf("expected 1 dir_error for the symlinked root, got %v", status.Data["dir_errors"])
	}
	if dirErrors[0]["dir"] != linkRoot {
		t.Errorf("dir_error dir = %v, want %q", dirErrors[0]["dir"], linkRoot)
	}
	// The symlinked root is not counted as scanned or as a clean absent root.
	if status.Data["dirs_scanned"] != 1 {
		t.Errorf("dirs_scanned = %v, want 1 (only the real clients root)", status.Data["dirs_scanned"])
	}
	if status.Data["dirs_absent"] != 0 {
		t.Errorf("dirs_absent = %v, want 0", status.Data["dirs_absent"])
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
	if status.Data["subdirs_recursed"] != 1 {
		t.Errorf("subdirs_recursed = %v, want 1", status.Data["subdirs_recursed"])
	}
	// dirs_scanned counts the two configured roots only, never the recursed subdir.
	if status.Data["dirs_scanned"] != 2 {
		t.Errorf("dirs_scanned = %v, want 2 (configured roots only, excluding subdirs)", status.Data["dirs_scanned"])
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
	if status.Data["dirs_absent"] != 2 {
		t.Errorf("dirs_absent = %v, want 2", status.Data["dirs_absent"])
	}
	if status.Data["dirs_scanned"] != 0 {
		t.Errorf("dirs_scanned = %v, want 0", status.Data["dirs_scanned"])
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
	if status.Data["record_kind"] != emondKindStatus {
		t.Fatalf("status record kind = %v, want %s", status.Data["record_kind"], emondKindStatus)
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
}
