// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

func TestFileOwnershipFromFileInfo(t *testing.T) {
	dir := t.TempDir()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("os.Stat(%q): %v", dir, err)
	}
	got := FileOwnershipFromFileInfo(fi)
	if got.OwnerUser == "" {
		t.Errorf("FileOwnershipFromFileInfo(%q).OwnerUser is empty, want resolved username", dir)
	}
}

func TestParseFile(t *testing.T) {
	t.Run("returns record with parsed JSON content", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		if err := os.WriteFile(path, []byte(`{"on_save": "echo hello"}`), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rec, err := buildIDEAutomationTestRecord(t, path, "hooks.json", "testhostname")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}

		if rec.Module != "ide_automation" {
			t.Errorf("Module = %q, want %q", rec.Module, "ide_automation")
		}
		if rec.Category != "apps" {
			t.Errorf("Category = %q, want %q", rec.Category, "apps")
		}
		if rec.Hostname != "testhostname" {
			t.Errorf("Hostname = %q, want %q", rec.Hostname, "testhostname")
		}
		if rec.SourcePath != path {
			t.Errorf("SourcePath = %q, want %q", rec.SourcePath, path)
		}
		if rec.Data["file_type"] != "hooks.json" {
			t.Errorf("Data[file_type] = %v, want %q", rec.Data["file_type"], "hooks.json")
		}
		if rec.Data["file_path"] != path {
			t.Errorf("Data[file_path] = %v, want %q", rec.Data["file_path"], path)
		}
		for _, key := range []string{"file", "content", "content_raw"} {
			if _, ok := rec.Data[key]; !ok {
				t.Errorf("parseFile(%q) Data missing expected key %q for valid JSON", path, key)
			}
		}
		if file := requireFileObject(t, rec.Data, "file", path, collection.FileSourceFstat); file["sha1"] == nil {
			t.Errorf("parseFile(%q) Data[file] has no sha1 for a file that was read", path)
		}
		if _, ok := rec.Data["content_error"]; ok {
			t.Errorf("parseFile(%q) Data has unexpected key %q for valid JSON", path, "content_error")
		}
	})

	t.Run("parses JSONC content with comments as structured data", func(t *testing.T) {
		// VS Code, Cursor, and Windsurf write tasks.json and hooks.json in JSONC
		// format, which extends JSON with // line comments and /* */ block
		// comments. These are not valid JSON and would otherwise land in
		// content_raw with a misleading content_error, degrading forensic signal.
		dir := t.TempDir()
		path := filepath.Join(dir, "tasks.json")
		jsoncContent := []byte("// See https://go.microsoft.com/fwlink/?LinkId=733558\n" +
			"{\n\t\"version\": \"2.0.0\" /* tasks version */\n}\n")
		if err := os.WriteFile(path, jsoncContent, 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rec, err := buildIDEAutomationTestRecord(t, path, "tasks.json", "")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}
		if _, ok := rec.Data["content"]; !ok {
			t.Errorf("parseFile(%q) Data missing key %q for JSONC input, want structured parse", path, "content")
		}
		if rec.Data["content_format"] != "jsonc" {
			t.Errorf("Data[content_format] = %v, want %q", rec.Data["content_format"], "jsonc")
		}
		if _, ok := rec.Data["content_raw"]; !ok {
			t.Errorf("parseFile(%q) Data missing expected key %q for JSONC input", path, "content_raw")
		}
		if _, ok := rec.Data["content_error"]; ok {
			t.Errorf("parseFile(%q) Data has unexpected key %q for JSONC input", path, "content_error")
		}
	})

	t.Run("parses JSONC content with trailing commas as structured data", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "tasks.json")
		jsoncContent := []byte("{\n\t\"tasks\": [\n\t\t{\"label\": \"build\",},\n\t],\n}\n")
		if err := os.WriteFile(path, jsoncContent, 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rec, err := buildIDEAutomationTestRecord(t, path, "tasks.json", "")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}
		if _, ok := rec.Data["content"]; !ok {
			t.Errorf("parseFile(%q) Data missing key %q for JSONC trailing-comma input", path, "content")
		}
		if rec.Data["content_format"] != "jsonc" {
			t.Errorf("parseFile(%q) Data[content_format] = %v, want %q", path, rec.Data["content_format"], "jsonc")
		}
		if _, ok := rec.Data["content_raw"]; !ok {
			t.Errorf("parseFile(%q) Data missing key %q for JSONC trailing-comma input", path, "content_raw")
		}
		if _, ok := rec.Data["content_error"]; ok {
			t.Errorf("parseFile(%q) Data has unexpected key %q for JSONC trailing-comma input", path, "content_error")
		}
	})

	t.Run("returns record with raw content when JSON is invalid", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "tasks.json")
		content := []byte(`{broken json -- attacker mistake`)
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rec, err := buildIDEAutomationTestRecord(t, path, "tasks.json", "testhostname")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}

		wantRaw := string(content)
		raw, ok := rec.Data["content_raw"]
		if !ok {
			t.Fatal("Data missing content_raw for invalid JSON input (forensic content must be preserved)")
		}
		if raw != wantRaw {
			t.Errorf("parseFile(%q) Data[content_raw] = %q, want %q", path, raw, wantRaw)
		}
		if _, ok := rec.Data["content_error"]; !ok {
			t.Errorf("parseFile(%q) Data missing key %q for invalid JSON input", path, "content_error")
		}
		if _, ok := rec.Data["content"]; ok {
			t.Errorf("parseFile(%q) Data has unexpected key %q for invalid JSON input", path, "content")
		}
	})

	t.Run("returns record with correct SHA-1 digest", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rec, err := buildIDEAutomationTestRecord(t, path, "hooks.json", "")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}

		// Pin the exact SHA-1 of `{}` to catch accidental changes to the hashing implementation.
		const wantHash = "bf21a9e8fbc5a3846fb05b4fa0859e0917b2202f"
		file := requireFileObject(t, rec.Data, "file", path, collection.FileSourceFstat)
		hashStr, ok := file["sha1"].(string)
		if !ok {
			t.Fatalf("Data[file][sha1] type = %T, want string", file["sha1"])
		}
		if hashStr != wantHash {
			t.Errorf("Data[file][sha1] = %q, want %q", hashStr, wantHash)
		}
		forbidStatKeys(t, rec.Data, "sha1")
	})

	t.Run("preserves file timestamps without filtering", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		wantMod := time.Date(2026, 7, 8, 9, 10, 11, 123456000, time.UTC)
		if err := os.Chtimes(path, wantMod, wantMod); err != nil {
			t.Fatalf("Chtimes(%q): %v", path, err)
		}

		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("os.Stat(%q): %v", path, err)
		}
		wantMod = fi.ModTime().UTC()

		rec, err := buildIDEAutomationTestRecord(t, path, "hooks.json", "")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}
		if !rec.EventTime.Equal(wantMod) {
			t.Errorf("EventTime = %v, want file modification time %v", rec.EventTime, wantMod)
		}
		if rec.EventTimeDesc != "file modification time" {
			t.Errorf("EventTimeDesc = %q, want file modification time", rec.EventTimeDesc)
		}
		file := requireFileObject(t, rec.Data, "file", path, collection.FileSourceFstat)
		if got := file["modified_time"]; got != wantMod.Format(time.RFC3339Nano) {
			t.Errorf("Data[file][modified_time] = %v, want %q", got, wantMod.Format(time.RFC3339Nano))
		}
		if got := file["birth_time"]; got == nil {
			t.Error("Data[file][birth_time] is null, want the creation timestamp")
		}
		forbidStatKeys(t, rec.Data, "modified", "created")
	})

	t.Run("returns error when file does not exist", func(t *testing.T) {
		_, err := buildIDEAutomationTestRecord(t, "/nonexistent/path/hooks.json", "hooks.json", "")
		if err == nil {
			t.Error("parseFile returned nil error for missing file, want an error")
		}
	})

	t.Run("returns record with all expected data fields", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "tasks.json")
		if err := os.WriteFile(path, []byte(`{"version": "2.0.0"}`), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rec, err := buildIDEAutomationTestRecord(t, path, "tasks.json", "host1")
		if err != nil {
			t.Fatalf("parseFile(%q) returned unexpected error: %v", path, err)
		}

		expectedKeys := map[string]struct{}{
			"file_type": {}, "file_path": {}, "file": {},
			"content": {}, "content_raw": {}, "bytes_read": {},
			"filesystem_observation": {},
		}
		for key := range rec.Data {
			if _, ok := expectedKeys[key]; !ok {
				t.Errorf("parseFile(%q) Data has unexpected key %q", path, key)
			}
		}
		for key := range expectedKeys {
			if _, ok := rec.Data[key]; !ok {
				t.Errorf("parseFile(%q) Data missing expected key %q", path, key)
			}
		}

		file := requireFileObject(t, rec.Data, "file", path, collection.FileSourceFstat)
		if file["object_type"] != "regular" || file["logical_size"] != int64(len(`{"version": "2.0.0"}`)) || file["sha1"] == nil {
			t.Errorf("Data[file] = %#v, want the fstat object of the regular file with its sha1", file)
		}

		// Verify content is parsed as structured JSON, not a raw string.
		parsed, ok := rec.Data["content"].(map[string]any)
		if !ok {
			t.Fatalf("Data[content] type = %T, want map[string]any", rec.Data["content"])
		}
		if got, want := parsed["version"], "2.0.0"; got != want {
			t.Errorf("parseFile(%q) Data[content][version] = %v, want %v", path, got, want)
		}
	})
}

type fakeIDEFilesystemHandle struct {
	candidates []collection.FilesystemCandidate
	exclusions []collection.Exclusion
	summary    collection.FilesystemSummary
	err        error
}

func (h *fakeIDEFilesystemHandle) Consume(ctx context.Context, callbacks collection.FilesystemCallbacks) (collection.FilesystemSummary, error) {
	if err := ctx.Err(); err != nil {
		return h.summary, err
	}
	for _, candidate := range h.candidates {
		if err := ctx.Err(); err != nil {
			return h.summary, err
		}
		if err := callbacks.Candidate(candidate); err != nil {
			return h.summary, err
		}
	}
	for _, exclusion := range h.exclusions {
		if callbacks.Exclusion == nil {
			return h.summary, errors.New("exclusion callback is nil")
		}
		if err := callbacks.Exclusion(exclusion); err != nil {
			return h.summary, err
		}
	}
	return h.summary, h.err
}

func TestIDEAutomationPlan(t *testing.T) {
	plan := (ideAutomation{}).Plan()
	if !slices.Equal(plan.Filesystem, []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}) {
		t.Errorf("Plan().Filesystem = %v, want only ide_artifacts", plan.Filesystem)
	}
	if len(plan.UnifiedLog) != 0 || len(plan.Lazy) != 0 {
		t.Errorf("Plan() has unrelated requirements: %+v", plan)
	}
}

func TestIDEAutomationStreamEmitsEvidenceAndStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(path, []byte(`{"version":"2.0.0"}`), 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	candidate := testIDECandidate(t, path, "", "")
	summary := collection.FilesystemSummary{
		Roots: []string{filepath.Dir(path)}, SourceEntries: 4, SourceDirectories: 2,
		RoutedCandidates: 1, PrunedDirectories: 3, SymlinksExcluded: 2,
		QueueCapacity: 8, BackpressureEvents: 1, BackpressureDuration: 2 * time.Millisecond,
	}
	run := newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}, summary: summary})

	var records []types.Record
	err := (ideAutomation{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("Stream() records = %d, want evidence + status", len(records))
	}
	if records[0].Hostname != "snapshot-host" {
		t.Errorf("evidence Hostname = %q, want snapshot-host", records[0].Hostname)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
	status := records[1]
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	if status.Data["termination"] != collection.TerminationCompleted || status.Data["partial"] != false {
		t.Fatalf("status = %#v, want a complete status", status.Data)
	}
	for key, want := range map[string]any{
		"source_entries": 4, "routed_candidates": 1, "pruned_directories": 3,
		"symlinks_excluded": 2, "backpressure_events": 1,
		"candidates_count": 1, "evidence_emitted": 1,
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status[%q] = %v, want %v", key, got, want)
		}
	}
}

// The raw content is kept, so a parse failure is a neutral count (R4).
func TestIDEAutomationStreamMalformedContentKeepsRawAndCompletes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	const malformed = `{"on_save":`
	if err := os.WriteFile(path, []byte(malformed), 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	candidate := testIDECandidate(t, path, "", "")
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	})
	if len(records) != 2 {
		t.Fatalf("Stream() records = %d, want evidence + status", len(records))
	}
	if records[0].Data["content_raw"] != malformed || records[0].Data["content_error"] == nil {
		t.Errorf("malformed evidence = %#v", records[0].Data)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	if records[1].Data["content_unparsed_count"] != 1 || records[1].Data["partial"] != false {
		t.Errorf("malformed status = %#v", records[1].Data)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDEAutomationStreamSymlinkIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"secret":true}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(dir, "hooks.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	candidate := testIDECandidate(t, link, target, "")
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}})
	if len(records) != 2 {
		t.Fatalf("records = %d, want symlink evidence + status", len(records))
	}
	evidence := records[0].Data
	if evidence["symlink_not_followed"] != true || evidence["target_followed"] != false {
		t.Errorf("symlink evidence = %#v", evidence)
	}
	if evidence["symlink_target"] != target {
		t.Errorf("symlink_target = %v, want %q", evidence["symlink_target"], target)
	}
	if _, ok := evidence["content"]; ok {
		t.Error("symlink target content was parsed")
	}
	if file := requireFileObject(t, evidence, "file", link, collection.FileSourceWalker); file["object_type"] != "symlink" || file["symlink_target"] != target {
		t.Errorf("symlink file object = %#v, want the walker object of a symlink to %s", file, target)
	}
	// The symlink record has evidence_partial: true, so the status is partial (R5).
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	if status := records[1].Data; evidence["evidence_partial"] != true ||
		status["evidence_partial_emitted"] != 1 || status["partial"] != true {
		t.Errorf("symlink status = %#v, want a partial status", status)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDEAutomationStreamSymlinkObservationErrorKeepsNoFollowEvidence(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"secret":true}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(dir, "tasks.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	candidate := testIDECandidate(t, link, "", "readlink failed")
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}})
	evidence := records[0].Data
	if evidence["symlink_not_followed"] != true || evidence["observation_error"] != "readlink failed" {
		t.Errorf("symlink observation evidence = %#v", evidence)
	}
	status := records[1].Data
	if status["symlinks_emitted"] != 1 || status["observation_errors"] != 1 {
		t.Errorf("status symlink/observation counters = %#v", status)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDEAutomationStreamUsablePartialObservationReadsContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.json")
	content := []byte(`{"version":"2.0.0"}`)
	if err := os.WriteFile(path, content, 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	candidate := testIDECandidateWithMetadataFields(
		t,
		path,
		"bulk entry metadata was partial",
		idePartialObservationRequiredMetadata,
	)
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	})
	if len(records) != 2 {
		t.Fatalf("records = %d, want partial evidence + status", len(records))
	}
	if records[0].Data["evidence_partial"] != true {
		t.Errorf("evidence_partial = %v, want true", records[0].Data["evidence_partial"])
	}
	if records[0].Data["observation_error"] != "bulk entry metadata was partial" {
		t.Errorf("observation_error = %v", records[0].Data["observation_error"])
	}
	if records[0].Data["content_raw"] != string(content) {
		t.Errorf("content_raw = %v, want %q", records[0].Data["content_raw"], content)
	}
	if parsed, ok := records[0].Data["content"].(map[string]any); !ok || parsed["version"] != "2.0.0" {
		t.Errorf("content = %#v, want parsed JSON", records[0].Data["content"])
	}
	file := requireFileObject(t, records[0].Data, "file", path, collection.FileSourceFstat)
	for _, key := range []string{"logical_size", "mode", "uid", "gid"} {
		if file[key] == nil {
			t.Errorf("partial observation record file object has no descriptor value %q", key)
		}
	}
	forbidStatKeys(t, records[0].Data, "file_size", "file_mode", "uid", "gid", "sha1")
	wantSHA1 := sha1.Sum(content) // #nosec G505 -- test pins the required SHA-1 contract.
	if got, want := file["sha1"], hex.EncodeToString(wantSHA1[:]); got != want {
		t.Errorf("file.sha1 = %v, want %s", got, want)
	}
	status := records[1].Data
	if status["observation_errors"] != 1 || status["read_errors"] != 0 || status["partial"] != true {
		t.Errorf("partial observation status = %#v", status)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDEAutomationStreamInsufficientPartialObservationStaysPlaceholder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(path, []byte(`{"must_not":"be read"}`), 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	available := idePartialObservationRequiredMetadata &^ collection.FilesystemMetadataInode
	candidate := testIDECandidateWithMetadataFields(t, path, "insufficient bulk metadata", available)
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	})
	if len(records) != 2 {
		t.Fatalf("records = %d, want placeholder evidence + status", len(records))
	}
	evidence := records[0].Data
	if evidence["observation_error"] != "insufficient bulk metadata" || evidence["evidence_partial"] != true {
		t.Errorf("placeholder evidence = %#v", evidence)
	}
	if file := requireFileObject(t, evidence, "file", path, collection.FileSourceWalker); file["sha1"] != nil {
		t.Errorf("placeholder file object has a sha1: %#v", file)
	}
	for _, key := range []string{"bytes_read", "content", "content_raw", "sha1"} {
		if _, ok := evidence[key]; ok {
			t.Errorf("placeholder evidence unexpectedly contains %q: %#v", key, evidence)
		}
	}
	status := records[1].Data
	if status["observation_errors"] != 1 || status["read_errors"] != 0 || status["partial"] != true {
		t.Errorf("insufficient observation status = %#v", status)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDEAutomationStreamMissingIdentityWithoutObservationErrorStaysPlaceholder(t *testing.T) {
	tests := []struct {
		name      string
		available collection.FilesystemMetadataField
		wantError string
	}{
		{
			name:      "missing device",
			available: testIDEAllFilesystemMetadataFields() &^ collection.FilesystemMetadataDevice,
			wantError: "filesystem observation is missing required identity metadata: device",
		},
		{
			name:      "missing inode",
			available: testIDEAllFilesystemMetadataFields() &^ collection.FilesystemMetadataInode,
			wantError: "filesystem observation is missing required identity metadata: inode",
		},
		{
			name:      "missing device and inode",
			available: testIDEAllFilesystemMetadataFields() &^ idePartialObservationRequiredMetadata,
			wantError: "filesystem observation is missing required identity metadata: device, inode",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			if err := os.WriteFile(path, []byte(`{"must_not":"be read"}`), 0o640); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			candidate := testIDECandidateWithMetadataFields(t, path, "", test.available)
			records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{
				candidates: []collection.FilesystemCandidate{candidate},
			})
			if len(records) != 2 {
				t.Fatalf("records = %d, want placeholder evidence + status", len(records))
			}

			evidence := records[0].Data
			if evidence["observation_error"] != test.wantError || evidence["evidence_partial"] != true {
				t.Errorf("placeholder evidence = %#v", evidence)
			}
			for _, key := range []string{"bytes_read", "content", "content_raw", "sha1"} {
				if _, ok := evidence[key]; ok {
					t.Errorf("placeholder evidence unexpectedly contains %q: %#v", key, evidence)
				}
			}

			status := records[1].Data
			if status["observation_errors"] != 1 || status["read_errors"] != 0 || status["partial"] != true {
				t.Errorf("missing identity status = %#v", status)
			}
			assertIDEFilesystemObservation(t, records[0], candidate)
		})
	}
}

func TestIDEAutomationStreamDoesNotOpenNonRegularCandidate(t *testing.T) {
	dir := t.TempDir()
	candidate := testIDECandidate(t, dir, "", "")
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}})
	if records[0].Data["non_regular"] != true {
		t.Errorf("non-regular evidence = %#v", records[0].Data)
	}
	if _, ok := records[0].Data["content_raw"]; ok {
		t.Error("non-regular candidate was read")
	}
	if file := requireFileObject(t, records[0].Data, "file", dir, collection.FileSourceWalker); file["object_type"] != "directory" {
		t.Errorf("non-regular file object = %#v, want the walker object of a directory", file)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

// TestIDEAutomationStreamKeepsLargeContentWhole checks that a file larger
// than 8 MiB (the old retained limit) is kept and parsed whole.
func TestIDEAutomationStreamKeepsLargeContentWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.json")
	big := strings.Repeat("x", 8<<20+257)
	content := []byte(`{"label":"` + big + `"}`)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	candidate := testIDECandidate(t, path, "", "")
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}})
	evidence := records[0].Data
	for _, key := range []string{"content_truncated", "content_retained_length", "content_parse_skipped", "evidence_partial"} {
		if _, ok := evidence[key]; ok {
			t.Errorf("%s = %v, want no field", key, evidence[key])
		}
	}
	if evidence["content_raw"] != string(content) || evidence["bytes_read"] != int64(len(content)) {
		t.Errorf("content_raw is %T of %d bytes, want %d bytes", evidence["content_raw"], len(fmt.Sprint(evidence["content_raw"])), len(content))
	}
	if parsed, ok := evidence["content"].(map[string]any); !ok || parsed["label"] != big {
		t.Error("content is not the parsed whole file")
	}
	wantSHA1 := sha1.Sum(content) // #nosec G505 -- test pins the required SHA-1 contract.
	file := requireFileObject(t, evidence, "file", path, collection.FileSourceFstat)
	if got, want := file["sha1"], hex.EncodeToString(wantSHA1[:]); got != want {
		t.Errorf("file.sha1 = %v, want %s", got, want)
	}
	if _, ok := records[1].Data["truncated_files_skipped"]; ok {
		t.Error("status has truncated_files_skipped")
	}
	if got := records[1].Data["partial"]; got != false {
		t.Errorf("status.partial = %v, want false", got)
	}
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDERegularFileDataDoesNotClaimOriginalLengthForPartialRead(t *testing.T) {
	candidate := newIDECandidate(
		t,
		"/Users/test",
		"/Users/test/tasks.json",
		0,
		collection.FileIdentity{Size: 1 << 20},
		"",
		"",
	)
	data, _ := ideRegularFileData(candidate, candidate.Identity(), ideArtifactReadResult{
		content: []byte("partial"),
	}, false)
	if _, ok := data["content_original_length"]; ok {
		t.Errorf("partial read data claims an exact original length: %#v", data)
	}
}

// TestIDERegularFileDataKeepsBytesThatAreNotUTF8 checks that content that
// is not valid UTF-8 keeps the exact bytes in content_raw_base64, because
// JSON changes them in content_raw.
func TestIDERegularFileDataKeepsBytesThatAreNotUTF8(t *testing.T) {
	candidate := newIDECandidate(t, "/Users/test", "/Users/test/tasks.json", 0, collection.FileIdentity{Size: 4}, "", "")
	raw := []byte{'{', 0xff, 0xfe, '}'}
	data, _ := ideRegularFileData(candidate, candidate.Identity(), ideArtifactReadResult{content: raw}, true)
	if got, want := data["content_raw_base64"], base64.StdEncoding.EncodeToString(raw); got != want {
		t.Errorf("content_raw_base64 = %v, want %v", got, want)
	}
	data, _ = ideRegularFileData(candidate, candidate.Identity(), ideArtifactReadResult{content: []byte("{}")}, true)
	if _, ok := data["content_raw_base64"]; ok {
		t.Errorf("valid UTF-8 content has content_raw_base64: %#v", data)
	}
}

func TestIDECandidateMetadataLeavesUnknownIdentityUnavailable(t *testing.T) {
	candidate := newIDECandidate(
		t,
		"/Users/test",
		"/Users/test/hooks.json",
		0,
		collection.FileIdentity{},
		"",
		"lstat denied",
	)
	data, username := ideDiscoveryCandidateMetadata(candidate)
	if data["identity_unavailable"] != true {
		t.Errorf("identity_unavailable = %v, want true", data["identity_unavailable"])
	}
	forbidStatKeys(t, data, "file_size", "file_mode", "uid", "gid", "owner_user", "owner_group", "created", "modified")
	file := requireFileObject(t, data, "file", "/Users/test/hooks.json", collection.FileSourceWalker)
	for _, key := range []string{"mode", "uid", "gid", "owner_user", "owner_group", "logical_size", "modified_time", "birth_time"} {
		if file[key] != nil {
			t.Errorf("unknown identity file object has %q = %v, want null", key, file[key])
		}
	}
	if username != "" {
		t.Errorf("unknown identity username = %q, want empty", username)
	}
	record := ideCandidateRecord(candidate, "host", "", candidate.Identity(), data)
	if record.EventTimeDesc != "collection time (file modification time unavailable)" || !record.EventTime.Equal(record.Collected) {
		t.Errorf("unknown identity event time = %v (%q), collected = %v", record.EventTime, record.EventTimeDesc, record.Collected)
	}
}

func TestIDECandidateRecordPreservesUnixEpochTimestamp(t *testing.T) {
	identity := collection.FileIdentity{Device: 1, MTimeSec: 0, MTimeNsec: 0}
	candidate := newIDECandidate(t, "/Users/test", "/Users/test/tasks.json", 0, identity, "", "")
	data, _ := ideOpenedCandidateMetadata(candidate, identity, "")
	record := ideCandidateRecord(candidate, "host", "", identity, data)
	want := time.Unix(0, 0).UTC()
	if !record.EventTime.Equal(want) || record.EventTimeDesc != "file modification time" {
		t.Errorf("epoch event time = %v (%q), want %v", record.EventTime, record.EventTimeDesc, want)
	}
	file := requireFileObject(t, data, "file", "/Users/test/tasks.json", collection.FileSourceFstat)
	if got := file["modified_time"]; got != want.Format(time.RFC3339Nano) || file["modified_time_raw"] != "0.000000000" {
		t.Errorf("file modified_time = %v (%v), want %s", got, file["modified_time_raw"], want.Format(time.RFC3339Nano))
	}
}

func TestIDEAutomationStreamEmitsObservationAndOpenErrors(t *testing.T) {
	dir := t.TempDir()
	observation := newIDECandidate(t, dir, filepath.Join(dir, "hooks.json"), 0, collection.FileIdentity{}, "", "lstat denied")
	missingPath := filepath.Join(dir, "tasks.json")
	if err := os.WriteFile(missingPath, []byte(`{"version":"2.0.0"}`), 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	missing := testIDECandidate(t, missingPath, "", "")
	if err := os.Remove(missingPath); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{observation, missing}})
	if records[0].Data["observation_error"] != "lstat denied" {
		t.Errorf("observation evidence = %#v", records[0].Data)
	}
	if records[1].Data["open_error"] == nil {
		t.Errorf("open-error evidence = %#v", records[1].Data)
	}
	assertIDEFilesystemObservation(t, records[0], observation)
	assertIDEFilesystemObservation(t, records[1], missing)
	status := records[2].Data
	if status["observation_errors"] != 1 || status["read_errors"] != 1 {
		t.Errorf("status errors = %#v", status)
	}
}

func TestIDEAutomationStreamRefusesChangedCandidateBeforeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(path, []byte(`{"first":true}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	candidate := testIDECandidate(t, path, "", "")
	if err := os.WriteFile(path, []byte(`{"replacement":"must not be read"}`), 0o600); err != nil {
		t.Fatalf("replace content: %v", err)
	}
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}})
	evidence := records[0].Data
	if evidence["integrity_error"] == nil || evidence["integrity_issues"] == nil {
		t.Fatalf("integrity evidence = %#v", evidence)
	}
	if _, ok := evidence["content_raw"]; ok {
		t.Error("changed candidate bytes were read")
	}
	issues, _ := evidence["integrity_issues"].([]string)
	if !slices.Contains(issues, "discovery_size_changed") {
		t.Errorf("integrity_issues = %v, want discovery_size_changed", issues)
	}
	// The opened descriptor is the file object; the discovery values stay in
	// filesystem_observation.metadata.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if file := requireFileObject(t, evidence, "file", path, collection.FileSourceFstat); file["logical_size"] != fi.Size() {
		t.Errorf("file = %#v, want the fstat object of the opened file (size %d)", file, fi.Size())
	}
	forbidStatKeys(t, evidence, "discovery_identity", "opened_identity", "post_read_identity")
	assertIDEFilesystemObservation(t, records[0], candidate)
}

func TestIDEAutomationStreamProviderFailureSummaryEmitsStatus(t *testing.T) {
	sourceErr := &collection.FilesystemSourceError{Phase: collection.FilesystemErrorWalk, Path: "/Users", Err: fs.ErrPermission}
	handle := &fakeIDEFilesystemHandle{
		summary: collection.FilesystemSummary{WalkError: sourceErr.Error(), IssueCount: 1},
	}
	records := streamIDEAutomationTest(t, handle)
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	// R15: the provider owns its failure. The consumer writes no
	// collection_error record for it.
	if len(records) != 1 || records[0].Data["record_kind"] == collection.ErrorRecordKind {
		t.Fatalf("provider-failure records = %#v, want only the status", records)
	}
	want := "walk: " + sourceErr.Error()
	sourceErrors, _ := records[0].Data["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != want || records[0].Data["partial"] != true {
		t.Errorf("provider-failure status = %#v", records[0].Data)
	}
}

func TestIDEAutomationStreamHandleAccessFailureEmitsStatus(t *testing.T) {
	planOption, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		ideAutomationModuleName: (ideAutomation{}).Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	run := collection.NewRun(collection.NewSnapshot("test", time.Unix(0, 0), "snapshot-host"), planOption)
	var records []types.Record
	err = (ideAutomation{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err == nil {
		t.Fatal("Stream() error = nil, want unavailable handle error")
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("handle-access records = %#v, want one collection_error and the status", records)
	}
	status := records[1].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if !strings.HasPrefix(sourceErrors["filesystem"], "acquire: ") || status["termination"] != collection.TerminationFailed {
		t.Fatalf("handle-access status = %#v", status)
	}
}

func TestIDEAutomationStreamCallbackFailureStopsWithoutStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	handle := &fakeIDEFilesystemHandle{candidates: []collection.FilesystemCandidate{testIDECandidate(t, path, "", "")}}
	run := newIDEAutomationTestRun(t, handle)
	wantErr := errors.New("writer stopped")
	calls := 0
	err := (ideAutomation{}).Stream(t.Context(), run, func(types.Record) error {
		calls++
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Errorf("Stream() error = %v, want %v", err, wantErr)
	}
	if calls != 1 {
		t.Errorf("emitter calls = %d, want one evidence call and no status", calls)
	}
}

func TestIDEAutomationStreamCancellationEmitsOnlyStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	run := newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{})
	var records []types.Record
	err := (ideAutomation{}).Stream(ctx, run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Stream() error = %v, want context.Canceled", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 1 || records[0].Data["termination"] != collection.TerminationCancelled {
		t.Errorf("records = %#v, want one cancelled status", records)
	}
}

func TestIDEAutomationStreamConsumeFailureEmitsStatus(t *testing.T) {
	wantErr := errors.New("filesystem stream stopped")
	run := newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{err: wantErr})
	var records []types.Record
	err := (ideAutomation{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream() error = %v, want %v", err, wantErr)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 2 || records[0].Data["error"] != "consume: "+wantErr.Error() {
		t.Fatalf("records = %#v, want one collection_error and the status", records)
	}
	status := records[1].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != "consume: "+wantErr.Error() || status["termination"] != collection.TerminationFailed {
		t.Errorf("consume-failure status = %#v", status)
	}
}

func buildIDEAutomationTestRecord(t *testing.T, path, _ string, hostname string) (types.Record, error) {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return types.Record{}, err
	}
	candidate := newIDECandidate(
		t,
		filepath.Dir(path),
		path,
		ideFileMode(uint32(stat.Mode)).Type(),
		ideFileIdentityFromStat(stat),
		"",
		"",
	)
	outcome, err := buildIDEAutomationCandidateRecord(t.Context(), candidate, hostname)
	return outcome.record, err
}

func testIDECandidate(t *testing.T, path, symlinkTarget, observationError string) collection.FilesystemCandidate {
	t.Helper()
	return testIDECandidateWithMetadata(t, path, symlinkTarget, observationError, testIDEAllFilesystemMetadataFields())
}

func testIDECandidateWithMetadataFields(
	t *testing.T,
	path string,
	observationError string,
	available collection.FilesystemMetadataField,
) collection.FilesystemCandidate {
	t.Helper()
	return testIDECandidateWithMetadata(t, path, "", observationError, available)
}

func testIDECandidateWithMetadata(
	t *testing.T,
	path, symlinkTarget, observationError string,
	available collection.FilesystemMetadataField,
) collection.FilesystemCandidate {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		t.Fatalf("Lstat(%q): %v", path, err)
	}
	metadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		ideFileIdentityFromStat(stat),
		testIDEVnodeType(uint32(stat.Mode)),
		stat.Gen+100,
		available,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata: %v", err)
	}
	candidate, err := collection.NewFilesystemCandidateWithMetadata(
		filepath.Dir(path),
		path,
		ideFileMode(uint32(stat.Mode)).Type(),
		metadata,
		symlinkTarget,
		observationError,
		[]collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidateWithMetadata: %v", err)
	}
	return candidate
}

func testIDEAllFilesystemMetadataFields() collection.FilesystemMetadataField {
	return collection.FilesystemMetadataDevice |
		collection.FilesystemMetadataInode |
		collection.FilesystemMetadataWriteGeneration |
		collection.FilesystemMetadataObjectType |
		collection.FilesystemMetadataAccessMask |
		collection.FilesystemMetadataMode |
		collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID |
		collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize |
		collection.FilesystemMetadataFlags |
		collection.FilesystemMetadataAccessTime |
		collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime |
		collection.FilesystemMetadataBirthTime
}

func testIDEVnodeType(mode uint32) uint32 {
	switch mode & uint32(unix.S_IFMT) {
	case uint32(unix.S_IFDIR):
		return 2
	case uint32(unix.S_IFLNK):
		return 5
	default:
		return 1
	}
}

func assertIDEFilesystemObservation(t *testing.T, record types.Record, candidate collection.FilesystemCandidate) {
	t.Helper()
	got, ok := record.Data["filesystem_observation"].(map[string]any)
	if !ok {
		t.Fatalf("filesystem_observation type = %T, want map[string]any", record.Data["filesystem_observation"])
	}
	want := candidate.ObservationData()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filesystem_observation = %#v, want %#v", got, want)
	}
	metadata, ok := got["metadata"].(map[string]any)
	if !ok {
		t.Fatalf("filesystem_observation.metadata type = %T, want map[string]any", got["metadata"])
	}
	// Evidence() has no link facts, so a symlink object may have one more
	// key: symlink_target_error.
	wantFields := len(candidate.Metadata().Evidence())
	if _, ok := metadata["symlink_target_error"]; ok {
		wantFields++
	}
	if len(metadata) != wantFields {
		t.Errorf("filesystem_observation.metadata has %d fields, want %d", len(metadata), wantFields)
	}
}

func newIDECandidate(t *testing.T, root, path string, entryType fs.FileMode, identity collection.FileIdentity, symlinkTarget, observationError string) collection.FilesystemCandidate {
	t.Helper()
	candidate, err := collection.NewFilesystemCandidate(
		root,
		path,
		entryType,
		identity,
		symlinkTarget,
		observationError,
		[]collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate: %v", err)
	}
	return candidate
}

func newIDEAutomationTestRun(t *testing.T, handle collection.FilesystemHandle) *collection.Run {
	t.Helper()
	planOption, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		ideAutomationModuleName: (ideAutomation{}).Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	handlesOption, err := collection.WithFilesystemHandles(map[string]collection.FilesystemHandle{
		ideAutomationModuleName: handle,
	})
	if err != nil {
		t.Fatalf("WithFilesystemHandles: %v", err)
	}
	return collection.NewRun(
		collection.NewSnapshot("test", time.Unix(0, 0), "snapshot-host"),
		planOption,
		handlesOption,
	)
}

func streamIDEAutomationTest(t *testing.T, handle collection.FilesystemHandle) []types.Record {
	t.Helper()
	run := newIDEAutomationTestRun(t, handle)
	var records []types.Record
	if err := (ideAutomation{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	return records
}

func TestIDEFileIdentityIssuesStableOrder(t *testing.T) {
	expected := collection.FileIdentity{Device: 1, Inode: 2, Size: 3, MTimeSec: 4}
	observed := expected
	observed.Device = 9
	observed.Size = 10
	observed.MTimeSec = 11
	if got, want := ideFileIdentityIssues(expected, observed), []string{"device_changed", "size_changed", "mtime_changed"}; !slices.Equal(got, want) {
		t.Errorf("ideFileIdentityIssues() = %v, want %v", got, want)
	}
}

func TestIDEFilesystemMetadataIssuesUseOnlyAvailableComparableFields(t *testing.T) {
	tests := []struct {
		name       string
		identity   collection.FileIdentity
		observed   collection.FileIdentity
		available  collection.FilesystemMetadataField
		writeGen   uint32
		wantIssues []string
	}{
		{
			name: "unavailable stat fields and write generation are not compared",
			identity: collection.FileIdentity{
				Device: 1, Inode: 2, Generation: 3, Mode: 4, LinkCount: 5,
				UID: 6, GID: 7, Size: 8, Flags: 9,
				MTimeSec: 10, CTimeSec: 11, BTimeSec: 12,
			},
			observed: collection.FileIdentity{
				Device: 21, Inode: 22, Generation: 23, Mode: 24, LinkCount: 25,
				UID: 26, GID: 27, Size: 28, Flags: 29,
				MTimeSec: 30, CTimeSec: 31, BTimeSec: 32,
			},
			available:  collection.FilesystemMetadataWriteGeneration | collection.FilesystemMetadataObjectType,
			writeGen:   99,
			wantIssues: nil,
		},
		{
			name:       "only available comparable field is compared",
			identity:   collection.FileIdentity{Mode: uint32(unix.S_IFREG | 0o640), UID: 501, GID: 20, Generation: 4},
			observed:   collection.FileIdentity{Mode: uint32(unix.S_IFREG | 0o600), UID: 502, GID: 80, Generation: 99},
			available:  collection.FilesystemMetadataAccessMask | collection.FilesystemMetadataUID | collection.FilesystemMetadataWriteGeneration,
			writeGen:   1234,
			wantIssues: []string{"access_mask_changed", "uid_changed"},
		},
		{
			name:       "stat generation is compared when available",
			identity:   collection.FileIdentity{Generation: 7},
			observed:   collection.FileIdentity{Generation: 8},
			available:  collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataWriteGeneration,
			writeGen:   8,
			wantIssues: []string{"generation_changed"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := collection.NewFilesystemMetadata(
				"getattrlistbulk",
				test.identity,
				1,
				test.writeGen,
				test.available,
			)
			if err != nil {
				t.Fatalf("NewFilesystemMetadata: %v", err)
			}
			if got := ideFilesystemMetadataIssues(metadata, test.observed); !slices.Equal(got, test.wantIssues) {
				t.Errorf("ideFilesystemMetadataIssues() = %v, want %v", got, test.wantIssues)
			}
		})
	}
}

func TestIDEAutomationStatusIncludesRetainedIssues(t *testing.T) {
	handle := &fakeIDEFilesystemHandle{summary: collection.FilesystemSummary{
		IssueCount:      2,
		Issues:          []collection.FilesystemIssue{{Kind: collection.FilesystemIssueWalk, Path: "/Users/a", Error: "denied"}},
		IssuesTruncated: true,
	}}
	records := streamIDEAutomationTest(t, handle)
	status := records[0].Data
	if status["source_issue_count"] != 2 || status["source_issues_truncated"] != true {
		t.Errorf("status issue summary = %#v", status)
	}
	if !strings.Contains(status["source_issues"].([]map[string]any)[0]["error"].(string), "denied") {
		t.Errorf("status source_issues = %#v", status["source_issues"])
	}
}

func TestIDEAutomationStatusUsesExactWalkerIssueCount(t *testing.T) {
	tests := []struct {
		name    string
		summary collection.FilesystemSummary
		want    bool
	}{
		{
			name:    "only excluded symlinks",
			summary: collection.FilesystemSummary{SymlinksExcluded: collection.MaxStatusIssues + 1},
			want:    false,
		},
		{
			name: "one unretained coverage issue exists",
			summary: collection.FilesystemSummary{
				IssueCount:       1,
				IssuesTruncated:  true,
				SymlinksExcluded: collection.MaxStatusIssues + 1,
			},
			want: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{summary: test.summary})
			if err := statustest.Validate(records); err != nil {
				t.Fatalf("status record: %v", err)
			}
			if got := records[0].Data["partial"]; got != test.want {
				t.Errorf("status partial = %v, want %t", got, test.want)
			}
		})
	}
}

func TestIDEAutomationStatusContract(t *testing.T) {
	statustest.Completed(t, "ide_automation", ideAutomation{}, newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{}))
	statustest.SinkFailure(t, ideAutomation{}, newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{}), 1)
}

// ideFileMode returns the Go file mode of an st_mode value. The tests use it
// to give a candidate its entry type.
func ideFileMode(mode uint32) os.FileMode {
	result := os.FileMode(mode & 0o777)
	switch mode & uint32(unix.S_IFMT) {
	case uint32(unix.S_IFDIR):
		result |= os.ModeDir
	case uint32(unix.S_IFLNK):
		result |= os.ModeSymlink
	case uint32(unix.S_IFIFO):
		result |= os.ModeNamedPipe
	case uint32(unix.S_IFSOCK):
		result |= os.ModeSocket
	case uint32(unix.S_IFBLK):
		result |= os.ModeDevice
	case uint32(unix.S_IFCHR):
		result |= os.ModeDevice | os.ModeCharDevice
	}
	if mode&uint32(unix.S_ISUID) != 0 {
		result |= os.ModeSetuid
	}
	if mode&uint32(unix.S_ISGID) != 0 {
		result |= os.ModeSetgid
	}
	if mode&uint32(unix.S_ISVTX) != 0 {
		result |= os.ModeSticky
	}
	return result
}

// A directory that macOS protects, which the walker delivers through the
// Exclusion callback, gets an excluded_entry and counts one time. It does
// not set partial.
func TestIDEAutomationRecordsWalkerExclusions(t *testing.T) {
	issue := collection.FilesystemIssue{Kind: collection.FilesystemIssueDataVault, Path: "/Library/Caches/com.apple.aned", Error: "operation not permitted"}
	exclusion, _ := collection.FilesystemIssueExclusion(issue, nil)
	records := streamIDEAutomationTest(t, &fakeIDEFilesystemHandle{
		exclusions: []collection.Exclusion{exclusion},
		summary:    collection.FilesystemSummary{IssueCount: 1, KeptEvidenceIssueCount: 1, Issues: []collection.FilesystemIssue{issue}},
	})
	excluded := 0
	for _, record := range records {
		if record.Data["record_kind"] == collection.ExcludedRecordKind && record.Data["path"] == issue.Path {
			excluded++
		}
	}
	status := records[len(records)-1].Data
	if excluded != 1 || status[collection.DataVaultCounter] != 1 || status["partial"] != false {
		t.Fatalf("excluded_entry records = %d, status = %v; want one record, data_vaults_excluded 1 and not partial", excluded, status)
	}
}
