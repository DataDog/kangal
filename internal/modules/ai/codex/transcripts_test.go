// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package codex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	testThreadID   = "0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	testRolloutID  = "11111111-2222-4333-8444-555555555555"
	testSentinel   = "SECRET-SENTINEL-4f9c"
	testAccount    = "john.doe"
	testRolloutTS  = "rollout-2026-11-23T10-11-12-"
	sessionMeta    = `{"timestamp":"2026-11-23T09:11:12.345Z","ordinal":0,"type":"session_meta","payload":{"id":"` + testThreadID + `","source":"exec","cwd":"/work"}}`
	turnContext    = `{"timestamp":"2026-11-23T09:11:13.000Z","ordinal":1,"type":"turn_context","payload":{"approval_policy":"never","sandbox_policy":{"type":"danger-full-access"}}}`
	responseItem   = `{"timestamp":"2026-11-23T09:11:14.100Z","ordinal":2,"type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"ls\"]}"},"metadata":{"user_message_id":"m1"}}`
	eventMsg       = `{"timestamp":"2026-11-23T09:11:15.250Z","ordinal":3,"type":"event_msg","payload":{"type":"token_count","info":{"total_tokens":18446744073709551615}}}`
	rolloutSubpath = "sessions/2026/11/23"
)

// evalTempDir returns a temporary directory without symlinked ancestors
// (/var is a symlink, and the module refuses symlinked ancestors).
func evalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	return dir
}

// useHomes sets the home discovery seam for one test. Tests that use it must
// not call t.Parallel(): the seam is package state.
func useHomes(t *testing.T, homes ...transcriptsHome) {
	t.Helper()
	previous := transcriptsHomes
	transcriptsHomes = func(context.Context) ([]transcriptsHome, []homeIssue) { return homes, nil }
	t.Cleanup(func() { transcriptsHomes = previous })
}

// newFixtureHome makes a home directory and registers it as the only home.
func newFixtureHome(t *testing.T) string {
	t.Helper()
	home := evalTempDir(t)
	useHomes(t, transcriptsHome{path: home, username: testAccount, uid: 501})
	return home
}

func newTestRun(t testing.TB) *collection.Run {
	t.Helper()
	m := transcriptsModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	return collection.NewRun(collection.NewSnapshot("test-collection", time.Unix(1700000000, 0), "snapshot-host"), plans)
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	writeFile(t, path, []byte(strings.Join(lines, "\n")+"\n"))
}

func rolloutPath(home string) string {
	return filepath.Join(home, ".codex", rolloutSubpath, testRolloutTS+testThreadID+".jsonl")
}

func collectWith(t *testing.T, ctx context.Context) ([]types.Record, error) {
	t.Helper()
	m := transcriptsModule{}
	var recs []types.Record
	err := m.Stream(ctx, newTestRun(t), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	return recs, err
}

func collectAll(t *testing.T) []types.Record {
	t.Helper()
	recs, err := collectWith(t, t.Context())
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Errorf("status contract: %v", verr)
	}
	return recs
}

func byKind(recs []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == kind {
			out = append(out, r)
		}
	}
	return out
}

func statusData(t *testing.T, recs []types.Record) map[string]any {
	t.Helper()
	status := byKind(recs, collection.StatusRecordKind)
	if len(status) != 1 {
		t.Fatalf("got %d status records, want 1", len(status))
	}
	return status[0].Data
}

func wantCounter(t *testing.T, status map[string]any, name string, want int) {
	t.Helper()
	got, ok := status[name]
	if !ok {
		t.Errorf("status has no counter %q", name)
		return
	}
	if got != want {
		t.Errorf("%s = %v, want %d", name, got, want)
	}
}

func isPartial(status map[string]any) bool {
	partial, _ := status["partial"].(bool)
	return partial
}

// shasum is the independent SHA-1 of a file, from /usr/bin/shasum.
func shasum(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("/usr/bin/shasum", "-a", "1", path).Output()
	if err != nil {
		t.Fatalf("shasum: %v", err)
	}
	return strings.Fields(string(out))[0]
}

func decodeJSON(t *testing.T, text string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode %q: %v", text, err)
	}
	return v
}

func encodedRecords(t *testing.T, recs []types.Record) string {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range recs {
		line, err := r.JSONLine()
		if err != nil {
			t.Fatalf("JSONLine: %v", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.String()
}

func TestTranscriptsPlanIsEmpty(t *testing.T) {
	if got := (transcriptsModule{}).Plan(); !reflect.DeepEqual(got, collection.ModulePlan{}) {
		t.Errorf("Plan() = %#v, want the empty plan", got)
	}
}

func TestTranscriptsIdentity(t *testing.T) {
	m := transcriptsModule{}
	if m.Name() != "codex_transcripts" || m.Category() != "ai" {
		t.Errorf("Name, Category = %q, %q", m.Name(), m.Category())
	}
	if m.Description() == "" {
		t.Error("Description is empty")
	}
	got, err := registry.ResolveName("codex")
	if err != nil || got != "ai/codex" {
		t.Errorf("ResolveName(codex) = %q, %v; want ai/codex", got, err)
	}
	if members, ok := registry.GroupMembers("ai/codex"); !ok || !reflect.DeepEqual(members, []string{"codex_transcripts"}) {
		t.Errorf("GroupMembers(ai/codex) = %v, %v", members, ok)
	}
}

func TestTranscriptsHappyPath(t *testing.T) {
	home := newFixtureHome(t)
	path := rolloutPath(home)
	lines := []string{sessionMeta, turnContext, responseItem, eventMsg}
	writeLines(t, path, lines...)

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 4 {
		t.Fatalf("got %d transcript_entry records, want 4", len(entries))
	}
	for i, rec := range entries {
		d := rec.Data
		if rec.Module != "codex_transcripts" || rec.Category != "ai" || rec.Username != testAccount || rec.SourcePath != path {
			t.Errorf("record %d envelope = %q %q %q %q", i, rec.Module, rec.Category, rec.Username, rec.SourcePath)
		}
		if rec.Hostname != "snapshot-host" || !rec.Collected.Equal(time.Unix(1700000000, 0).UTC()) {
			t.Errorf("record %d hostname or collected = %q, %v", i, rec.Hostname, rec.Collected)
		}
		if d["source_type"] != "session_rollout" || d["line_number"] != i+1 {
			t.Errorf("record %d source_type, line_number = %v, %v", i, d["source_type"], d["line_number"])
		}
		if d["thread_id_from_path"] != testThreadID {
			t.Errorf("record %d thread_id_from_path = %v", i, d["thread_id_from_path"])
		}
		if _, ok := d["rollout_id_from_path"]; ok {
			t.Errorf("record %d has rollout_id_from_path", i)
		}
		if !reflect.DeepEqual(d["entry"], decodeJSON(t, lines[i])) {
			t.Errorf("record %d entry differs from the source line:\n got %#v", i, d["entry"])
		}
		if rec.EventTimeDesc != "rollout line timestamp (UTC time Codex wrote the line)" {
			t.Errorf("record %d event_time_desc = %q", i, rec.EventTimeDesc)
		}
	}
	first := entries[0]
	if first.Data["timestamp_time"] != "2026-11-23T09:11:12.345Z" || first.Data["timestamp_raw"] != "2026-11-23T09:11:12.345Z" {
		t.Errorf("timestamp_time, timestamp_raw = %v, %v", first.Data["timestamp_time"], first.Data["timestamp_raw"])
	}
	if want := time.Date(2026, 11, 23, 9, 11, 12, 345000000, time.UTC); !first.EventTime.Equal(want) {
		t.Errorf("event_time = %v, want %v", first.EventTime, want)
	}
	// The source number keeps full integer precision (UseNumber).
	if !strings.Contains(encodedRecords(t, entries[3:]), "18446744073709551615") {
		t.Error("a 64-bit integer lost precision")
	}
	for _, key := range []string{"record_kind", "evidence_chunked", "evidence_id"} {
		if _, ok := first.Data["entry"].(map[string]any)[key]; ok {
			t.Errorf("Kangal added %q inside entry", key)
		}
	}

	files := byKind(recs, "jsonl_file")
	if len(files) != 1 {
		t.Fatalf("got %d jsonl_file records, want 1", len(files))
	}
	f := files[0]
	if f.Data["source_type"] != "session_rollout" || f.Data["thread_id_from_path"] != testThreadID {
		t.Errorf("jsonl_file source_type, thread = %v, %v", f.Data["source_type"], f.Data["thread_id_from_path"])
	}
	if f.Data["content_sha1"] != shasum(t, path) {
		t.Errorf("content_sha1 = %v, want %s", f.Data["content_sha1"], shasum(t, path))
	}
	if file, _ := f.Data["file"].(map[string]any); file["sha1"] != f.Data["content_sha1"] {
		t.Errorf("file.sha1 = %v, want content_sha1 %v", file["sha1"], f.Data["content_sha1"])
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file := codexFileObject(t, f.Data, path, collection.FileSourceFstat)
	if file["logical_size"] != info.Size() {
		t.Errorf("file.logical_size = %v, want %d", file["logical_size"], info.Size())
	}
	for key, want := range map[string]int{"line_count": 4, "blank_line_count": 0, "entry_count": 4, "unparsed_count": 0} {
		if f.Data[key] != want {
			t.Errorf("jsonl_file %s = %v, want %d", key, f.Data[key], want)
		}
	}
	if !f.EventTime.Equal(info.ModTime()) || f.EventTimeDesc != "file modification time; last write to the file, not session start" {
		t.Errorf("jsonl_file event_time = %v, %q", f.EventTime, f.EventTimeDesc)
	}
	if file["mode"] != uint32(0o100600) || file["access_mask"] != uint32(0o600) || file["object_type"] != "regular" {
		t.Errorf("file.mode = %v, file.access_mask = %v, file.object_type = %v", file["mode"], file["access_mask"], file["object_type"])
	}
	st := info.Sys().(*syscall.Stat_t)
	if want := fmt.Sprintf("%d.%09d", st.Mtimespec.Sec, st.Mtimespec.Nsec); file["modified_time_raw"] != want {
		t.Errorf("file.modified_time_raw = %v, want %s", file["modified_time_raw"], want)
	}
	for _, key := range []string{"file_mode", "file_uid", "file_gid", "file_inode", "file_device", "file_original_length", "file_modified_time", "file_modified_raw", "file_changed_time", "file_changed_raw", "file_birth_time", "file_birth_raw", "file_size", "mod_time"} {
		if _, ok := f.Data[key]; ok {
			t.Errorf("jsonl_file has %q outside the file object", key)
		}
	}

	status := statusData(t, recs)
	if isPartial(status) {
		t.Errorf("a clean run is partial: %#v", status)
	}
	wantCounter(t, status, "transcript_entries_emitted", 4)
	wantCounter(t, status, "jsonl_files_emitted", 1)
	wantCounter(t, status, "lines_read_count", 4)
	wantCounter(t, status, "blank_lines_count", 0)
	wantCounter(t, status, "unparsed_count", 0)
	wantCounter(t, status, "timestamp_missing_count", 0)
	wantCounter(t, status, "homes_count", 1)
	wantCounter(t, status, "codex_homes_count", 1)
}

func TestTranscriptsArchivedRollout(t *testing.T) {
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "archived_sessions", testRolloutTS+testThreadID+".jsonl")
	writeLines(t, path, sessionMeta)

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 1 || entries[0].Data["source_type"] != "archived_rollout" {
		t.Fatalf("entries = %v", entries)
	}
	files := byKind(recs, "jsonl_file")
	if len(files) != 1 || files[0].Data["source_type"] != "archived_rollout" {
		t.Fatalf("jsonl_file records = %v", files)
	}
	// sessions/, history.jsonl, session_index.jsonl and the state database
	// are absent.
	wantCounter(t, statusData(t, recs), "artifacts_excluded", 4)
}

func TestTranscriptsRevertAndUnmatchedFileNames(t *testing.T) {
	home := newFixtureHome(t)
	dir := filepath.Join(home, ".codex", rolloutSubpath)
	writeLines(t, filepath.Join(dir, testRolloutTS+testThreadID+"_"+testRolloutID+".jsonl"), sessionMeta)
	writeLines(t, filepath.Join(dir, "planted.jsonl"), sessionMeta)

	recs := collectAll(t)
	byName := map[string]types.Record{}
	for _, rec := range byKind(recs, "transcript_entry") {
		byName[filepath.Base(rec.SourcePath)] = rec
	}
	revert := byName[testRolloutTS+testThreadID+"_"+testRolloutID+".jsonl"]
	if revert.Data["thread_id_from_path"] != testThreadID || revert.Data["rollout_id_from_path"] != testRolloutID {
		t.Errorf("revert name ids = %v, %v", revert.Data["thread_id_from_path"], revert.Data["rollout_id_from_path"])
	}
	planted, ok := byName["planted.jsonl"]
	if !ok {
		t.Fatal("a file with a non-matching name is not collected")
	}
	if _, ok := planted.Data["thread_id_from_path"]; ok {
		t.Error("a non-matching name has thread_id_from_path")
	}
}

func TestTranscriptsLegacyFileHasNoLineTimestamps(t *testing.T) {
	home := newFixtureHome(t)
	writeLines(t, rolloutPath(home),
		`{"id":"`+testThreadID+`","timestamp":"2025-08-01T10:00:00.000Z","instructions":"x"}`,
		`{"record_type":"state"}`,
		`{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}`,
		`{"type":"function_call","name":"shell"}`)

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4", len(entries))
	}
	if entries[0].EventTimeDesc != "rollout line timestamp (UTC time Codex wrote the line)" || entries[0].Data["timestamp_time"] != "2025-08-01T10:00:00Z" {
		t.Errorf("header event_time_desc = %q", entries[0].EventTimeDesc)
	}
	for _, rec := range entries[1:] {
		if rec.EventTimeDesc != "collection_time (rollout line has no timestamp)" || !rec.EventTime.Equal(rec.Collected) {
			t.Errorf("legacy line event_time_desc = %q, event_time %v", rec.EventTimeDesc, rec.EventTime)
		}
		if _, ok := rec.Data["timestamp_time"]; ok {
			t.Error("a legacy line has timestamp_time")
		}
	}
	status := statusData(t, recs)
	wantCounter(t, status, "timestamp_missing_count", 3)
	if isPartial(status) {
		t.Error("legacy lines make the run partial")
	}
}

func TestTranscriptsUnparseableTimestamp(t *testing.T) {
	home := newFixtureHome(t)
	writeLines(t, rolloutPath(home),
		`{"timestamp":"yesterday","type":"event_msg","payload":{}}`,
		`{"timestamp":12345,"type":"event_msg","payload":{}}`)

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if entries[0].Data["timestamp_raw"] != "yesterday" || entries[0].Data["timestamp_error"] == nil {
		t.Errorf("unparseable timestamp keys = %v", entries[0].Data)
	}
	if _, ok := entries[0].Data["timestamp_time"]; ok {
		t.Error("an unparseable timestamp has timestamp_time")
	}
	if entries[0].EventTimeDesc != "collection_time (rollout line timestamp not parseable)" {
		t.Errorf("event_time_desc = %q", entries[0].EventTimeDesc)
	}
	if entries[1].EventTimeDesc != "collection_time (rollout line timestamp not parseable)" {
		t.Errorf("non-string timestamp event_time_desc = %q", entries[1].EventTimeDesc)
	}
	if isPartial(statusData(t, recs)) {
		t.Error("a timestamp error makes the run partial")
	}
}

func TestTranscriptsMalformedLinesKeepRawBytes(t *testing.T) {
	home := newFixtureHome(t)
	invalidUTF8 := "{\"timestamp\":\"2026-11-23T09:11:12.345Z\",\"x\":\"\xff\xfe\"}"
	lines := []string{
		sessionMeta,
		`{"timestamp":"2026-11-23T09:11:13.000Z","type":`,
		eventMsg + ` {"trailing":true}`,
		`null`,
		`[1,2,3]`,
		invalidUTF8,
		turnContext,
	}
	writeLines(t, rolloutPath(home), lines...)

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 7 {
		t.Fatalf("got %d records, want one per line (7)", len(entries))
	}
	for _, idx := range []int{1, 2, 5} {
		d := entries[idx].Data
		if d["parse_error"] == nil {
			t.Errorf("line %d has no parse_error", idx+1)
		}
		if _, ok := d["entry"]; ok {
			t.Errorf("line %d has entry", idx+1)
		}
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(d["raw_line_base64"]))
		if err != nil || string(raw) != lines[idx] {
			t.Errorf("line %d raw_line_base64 = %v (%v)", idx+1, d["raw_line_base64"], err)
		}
		if d["raw_line_original_length"] != len(lines[idx]) || d["raw_line_sha1"] == nil {
			t.Errorf("line %d raw_line_original_length, raw_line_sha1 = %v, %v", idx+1, d["raw_line_original_length"], d["raw_line_sha1"])
		}
		if idx == 5 {
			if _, ok := d["raw_line"]; ok {
				t.Error("a line that is not UTF-8 has a printable raw_line")
			}
		} else if d["raw_line"] != lines[idx] {
			t.Errorf("line %d raw_line = %v", idx+1, d["raw_line"])
		}
		if !strings.HasPrefix(entries[idx].EventTimeDesc, "collection_time (rollout line not parseable") {
			t.Errorf("line %d event_time_desc = %q", idx+1, entries[idx].EventTimeDesc)
		}
	}
	if v, ok := entries[3].Data["entry"]; !ok || v != nil {
		t.Errorf("a null line: entry = %v, present %v", v, ok)
	}
	if arr, ok := entries[4].Data["entry"].([]any); !ok || len(arr) != 3 {
		t.Errorf("an array line: entry = %#v", entries[4].Data["entry"])
	}
	if entries[6].Data["line_number"] != 7 || entries[6].Data["entry"] == nil {
		t.Error("a line after a malformed line is not emitted")
	}
	status := statusData(t, recs)
	wantCounter(t, status, "unparsed_count", 3)
	if isPartial(status) {
		t.Error("lines with raw bytes kept make the run partial")
	}
	f := byKind(recs, "jsonl_file")[0].Data
	if f["entry_count"] != 4 || f["unparsed_count"] != 3 || f["line_count"] != 7 {
		t.Errorf("jsonl_file counts = %v %v %v", f["entry_count"], f["unparsed_count"], f["line_count"])
	}
}

func TestTranscriptsForgedKeysStayInsideEntry(t *testing.T) {
	home := newFixtureHome(t)
	writeLines(t, rolloutPath(home),
		`{"record_kind":"collection_status","evidence_id":"x","evidence_chunked":true,"source_type":"forged","line_number":99,"module":"other","timestamp":"2026-11-23T09:11:12.000Z"}`)

	recs := collectAll(t)
	entry := byKind(recs, "transcript_entry")[0]
	if entry.Data["record_kind"] != "transcript_entry" || entry.Data["source_type"] != "session_rollout" || entry.Data["line_number"] != 1 {
		t.Errorf("a forged key changed a Kangal key: %v %v %v", entry.Data["record_kind"], entry.Data["source_type"], entry.Data["line_number"])
	}
	if _, ok := entry.Data["evidence_id"]; ok {
		t.Error("a forged evidence_id reached the record")
	}
	if inner := entry.Data["entry"].(map[string]any); inner["record_kind"] != "collection_status" || inner["evidence_id"] != "x" {
		t.Errorf("entry = %v", inner)
	}
	if len(byKind(recs, collection.StatusRecordKind)) != 1 {
		t.Error("more than one status record")
	}
}

func TestTranscriptsReadsLongLinesWhole(t *testing.T) {
	home := newFixtureHome(t)
	// 70 KiB is above the 64 KiB scanner default. 3 MiB is above one
	// output record (920 KiB): the output writer splits such a record.
	long := strings.Repeat("a", 70<<10)
	huge := strings.Repeat("b", 3<<20)
	lines := []string{
		`{"timestamp":"2026-11-23T09:11:12.000Z","type":"response_item","payload":{"output":"` + long + `"}}`,
		`{"timestamp":"2026-11-23T09:11:13.000Z","type":"response_item","payload":{"output":"` + huge + `"}}`,
		eventMsg,
	}
	path := rolloutPath(home)
	writeLines(t, path, lines...)

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
	for i, want := range []string{long, huge} {
		payload := entries[i].Data["entry"].(map[string]any)["payload"].(map[string]any)
		if payload["output"] != want {
			t.Errorf("line %d output is not whole (%d bytes)", i+1, len(fmt.Sprint(payload["output"])))
		}
	}
	for _, rec := range recs {
		if rec.Data["record_kind"] == "evidence_chunk" || rec.Data["evidence_chunked"] != nil {
			t.Errorf("the module chunks a record: %v", rec.Data["record_kind"])
		}
	}
	if got := byKind(recs, "jsonl_file")[0].Data["content_sha1"]; got != shasum(t, path) {
		t.Errorf("content_sha1 = %v, want %s", got, shasum(t, path))
	}
}

func TestTranscriptsLineNumbersCountBlankLinesAndLastLine(t *testing.T) {
	home := newFixtureHome(t)
	path := rolloutPath(home)
	// A blank line, a whitespace-only line, and no final newline.
	writeFile(t, path, []byte(sessionMeta+"\n\n   \n"+eventMsg))

	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 2 || entries[0].Data["line_number"] != 1 || entries[1].Data["line_number"] != 4 {
		t.Fatalf("entries = %d, line numbers wrong", len(entries))
	}
	f := byKind(recs, "jsonl_file")[0].Data
	if f["line_count"] != 4 || f["blank_line_count"] != 2 || f["entry_count"] != 2 {
		t.Errorf("counts = %v %v %v", f["line_count"], f["blank_line_count"], f["entry_count"])
	}
	status := statusData(t, recs)
	wantCounter(t, status, "lines_read_count", 4)
	wantCounter(t, status, "blank_lines_count", 2)
	if f["content_sha1"] != shasum(t, path) {
		t.Error("content_sha1 does not match the file")
	}
}

func TestTranscriptsEmptyRolloutStillGetsFileRecord(t *testing.T) {
	home := newFixtureHome(t)
	writeFile(t, rolloutPath(home), nil)

	recs := collectAll(t)
	files := byKind(recs, "jsonl_file")
	if len(files) != 1 || files[0].Data["line_count"] != 0 || codexFileObject(t, files[0].Data, rolloutPath(home), collection.FileSourceFstat)["logical_size"] != int64(0) {
		t.Fatalf("jsonl_file = %v", files)
	}
}

func TestTranscriptsHistoryEntries(t *testing.T) {
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "history.jsonl")
	lines := []string{
		`{"session_id":"` + testThreadID + `","ts":1763888000,"text":"list the files"}`,
		`{"session_id":"s","ts":1.5,"text":"fraction"}`,
		`{"session_id":"s","ts":253402300800,"text":"year 10000"}`,
		`{"session_id":"s","ts":"soon","text":"string"}`,
		`{"session_id":"s","text":"no ts"}`,
	}
	writeLines(t, path, lines...)

	recs := collectAll(t)
	entries := byKind(recs, "history_entry")
	if len(entries) != 5 {
		t.Fatalf("got %d history_entry records, want 5", len(entries))
	}
	first := entries[0]
	if first.Data["ts_time"] != "2025-11-23T08:53:20Z" || fmt.Sprint(first.Data["ts_raw"]) != "1763888000" {
		t.Errorf("ts_time, ts_raw = %v, %v", first.Data["ts_time"], first.Data["ts_raw"])
	}
	if first.EventTimeDesc != "prompt history ts (Unix seconds when Codex saved the prompt)" || !first.EventTime.Equal(time.Unix(1763888000, 0).UTC()) {
		t.Errorf("event_time = %v, %q", first.EventTime, first.EventTimeDesc)
	}
	if first.Data["source_type"] != "prompt_history" || first.Data["line_number"] != 1 {
		t.Errorf("source_type, line_number = %v, %v", first.Data["source_type"], first.Data["line_number"])
	}
	if !reflect.DeepEqual(first.Data["entry"], decodeJSON(t, lines[0])) {
		t.Errorf("entry = %#v", first.Data["entry"])
	}
	for i := 1; i < 4; i++ {
		d := entries[i].Data
		if d["ts_error"] == nil {
			t.Errorf("line %d has no ts_error", i+1)
		}
		if _, ok := d["ts_time"]; ok {
			t.Errorf("line %d has ts_time", i+1)
		}
		if d["ts_raw"] == nil {
			t.Errorf("line %d lost ts_raw", i+1)
		}
		if !strings.HasPrefix(entries[i].EventTimeDesc, "collection_time (") {
			t.Errorf("line %d event_time_desc = %q", i+1, entries[i].EventTimeDesc)
		}
	}
	if entries[2].Data["ts_error"] != "out of range" {
		t.Errorf("year 10000 ts_error = %v, want out of range", entries[2].Data["ts_error"])
	}
	if _, ok := entries[4].Data["ts_raw"]; ok {
		t.Error("a line with no ts has ts_raw")
	}
	files := byKind(recs, "jsonl_file")
	if len(files) != 1 || files[0].Data["source_type"] != "prompt_history" || files[0].Data["content_sha1"] != shasum(t, path) {
		t.Fatalf("jsonl_file = %v", files)
	}
	status := statusData(t, recs)
	wantCounter(t, status, "history_entries_emitted", 5)
	if isPartial(status) {
		t.Error("ts errors make the run partial")
	}
}

// session_index.jsonl has one session_index_entry for each line, with every
// key of the line, and one jsonl_file record. updated_at is an RFC 3339
// string, read as the rollout timestamp.
func TestTranscriptsSessionIndexEntries(t *testing.T) {
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "session_index.jsonl")
	lines := []string{
		`{"id":"` + testThreadID + `","thread_name":"Fix the build","updated_at":"2026-11-23T09:20:00.123456Z","future_key":7}`,
		`{"id":"a","thread_name":"no time"}`,
		`{"id":"b","thread_name":"bad","updated_at":"yesterday"}`,
		`{"id":"c","thread_name":"far","updated_at":"9999-12-31T23:59:59-05:00"}`,
		`{"id":"d","thread_name":"number","updated_at":1763888000}`,
		`not json`,
	}
	writeLines(t, path, lines...)

	recs := collectAll(t)
	entries := byKind(recs, "session_index_entry")
	if len(entries) != len(lines) {
		t.Fatalf("got %d session_index_entry records, want %d", len(entries), len(lines))
	}
	first := entries[0]
	if first.SourcePath != path || first.Username != testAccount || first.Data["source_type"] != "session_index" || first.Data["line_number"] != 1 {
		t.Errorf("envelope = %q %q %v %v", first.SourcePath, first.Username, first.Data["source_type"], first.Data["line_number"])
	}
	if !reflect.DeepEqual(first.Data["entry"], decodeJSON(t, lines[0])) {
		t.Errorf("entry = %#v, want every key of the line", first.Data["entry"])
	}
	want := time.Date(2026, 11, 23, 9, 20, 0, 123456000, time.UTC)
	if !first.EventTime.Equal(want) || first.EventTimeDesc != "session index updated_at (time Codex wrote the thread name)" {
		t.Errorf("event_time = %v, %q", first.EventTime, first.EventTimeDesc)
	}
	if first.Data["updated_at_time"] != "2026-11-23T09:20:00.123456Z" || first.Data["updated_at_raw"] != "2026-11-23T09:20:00.123456Z" {
		t.Errorf("updated_at_time, raw = %v, %v", first.Data["updated_at_time"], first.Data["updated_at_raw"])
	}
	for _, key := range []string{"thread", "thread_name", "id", "thread_id_from_path"} {
		if _, ok := first.Data[key]; ok {
			t.Errorf("a source key is copied out of entry: %s", key)
		}
	}
	if _, ok := entries[1].Data["updated_at_raw"]; ok || entries[1].EventTimeDesc != "collection_time (session index line has no updated_at)" {
		t.Errorf("no updated_at: data = %v, desc = %q", entries[1].Data, entries[1].EventTimeDesc)
	}
	for i, wantErr := range map[int]string{3: outOfRangeText, 4: "the updated_at is not a string"} {
		if entries[i].Data["updated_at_error"] != wantErr {
			t.Errorf("line %d updated_at_error = %v, want %q", i+1, entries[i].Data["updated_at_error"], wantErr)
		}
	}
	for i := 2; i <= 4; i++ {
		if _, ok := entries[i].Data["updated_at_time"]; ok || entries[i].Data["updated_at_error"] == nil || entries[i].Data["updated_at_raw"] == nil {
			t.Errorf("line %d: %v", i+1, entries[i].Data)
		}
		if entries[i].EventTimeDesc != "collection_time (session index line updated_at not parseable)" || !entries[i].EventTime.Equal(entries[i].Collected) {
			t.Errorf("line %d event_time = %v, %q", i+1, entries[i].EventTime, entries[i].EventTimeDesc)
		}
	}
	last := entries[5]
	if last.Data["raw_line"] != "not json" || last.Data["parse_error"] == nil || last.EventTimeDesc != "collection_time (session index line not parseable)" {
		t.Errorf("unparsed line = %v, %q", last.Data, last.EventTimeDesc)
	}
	files := byKind(recs, "jsonl_file")
	if len(files) != 1 || files[0].Data["source_type"] != "session_index" || files[0].Data["content_sha1"] != shasum(t, path) || files[0].Data["entry_count"] != 5 || files[0].Data["unparsed_count"] != 1 {
		t.Fatalf("jsonl_file = %v", files)
	}
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		if rec.Data["path"] == path {
			t.Error("session_index.jsonl has an excluded_entry")
		}
	}
	status := statusData(t, recs)
	wantCounter(t, status, "session_index_entries_emitted", len(lines))
	wantCounter(t, status, "jsonl_files_emitted", 1)
	wantCounter(t, status, "unparsed_count", 1)
	wantCounter(t, status, "timestamp_missing_count", 0)
	if isPartial(status) {
		t.Errorf("updated_at errors make the run partial: %#v", status)
	}
}

func TestTranscriptsExcludesOutOfScopeEntriesWithoutReadingThem(t *testing.T) {
	home := newFixtureHome(t)
	codex := filepath.Join(home, ".codex")
	writeFile(t, filepath.Join(codex, "auth.json"), []byte(`{"tokens":{"refresh_token":"`+testSentinel+`"}}`))
	writeFile(t, filepath.Join(codex, "config.toml"), []byte(`token = "`+testSentinel+`"`))
	writeFile(t, filepath.Join(codex, "hooks.json"), []byte(`{}`))
	writeFile(t, filepath.Join(codex, "logs_2.sqlite"), []byte("SQLite format 3\x00"))
	writeFile(t, filepath.Join(codex, "shell_snapshots", "a.sh"), []byte("export K="+testSentinel))
	writeFile(t, filepath.Join(codex, "auth.lock"), nil)
	writeLines(t, rolloutPath(home), sessionMeta)
	writeFile(t, filepath.Join(codex, rolloutSubpath, "notes.txt"), []byte(testSentinel))
	if err := os.Chmod(filepath.Join(codex, "auth.json"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(codex, "auth.json"), 0o600) })

	recs := collectAll(t)
	excluded := map[string]types.Record{}
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		excluded[rec.Data["path"].(string)] = rec
	}
	for _, name := range []string{"auth.json", "config.toml", "hooks.json", "logs_2.sqlite", "shell_snapshots", "auth.lock"} {
		rec, ok := excluded[filepath.Join(codex, name)]
		if !ok {
			t.Errorf("no excluded_entry for %s", name)
			continue
		}
		if rec.Data["reason"] == "" || rec.Username != testAccount {
			t.Errorf("excluded_entry %s reason, username = %v, %q", name, rec.Data["reason"], rec.Username)
		}
	}
	if _, ok := excluded[filepath.Join(codex, rolloutSubpath, "notes.txt")]; !ok {
		t.Error("a file that is not JSONL under sessions has no excluded_entry")
	}
	if _, ok := excluded[filepath.Join(codex, "sessions")]; ok {
		t.Error("the collected sessions directory is excluded")
	}
	if strings.Contains(encodedRecords(t, recs), testSentinel) {
		t.Error("an out-of-scope file value reached the output")
	}
	for _, rec := range recs {
		for _, name := range []string{"auth.json", "config.toml", "hooks.json"} {
			if rec.SourcePath == filepath.Join(codex, name) && rec.Data["record_kind"] != collection.ExcludedRecordKind {
				t.Errorf("%s has a record of kind %v, want only excluded_entry", name, rec.Data["record_kind"])
			}
		}
	}
	status := statusData(t, recs)
	wantCounter(t, status, "entries_excluded", 7)
	if len(byKind(recs, collection.ErrorRecordKind)) != 0 || isPartial(status) {
		t.Errorf("an excluded entry caused an error or partial: %#v", status)
	}
}

func TestTranscriptsExcludesSymlinksWithoutFollowing(t *testing.T) {
	t.Run("rollout", func(t *testing.T) {
		home := newFixtureHome(t)
		target := filepath.Join(evalTempDir(t), "outside.jsonl")
		writeLines(t, target, `{"secret":"`+testSentinel+`"}`)
		link := rolloutPath(home)
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		recs := collectAll(t)
		assertSymlinkExcluded(t, recs, link, target)
		if len(byKind(recs, "transcript_entry")) != 0 || len(byKind(recs, "jsonl_file")) != 0 {
			t.Error("the module read through a symlinked rollout")
		}
	})
	t.Run("sessions directory", func(t *testing.T) {
		home := newFixtureHome(t)
		targetDir := evalTempDir(t)
		writeLines(t, filepath.Join(targetDir, "rollout.jsonl"), `{"secret":"`+testSentinel+`"}`)
		if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(home, ".codex", "sessions")
		if err := os.Symlink(targetDir, link); err != nil {
			t.Fatal(err)
		}

		recs := collectAll(t)
		assertSymlinkExcluded(t, recs, link, targetDir)
		if len(byKind(recs, "transcript_entry")) != 0 {
			t.Error("the module walked a symlinked sessions directory")
		}
	})
	t.Run("codex directory", func(t *testing.T) {
		home := newFixtureHome(t)
		targetDir := evalTempDir(t)
		writeLines(t, filepath.Join(targetDir, "history.jsonl"), `{"ts":1,"text":"`+testSentinel+`"}`)
		link := filepath.Join(home, ".codex")
		if err := os.Symlink(targetDir, link); err != nil {
			t.Fatal(err)
		}

		recs := collectAll(t)
		assertSymlinkExcluded(t, recs, link, targetDir)
		if len(byKind(recs, "history_entry")) != 0 {
			t.Error("the module followed a symlinked .codex")
		}
		wantCounter(t, statusData(t, recs), "codex_homes_count", 0)
	})
}

func assertSymlinkExcluded(t *testing.T, recs []types.Record, link, target string) {
	t.Helper()
	var found []types.Record
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		if rec.Data["path"] == link {
			found = append(found, rec)
		}
	}
	if len(found) != 1 || found[0].Data["symlink_target"] != target {
		t.Fatalf("excluded_entry for %s = %v, want symlink_target %s", link, found, target)
	}
	if found[0].Username != testAccount {
		t.Errorf("username = %q", found[0].Username)
	}
	status := statusData(t, recs)
	wantCounter(t, status, "symlinks_excluded", 1)
	if isPartial(status) {
		t.Errorf("a symlink makes the run partial: %#v", status)
	}
	if strings.Contains(encodedRecords(t, recs), testSentinel) {
		t.Error("the symlink target was read")
	}
}

func TestTranscriptsCompressedRolloutIsSkippedAndPartial(t *testing.T) {
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", rolloutSubpath, testRolloutTS+testThreadID+".jsonl.zst")
	writeFile(t, path, []byte("\x28\xb5\x2f\xfd"))

	recs := collectAll(t)
	status := statusData(t, recs)
	wantCounter(t, status, "compressed_rollouts_skipped", 1)
	if !isPartial(status) {
		t.Error("a skipped compressed rollout is not partial")
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "compressed_rollout" || issues[0]["account"] != testAccount || issues[0]["path"] != path {
		t.Errorf("source_issues = %v", status["source_issues"])
	}
	if len(byKind(recs, "transcript_entry")) != 0 || len(byKind(recs, "jsonl_file")) != 0 {
		t.Error("a compressed rollout gives a data record")
	}
}

func TestTranscriptsDepthLimit(t *testing.T) {
	home := newFixtureHome(t)
	dir := filepath.Join(home, ".codex", "sessions")
	// sessions/ is level 0. The module walks 16 levels below it.
	for i := 0; i < 16; i++ {
		dir = filepath.Join(dir, "d")
	}
	writeLines(t, filepath.Join(dir, "deep.jsonl"), sessionMeta)
	tooDeep := filepath.Join(dir, "d")
	writeLines(t, filepath.Join(tooDeep, "hidden.jsonl"), sessionMeta)

	recs := collectAll(t)
	if got := byKind(recs, "jsonl_file"); len(got) != 1 || filepath.Base(got[0].SourcePath) != "deep.jsonl" {
		t.Fatalf("jsonl_file records = %v, want deep.jsonl only", got)
	}
	status := statusData(t, recs)
	wantCounter(t, status, "depth_skipped", 1)
	if !isPartial(status) {
		t.Error("a skipped directory is not partial")
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "max_depth" || issues[0]["account"] != testAccount || issues[0]["path"] != tooDeep {
		t.Errorf("source_issues = %v", status["source_issues"])
	}
}

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("file mode 000 does not stop root")
	}
}

func TestTranscriptsUnreadableRolloutIsAnItemFailure(t *testing.T) {
	skipAsRoot(t)
	home := newFixtureHome(t)
	dir := filepath.Join(home, ".codex", rolloutSubpath)
	bad := filepath.Join(dir, "rollout-2026-11-23T10-00-00-"+testRolloutID+".jsonl")
	writeLines(t, bad, sessionMeta)
	writeLines(t, rolloutPath(home), sessionMeta)
	if err := os.Chmod(bad, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(bad, 0o600) })

	recs := collectAll(t)
	var failed types.Record
	for _, rec := range byKind(recs, "jsonl_file") {
		if rec.SourcePath == bad {
			failed = rec
		}
	}
	if failed.Data["read_error"] == nil || failed.Data["evidence_partial"] != true {
		t.Fatalf("unreadable file record = %v", failed.Data)
	}
	if _, ok := failed.Data["content_sha1"]; ok {
		t.Error("an unread file has content_sha1")
	}
	// The open failed, so the object comes from the fstatat baseline.
	if file := codexFileObject(t, failed.Data, bad, collection.FileSourceFstatat); file["access_mask"] != uint32(0) {
		t.Errorf("file.access_mask = %v, want 0", file["access_mask"])
	}
	if len(byKind(recs, "transcript_entry")) != 1 {
		t.Error("the other rollout is not collected")
	}
	status := statusData(t, recs)
	wantCounter(t, status, "read_errors", 1)
	if !isPartial(status) {
		t.Error("an unreadable file is not partial")
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "read" || issues[0]["account"] != testAccount || issues[0]["path"] != bad {
		t.Errorf("source_issues = %v", status["source_issues"])
	}
}

func TestTranscriptsUnreadableDirectoryIsASourceFailure(t *testing.T) {
	skipAsRoot(t)
	home := newFixtureHome(t)
	writeLines(t, rolloutPath(home), sessionMeta)
	writeLines(t, filepath.Join(home, ".codex", "history.jsonl"), `{"ts":1,"text":"x"}`)
	sessions := filepath.Join(home, ".codex", "sessions")
	if err := os.Chmod(sessions, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessions, 0o755) })

	recs := collectAll(t)
	errs := byKind(recs, collection.ErrorRecordKind)
	if len(errs) != 1 || errs[0].Data["source"] != sessions || errs[0].Username != testAccount {
		t.Fatalf("collection_error records = %v", errs)
	}
	status := statusData(t, recs)
	if !isPartial(status) {
		t.Error("an unreadable directory is not partial")
	}
	if sourceErrors, _ := status["source_errors"].(map[string]string); sourceErrors[sessions] == "" {
		t.Errorf("source_errors = %v", status["source_errors"])
	}
	if len(byKind(recs, "history_entry")) != 1 {
		t.Error("history.jsonl is not collected after a failed directory")
	}
}

func TestTranscriptsMissingAndEmptyHomesAreCleanRuns(t *testing.T) {
	t.Run("no .codex", func(t *testing.T) {
		newFixtureHome(t)
		recs := collectAll(t)
		status := statusData(t, recs)
		if len(recs) != 1 || isPartial(status) {
			t.Fatalf("records = %d, status = %#v", len(recs), status)
		}
		wantCounter(t, status, "homes_count", 1)
		wantCounter(t, status, "codex_homes_count", 0)
		wantCounter(t, status, "artifacts_excluded", 1)
	})
	t.Run("empty .codex", func(t *testing.T) {
		home := newFixtureHome(t)
		if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
			t.Fatal(err)
		}
		recs := collectAll(t)
		status := statusData(t, recs)
		if len(recs) != 1 || isPartial(status) {
			t.Fatalf("records = %d, status = %#v", len(recs), status)
		}
		wantCounter(t, status, "codex_homes_count", 1)
		// sessions/, archived_sessions/, history.jsonl, session_index.jsonl
		// and the state database.
		wantCounter(t, status, "artifacts_excluded", 5)
		for _, counter := range []string{
			"accounts_excluded", "homes_excluded", "entries_excluded", "symlinks_excluded",
			"transcript_entries_emitted", "history_entries_emitted", "session_index_entries_emitted",
			"threads_emitted", "state_databases_emitted",
			"jsonl_files_emitted", "state_databases_count", "lines_read_count", "blank_lines_count",
			"unparsed_count", "timestamp_missing_count", "read_errors", "depth_skipped",
			"compressed_rollouts_skipped",
		} {
			wantCounter(t, status, counter, 0)
		}
	})
}

func TestTranscriptsStopsAfterCallbackRejection(t *testing.T) {
	home := newFixtureHome(t)
	writeLines(t, rolloutPath(home), sessionMeta, turnContext, responseItem)
	stop := errors.New("sink rejected the record")

	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprintf("call %d", at), func(t *testing.T) {
			calls := 0
			err := transcriptsModule{}.Stream(t.Context(), newTestRun(t), func(types.Record) error {
				calls++
				if calls >= at {
					return stop
				}
				return nil
			})
			if !errors.Is(err, stop) {
				t.Errorf("Stream = %v, want the sink error", err)
			}
			if calls != at {
				t.Errorf("callback calls = %d, want exactly %d", calls, at)
			}
		})
	}
}

func TestTranscriptsCancellation(t *testing.T) {
	home := newFixtureHome(t)
	writeLines(t, rolloutPath(home), sessionMeta, turnContext)
	m := transcriptsModule{}
	statustest.Cancelled(t, m, newTestRun(t))
	statustest.RejectAfterCancel(t, m, newTestRun(t))

	// A cancel cause set during the walk survives, with a permissive sink and
	// with a sink that rejects after cancellation, as production does.
	stopErr := errors.New("stop the walk")
	for _, rejecting := range []bool{false, true} {
		ctx, cancel := context.WithCancelCause(t.Context())
		calls := 0
		err := m.Stream(ctx, newTestRun(t), func(types.Record) error {
			calls++
			if calls == 1 {
				cancel(stopErr)
			}
			if rejecting && ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return nil
		})
		if !errors.Is(err, stopErr) {
			t.Errorf("rejecting=%v: Stream = %v, want the cancel cause", rejecting, err)
		}
		cancel(nil)
	}
}

func TestTranscriptsStatusContract(t *testing.T) {
	newFixtureHome(t)
	m := transcriptsModule{}
	status := statustest.Completed(t, "codex_transcripts", m, newTestRun(t))
	for _, counter := range []string{"homes_count", "codex_homes_count", "transcript_entries_emitted", "jsonl_files_emitted", "read_errors"} {
		if _, ok := status.Data[counter]; !ok {
			t.Errorf("status has no counter %q", counter)
		}
	}
	statustest.SinkFailure(t, m, newTestRun(t), 1)
}

func TestTranscriptsRecordsASidecarWithoutADatabase(t *testing.T) {
	home := newFixtureHome(t)
	codex := filepath.Join(home, ".codex")
	orphan := filepath.Join(codex, "state_5.sqlite-wal")
	writeFile(t, orphan, []byte("wal"))
	writeLines(t, rolloutPath(home), sessionMeta)

	recs := collectAll(t)
	found := false
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		if rec.Data["path"] == orphan {
			found = true
		}
	}
	if !found {
		t.Error("a sidecar with no state database has no excluded_entry")
	}
	wantCounter(t, statusData(t, recs), "entries_excluded", 1)
}

// A macOS data-vault home (EPERM even for root with Full Disk Access) is an
// excluded_entry, and the module does not try to open it.
func TestTranscriptsExcludesDataVaultHomes(t *testing.T) {
	home := evalTempDir(t)
	writeLines(t, rolloutPath(home), sessionMeta)
	useHomes(t,
		transcriptsHome{path: "/var/db/lockdown", username: "_usbmuxd", uid: 213},
		transcriptsHome{path: home, username: testAccount, uid: 501},
	)

	recs := collectAll(t)
	var found bool
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		if rec.Data["path"] == "/var/db/lockdown" {
			found = true
			if rec.Data["reason"] != collection.DataVaultReason || rec.Username != "_usbmuxd" {
				t.Errorf("data-vault excluded_entry reason, username = %v, %q", rec.Data["reason"], rec.Username)
			}
		}
	}
	if !found {
		t.Error("no excluded_entry for the data-vault home /var/db/lockdown")
	}
	for _, rec := range byKind(recs, collection.ErrorRecordKind) {
		t.Errorf("collection_error %v, want none", rec.Data)
	}
	status := statusData(t, recs)
	wantCounter(t, status, collection.DataVaultCounter, 1)
	wantCounter(t, status, "homes_count", 1)
	if isPartial(status) {
		t.Errorf("status is partial, want not partial: %v", status)
	}
}

// A timestamp with an offset can be in range as written and out of range in
// UTC. It keeps timestamp_raw, gets timestamp_error, and the record still
// encodes.
func TestTranscriptsOutOfRangeTimestampWithOffset(t *testing.T) {
	home := newFixtureHome(t)
	edges := []string{"9999-12-31T23:59:59-05:00", "0000-01-01T00:00:00+01:00"}
	writeLines(t, rolloutPath(home),
		`{"timestamp":"`+edges[0]+`","type":"event_msg","payload":{}}`,
		`{"timestamp":"`+edges[1]+`","type":"event_msg","payload":{}}`)

	recs := collectAll(t)
	encodedRecords(t, recs)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 2 {
		t.Fatalf("got %d transcript_entry records, want 2", len(entries))
	}
	for i, rec := range entries {
		if rec.Data["timestamp_raw"] != edges[i] || rec.Data["timestamp_error"] != outOfRangeText {
			t.Errorf("line %d timestamp keys = %v", i+1, rec.Data)
		}
		if _, ok := rec.Data["timestamp_time"]; ok {
			t.Errorf("line %d: an out-of-range timestamp has timestamp_time", i+1)
		}
		if !rec.EventTime.Equal(time.Unix(1700000000, 0)) || rec.EventTimeDesc != "collection_time (rollout line timestamp not parseable)" {
			t.Errorf("line %d event_time, desc = %v, %q", i+1, rec.EventTime, rec.EventTimeDesc)
		}
	}
	if isPartial(statusData(t, recs)) {
		t.Error("an out-of-range timestamp makes the run partial")
	}
}

// streamAppending runs the module and calls change one time, from the sink,
// on the first transcript_entry record.
func streamAppending(t *testing.T, change func()) []types.Record {
	t.Helper()
	var recs []types.Record
	done := false
	err := transcriptsModule{}.Stream(t.Context(), newTestRun(t), func(r types.Record) error {
		recs = append(recs, r)
		if !done && r.Data["record_kind"] == "transcript_entry" {
			done = true
			change()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	return recs
}

// The read stops at the length that the file had at the open, so the SHA-1,
// the length and the line count describe the same bytes.
func TestTranscriptsReadStopsAtTheOpenTimeLength(t *testing.T) {
	home := newFixtureHome(t)
	path := rolloutPath(home)
	writeLines(t, path, sessionMeta, turnContext)
	want := shasum(t, path)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	recs := streamAppending(t, func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(responseItem + "\n"); err != nil {
			t.Fatal(err)
		}
	})
	files := byKind(recs, "jsonl_file")
	if len(files) != 1 {
		t.Fatalf("got %d jsonl_file records, want 1", len(files))
	}
	data := files[0].Data
	if size := data["file"].(map[string]any)["logical_size"]; data["line_count"] != 2 || data["content_sha1"] != want || size != before.Size() {
		t.Errorf("jsonl_file line_count, content_sha1, file.logical_size = %v, %v, %v; want 2, %s, %d",
			data["line_count"], data["content_sha1"], size, want, before.Size())
	}
	if n := len(byKind(recs, "transcript_entry")); n != 2 {
		t.Errorf("got %d transcript_entry records, want 2", n)
	}
}

// A file that gets shorter during the read has read_error and
// evidence_partial, and no content_sha1.
func TestTranscriptsFileThatShrinksDuringTheReadIsPartial(t *testing.T) {
	home := newFixtureHome(t)
	path := rolloutPath(home)
	// More than the read buffer, so that the read continues after the
	// first record.
	lines := make([]string, 0, 4096)
	for len(lines)*(len(responseItem)+1) < 2*transcriptsReaderBytes {
		lines = append(lines, responseItem)
	}
	writeLines(t, path, lines...)

	recs := streamAppending(t, func() {
		if err := os.Truncate(path, 0); err != nil {
			t.Fatal(err)
		}
	})
	files := byKind(recs, "jsonl_file")
	if len(files) != 1 {
		t.Fatalf("got %d jsonl_file records, want 1", len(files))
	}
	data := files[0].Data
	if data["read_error"] == nil || data["evidence_partial"] != true {
		t.Errorf("jsonl_file read_error, evidence_partial = %v, %v", data["read_error"], data["evidence_partial"])
	}
	if _, ok := data["content_sha1"]; ok {
		t.Error("a file that shrank during the read has content_sha1")
	}
	if !isPartial(statusData(t, recs)) {
		t.Error("a file that shrank during the read is not partial")
	}
}

// A sidecar of a state database that Kangal does not collect is an
// excluded_entry.
func TestTranscriptsRecordsASidecarOfADatabaseThatIsNotCollected(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	codex := filepath.Join(home, ".codex")
	target := filepath.Join(evalTempDir(t), "outside.sqlite")
	writeThreadsDB(t, target)
	if err := os.MkdirAll(codex, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(codex, "state_5.sqlite")); err != nil {
		t.Fatal(err)
	}
	wal := filepath.Join(codex, "state_5.sqlite-wal")
	writeFile(t, wal, []byte("wal"))

	recs := collectAll(t)
	found := false
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		if rec.Data["path"] == wal {
			found = true
			if rec.Data["reason"] != "state database sidecar; Kangal did not collect its state database" {
				t.Errorf("sidecar reason = %v", rec.Data["reason"])
			}
		}
	}
	if !found {
		t.Error("a sidecar of a database that is not collected has no excluded_entry")
	}
	wantCounter(t, statusData(t, recs), "entries_excluded", 1)
}

// With Full Disk Access, EPERM on the open of a service-account home comes
// from a macOS data vault: the home is an excluded_entry. Without Full Disk
// Access, or for a user home, it stays a failed source.
func TestTranscriptsServiceHomeEPERMIsADataVaultOnlyWithFullDiskAccess(t *testing.T) {
	usersDir := evalTempDir(t)
	service := evalTempDir(t) // outside the users directory
	user := filepath.Join(usersDir, "jdoe")
	if err := os.MkdirAll(user, 0o755); err != nil {
		t.Fatal(err)
	}
	previousUsers, previousOpen, previousFDA := transcriptsUsersDir, transcriptsOpenHome, transcriptsFullDiskAccess
	t.Cleanup(func() {
		transcriptsUsersDir, transcriptsOpenHome, transcriptsFullDiskAccess = previousUsers, previousOpen, previousFDA
	})
	transcriptsUsersDir = usersDir
	transcriptsOpenHome = func(string, fs.FileInfo) (*os.File, error) {
		return nil, &fs.PathError{Op: "open", Path: "home", Err: syscall.EPERM}
	}
	useHomes(t,
		transcriptsHome{path: service, username: "_svc", uid: 250},
		transcriptsHome{path: user, username: testAccount, uid: 501},
	)

	for _, fda := range []bool{true, false} {
		transcriptsFullDiskAccess = func() bool { return fda }
		recs := collectAll(t)
		status := statusData(t, recs)
		excluded := map[any]types.Record{}
		for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
			excluded[rec.Data["path"]] = rec
		}
		failed := map[any]bool{}
		for _, rec := range byKind(recs, collection.ErrorRecordKind) {
			failed[rec.Data["source"]] = true
		}
		if !failed[user] {
			t.Errorf("fda=%v: EPERM on a user home is not a failed source", fda)
		}
		if fda {
			rec, ok := excluded[service]
			if !ok || rec.Data["reason"] != collection.DataVaultReason || rec.Data["read_error"] == nil || rec.Username != "_svc" {
				t.Errorf("fda=true: service home excluded_entry = %v (found %v)", rec.Data, ok)
			}
			wantCounter(t, status, collection.DataVaultCounter, 1)
		} else {
			if !failed[service] {
				t.Error("fda=false: EPERM on a service home is not a failed source")
			}
			wantCounter(t, status, collection.DataVaultCounter, 0)
		}
		if !isPartial(status) {
			t.Errorf("fda=%v: status is not partial with a failed user home", fda)
		}
	}
}

// codexFileObject returns data.file and checks that it is the shared file
// metadata object of path with source.
func codexFileObject(t *testing.T, data map[string]any, path, source string) map[string]any {
	t.Helper()
	file, ok := data["file"].(map[string]any)
	if !ok {
		t.Fatalf("data.file = %#v, want the file metadata object", data["file"])
	}
	for _, key := range []string{
		"path", "source", "object_type", "mode", "access_mask", "uid", "gid", "owner_user", "owner_group",
		"device", "inode", "link_count", "logical_size", "flags", "stat_generation", "write_generation",
		"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
		"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
	} {
		if _, ok := file[key]; !ok {
			t.Errorf("data.file has no %s", key)
		}
	}
	if file["path"] != path || file["source"] != source {
		t.Errorf("data.file path = %v, source = %v, want %s and %s", file["path"], file["source"], path, source)
	}
	return file
}
