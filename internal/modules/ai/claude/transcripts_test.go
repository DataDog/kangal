// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package claude

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

// setHomes points collection at fixture homes for the duration of one test.
// Tests using it must not call t.Parallel(): testHomeDirs is package state.
func setHomes(t *testing.T, homes ...string) {
	t.Helper()
	prev := testHomeDirs
	testHomeDirs = homes
	t.Cleanup(func() { testHomeDirs = prev })
}

// makeProjectDir creates <home>/.claude/projects/<encoded> and returns its path.
func makeProjectDir(t *testing.T, home, encoded string) string {
	t.Helper()
	dir := filepath.Join(home, claudeDirName, projectsDirName, encoded)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("creating project dir %s: %v", dir, err)
	}
	return dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating parent of %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func collect(t *testing.T) []types.Record {
	t.Helper()
	var recs []types.Record
	mod := module{}
	err := mod.Stream(t.Context(), newTestCollectionRun(t, mod), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream returned error: %v", err)
	}
	return recs
}

// byKind splits records by their data.record_kind.
func byKind(recs []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == kind {
			out = append(out, r)
		}
	}
	return out
}

func statusRecord(t *testing.T, recs []types.Record) types.Record {
	t.Helper()
	st := byKind(recs, recordKindStatus)
	if len(st) != 1 {
		t.Fatalf("expected exactly 1 collection_status record, got %d", len(st))
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status contract: %v", err)
	}
	return st[0]
}

const sampleEntry = `{"type":"user","uuid":"u1","sessionId":"s1","timestamp":"2026-01-02T03:04:05.678Z","cwd":"/w","message":{"role":"user","content":"hi"}}`

func TestMainTranscriptEmitsOneRecordPerLine(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-Users-example-repo")
	writeFile(t, filepath.Join(dir, "sess-1.jsonl"),
		sampleEntry+"\n"+
			`{"type":"assistant","uuid":"u2","timestamp":"2026-01-02T03:04:06.000Z"}`+"\n"+
			`{"type":"system","uuid":"u3","timestamp":"2026-01-02T03:04:07.000Z"}`+"\n")

	recs := collect(t)
	entries := byKind(recs, recordKindEntry)
	if len(entries) != 3 {
		t.Fatalf("expected 3 transcript_entry records, got %d", len(entries))
	}

	first := entries[0]
	if first.Data["source_kind"] != sourceKindMain {
		t.Errorf("source_kind = %v, want %s", first.Data["source_kind"], sourceKindMain)
	}
	if first.Data["session_id_from_path"] != "sess-1" {
		t.Errorf("session_id_from_path = %v, want sess-1", first.Data["session_id_from_path"])
	}
	if first.Data["project_dir_name"] != "-Users-example-repo" {
		t.Errorf("project_dir_name = %v", first.Data["project_dir_name"])
	}
	// Source fields must survive verbatim.
	if first.Data["uuid"] != "u1" || first.Data["cwd"] != "/w" {
		t.Errorf("source fields not preserved: %#v", first.Data)
	}
	if _, ok := first.Data["message"].(map[string]any); !ok {
		t.Errorf("nested message object not preserved: %#v", first.Data["message"])
	}
	if got := first.EventTimeDesc; got != "transcript entry timestamp" {
		t.Errorf("event_time_desc = %q", got)
	}
	if got := first.EventTime.UTC().Format("2006-01-02T15:04:05.000Z"); got != "2026-01-02T03:04:05.678Z" {
		t.Errorf("event_time = %s", got)
	}
}

func TestEveryStoredFieldIsPreserved(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	line := `{"type":"assistant","a":1,"b":"two","c":[1,2],"d":{"e":true},"f":null,"timestamp":"2026-01-02T03:04:05.000Z"}`
	writeFile(t, filepath.Join(dir, "s.jsonl"), line+"\n")

	var src map[string]any
	if err := json.Unmarshal([]byte(line), &src); err != nil {
		t.Fatalf("unmarshalling fixture: %v", err)
	}

	entries := byKind(collect(t), recordKindEntry)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	// Compare values, not just key presence: a record that kept every key but
	// corrupted every value would otherwise pass. Re-encoding both sides
	// normalises the json.Number vs float64 difference between the collector's
	// UseNumber decoder and this fixture's plain Unmarshal.
	for k, want := range src {
		got, ok := entries[0].Data[k]
		if !ok {
			t.Errorf("source field %q missing from emitted record", k)
			continue
		}
		wantJSON, _ := json.Marshal(want)
		gotJSON, _ := json.Marshal(got)
		if string(wantJSON) != string(gotJSON) {
			t.Errorf("field %q = %s, want %s", k, gotJSON, wantJSON)
		}
	}
}

func TestSubagentTranscriptAndMetadata(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "sess-1.jsonl"), sampleEntry+"\n")
	sub := filepath.Join(dir, "sess-1", subagentsDirName)
	writeFile(t, filepath.Join(sub, "agent-abc.jsonl"),
		`{"type":"assistant","uuid":"a1","isSidechain":true,"timestamp":"2026-01-02T03:05:00.000Z"}`+"\n")
	writeFile(t, filepath.Join(sub, "agent-abc.meta.json"),
		`{"agentType":"general","description":"d","spawnDepth":1,"toolUseId":"toolu_1"}`)

	recs := collect(t)

	entries := byKind(recs, recordKindEntry)
	var subEntry *types.Record
	for i := range entries {
		if entries[i].Data["source_kind"] == sourceKindSubagent {
			subEntry = &entries[i]
			break
		}
	}
	if subEntry == nil {
		t.Fatal("no subagent_transcript entry emitted")
	}
	if subEntry.Data["agent_id_from_path"] != "abc" {
		t.Errorf("agent_id_from_path = %v, want abc", subEntry.Data["agent_id_from_path"])
	}
	if subEntry.Data["session_id_from_path"] != "sess-1" {
		t.Errorf("session_id_from_path = %v, want sess-1", subEntry.Data["session_id_from_path"])
	}

	meta := byKind(recs, recordKindSubagentMeta)
	if len(meta) != 1 {
		t.Fatalf("expected 1 subagent_metadata record, got %d", len(meta))
	}
	for _, k := range []string{"agentType", "description", "spawnDepth", "toolUseId"} {
		if _, ok := meta[0].Data[k]; !ok {
			t.Errorf("subagent metadata key %q missing", k)
		}
	}
	if meta[0].Data["agent_id_from_path"] != "abc" {
		t.Errorf("metadata agent_id_from_path = %v", meta[0].Data["agent_id_from_path"])
	}
	if meta[0].EventTimeDesc != "subagent metadata file modification time" {
		t.Errorf("metadata event_time_desc = %q", meta[0].EventTimeDesc)
	}
}

// TestNestedSubagentTranscriptsAreCollected covers the agents a workflow spawns,
// which Claude Code writes one directory deeper than a session's own subagents.
// Reporting that directory as unrecognized would leave every workflow transcript
// uncollected, so the walk descends into it.
func TestNestedSubagentTranscriptsAreCollected(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "sess-1.jsonl"), sampleEntry+"\n")

	nested := filepath.Join(dir, "sess-1", subagentsDirName, "workflows", "wf_7")
	writeFile(t, filepath.Join(nested, "agent-a1.jsonl"),
		`{"type":"assistant","uuid":"n1","isSidechain":true,"timestamp":"2026-01-02T03:06:00.000Z"}`+"\n")
	writeFile(t, filepath.Join(nested, "agent-a1.meta.json"),
		`{"agentType":"general","description":"d","spawnDepth":2,"toolUseId":"toolu_7"}`)
	// An unrecognized file at the nested level must still be surfaced.
	writeFile(t, filepath.Join(nested, "notes.txt"), "not part of any documented layout\n")

	recs := collect(t)
	wantDir := filepath.Join("workflows", "wf_7")

	entries := byKind(recs, recordKindEntry)
	var nestedEntry *types.Record
	for i := range entries {
		if entries[i].Data["uuid"] == "n1" {
			nestedEntry = &entries[i]
		}
	}
	if nestedEntry == nil {
		t.Fatalf("nested subagent transcript was not collected; got %d entries", len(entries))
	}
	if got := nestedEntry.Data["subagent_dir_from_path"]; got != wantDir {
		t.Errorf("subagent_dir_from_path = %v, want %s", got, wantDir)
	}
	if got := nestedEntry.Data["agent_id_from_path"]; got != "a1" {
		t.Errorf("agent_id_from_path = %v, want a1", got)
	}
	if got := nestedEntry.Data["session_id_from_path"]; got != "sess-1" {
		t.Errorf("session_id_from_path = %v, want sess-1", got)
	}
	if got := nestedEntry.Data["source_kind"]; got != sourceKindSubagent {
		t.Errorf("source_kind = %v, want %s", got, sourceKindSubagent)
	}

	meta := byKind(recs, recordKindSubagentMeta)
	if len(meta) != 1 {
		t.Fatalf("expected 1 subagent_metadata record, got %d", len(meta))
	}
	if got := meta[0].Data["subagent_dir_from_path"]; got != wantDir {
		t.Errorf("metadata subagent_dir_from_path = %v, want %s", got, wantDir)
	}

	errs := byKind(recs, recordKindNotCollected)
	if len(errs) != 1 {
		t.Fatalf("expected 1 not_collected_entry record, got %d: %#v", len(errs), errs)
	}
	if got := errs[0].Data["reason"]; got != reasonUnrecognized {
		t.Errorf("reason = %v, want %s", got, reasonUnrecognized)
	}
	if got := errs[0].Data["subagent_dir_from_path"]; got != wantDir {
		t.Errorf("not_collected_entry subagent_dir_from_path = %v, want %s", got, wantDir)
	}

	st := statusRecord(t, recs)
	if got := st.Data["subagent_dirs_count"]; got != 2 {
		t.Errorf("subagent_dirs_count = %v, want 2 (workflows and wf_7)", got)
	}
	if got := st.Data["subagent_transcripts_count"]; got != 1 {
		t.Errorf("subagent_transcripts_count = %v, want 1", got)
	}
}

// The depth bound keeps a pathological tree from stalling a collection, so the
// directory it stops at has to become evidence: everything below it goes
// uncollected, and a silent stop would look like an empty workflow.
func TestSubagentNestingBeyondTheBoundIsReported(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")

	levels := make([]string, 0, maxSubagentDepth+1)
	for i := 0; i <= maxSubagentDepth; i++ {
		levels = append(levels, fmt.Sprintf("d%d", i))
	}
	deepest := filepath.Join(append([]string{dir, "sess-1", subagentsDirName}, levels...)...)
	writeFile(t, filepath.Join(deepest, "agent-deep.jsonl"), sampleEntry+"\n")

	recs := collect(t)
	if got := len(byKind(recs, recordKindEntry)); got != 0 {
		t.Errorf("%d entries emitted from below the depth bound", got)
	}

	errs := byKind(recs, recordKindNotCollected)
	if len(errs) != 1 {
		t.Fatalf("expected 1 not_collected_entry record, got %d: %#v", len(errs), errs)
	}
	if got := errs[0].Data["reason"]; got != reasonMaxDepth {
		t.Errorf("reason = %v, want %s", got, reasonMaxDepth)
	}
	if got := errs[0].Data["subagent_dir_from_path"]; got != filepath.Join(levels...) {
		t.Errorf("subagent_dir_from_path = %v, want %s", got, filepath.Join(levels...))
	}
	if got := errs[0].Data["error"]; got == nil {
		t.Error("not_collected_entry carries no error describing the bound")
	}

	st := statusRecord(t, recs)
	if got := st.Data["subagent_dirs_count"]; got != maxSubagentDepth {
		t.Errorf("subagent_dirs_count = %v, want %d", got, maxSubagentDepth)
	}
	if st.Data["subagent_dirs_skipped"] != 1 || st.Data["partial"] != true {
		t.Errorf("subagent_dirs_skipped = %v, partial = %v, want 1 and true", st.Data["subagent_dirs_skipped"], st.Data["partial"])
	}
	// A limit is not a source failure: the status has an issue and no
	// collection_error record.
	if got := len(byKind(recs, collection.ErrorRecordKind)); got != 0 {
		t.Errorf("%d collection_error records for a directory past the depth limit, want 0", got)
	}
	issues, _ := st.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != reasonMaxDepth || issues[0]["path"] != errs[0].SourcePath {
		t.Errorf("source_issues = %#v, want one %s issue for %s", st.Data["source_issues"], reasonMaxDepth, errs[0].SourcePath)
	}
}

func TestToolResultFilePreservedVerbatim(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	payload := "line one\nline two\n{\"not\":\"parsed\"}\n"
	writeFile(t, filepath.Join(dir, "sess-1", toolResultsDirName, "toolu_9.txt"), payload)

	resultFiles := byKind(collect(t), recordKindToolResultFile)
	if len(resultFiles) != 1 {
		t.Fatalf("expected 1 tool_result_file record, got %d", len(resultFiles))
	}
	if got := resultFiles[0].Data["content"]; got != payload {
		t.Errorf("tool-result file content not verbatim:\ngot  %q\nwant %q", got, payload)
	}
	if got := resultFiles[0].Data["content_bytes"]; got != len(payload) {
		t.Errorf("content_bytes = %v, want %d", got, len(payload))
	}
	if _, ok := resultFiles[0].Data["content_b64"]; ok {
		t.Error("content_b64 should be absent for valid UTF-8 content")
	}
	if resultFiles[0].Data["file_name"] != "toolu_9.txt" {
		t.Errorf("file_name = %v", resultFiles[0].Data["file_name"])
	}
}

func TestToolResultFileWithInvalidUTF8GetsLosslessCopy(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	raw := []byte{0x68, 0x69, 0xff, 0xfe, 0x00, 0x41}
	path := filepath.Join(dir, "sess-1", toolResultsDirName, "blob.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	resultFiles := byKind(collect(t), recordKindToolResultFile)
	if len(resultFiles) != 1 {
		t.Fatalf("expected 1 tool_result_file record, got %d", len(resultFiles))
	}
	b64, ok := resultFiles[0].Data["content_b64"].(string)
	if !ok {
		t.Fatal("content_b64 missing for invalid UTF-8 content")
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decoding content_b64: %v", err)
	}
	if string(decoded) != string(raw) {
		t.Errorf("content_b64 did not round-trip the exact bytes")
	}
	if _, ok := resultFiles[0].Data["content_encoding_note"]; !ok {
		t.Error("content_encoding_note missing")
	}
}

// A real transcript contained a 93 KB single line. bufio.Scanner's default
// 64 KiB buffer would have failed on it, so oversized lines are pinned here.
func TestOversizedLineReadIntact(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	huge := strings.Repeat("x", 200*1024)
	line := `{"type":"user","timestamp":"2026-01-02T03:04:05.000Z","big":"` + huge + `"}`
	writeFile(t, filepath.Join(dir, "s.jsonl"), line+"\n")

	entries := byKind(collect(t), recordKindEntry)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Data["parse_error"] != nil {
		t.Fatalf("oversized line failed to parse: %v", entries[0].Data["parse_error"])
	}
	got, _ := entries[0].Data["big"].(string)
	if len(got) != len(huge) {
		t.Errorf("oversized field truncated: got %d bytes, want %d", len(got), len(huge))
	}
}

func TestMalformedLineIsPreservedNotDropped(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	bad := `{"type":"user", TRUNCATED`
	writeFile(t, filepath.Join(dir, "s.jsonl"), sampleEntry+"\n"+bad+"\n")

	entries := byKind(collect(t), recordKindEntry)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries (1 good, 1 raw), got %d", len(entries))
	}

	var rawRec *types.Record
	for i := range entries {
		if entries[i].Data["parse_error"] != nil {
			rawRec = &entries[i]
		}
	}
	if rawRec == nil {
		t.Fatal("malformed line produced no parse_error record")
	}
	if rawRec.Data["raw_line"] != bad {
		t.Errorf("raw_line = %q, want %q", rawRec.Data["raw_line"], bad)
	}
	b64, _ := rawRec.Data["raw_line_b64"].(string)
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || string(decoded) != bad {
		t.Errorf("raw_line_b64 did not round-trip: %v / %q", err, decoded)
	}
	if rawRec.EventTimeDesc != "collection time (transcript line unparseable)" {
		t.Errorf("event_time_desc = %q", rawRec.EventTimeDesc)
	}
	// The raw line is kept, so the count is neutral and the run is not
	// partial (R4).
	status := statusRecord(t, collect(t)).Data
	if status["lines_unparsed_count"] != 1 || status["partial"] != false {
		t.Errorf("status lines_unparsed_count = %v, partial = %v, want 1 and false", status["lines_unparsed_count"], status["partial"])
	}
}

func TestEntryWithoutTimestampFallsBackAndIsLabelled(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), `{"type":"permission-mode","uuid":"m1"}`+"\n")

	entries := byKind(collect(t), recordKindEntry)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	want := `collection time (entry type "permission-mode" has no timestamp)`
	if entries[0].EventTimeDesc != want {
		t.Errorf("event_time_desc = %q, want %q", entries[0].EventTimeDesc, want)
	}
	// The file's mtime is always present so an analyst can still sort these
	// entries near their session rather than at collection time.
	if file, _ := entries[0].Data["file"].(map[string]any); file == nil || file["modified_time"] == nil {
		t.Errorf("file.modified_time missing on timestamp-less entry: %v", entries[0].Data["file"])
	}
	if got := statusRecord(t, collect(t)).Data["timestamp_missing_count"]; got != 1 {
		t.Errorf("status timestamp_missing = %v, want 1", got)
	}
}

func TestNonStringTimestampIsDistinguishedFromAbsent(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), `{"type":"user","timestamp":1735780000}`+"\n")

	entries := byKind(collect(t), recordKindEntry)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if got := entries[0].EventTimeDesc; got != "collection time (entry timestamp is not a string)" {
		t.Errorf("event_time_desc = %q", got)
	}
	// The original value must survive even though it could not be parsed.
	if _, ok := entries[0].Data["timestamp"]; !ok {
		t.Error("original timestamp value not preserved")
	}
}

func TestLargeIntegersKeepPrecision(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"),
		`{"type":"user","timestamp":"2026-01-02T03:04:05.000Z","big":9007199254740993}`+"\n")

	entries := byKind(collect(t), recordKindEntry)
	num, ok := entries[0].Data["big"].(json.Number)
	if !ok {
		t.Fatalf("big is %T, want json.Number (UseNumber not applied)", entries[0].Data["big"])
	}
	if num.String() != "9007199254740993" {
		t.Errorf("large integer lost precision: %s", num.String())
	}
}

func TestEnvelopeKeyCollisionPreservesSourceValue(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	// Transcript content is attacker-controllable, so an entry may carry both
	// the envelope key and its prefixed fallback.
	writeFile(t, filepath.Join(dir, "s.jsonl"),
		`{"type":"user","timestamp":"2026-01-02T03:04:05.000Z","record_kind":"SOURCE","kangal_record_kind":"SOURCE2"}`+"\n")

	recs := collect(t)
	var entry types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == "SOURCE" {
			entry = r
		}
	}
	if entry.Data == nil {
		t.Fatal("no record retained the source record_kind value")
	}
	if entry.Data["kangal_record_kind"] != "SOURCE2" {
		t.Errorf("source kangal_record_kind was clobbered: %v", entry.Data["kangal_record_kind"])
	}
	if entry.Data["kangal_kangal_record_kind"] != recordKindEntry {
		t.Errorf("Kangal value not stored at the next free key: %#v", entry.Data)
	}
	if got := statusRecord(t, recs).Data["envelope_key_collisions_count"]; got != 1 {
		t.Errorf("envelope_key_collisions_count = %v, want 1", got)
	}
}

func TestSymlinkedTranscriptSurfacedNotFollowed(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")

	secret := filepath.Join(t.TempDir(), "secret.jsonl")
	writeFile(t, secret, `{"type":"user","secretField":"MUST-NOT-APPEAR"}`+"\n")
	if err := os.Symlink(secret, filepath.Join(dir, "s.jsonl")); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}

	recs := collect(t)
	if got := len(byKind(recs, recordKindEntry)); got != 0 {
		t.Errorf("symlink was followed: %d entries emitted", got)
	}
	errs := byKind(recs, recordKindNotCollected)
	if len(errs) != 1 {
		t.Fatalf("expected 1 not_collected_entry record, got %d", len(errs))
	}
	if errs[0].Data["reason"] != reasonSymlink {
		t.Errorf("reason = %v, want %s", errs[0].Data["reason"], reasonSymlink)
	}
	requireExcluded(t, recs, errs[0].SourcePath, reasonSymlink)
	// The link itself is described from an fstatat that does not follow it.
	file, _ := errs[0].Data["file"].(map[string]any)
	checkFileObject(t, file, filepath.Join(dir, "s.jsonl"), collection.FileSourceFstatat)
	if file["object_type"] != "symlink" || file["symlink_target"] != secret {
		t.Errorf("file object_type = %v, symlink_target = %v, want symlink and %s", file["object_type"], file["symlink_target"], secret)
	}
	for _, r := range recs {
		if strings.Contains(marshaledData(t, r), "MUST-NOT-APPEAR") {
			t.Fatal("symlink target content leaked into output")
		}
	}
}

// requireExcluded checks that recs have exactly one excluded_entry record and
// no collection_error record, and that the excluded_entry has path and
// reason (R6).
func requireExcluded(t *testing.T, recs []types.Record, path, reason string) {
	t.Helper()
	excluded := byKind(recs, collection.ExcludedRecordKind)
	if len(excluded) != 1 || excluded[0].Data["path"] != path || excluded[0].Data["reason"] != reason {
		t.Errorf("excluded_entry records = %#v, want one for %s with reason %s", excluded, path, reason)
	}
	if got := len(byKind(recs, collection.ErrorRecordKind)); got != 0 {
		t.Errorf("%d collection_error records for an excluded path, want 0", got)
	}
}

// marshaledData renders a record's whole data payload the way the JSONL
// writers serialize it, so a leak check covers every nested key and value.
func marshaledData(t *testing.T, r types.Record) string {
	t.Helper()
	encoded, err := json.Marshal(r.Data)
	if err != nil {
		t.Fatalf("marshaling record data for %s: %v", r.Module, err)
	}
	return string(encoded)
}

func TestUnrecognizedEntriesAreSurfaced(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	// A future Claude Code release adding a directory here must show up as
	// evidence rather than disappearing.
	writeFile(t, filepath.Join(dir, "sess-1", "future-feature", "x.dat"), "data")
	writeFile(t, filepath.Join(dir, "notes.txt"), "stray")

	recs := collect(t)
	errs := byKind(recs, recordKindNotCollected)
	if len(errs) != 2 {
		t.Fatalf("expected 2 not_collected_entry records, got %d", len(errs))
	}
	if got := len(byKind(recs, collection.ExcludedRecordKind)); got != 2 {
		t.Errorf("%d excluded_entry records, want 2", got)
	}
	if status := statusRecord(t, recs).Data; status["artifacts_excluded"] != 2 || status["partial"] != false {
		t.Errorf("artifacts_excluded = %v, partial = %v, want 2 and false", status["artifacts_excluded"], status["partial"])
	}
	for _, r := range errs {
		if r.Data["reason"] != reasonUnrecognized {
			t.Errorf("reason = %v, want %s", r.Data["reason"], reasonUnrecognized)
		}
	}
}

func TestUnreadableFileSurfacedAsSourceError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions")
	}
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	path := filepath.Join(dir, "s.jsonl")
	writeFile(t, path, sampleEntry+"\n")
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	recs := collect(t)
	errs := byKind(recs, recordKindNotCollected)
	if len(errs) != 1 {
		t.Fatalf("expected 1 not_collected_entry record, got %d", len(errs))
	}
	if errs[0].Data["reason"] != reasonUnreadable {
		t.Errorf("reason = %v, want %s", errs[0].Data["reason"], reasonUnreadable)
	}
	failures := byKind(recs, collection.ErrorRecordKind)
	if len(failures) != 1 || failures[0].Data["source"] != path || failures[0].Data["path"] != path ||
		!strings.HasPrefix(failures[0].Data["error"].(string), reasonUnreadable+": ") {
		t.Errorf("collection_error records = %#v, want one for %s", failures, path)
	}
	status := statusRecord(t, recs).Data
	if got := status["source_read_errors"]; got != 1 {
		t.Errorf("status source_read_errors = %v, want 1", got)
	}
	if got, ok := status["source_errors"].(map[string]string); !ok || !strings.HasPrefix(got[path], reasonUnreadable+": ") {
		t.Errorf("status source_errors = %#v, want an entry for %s", status["source_errors"], path)
	}
	if status["partial"] != true {
		t.Errorf("status partial = %v, want true", status["partial"])
	}
}

func TestHomeWithoutClaudeDirectoryEmitsOnlyStatus(t *testing.T) {
	setHomes(t, t.TempDir())
	recs := collect(t)
	if len(recs) != 1 {
		t.Fatalf("expected only a status record, got %d records", len(recs))
	}
	st := statusRecord(t, recs)
	if st.Data["entries_emitted"] != 0 {
		t.Errorf("entries_emitted = %v, want 0", st.Data["entries_emitted"])
	}
	if _, ok := st.Data["note"]; !ok {
		t.Error("status record should explain why nothing was collected")
	}
}

func TestStatusCountersMatchEmittedRecords(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "sess-1.jsonl"), sampleEntry+"\n"+sampleEntry+"\n")
	writeFile(t, filepath.Join(dir, "sess-1", subagentsDirName, "agent-a.jsonl"), sampleEntry+"\n")
	writeFile(t, filepath.Join(dir, "sess-1", subagentsDirName, "agent-a.meta.json"), `{"toolUseId":"t"}`)
	writeFile(t, filepath.Join(dir, "sess-1", toolResultsDirName, "o.txt"), "out")

	recs := collect(t)
	st := statusRecord(t, recs).Data

	if got, want := st["entries_emitted"], len(byKind(recs, recordKindEntry)); got != want {
		t.Errorf("entries_emitted = %v, want %d", got, want)
	}
	if got := st["main_transcripts_count"]; got != 1 {
		t.Errorf("main_transcripts_count = %v, want 1", got)
	}
	if got := st["subagent_transcripts_count"]; got != 1 {
		t.Errorf("subagent_transcripts_count = %v, want 1", got)
	}
	if got, want := st["subagent_metadata_count"], len(byKind(recs, recordKindSubagentMeta)); got != want {
		t.Errorf("subagent_metadata_count = %v, want %d", got, want)
	}
	if got, want := st["tool_result_files_count"], len(byKind(recs, recordKindToolResultFile)); got != want {
		t.Errorf("tool_result_files_count = %v, want %d", got, want)
	}
	if got := st["project_dirs_count"]; got != 1 {
		t.Errorf("project_dirs_count = %v, want 1", got)
	}
}

func TestRetentionContextReportedFromSettings(t *testing.T) {
	tests := []struct {
		name       string
		settings   string
		writeFile  bool
		wantSource string
		wantDays   any
	}{
		{"explicit value", `{"cleanupPeriodDays":7}`, true, "settings.json", json.Number("7")},
		{"key absent", `{"other":true}`, true, "default (cleanupPeriodDays not set)", defaultCleanupPeriodDays},
		{"no settings file", "", false, "default (no settings.json)", defaultCleanupPeriodDays},
		{"unparseable", `{oops`, true, "unknown (settings.json unparseable)", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			setHomes(t, home)
			makeProjectDir(t, home, "-p")
			if tc.writeFile {
				writeFile(t, filepath.Join(home, claudeDirName, settingsFileName), tc.settings)
			}

			st := statusRecord(t, collect(t)).Data
			retention, ok := st["retention"].([]map[string]any)
			if !ok || len(retention) != 1 {
				t.Fatalf("retention = %#v", st["retention"])
			}
			if retention[0]["source"] != tc.wantSource {
				t.Errorf("source = %v, want %v", retention[0]["source"], tc.wantSource)
			}
			if got := retention[0]["cleanup_period_days"]; got != tc.wantDays {
				t.Errorf("cleanup_period_days = %#v, want %#v", got, tc.wantDays)
			}
		})
	}
}

func TestMultipleHomesAreScannedAndAttributed(t *testing.T) {
	homeA, homeB := t.TempDir(), t.TempDir()
	setHomes(t, homeA, homeB)
	writeFile(t, filepath.Join(makeProjectDir(t, homeA, "-a"), "s.jsonl"), sampleEntry+"\n")
	writeFile(t, filepath.Join(makeProjectDir(t, homeB, "-b"), "s.jsonl"), sampleEntry+"\n")

	recs := collect(t)
	entries := byKind(recs, recordKindEntry)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries across 2 homes, got %d", len(entries))
	}

	seen := map[string]bool{}
	for _, r := range entries {
		seen[r.Data["project_dir_name"].(string)] = true
	}
	if !seen["-a"] || !seen["-b"] {
		t.Errorf("not all homes scanned: %v", seen)
	}

	// Username comes from file ownership, not the invoking process.
	u, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	for _, r := range entries {
		if r.Username != u.Username {
			t.Errorf("Username = %q, want %q (ownership-derived)", r.Username, u.Username)
		}
	}
	if got := statusRecord(t, recs).Data["homes_scanned_count"]; got != 2 {
		t.Errorf("homes_scanned_count = %v, want 2", got)
	}
}

func TestBlankLinesAreNotCountedAsEntries(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), sampleEntry+"\n\n   \n"+sampleEntry+"\n")

	if got := len(byKind(collect(t), recordKindEntry)); got != 2 {
		t.Errorf("expected 2 entries (blank lines ignored), got %d", got)
	}
}

// fileObjectKeys are the keys that every file metadata object has.
var fileObjectKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid", "owner_user", "owner_group",
	"device", "inode", "link_count", "logical_size", "flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

// checkFileObject checks that file is the shared file metadata object of
// path with source.
func checkFileObject(t *testing.T, file map[string]any, path, source string) {
	t.Helper()
	for _, key := range fileObjectKeys {
		if _, ok := file[key]; !ok {
			t.Errorf("file object of %s has no %s", path, key)
		}
	}
	if file["path"] != path || file["source"] != source {
		t.Errorf("file object path = %v, source = %v, want %s and %s", file["path"], file["source"], path, source)
	}
	for _, key := range []string{"size", "mod_time", "hostname"} {
		if _, ok := file[key]; ok {
			t.Errorf("file object of %s has the old key %s", path, key)
		}
	}
}

func TestEveryRecordHasTheFileObject(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	path := filepath.Join(dir, "s.jsonl")
	writeFile(t, path, sampleEntry+"\n")

	for _, r := range collect(t) {
		if r.Data["record_kind"] == recordKindStatus {
			continue
		}
		file, ok := r.Data["file"].(map[string]any)
		if !ok {
			t.Fatalf("%v record has no file object: %v", r.Data["record_kind"], r.Data["file"])
		}
		// The record describes the descriptor that Kangal read.
		checkFileObject(t, file, path, collection.FileSourceFstat)
		if file["object_type"] != "regular" || file["inode"] == nil || file["modified_time"] == nil {
			t.Errorf("file object has no fstat values: %v", file)
		}
		for _, key := range []string{"source_file_modified", "source_file_created"} {
			if _, ok := r.Data[key]; ok {
				t.Errorf("%v record has %s outside the file object", r.Data["record_kind"], key)
			}
		}
	}
}

func TestContextCancellationStillEmitsStatus(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), sampleEntry+"\n")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var recs []types.Record
	mod := module{}
	err := mod.Stream(ctx, newTestCollectionRun(t, mod), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Stream error = %v, want context.Canceled", err)
	}
	st := statusRecord(t, recs)
	if st.Data["termination"] != collection.TerminationCancelled || st.Data["partial"] != true {
		t.Errorf("status termination = %v, partial = %v, want cancelled and true", st.Data["termination"], st.Data["partial"])
	}
}

// A cancelled run must not claim it scanned every candidate home: the status
// record is collection provenance, not a restatement of the candidate list.
func TestCanceledRunReportsNoHomesScanned(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), sampleEntry+"\n")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var recs []types.Record
	mod := module{}
	_ = mod.Stream(ctx, newTestCollectionRun(t, mod), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})

	st := statusRecord(t, recs)
	if got := st.Data["homes_scanned_count"]; got != 0 {
		t.Errorf("homes_scanned_count = %v, want 0 for a run cancelled before any home was entered", got)
	}
	if st.Data["termination"] != collection.TerminationCancelled {
		t.Errorf("termination = %v, want cancelled", st.Data["termination"])
	}
}

func TestCallbackErrorPropagatesAndIsRecorded(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), sampleEntry+"\n")

	sentinel := errors.New("consumer refused")
	calls := 0
	var recs []types.Record
	mod := module{}
	err := mod.Stream(t.Context(), newTestCollectionRun(t, mod), func(r types.Record) error {
		recs = append(recs, r)
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Errorf("Stream error = %v, want %v", err, sentinel)
	}
	// Stream stops when fn returns an error, so the status
	// record must not be pushed into a consumer that already failed.
	if calls != 1 {
		t.Errorf("callback called %d times, want 1: streaming must stop at the first consumer error", calls)
	}
	// The module contract is that a consumer that has already returned an error
	// must not be re-entered: calling fn again to emit the status record could
	// re-enter a writer that is closed or in a failed state. Asserting the
	// absence of a status record here makes that design intent explicit rather
	// than inferred from a zero-length recs slice.
	if got := len(byKind(recs, recordKindStatus)); got != 0 {
		t.Errorf("collection_status records = %d, want 0: the status record must not be emitted after a consumer error", got)
	}
}

// The open must request close-on-exec: modules run concurrently, and a
// descriptor without it can leak into another module's child process.
func TestArtifactOpenSetsCloexec(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), sampleEntry+"\n")

	var checked bool
	prev := testHookArtifactFD
	testHookArtifactFD = func(fd int) {
		// Inspect the descriptor production code actually opened, while it is
		// still open, so this reflects the real open flags.
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_GETFD), 0)
		if errno != 0 {
			t.Errorf("fcntl(F_GETFD): %v", errno)
			return
		}
		if flags&syscall.FD_CLOEXEC == 0 {
			t.Error("FD_CLOEXEC not set on the descriptor production code opened")
		}
		checked = true
	}
	t.Cleanup(func() { testHookArtifactFD = prev })

	collect(t)
	if !checked {
		t.Error("test hook never fired; openArtifact was not exercised")
	}
}

// partitionHomeEntries is the logic behind the root-only home enumeration that
// every other test bypasses through the testHomeDirs seam. It is pinned
// directly because a silent drop here loses an entire user's transcripts — the
// exact bug this function was rewritten to prevent.
func TestPartitionHomeEntriesAccountsForEveryEntry(t *testing.T) {
	root := t.TempDir()
	mustMkdir := func(name string) {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
	}
	mustMkdir("alice")
	mustMkdir("bob")
	mustMkdir("Shared")
	mustMkdir("Guest")
	writeFile(t, filepath.Join(root, "stray.txt"), "x")
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "relocated")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	homes, skipped := partitionHomeEntries(entries, root)

	wantHomes := map[string]bool{
		filepath.Join(root, "alice"): true,
		filepath.Join(root, "bob"):   true,
	}
	if len(homes) != len(wantHomes) {
		t.Fatalf("homes = %v, want 2 real user homes", homes)
	}
	for _, h := range homes {
		if !wantHomes[h] {
			t.Errorf("unexpected home %q", h)
		}
	}

	gotReasons := map[string]string{}
	for _, s := range skipped {
		gotReasons[filepath.Base(s.path)] = s.reason
	}
	wantReasons := map[string]string{
		"Shared":    reasonNonUserAccount,
		"Guest":     reasonNonUserAccount,
		"stray.txt": reasonUnrecognized,
		"relocated": reasonSymlink,
	}
	if len(gotReasons) != len(wantReasons) {
		t.Errorf("skipped = %#v, want %#v", gotReasons, wantReasons)
	}
	for name, want := range wantReasons {
		if got := gotReasons[name]; got != want {
			t.Errorf("skipped[%q] reason = %q, want %q", name, got, want)
		}
	}

	// Nothing may fall through both lists: that is the silent-loss failure mode.
	if len(homes)+len(skipped) != len(entries) {
		t.Errorf("accounted for %d of %d entries", len(homes)+len(skipped), len(entries))
	}
}

func TestSkippedHomesBecomeSourceErrors(t *testing.T) {
	// A skipped home must be visible in the output, not merely counted. A
	// symlinked home is excluded by design; an unreadable /Users is an error.
	var recs []types.Record
	fn := func(r types.Record) error {
		recs = append(recs, r)
		return nil
	}
	st := &collectStats{status: collection.NewStatus(collection.StatusEnvelope{Module: moduleName, Category: category}, fn), ctx: t.Context()}
	skipped := []skippedHome{
		{path: "/Users/ghost", reason: reasonSymlink},
		{path: usersDir, reason: reasonDirUnreadable, err: errors.New("operation not permitted")},
	}
	for _, s := range skipped {
		if err := emitNotCollected(st.status.Emit, time.Now().UTC(), st, pathLoc(s.path), artifactOrigin{}, s.reason, s.err, true); err != nil {
			t.Fatalf("emitNotCollected: %v", err)
		}
	}
	// Each path has a not_collected_entry record with its metadata, then the
	// standard record: excluded_entry for the symbolic link (R6) and
	// collection_error for the unreadable directory (R1).
	if len(recs) != 4 {
		t.Fatalf("expected 4 records, got %d: %#v", len(recs), recs)
	}
	if recs[0].Data["record_kind"] != recordKindNotCollected || recs[0].Data["reason"] != reasonSymlink || recs[0].Data["path"] != "/Users/ghost" {
		t.Errorf("symlinked home record = %#v", recs[0].Data)
	}
	if recs[1].Data["record_kind"] != collection.ExcludedRecordKind || recs[1].Data["reason"] != reasonSymlink || recs[1].Data["path"] != "/Users/ghost" {
		t.Errorf("symlinked home excluded_entry = %#v", recs[1].Data)
	}
	if recs[3].Data["record_kind"] != collection.ErrorRecordKind || recs[3].Data["source"] != usersDir || recs[3].Data["error"] != "directory_unreadable: operation not permitted" {
		t.Errorf("unreadable /Users collection_error = %#v", recs[3].Data)
	}
	if st.sourceReadErrors != 1 || st.directoryErrors != 1 {
		t.Errorf("sourceReadErrors = %d, directoryErrors = %d, want 1 and 1", st.sourceReadErrors, st.directoryErrors)
	}
	addStatusFields(st)
	if err := st.status.Finish(t.Context(), nil); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status contract: %v", err)
	}
	status := recs[len(recs)-1].Data
	want := map[string]string{usersDir: "directory_unreadable: operation not permitted"}
	if got, ok := status["source_errors"].(map[string]string); !ok || len(got) != 1 || got[usersDir] != want[usersDir] {
		t.Errorf("source_errors = %#v, want %#v", status["source_errors"], want)
	}
	if status["partial"] != true || status["homes_excluded"] != 1 || status["artifacts_excluded"] != 0 {
		t.Errorf("partial = %v, homes_excluded = %v, artifacts_excluded = %v, want true, 1 and 0", status["partial"], status["homes_excluded"], status["artifacts_excluded"])
	}
}

func TestOpenedFileIntegrityIssuesDetectsSwap(t *testing.T) {
	base := fileMetadata{Dev: 1, Ino: 2, UID: 3, GID: 4, Size: 5}
	if got := fileIntegrityIssues(base, base); len(got) != 0 {
		t.Errorf("identical snapshots reported issues: %v", got)
	}

	swapped := fileMetadata{Dev: 1, Ino: 99, UID: 3, GID: 4, Size: 6}
	got := fileIntegrityIssues(base, swapped)
	want := map[string]bool{"opened_file_ino_mismatch": true, "opened_file_size_mismatch": true}
	if len(got) != len(want) {
		t.Fatalf("issues = %v, want %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected issue %q", g)
		}
	}
}

func TestMalformedSubagentMetadataIsPreserved(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	bad := `{"agentType": TRUNCATED`
	writeFile(t, filepath.Join(dir, "s1", subagentsDirName, "agent-x.meta.json"), bad)

	recs := collect(t)
	meta := byKind(recs, recordKindSubagentMeta)
	if len(meta) != 1 {
		t.Fatalf("expected 1 subagent_metadata record, got %d", len(meta))
	}
	if meta[0].Data["parse_error"] == nil {
		t.Error("parse_error missing on malformed metadata")
	}
	if meta[0].Data["raw_content"] != bad {
		t.Errorf("raw_content = %v, want %q", meta[0].Data["raw_content"], bad)
	}
	status := statusRecord(t, recs).Data
	if status["subagent_metadata_unparsed_count"] != 1 || status["partial"] != false {
		t.Errorf("status subagent_metadata_unparsed_count = %v, partial = %v, want 1 and false", status["subagent_metadata_unparsed_count"], status["partial"])
	}
}

// Bytes after the first JSON object must not be discarded: a partial parse with
// a silently dropped remainder is evidence loss.
func TestSubagentMetadataWithTrailingContentIsPreservedWhole(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"second value", `{"agentType":"a"}` + "\n" + `{"agentType":"b"}`},
		{"malformed trailer", `{"agentType":"a"} TRUNCATED`},
		{"json null", `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			setHomes(t, home)
			dir := makeProjectDir(t, home, "-p")
			writeFile(t, filepath.Join(dir, "s1", subagentsDirName, "agent-x.meta.json"), tc.content)

			recs := collect(t)
			meta := byKind(recs, recordKindSubagentMeta)
			if len(meta) != 1 {
				t.Fatalf("expected 1 subagent_metadata record, got %d", len(meta))
			}
			if meta[0].Data["parse_error"] == nil {
				t.Error("parse_error missing")
			}
			if got := meta[0].Data["raw_content"]; got != tc.content {
				t.Errorf("raw_content = %v, want %q", got, tc.content)
			}
			// The partial parse must not leak through alongside the raw copy.
			if _, ok := meta[0].Data["agentType"]; ok {
				t.Error("partially parsed agentType emitted; whole file should be raw")
			}
		})
	}
}

func TestSymlinkedCompanionFileNotFollowed(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")

	secret := filepath.Join(t.TempDir(), "secret.txt")
	writeFile(t, secret, "MUST-NOT-APPEAR")
	resultsDir := filepath.Join(dir, "s1", toolResultsDirName)
	if err := os.MkdirAll(resultsDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(secret, filepath.Join(resultsDir, "out.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	recs := collect(t)
	if got := len(byKind(recs, recordKindToolResultFile)); got != 0 {
		t.Errorf("symlinked tool-result file was read: %d records", got)
	}
	errs := byKind(recs, recordKindNotCollected)
	if len(errs) != 1 || errs[0].Data["reason"] != reasonSymlink {
		t.Fatalf("expected 1 symlink not_collected_entry, got %#v", errs)
	}
	requireExcluded(t, recs, errs[0].SourcePath, reasonSymlink)
	// Kangal does not follow the symlink by design, so the run is not partial.
	status := statusRecord(t, recs).Data
	if status["artifacts_excluded"] != 1 || status["partial"] != false || status["source_errors"] != nil {
		t.Errorf("artifacts_excluded = %v, partial = %v, source_errors = %v, want 1, false and none", status["artifacts_excluded"], status["partial"], status["source_errors"])
	}
	for _, r := range recs {
		if strings.Contains(marshaledData(t, r), "MUST-NOT-APPEAR") {
			t.Fatal("symlink target content leaked into output")
		}
	}
}

// TestSymlinkedDirectoryNotFollowed plants a decoy tree behind a symlink at each
// directory position in the walk. Kangal may be running as root over a
// user-writable ~/.claude, so no level may be re-resolved by name: a symlink
// anywhere above the artifacts has to stop the walk and become evidence instead
// of redirecting the reads below it.
func TestSymlinkedDirectoryNotFollowed(t *testing.T) {
	const decoyEntry = `{"type":"user","uuid":"u1","timestamp":"2026-01-02T03:04:05.678Z","message":{"role":"user","content":"MUST-NOT-APPEAR"}}`

	tests := []struct {
		name string
		// link is replaced by a symlink to the decoy directory, relative to the
		// home. Its parents are created first, so the walk reaches it.
		link string
		// decoy is the file written inside the decoy directory, positioned so
		// that following the symlink would collect it.
		decoy string
	}{
		{
			name:  "claude directory",
			link:  claudeDirName,
			decoy: filepath.Join(projectsDirName, "-p", "s1.jsonl"),
		},
		{
			name:  "projects directory",
			link:  filepath.Join(claudeDirName, projectsDirName),
			decoy: filepath.Join("-p", "s1.jsonl"),
		},
		{
			name:  "project directory",
			link:  filepath.Join(claudeDirName, projectsDirName, "-p"),
			decoy: "s1.jsonl",
		},
		{
			name:  "session directory",
			link:  filepath.Join(claudeDirName, projectsDirName, "-p", "s1"),
			decoy: filepath.Join(subagentsDirName, "agent-a1.jsonl"),
		},
		{
			name:  "subagents directory",
			link:  filepath.Join(claudeDirName, projectsDirName, "-p", "s1", subagentsDirName),
			decoy: "agent-a1.jsonl",
		},
		{
			name:  "tool-results directory",
			link:  filepath.Join(claudeDirName, projectsDirName, "-p", "s1", toolResultsDirName),
			decoy: "out.txt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			setHomes(t, home)

			decoyDir := t.TempDir()
			writeFile(t, filepath.Join(decoyDir, tt.decoy), decoyEntry+"\n")

			link := filepath.Join(home, tt.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatalf("creating parent of %s: %v", link, err)
			}
			if err := os.Symlink(decoyDir, link); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			recs := collect(t)
			for _, r := range recs {
				if strings.Contains(marshaledData(t, r), "MUST-NOT-APPEAR") {
					t.Fatal("symlinked directory was followed: target content leaked into output")
				}
			}
			if got := len(byKind(recs, recordKindEntry)); got != 0 {
				t.Errorf("%d transcript entries emitted from behind the symlink", got)
			}
			if got := len(byKind(recs, recordKindToolResultFile)); got != 0 {
				t.Errorf("%d tool-result records emitted from behind the symlink", got)
			}

			errs := byKind(recs, recordKindNotCollected)
			if len(errs) != 1 {
				t.Fatalf("expected 1 not_collected_entry record, got %d: %#v", len(errs), errs)
			}
			if errs[0].Data["reason"] != reasonSymlink {
				t.Errorf("reason = %v, want %s", errs[0].Data["reason"], reasonSymlink)
			}
			if errs[0].SourcePath != link {
				t.Errorf("source_path = %q, want %q", errs[0].SourcePath, link)
			}
		})
	}
}

// TestDirHandleListsAndDescendsWithoutFollowing exercises the traversal
// primitive on its own: a handle can be listed more than once, a real
// subdirectory is reachable through it, and a symlinked child is refused by
// name rather than resolved.
func TestDirHandleListsAndDescendsWithoutFollowing(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "linked")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	d, err := openDirNoFollow(t.Context(), root)
	if err != nil {
		t.Fatalf("openDirNoFollow: %v", err)
	}
	t.Cleanup(d.close)

	first, err := d.entries()
	if err != nil {
		t.Fatalf("entries: %v", err)
	}
	second, err := d.entries()
	if err != nil {
		t.Fatalf("second entries: %v", err)
	}
	if len(first) != 2 || len(second) != len(first) {
		t.Fatalf("listings differ: %d entries then %d", len(first), len(second))
	}

	child, err := d.child("real")
	if err != nil {
		t.Fatalf("child(real): %v", err)
	}
	child.close()

	if _, err := d.child("linked"); err == nil {
		t.Fatal("symlinked child was traversed")
	} else if got := dirOpenReason(err); got != reasonSymlink {
		t.Errorf("dirOpenReason = %q, want %q", got, reasonSymlink)
	}
}

func TestDirOpenReasonClassifiesFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "directory swapped between stat and open",
			err:  &artifactError{reason: reasonDirIdentity, err: errors.New("dev/ino changed")},
			want: reasonDirIdentity,
		},
		{name: "symlink refused by O_NOFOLLOW", err: unix.ELOOP, want: reasonSymlink},
		{name: "not a directory", err: unix.ENOTDIR, want: reasonUnrecognized},
		{name: "permission denied", err: unix.EACCES, want: reasonDirUnreadable},
	}

	for _, tt := range tests {
		if got := dirOpenReason(tt.err); got != tt.want {
			t.Errorf("%s: dirOpenReason = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// A line holding the JSON value null decodes into a nil map without error. It
// must not become an envelope-only record, which would be indistinguishable
// from an empty object.
func TestNullLinePreservedAsRawEvidence(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	writeFile(t, filepath.Join(dir, "s.jsonl"), "null\n"+sampleEntry+"\n")

	recs := byKind(collect(t), recordKindEntry)
	if len(recs) != 2 {
		t.Fatalf("expected 2 entry records, got %d", len(recs))
	}
	if got := recs[0].Data["raw_line"]; got != "null" {
		t.Errorf("raw_line = %v, want %q", got, "null")
	}
	if _, ok := recs[0].Data["parse_error"]; !ok {
		t.Error("parse_error missing for null line")
	}
	if got := recs[0].Data["raw_line_b64"]; got != base64.StdEncoding.EncodeToString([]byte("null")) {
		t.Errorf("raw_line_b64 = %v", got)
	}
	// The following real entry must still be collected.
	if recs[1].Data["uuid"] == nil {
		t.Error("entry after the null line was not collected")
	}
}

func TestMultipleJSONValuesOnOneLinePreserved(t *testing.T) {
	home := t.TempDir()
	setHomes(t, home)
	dir := makeProjectDir(t, home, "-p")
	line := `{"type":"user"} {"type":"assistant"}`
	writeFile(t, filepath.Join(dir, "s.jsonl"), line+"\n")

	entries := byKind(collect(t), recordKindEntry)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Data["parse_error"] == nil {
		t.Error("multiple JSON values should be flagged as a parse error")
	}
	if entries[0].Data["raw_line"] != line {
		t.Errorf("raw_line = %v, want %q", entries[0].Data["raw_line"], line)
	}
}

func TestModuleRegistrationMetadata(t *testing.T) {
	m := module{}
	if m.Name() != "claude_transcripts" {
		t.Errorf("Name() = %q", m.Name())
	}
	if m.Category() != "ai" {
		t.Errorf("Category() = %q", m.Category())
	}
	if m.Description() == "" {
		t.Error("Description() is empty")
	}
}

// TestClaudeTranscriptsStatusContract runs the shared status checks on one
// empty fixture home.
func TestClaudeTranscriptsStatusContract(t *testing.T) {
	setHomes(t, t.TempDir())
	m := module{}
	run := newTestCollectionRun(t, m)
	statustest.Completed(t, "claude_transcripts", m, run)
	statustest.SinkFailure(t, m, run, 1)
}
