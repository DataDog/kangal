// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package activity

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

type utmpxFixtureEntry struct {
	user, line, host string
	id               [4]byte
	pid              int32
	utType           int16
	sec, usec        int32
}

// utmpxBytes builds one slot with literal offsets from Libc struct utmpx32,
// independent of the parser's constants, so a wrong parser offset fails.
func utmpxBytes(e utmpxFixtureEntry) []byte {
	b := make([]byte, 628)
	copy(b[0:256], e.user)
	copy(b[256:260], e.id[:])
	copy(b[260:292], e.line)
	binary.LittleEndian.PutUint32(b[292:], uint32(e.pid))
	binary.LittleEndian.PutUint16(b[296:], uint16(e.utType))
	binary.LittleEndian.PutUint32(b[300:], uint32(e.sec))
	binary.LittleEndian.PutUint32(b[304:], uint32(e.usec))
	copy(b[308:564], e.host)
	return b
}

func utmpxSignatureBytes() []byte {
	return utmpxBytes(utmpxFixtureEntry{user: utmpxSignature, utType: 10})
}

// writeUtmpxFixture writes content at the module path under a fixture root.
func writeUtmpxFixture(t *testing.T, content []byte) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, utmpxSourcePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if content != nil {
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
		// WriteFile obeys the umask; set the stock utmpx mode explicitly.
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func newUtmpxTestRun(t *testing.T, m utmpxModule) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := collection.NewSnapshot("test", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "host")
	return collection.NewRun(snapshot, plans)
}

func collectUtmpx(ctx context.Context, t *testing.T, root string, fn func(types.Record) error) ([]types.Record, error) {
	t.Helper()
	return collectUtmpxModule(ctx, t, utmpxModule{fixtureRoot: root}, fn)
}

func collectUtmpxModule(ctx context.Context, t *testing.T, m utmpxModule, fn func(types.Record) error) ([]types.Record, error) {
	t.Helper()
	var recs []types.Record
	err := m.Stream(ctx, newUtmpxTestRun(t, m), func(r types.Record) error {
		if fn != nil {
			if err := fn(r); err != nil {
				return err
			}
		}
		recs = append(recs, r)
		return nil
	})
	return recs, err
}

func splitUtmpx(t *testing.T, recs []types.Record) (types.Record, []types.Record) {
	t.Helper()
	var status []types.Record
	var rest []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == "collection_status" {
			status = append(status, r)
			continue
		}
		rest = append(rest, r)
	}
	if len(status) != 1 || recs[len(recs)-1].Data["record_kind"] != "collection_status" {
		t.Fatalf("want exactly one trailing status record, got %d of %d", len(status), len(recs))
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status contract: %v", err)
	}
	return status[0], rest
}

func TestUtmpxPlanIsEmpty(t *testing.T) {
	if !reflect.DeepEqual(utmpxModule{}.Plan(), collection.ModulePlan{}) {
		t.Fatal("utmpx must declare no shared resource")
	}
}

func TestUtmpxDecodesEntries(t *testing.T) {
	content := append(utmpxSignatureBytes(),
		utmpxBytes(utmpxFixtureEntry{utType: 2, sec: 1700000000, usec: 5})...)
	content = append(content, utmpxBytes(utmpxFixtureEntry{
		user: "alice", id: [4]byte{'s', '0', '0', '1'}, line: "ttys001", host: "192.0.2.10",
		pid: 4242, utType: 7, sec: 1700000100, usec: 250000,
	})...)
	content = append(content, utmpxBytes(utmpxFixtureEntry{
		id: [4]byte{'/', 0, 1, 1}, line: "console", pid: 99, utType: 8, sec: 1700000200,
	})...)
	root := writeUtmpxFixture(t, content)

	recs, err := collectUtmpx(t.Context(), t, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, entries := splitUtmpx(t, recs)
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4", len(entries))
	}
	sig := entries[0]
	if sig.Data["ut_type_label"] != "SIGNATURE" || sig.Data["user"] != utmpxSignature {
		t.Errorf("signature entry = %v", sig.Data)
	}
	if sig.EventTimeDesc != "collection_time (the entry has no time value)" || !sig.EventTime.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("signature event time = %v %q", sig.EventTime, sig.EventTimeDesc)
	}
	boot := entries[1]
	if boot.Data["ut_type_label"] != "BOOT_TIME" || !boot.EventTime.Equal(time.Unix(1700000000, 5000).UTC()) {
		t.Errorf("boot entry = %v at %v", boot.Data, boot.EventTime)
	}
	user := entries[2].Data
	want := map[string]any{
		"user": "alice", "line": "ttys001", "host": "192.0.2.10", "id": "s001",
		"id_base64": base64.StdEncoding.EncodeToString([]byte("s001")),
		"pid":       int32(4242), "ut_type": int16(7), "ut_type_label": "USER_PROCESS",
		"entry_time": "2023-11-14T22:15:00.25Z", "entry_time_raw": int32(1700000100),
		"entry_time_usec_raw": int32(250000), "entry_index": 2, "entry_offset": 2 * utmpxEntryBytes,
		"entry_original_length": utmpxEntryBytes, "file_original_length": int64(len(content)),
	}
	for k, v := range want {
		if !reflect.DeepEqual(user[k], v) {
			t.Errorf("%s = %#v, want %#v", k, user[k], v)
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(user["entry_base64"].(string))
	if string(raw) != string(content[2*utmpxEntryBytes:3*utmpxEntryBytes]) {
		t.Error("entry_base64 does not hold the raw slot")
	}
	dead := entries[3].Data
	if dead["ut_type_label"] != "DEAD_PROCESS" || dead["id"] != "/" || dead["id_base64"] != base64.StdEncoding.EncodeToString([]byte{'/', 0, 1, 1}) {
		t.Errorf("dead entry = %v", dead)
	}
	if status.Data["records_emitted"] != 4 || status.Data["partial"] != false || status.Data["signature_valid"] != true || status.Data["termination"] != "completed" {
		t.Errorf("status = %v", status.Data)
	}
	fileSum := sha1.Sum(content)
	slotSum := sha1.Sum(content[2*utmpxEntryBytes : 3*utmpxEntryBytes])
	file := utmpxFileObject(t, user, filepath.Join(root, utmpxSourcePath))
	if file["sha1"] != hex.EncodeToString(fileSum[:]) || user["entry_sha1"] != hex.EncodeToString(slotSum[:]) {
		t.Errorf("file.sha1 = %v, entry_sha1 = %v", file["sha1"], user["entry_sha1"])
	}
	if file["mode"] != uint32(0o100644) || file["access_mask"] != uint32(0o644) || file["object_type"] != "regular" || user["source_path"] != filepath.Join(root, utmpxSourcePath) {
		t.Errorf("file.mode = %v, file.access_mask = %v, file.object_type = %v, source_path = %v", file["mode"], file["access_mask"], file["object_type"], user["source_path"])
	}
	if file["logical_size"] != int64(len(content)) {
		t.Errorf("file.logical_size = %v, want %d", file["logical_size"], len(content))
	}
	for _, key := range []string{"file_sha1", "file_mode", "file_device", "file_inode", "file_uid", "file_gid", "file_modified_time", "file_modified_raw"} {
		if _, ok := user[key]; ok {
			t.Errorf("%s is outside the file object", key)
		}
	}
	// Every record has its own copy of the object.
	if other := utmpxFileObject(t, dead, filepath.Join(root, utmpxSourcePath)); reflect.ValueOf(other).Pointer() == reflect.ValueOf(file).Pointer() {
		t.Error("two records share one file object")
	}
}

// utmpxFileObject returns data.file and checks that it is the shared file
// metadata object of an fstat.
func utmpxFileObject(t *testing.T, data map[string]any, path string) map[string]any {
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
	if file["path"] != path || file["source"] != collection.FileSourceFstat {
		t.Errorf("data.file path = %v, source = %v, want %s and fstat", file["path"], file["source"], path)
	}
	if file["modified_time"] == nil || file["inode"] == nil {
		t.Errorf("data.file has no fstat values: %v", file)
	}
	return file
}

func TestUtmpxTypeLabels(t *testing.T) {
	cases := []struct {
		code  int16
		label string
	}{{0, "EMPTY"}, {1, "RUN_LVL"}, {3, "OLD_TIME"}, {4, "NEW_TIME"}, {5, "INIT_PROCESS"}, {6, "LOGIN_PROCESS"}, {9, "ACCOUNTING"}, {11, "SHUTDOWN_TIME"}, {12, "unknown"}, {-1, "unknown"}}
	for _, c := range cases {
		content := append(utmpxSignatureBytes(), utmpxBytes(utmpxFixtureEntry{utType: c.code})...)
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, entries := splitUtmpx(t, recs)
		if entries[1].Data["ut_type"] != c.code || entries[1].Data["ut_type_label"] != c.label {
			t.Errorf("code %d: got %v/%v", c.code, entries[1].Data["ut_type"], entries[1].Data["ut_type_label"])
		}
	}
}

func TestUtmpxKeepsHiddenBytes(t *testing.T) {
	slot := utmpxBytes(utmpxFixtureEntry{user: "bob", line: "ttys002", utType: 7, sec: 1})
	copy(slot[utmpxUserOffset+4:], "stale")               // bytes after the NUL
	slot[utmpxAlignOffset] = 0x7f                         // struct padding
	slot[utmpxReservedOffset+3] = 0x01                    // ut_pad
	copy(slot[utmpxHostOffset:], []byte{0xff, 0xfe, 'x'}) // not UTF-8
	content := append(utmpxSignatureBytes(), slot...)
	recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, entries := splitUtmpx(t, recs)
	d := entries[1].Data
	b64 := base64.StdEncoding.EncodeToString
	want := map[string]string{
		"user_residue_base64":      b64(slot[3:256]),
		"alignment_padding_base64": b64(slot[298:300]),
		"reserved_base64":          b64(slot[564:628]),
		"host_base64":              b64([]byte{0xff, 0xfe, 'x'}),
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s = %v, want %v", k, d[k], v)
		}
	}
	if _, ok := d["line_residue_base64"]; ok {
		t.Error("all-zero line residue must not be emitted")
	}
	if _, ok := d["host"]; ok {
		t.Error("invalid UTF-8 host must not be emitted as text")
	}
	if d["user"] != "bob" {
		t.Errorf("user = %v", d["user"])
	}
}

func TestUtmpxMalformedInputKeepsEvidence(t *testing.T) {
	t.Run("trailing partial entry", func(t *testing.T) {
		content := append(utmpxSignatureBytes(), []byte("abcdef")...)
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, entries := splitUtmpx(t, recs)
		tail := entries[1].Data
		if tail["parse_error"] == nil || tail["entry_base64"] != base64.StdEncoding.EncodeToString([]byte("abcdef")) {
			t.Errorf("tail = %v", tail)
		}
		// The raw bytes are kept, so the slot is a neutral count (R4).
		if _, ok := tail["evidence_partial"]; ok {
			t.Errorf("tail evidence_partial = %v, want no key: the raw bytes are kept", tail["evidence_partial"])
		}
		if status.Data["entries_unparsed_count"] != 1 || status.Data["partial"] != false {
			t.Errorf("status = %v", status.Data)
		}
	})
	t.Run("only trailing bytes", func(t *testing.T) {
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, []byte("utmpx")), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, _ := splitUtmpx(t, recs)
		if status.Data["signature_valid"] != false {
			t.Errorf("status = %v", status.Data)
		}
	})
	t.Run("missing signature", func(t *testing.T) {
		content := utmpxBytes(utmpxFixtureEntry{user: "carol", utType: 7, sec: 5})
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, entries := splitUtmpx(t, recs)
		if entries[0].Data["parse_error"] == nil || entries[0].Data["user"] != "carol" || entries[0].Data["evidence_partial"] != nil {
			t.Errorf("entry = %v", entries[0].Data)
		}
		if status.Data["signature_valid"] != false || status.Data["entries_unparsed_count"] != 1 || status.Data["partial"] != false {
			t.Errorf("status = %v", status.Data)
		}
	})
	t.Run("out of range microseconds", func(t *testing.T) {
		content := append(utmpxSignatureBytes(), utmpxBytes(utmpxFixtureEntry{utType: 7, sec: 10, usec: 1000000})...)
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, entries := splitUtmpx(t, recs)
		d := entries[1].Data
		if d["entry_time_error"] != "out of range" || d["entry_time_raw"] != int32(10) || d["entry_time"] != nil {
			t.Errorf("entry = %v", d)
		}
	})
	t.Run("negative seconds", func(t *testing.T) {
		content := append(utmpxSignatureBytes(), utmpxBytes(utmpxFixtureEntry{utType: 7, sec: -1})...)
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, entries := splitUtmpx(t, recs)
		if entries[1].Data["entry_time"] != "1969-12-31T23:59:59Z" {
			t.Errorf("entry_time = %v", entries[1].Data["entry_time"])
		}
	})
}

func TestUtmpxMissingAndEmptySources(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, nil), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, rest := splitUtmpx(t, recs)
		if len(rest) != 0 || status.Data["artifacts_excluded"] != 1 || status.Data["partial"] != false {
			t.Errorf("status = %v", status.Data)
		}
	})
	t.Run("empty", func(t *testing.T) {
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, []byte{}), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, rest := splitUtmpx(t, recs)
		if len(rest) != 0 || status.Data["signature_valid"] != false {
			t.Errorf("status = %v", status.Data)
		}
	})
}

func TestUtmpxRefusesSymlinkAndNonRegular(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		root := writeUtmpxFixture(t, nil)
		target := filepath.Join(root, "elsewhere")
		if err := os.WriteFile(target, utmpxSignatureBytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, utmpxSourcePath)); err != nil {
			t.Fatal(err)
		}
		recs, err := collectUtmpx(t.Context(), t, root, nil)
		if err != nil {
			t.Fatal(err)
		}
		status, rest := splitUtmpx(t, recs)
		if len(rest) != 1 || rest[0].Data["record_kind"] != "collection_error" ||
			!strings.Contains(rest[0].Data["error"].(string), strconv.Quote(target)) {
			t.Fatalf("records = %v", rest)
		}
		path := filepath.Join(root, utmpxSourcePath)
		if errs, ok := status.Data["source_errors"].(map[string]string); status.Data["partial"] != true || !ok || errs[path] == "" {
			t.Errorf("status = %v", status.Data)
		}
	})
	t.Run("directory", func(t *testing.T) {
		root := writeUtmpxFixture(t, nil)
		if err := os.Mkdir(filepath.Join(root, utmpxSourcePath), 0o755); err != nil {
			t.Fatal(err)
		}
		recs, err := collectUtmpx(t.Context(), t, root, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, rest := splitUtmpx(t, recs)
		if len(rest) != 1 || rest[0].Data["record_kind"] != "collection_error" {
			t.Fatalf("records = %v", rest)
		}
	})
}

func TestUtmpxLimits(t *testing.T) {
	t.Run("entry limit", func(t *testing.T) {
		content := utmpxSignatureBytes()
		for range maxUtmpxEntryCount {
			content = append(content, utmpxBytes(utmpxFixtureEntry{utType: 0})...)
		}
		content = append(content, 1, 2, 3)
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, rest := splitUtmpx(t, recs)
		if len(rest) != maxUtmpxEntryCount || status.Data["entries_skipped"] != 2 || status.Data["partial"] != true {
			t.Errorf("entries %d, status %v", len(rest), status.Data)
		}
	})
	t.Run("at entry limit", func(t *testing.T) {
		content := utmpxSignatureBytes()
		for range maxUtmpxEntryCount - 1 {
			content = append(content, utmpxBytes(utmpxFixtureEntry{utType: 0})...)
		}
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, rest := splitUtmpx(t, recs)
		if len(rest) != maxUtmpxEntryCount || status.Data["entries_skipped"] != 0 || status.Data["partial"] != false {
			t.Errorf("entries %d, status %v", len(rest), status.Data)
		}
	})
	t.Run("file over parse limit", func(t *testing.T) {
		content := make([]byte, maxUtmpxFileBytes+(1<<20))
		copy(content, utmpxSignatureBytes())
		recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
		if err != nil {
			t.Fatal(err)
		}
		status, rest := splitUtmpx(t, recs)
		sum := sha1.Sum(content)
		if rest[0].Data["file_truncated"] != true || rest[0].Data["file_original_length"] != int64(len(content)) || utmpxFileObject(t, rest[0].Data, rest[0].Data["source_path"].(string))["sha1"] != hex.EncodeToString(sum[:]) {
			t.Errorf("entry = %v", rest[0].Data)
		}
		// Every slot of the whole file that was not emitted is counted,
		// including slots past the retained 8 MiB prefix.
		fileSlots := (len(content) + utmpxEntryBytes - 1) / utmpxEntryBytes
		if len(rest) != maxUtmpxEntryCount || status.Data["entries_skipped"] != fileSlots-maxUtmpxEntryCount {
			t.Errorf("entries %d, entries_skipped = %v, want %d", len(rest), status.Data["entries_skipped"], fileSlots-maxUtmpxEntryCount)
		}
		if status.Data["file_truncated"] != true || status.Data["partial"] != true {
			t.Errorf("status = %v", status.Data)
		}
	})
}

func TestUtmpxCallbackRejection(t *testing.T) {
	content := append(utmpxSignatureBytes(), utmpxBytes(utmpxFixtureEntry{utType: 7, sec: 1})...)
	root := writeUtmpxFixture(t, content)
	for _, failAt := range []int{1, 2, 3} {
		sinkErr := errors.New("sink full")
		calls := 0
		_, err := collectUtmpx(t.Context(), t, root, func(types.Record) error {
			calls++
			if calls == failAt {
				return sinkErr
			}
			return nil
		})
		if !errors.Is(err, sinkErr) || calls != failAt {
			t.Errorf("failAt %d: err %v, calls %d", failAt, err, calls)
		}
		var sinkFailure *collection.SinkError
		if failAt < 3 && !errors.As(err, &sinkFailure) {
			t.Errorf("failAt %d: a data callback error must come back as a SinkError, got %v", failAt, err)
		}
	}
}

func TestUtmpxCancellation(t *testing.T) {
	content := append(utmpxSignatureBytes(), utmpxBytes(utmpxFixtureEntry{utType: 7, sec: 1})...)
	root := writeUtmpxFixture(t, content)
	for _, mirrorProduction := range []bool{false, true} {
		ctx, cancel := context.WithCancelCause(t.Context())
		stopErr := errors.New("operator stop")
		var statuses []types.Record
		calls := 0
		_, err := collectUtmpx(ctx, t, root, func(r types.Record) error {
			calls++
			if mirrorProduction && ctx.Err() != nil {
				return ctx.Err()
			}
			if r.Data["record_kind"] == "collection_status" {
				statuses = append(statuses, r)
			}
			if calls == 1 {
				cancel(stopErr)
			}
			return nil
		})
		if !errors.Is(err, stopErr) {
			t.Errorf("mirror %v: err = %v", mirrorProduction, err)
		}
		if !mirrorProduction && (len(statuses) != 1 || statuses[0].Data["termination"] != "cancelled") {
			t.Errorf("permissive sink: statuses = %v", statuses)
		}
		if calls != 2 {
			t.Errorf("mirror %v: calls = %d, want 2", mirrorProduction, calls)
		}
	}
}

func TestUtmpxReadStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	stopErr := errors.New("operator stop")
	reads := 0
	reader := utmpxReaderFunc(func(p []byte) (int, error) {
		reads++
		if reads == 2 {
			cancel(stopErr)
		}
		if reads > 4 {
			return 0, io.EOF
		}
		return len(p), nil
	})
	_, total, sum, err := readUtmpxFile(ctx, reader)
	if !errors.Is(err, stopErr) || sum != nil || reads != 2 || total == 0 {
		t.Fatalf("err %v, reads %d, total %d, sum %x", err, reads, total, sum)
	}
}

type utmpxReaderFunc func([]byte) (int, error)

func (f utmpxReaderFunc) Read(p []byte) (int, error) { return f(p) }

func TestUtmpxReadEndAndError(t *testing.T) {
	data := []byte("utmpx-bytes")
	t.Run("data with EOF", func(t *testing.T) {
		reader := utmpxReaderFunc(func(p []byte) (int, error) {
			return copy(p, data), io.EOF
		})
		content, total, sum, err := readUtmpxFile(t.Context(), reader)
		want := sha1.Sum(data)
		if err != nil || string(content) != string(data) || total != int64(len(data)) || hex.EncodeToString(sum) != hex.EncodeToString(want[:]) {
			t.Fatalf("content %q, total %d, sum %x, err %v", content, total, sum, err)
		}
	})
	t.Run("read error after data", func(t *testing.T) {
		readErr := errors.New("device error")
		reads := 0
		reader := utmpxReaderFunc(func(p []byte) (int, error) {
			reads++
			if reads == 1 {
				return copy(p, data), nil
			}
			return 0, readErr
		})
		content, total, sum, err := readUtmpxFile(t.Context(), reader)
		if !errors.Is(err, readErr) || sum != nil || string(content) != string(data) || total != int64(len(data)) {
			t.Fatalf("content %q, total %d, sum %x, err %v", content, total, sum, err)
		}
	})
}

func TestUtmpxReadFailureCountsUnreadSlots(t *testing.T) {
	content := append(utmpxSignatureBytes(), utmpxBytes(utmpxFixtureEntry{utType: 7, sec: 1})...)
	content = append(content, utmpxBytes(utmpxFixtureEntry{utType: 8, sec: 2})...)
	readErr := errors.New("device error")
	m := utmpxModule{
		fixtureRoot: writeUtmpxFixture(t, content),
		// The read returns the first slot, then fails.
		readFile: func(context.Context, io.Reader) ([]byte, int64, []byte, error) {
			return content[:628], 628, nil, readErr
		},
	}
	recs, err := collectUtmpxModule(t.Context(), t, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, rest := splitUtmpx(t, recs)
	if len(rest) != 2 || rest[0].Data["record_kind"] != "utmpx_entry" || rest[1].Data["record_kind"] != "collection_error" {
		t.Fatalf("records = %v", rest)
	}
	entry := rest[0].Data
	if entry["file_original_length"] != int64(len(content)) {
		t.Errorf("file_original_length = %v, want %d", entry["file_original_length"], len(content))
	}
	if _, ok := utmpxFileObject(t, entry, entry["source_path"].(string))["sha1"]; ok {
		t.Error("file.sha1 must not be emitted for a failed read")
	}
	if rest[1].Data["error"] != "read: device error" {
		t.Errorf("error = %v", rest[1].Data["error"])
	}
	if status.Data["entries_skipped"] != 2 || status.Data["partial"] != true || status.Data["source_errors"] == nil {
		t.Errorf("status = %v", status.Data)
	}
}

func TestUtmpxPartialSlotTimeNotDecoded(t *testing.T) {
	// A 400-byte tail holds complete, non-zero ut_tv bytes (offsets 300-307).
	tail := utmpxBytes(utmpxFixtureEntry{user: "dave", utType: 7, sec: 1700000000, usec: 7})[:400]
	content := append(utmpxSignatureBytes(), tail...)
	recs, err := collectUtmpx(t.Context(), t, writeUtmpxFixture(t, content), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, entries := splitUtmpx(t, recs)
	partial := entries[1]
	if partial.EventTimeDesc != "collection_time (Kangal did not decode this slot because it is not full)" {
		t.Errorf("event_time_desc = %q", partial.EventTimeDesc)
	}
	if _, ok := partial.Data["entry_time"]; ok {
		t.Error("a partial slot must not have a decoded entry_time")
	}
	raw, _ := base64.StdEncoding.DecodeString(partial.Data["entry_base64"].(string))
	if string(raw) != string(tail) {
		t.Error("entry_base64 must keep the partial slot bytes, including ut_tv")
	}
}

// TestUtmpxStatusContract runs the shared status checks on a fixture root
// that has no utmpx file.
func TestUtmpxStatusContract(t *testing.T) {
	m := utmpxModule{fixtureRoot: writeUtmpxFixture(t, nil)}
	run := newUtmpxTestRun(t, m)
	statustest.Completed(t, "utmpx", m, run)
	statustest.SinkFailure(t, m, run, 1)
}
