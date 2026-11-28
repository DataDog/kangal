// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// readRegularFile reads a file of any size whole, also through a symbolic
// link.
func TestRegularFileReadsWholeFile(t *testing.T) {
	for _, size := range []int{0, 9, 8<<20 + 1} {
		path := filepath.Join(t.TempDir(), "source")
		content := bytes.Repeat([]byte("x"), size)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		link := path + ".link"
		if err := os.Symlink("source", link); err != nil {
			t.Fatal(err)
		}
		for _, source := range []string{path, link} {
			if got, err := readRegularFile(source); err != nil || !bytes.Equal(got, content) {
				t.Fatalf("read %d bytes = %d bytes, %v; want all bytes", size, len(got), err)
			}
		}
	}
}

func TestRegularFileReadRejectsSpecialTargets(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{dir, fifo, "/dev/null"} {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		for _, source := range []string{target, link} {
			if got, err := readRegularFile(source); err == nil || got != nil {
				t.Fatalf("special target %s: got %q, %v", source, got, err)
			}
		}
	}
}

func TestPlistReadKeepsRegularSymlinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source")
	content := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>value</key><string>kept</string></dict></plist>`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	parsed, raw, err := decodePlist(link)
	if err != nil || parsed["value"] != "kept" || !bytes.Equal(raw, content) {
		t.Fatalf("linked plist = %v, raw bytes=%d, error=%v", parsed, len(raw), err)
	}
}

func TestZDotDirReadKeepsRegularSymlinks(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, "config")
	want := filepath.Join(home, "zsh")
	if err := os.WriteFile(target, []byte("ZDOTDIR='"+want+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("config", filepath.Join(home, ".zshenv")); err != nil {
		t.Fatal(err)
	}
	walk, recs := newShellStartupTestWalk()
	if got, _, err := walk.resolveZDotDir(t.Context(), home); err != nil || got != want || len(*recs) != 0 {
		t.Fatalf("directory = %q, err = %v, error records = %v", got, err, *recs)
	}
}

// A plist larger than the old 8 MiB limit decodes.
func TestPlistReadsLargeFileWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.plist")
	value := strings.Repeat("a", 8<<20)
	content := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>value</key><string>` + value + `</string></dict></plist>`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, raw, err := decodePlist(path)
	if err != nil || parsed["value"] != value || !bytes.Equal(raw, content) {
		t.Fatalf("large plist: error=%v parsed=%t raw bytes=%d; want the decoded plist and all bytes", err, parsed != nil, len(raw))
	}
}

func TestZDotDirReadFailures(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".zshenv")
	// A finite device: the read refuses a target that is not a regular file.
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	walk, recs := newShellStartupTestWalk()
	if got, _, err := walk.resolveZDotDir(t.Context(), home); err != nil || got != home {
		t.Fatalf("home = %q, err = %v, want %q", got, err, home)
	}
	if len(*recs) != 1 {
		t.Fatalf("error records = %v, want one", *recs)
	}
	if text, _ := (*recs)[0].Data["error"].(string); (*recs)[0].Data["source"] != path || !strings.HasPrefix(text, "zdotdir_lookup: ") {
		t.Fatalf("error records = %v, want one zdotdir_lookup failure for %s", *recs, path)
	}
}

// A ZDOTDIR assignment after more than 512 KiB of padding is found: the
// lookup reads the whole .zshenv.
func TestZDotDirFoundAfterPadding(t *testing.T) {
	home := t.TempDir()
	want := filepath.Join(home, "hidden")
	padding := strings.Repeat("# pad\n", (512<<10)/6+1)
	if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte(padding+"ZDOTDIR='"+want+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	walk, recs := newShellStartupTestWalk()
	if got, _, err := walk.resolveZDotDir(t.Context(), home); err != nil || got != want || len(*recs) != 0 {
		t.Fatalf("directory = %q, err = %v, error records = %v; want %q", got, err, *recs, want)
	}
}

// A read that fails after some bytes keeps them as a prefix, with
// evidence_partial.
func TestPlistReadEvidenceKeepsPrefixOfFailedRead(t *testing.T) {
	prefix := []byte("partial plist bytes")
	readErr := &partialFileReadError{cause: errors.New("read: input/output error"), raw: prefix, originalLength: 100}
	data := map[string]any{}
	addPlistReadEvidence(data, "raw", nil, readErr)
	if data["raw_base64"] != base64.StdEncoding.EncodeToString(prefix) || data["raw_prefix_sha1"] != sha1Sum(prefix) ||
		data["raw_original_length"] != int64(100) || data["raw_truncated"] != true || data["evidence_partial"] != true || data["raw_sha1"] != nil {
		t.Fatalf("prefix evidence = %v", data)
	}
}

// addReadFailurePrefix keeps the bytes of a read that failed after some
// bytes, and keeps nothing for other errors (OUT-7).
func TestAddReadFailurePrefix(t *testing.T) {
	prefix := []byte("dotfile bytes before EIO")
	data := map[string]any{}
	readErr := fmt.Errorf("preference plist read failed: %w", &partialFileReadError{cause: errors.New("read: input/output error"), raw: prefix, originalLength: 64})
	addReadFailurePrefix(data, "content", readErr)
	if data["content_base64"] != base64.StdEncoding.EncodeToString(prefix) || data["content_prefix_sha1"] != sha1Sum(prefix) ||
		data["content_original_length"] != int64(64) || data["content_truncated"] != true {
		t.Fatalf("prefix evidence = %v", data)
	}
	for _, err := range []error{errors.New("open: permission denied"), &partialFileReadError{cause: errors.New("read: EIO")}} {
		empty := map[string]any{}
		addReadFailurePrefix(empty, "content", err)
		if len(empty) != 0 {
			t.Errorf("addReadFailurePrefix(%v) = %v, want no keys", err, empty)
		}
	}
}

// A plist that does not decode keeps all of its bytes, also when it is
// larger than the old 8 MiB limit: a neutral count, not partial (R4).
func TestPlistEvidenceRetainsUndecodedFiles(t *testing.T) {
	for _, size := range []int{100000, (8 << 20) + 1} {
		content := bytes.Repeat([]byte("x"), size)
		path := filepath.Join(t.TempDir(), "bad.plist")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		_, raw, err := decodePlist(path)
		if err == nil {
			t.Fatal("invalid plist accepted")
		}
		data := map[string]any{}
		addPlistReadEvidence(data, "raw", raw, err)
		if data["raw_sha1"] != sha1Sum(content) || data["raw_original_length"] != size || data["raw_truncated"] != nil || data["evidence_partial"] != nil {
			t.Fatalf("invalid full-file metadata: length=%v", data["raw_original_length"])
		}
		if data["raw_base64"] != base64.StdEncoding.EncodeToString(content) {
			t.Fatal("lost bytes")
		}
		stats := &dyldEnvironmentStats{}
		var evidence types.Record
		st := collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(record types.Record) error { evidence = record; return nil })
		walk := dyldEnvironmentWalk{stats: stats, st: st}
		if e := walk.reportPlistError(t.Context(), path, err, raw, fileMetadata{}, userHome{}); e != nil {
			t.Fatal(e)
		}
		if evidence.Data["raw_base64"] != data["raw_base64"] || evidence.Data["record_kind"] != "plist_error" || stats.plistErrorRecords != 1 {
			t.Fatal("DYLD lost bytes in the plist_error record")
		}
		if evidence.Data["evidence_partial"] != nil {
			t.Fatalf("plist_error evidence_partial = %v, want absent", evidence.Data["evidence_partial"])
		}
		if e := st.Finish(t.Context(), nil); e != nil {
			t.Fatal(e)
		}
		issues, _ := evidence.Data["source_issues"].([]map[string]any)
		if evidence.Data["raw_base64"] != nil {
			t.Fatal("DYLD status holds raw bytes")
		}
		if len(issues) != 0 || stats.plistUnparsed != 1 {
			t.Fatalf("DYLD status issues = %v unparsed plists = %d, want none and 1", issues, stats.plistUnparsed)
		}
		daemon := &atDaemonStatus{}
		(atJobsModule{atrunPlistPath: path}).applyAtrunPlistFallback(daemon)
		if daemon.PlistReadEvidence["plist_raw_base64"] != data["raw_base64"] {
			t.Fatal("atrun lost retained bytes")
		}
	}
}

// A launch item plist with NaN and infinite reals still encodes: plist and
// keep_alive hold the FIELD stand-ins, plist_values their details, and the
// record is not partial.
func TestLaunchdNaNPlistRecordEncodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nan.plist")
	content := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.nan</string>` +
		`<key>KeepAlive</key><real>nan</real><key>Other</key><real>inf</real></dict></plist>`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var got types.Record
	err := emitLaunchdRecord(t.Context(), path, launchdTarget{Kind: launchdAgent}, launchdOverrides{}, nil, nil, nil,
		resolveStatusWithLaunchctl,
		func(record types.Record) error { got = record; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := got.JSONLine(); err != nil {
		t.Fatalf("record does not encode: %v", err)
	}
	plistValue, _ := got.Data["plist"].(map[string]any)
	values, _ := got.Data["plist_values"].(map[string]any)
	if got.Data["keep_alive"] != "NaN" || plistValue["KeepAlive"] != "NaN" || plistValue["Other"] != "+Inf" || values["/KeepAlive"] == nil || values["/Other"] == nil {
		t.Fatalf("record = keep_alive %v plist %v plist_values %v, want the stand-ins", got.Data["keep_alive"], plistValue, values)
	}
	if got.Data["evidence_partial"] != nil || got.Data["parse_error"] != nil {
		t.Fatalf("record = %v, want no evidence_partial and no parse_error", got.Data)
	}
}

// A launchd plist larger than the old 8 MiB limit keeps all of its bytes.
func TestLaunchdLargePlistKeptWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.plist")
	raw := bytes.Repeat([]byte("x"), (8<<20)+1)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var got types.Record
	err := emitLaunchdRecord(t.Context(), path, launchdTarget{Kind: launchdAgent}, launchdOverrides{}, nil, nil, nil,
		resolveStatusWithLaunchctl,
		func(record types.Record) error { got = record; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.Data["plist_raw_sha1"] != sha1Sum(raw) || got.Data["plist_raw_prefix_sha1"] != nil || got.Data["plist_raw_truncated"] != nil {
		t.Fatalf("launchd record = sha1 %v prefix %v truncated %v, want the whole-file SHA-1", got.Data["plist_raw_sha1"], got.Data["plist_raw_prefix_sha1"], got.Data["plist_raw_truncated"])
	}
	encoded, _ := got.Data["plist_raw_base64"].(string)
	if kept, err := base64.StdEncoding.DecodeString(encoded); err != nil || !bytes.Equal(kept, raw) {
		t.Fatalf("plist_raw_base64 = %d bytes (%v), want all %d bytes", len(kept), err, len(raw))
	}
}

func TestPlistErrorStopsOnCallbackFailure(t *testing.T) {
	sentinel := errors.New("sink stopped")
	calls := 0
	newWalk := func() dyldEnvironmentWalk {
		st := collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(types.Record) error { calls++; return sentinel })
		return dyldEnvironmentWalk{stats: &dyldEnvironmentStats{}, st: st}
	}
	walk := newWalk()
	raw := []byte("not a plist")
	err := walk.reportPlistError(t.Context(), "fixture.plist", errors.New("bad plist"), raw, fileMetadata{}, userHome{})
	if !errors.Is(err, sentinel) || calls != 1 || walk.stats.plistErrorRecords != 0 {
		t.Fatal("callback failure was not returned")
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(sentinel)
	calls = 0
	walk = newWalk()
	err = walk.reportPlistError(ctx, "fixture.plist", errors.New("bad plist"), raw, fileMetadata{}, userHome{})
	if !errors.Is(err, sentinel) || calls != 0 {
		t.Fatal("cancelled callback was called")
	}
}

// A plist read that fails after some bytes is a plist_error record with the
// prefix, evidence_partial, plist_read_errors, a read issue and a partial run
// (R2).
func TestPlistErrorPartialReadSetsPartial(t *testing.T) {
	prefix := []byte("<?xml")
	readErr := &partialFileReadError{cause: errors.New("read fixture.plist: input/output error"), raw: prefix, originalLength: 100}
	var recs []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(record types.Record) error {
		recs = append(recs, record)
		return nil
	})
	walk := dyldEnvironmentWalk{stats: &dyldEnvironmentStats{}, st: st}
	if err := walk.reportPlistError(t.Context(), "fixture.plist", readErr, nil, fileMetadata{}, userHome{}); err != nil {
		t.Fatal(err)
	}
	walk.addStatus()
	if err := st.Finish(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("records = %d, want the plist_error and the status", len(recs))
	}
	evidence, status := recs[0], recs[1]
	if evidence.Data["record_kind"] != "plist_error" || evidence.Data["error"] != "plist read failed: "+readErr.Error() {
		t.Errorf("plist_error = kind %v error %q, want the read failure", evidence.Data["record_kind"], evidence.Data["error"])
	}
	if evidence.Data["raw_base64"] != base64.StdEncoding.EncodeToString(prefix) || evidence.Data["raw_truncated"] != true || evidence.Data["evidence_partial"] != true {
		t.Errorf("plist_error = %v, want the prefix and evidence_partial", evidence.Data)
	}
	if status.Data["plist_read_errors"] != 1 || status.Data["plist_unparsed_count"] != 0 || status.Data["partial"] != true {
		t.Errorf("status plist_read_errors/plist_unparsed_count/partial = %v/%v/%v, want 1/0/true", status.Data["plist_read_errors"], status.Data["plist_unparsed_count"], status.Data["partial"])
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "read" || issues[0]["path"] != "fixture.plist" {
		t.Errorf("source_issues = %v, want one read issue for fixture.plist", status.Data["source_issues"])
	}
}
