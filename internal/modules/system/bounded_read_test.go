// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRegularFileReadBounds(t *testing.T) {
	for _, size := range []int{0, 7, 8, 9} {
		t.Run(string(rune('0'+size)), func(t *testing.T) {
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
				got, err := readRegularFile(source, 8)
				if size > 8 {
					if !errors.Is(err, errFileTooLarge) || got != nil {
						t.Fatalf("over-limit read = %q, %v", got, err)
					}
				} else if err != nil || !bytes.Equal(got, content) {
					t.Fatalf("read = %q, %v; want %q", got, err, content)
				}
			}
		})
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
			if got, err := readRegularFile(source, 8); err == nil || got != nil {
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

func TestPlistReadLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.plist")
	content := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>value</key><string>` + strings.Repeat("a", 8<<20) + `</string></dict></plist>`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, raw, err := decodePlist(path)
	if err == nil || parsed != nil || len(raw) != 0 {
		t.Fatalf("oversized plist: error=%v parsed=%t raw bytes=%d; want read failure without a partial-file hash input", err, parsed != nil, len(raw))
	}
}

func TestZDotDirReadFailures(t *testing.T) {
	for _, kind := range []string{"device", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, ".zshenv")
			target := "/dev/null" // Finite device: safe even before the fix.
			if kind == "oversized" {
				target = filepath.Join(home, "large")
				if err := os.WriteFile(target, bytes.Repeat([]byte("x"), maxZDotDirResolveBytes+1), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, path); err != nil {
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
		})
	}
}

func TestOversizedPlistKeepsPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.plist")
	content := bytes.Repeat([]byte("a"), (8<<20)+1)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	_, raw, err := decodePlist(path)
	if raw != nil {
		t.Fatal("prefix must not use full-file byte return")
	}
	retained, ok := err.(interface{ retainedBytes() []byte })
	if !ok || !bytes.Equal(retained.retainedBytes(), content[:8<<20]) {
		t.Fatal("oversized plist lost its bounded prefix")
	}
}

func TestPlistEvidenceRetainsReadFailures(t *testing.T) {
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
		kept, decodeErr := base64.StdEncoding.DecodeString(data["raw_base64"].(string))
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if !bytes.Equal(kept, content[:min(size, 8<<20)]) {
			t.Fatal("lost retained bytes")
		}
		if data["evidence_partial"] != true {
			t.Fatal("missing partial marker")
		}
		if size > 8<<20 {
			if data["raw_sha1"] != nil || data["raw_prefix_sha1"] != sha1Sum(kept) || data["raw_original_length"] != int64(size) || data["raw_truncated"] != true {
				t.Fatalf("invalid prefix metadata: length=%v", data["raw_original_length"])
			}
		} else if data["raw_sha1"] != sha1Sum(content) || data["raw_truncated"] != nil {
			t.Fatal("invalid full-file metadata")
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
		// All bytes kept: a neutral count (R4). A prefix only: a partial
		// record and a read issue (R2).
		prefixOnly := size > 8<<20
		if got := evidence.Data["evidence_partial"] == true; got != prefixOnly {
			t.Fatalf("plist_error evidence_partial = %v, want %v", evidence.Data["evidence_partial"], prefixOnly)
		}
		if e := st.Finish(t.Context(), nil); e != nil {
			t.Fatal(e)
		}
		issues, _ := evidence.Data["source_issues"].([]map[string]any)
		if evidence.Data["raw_base64"] != nil {
			t.Fatal("DYLD status holds raw bytes")
		}
		if prefixOnly {
			if len(issues) != 1 || issues[0]["kind"] != "read" || stats.plistReadErrors != 1 {
				t.Fatalf("DYLD status issues = %v plist read errors = %d, want one read issue and 1", issues, stats.plistReadErrors)
			}
		} else if len(issues) != 0 || stats.plistUnparsed != 1 {
			t.Fatalf("DYLD status issues = %v unparsed plists = %d, want none and 1", issues, stats.plistUnparsed)
		}
		daemon := &atDaemonStatus{}
		(atJobsModule{atrunPlistPath: path}).applyAtrunPlistFallback(daemon)
		if daemon.PlistReadEvidence["plist_raw_base64"] != data["raw_base64"] {
			t.Fatal("atrun lost retained bytes")
		}
	}
}

func TestLargePlistRecordKeepsOriginalBytes(t *testing.T) {
	raw := []byte("original plist bytes")
	value := map[string]any{"large": strings.Repeat("<&>", 920<<10)}
	record := types.Record{Data: map[string]any{"plist": value}}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(value)
	if err != nil {
		t.Fatal(err)
	}
	keepPlistBytesForLargeValue(&record, raw)
	if record.Data["plist"] != nil || record.Data["plist_truncated"] != true || record.Data["plist_encoded_length"] != encoded.Len()-1 {
		t.Fatal("large decoded plist was not replaced")
	}
	if record.Data["plist_raw_base64"] != base64.StdEncoding.EncodeToString(raw) || record.Data["evidence_partial"] != nil {
		t.Fatal("full bytes lost or marked partial")
	}
}

func TestLaunchdOversizedPlistRetainsPrefix(t *testing.T) {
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
	if got.Data["plist_raw_prefix_sha1"] != sha1Sum(raw[:8<<20]) || got.Data["plist_raw_sha1"] != nil || got.Data["evidence_partial"] != true {
		t.Fatal("launchd lost prefix metadata")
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
