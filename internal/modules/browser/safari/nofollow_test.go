// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/types"
)

// TestSafariPlistSymlinkTargetBytesAreNotInOutput checks that the bytes of
// the target of a symbolic link at a plist path are not in any record
// (R18).
func TestSafariPlistSymlinkTargetBytesAreNotInOutput(t *testing.T) {
	const secret = "ROOT-ONLY-SECRET-7f3a"
	home := t.TempDir()
	target := writeSafariFile(t, home, "elsewhere.plist", "not a plist "+secret)
	path := filepath.Join(home, "Library", "Safari", "PushNotifications.plist")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	raw, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("the output has the bytes of the symbolic link target: %s", raw)
	}
	checkExcludedLink(t, recs, status, path, target)
}

// TestSafariFIFOPlistDoesNotBlock checks that a FIFO at a plist path is not
// read and does not block the module (R18).
func TestSafariFIFOPlistDoesNotBlock(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "Library", "Safari", "Downloads.plist")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	type result struct {
		recs   []types.Record
		status map[string]any
	}
	done := make(chan result, 1)
	go func() {
		recs, status := collectValid(t, downloadsModule{})
		done <- result{recs, status}
	}()
	select {
	case got := <-done:
		checkFailedSource(t, got.recs, got.status, path, "open")
	case <-time.After(10 * time.Second):
		t.Fatal("the module blocked on a FIFO plist")
	}
}

// TestSafariLargePlistKeepsPrefix checks that a plist larger than the read
// limit is read only up to the limit, and that its metadata record keeps
// the bytes read with plist_truncated and evidence_partial (R11, R16).
func TestSafariLargePlistKeepsPrefix(t *testing.T) {
	home := t.TempDir()
	size := maxPlistFileBytes + 5
	path := writeSafariFile(t, home, "Safari/Downloads.plist", strings.Repeat("a", size))
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	if len(recs) != 1 || recs[0].SourcePath != path {
		t.Fatalf("got %d data records, want one metadata record for %s", len(recs), path)
	}
	rec := recs[0].Data
	if rec["plist_truncated"] != true || rec["plist_original_length"] != maxPlistFileBytes ||
		rec["plist_file_size"] != int64(size) || rec["evidence_partial"] != true || rec["skip_reason"] == nil {
		t.Errorf("metadata record keys plist_truncated=%v plist_original_length=%v plist_file_size=%v evidence_partial=%v skip_reason=%v, want the kept prefix",
			rec["plist_truncated"], rec["plist_original_length"], rec["plist_file_size"], rec["evidence_partial"], rec["skip_reason"])
	}
	if status["partial"] != true || status["source_errors"] != nil || status["metadata_emitted"] != 1 {
		t.Errorf("status partial=%v source_errors=%v metadata_emitted=%v, want partial, no source_errors and one metadata record",
			status["partial"], status["source_errors"], status["metadata_emitted"])
	}
}

// TestSafariNotificationsTableNameIsNotSQL checks that a table name from
// the database is quoted. The name tries to attach a new database file. The
// file must not exist after the run, and the table must be read as a
// normal table.
func TestSafariNotificationsTableNameIsNotSQL(t *testing.T) {
	home := t.TempDir()
	evil := filepath.Join(t.TempDir(), "evil")
	name := "x); ATTACH DATABASE '" + evil + "' AS a; CREATE TABLE a.t(v); --"
	quoted := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
	writeSafariDB(t, home, "Safari/PerSitePreferences.db",
		`CREATE TABLE `+quoted+`(preference TEXT, value TEXT, domain TEXT);`,
		`INSERT INTO `+quoted+` VALUES('PushNotifications', 'allow', 'example.com');`,
	)
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	if _, err := os.Lstat(evil); err == nil {
		t.Fatalf("the table name ran as SQL: %s exists", evil)
	}
	if status["preferences_emitted"] != 1 || len(recs) != 1 || recs[0].Data["table"] != name || recs[0].Data["domain"] != "example.com" {
		t.Errorf("records = %v, status = %v, want the row of the table read as a normal table", recs, status)
	}
}

// TestSafariExtensionsDirectorySwappedAfterLstat checks that an Extensions
// directory that a symbolic link replaces after the Lstat is not followed
// (R18): neither Extensions.plist nor the listing comes from the link
// target. The replacement is a failed source with opened_file_mismatch.
func TestSafariExtensionsDirectorySwappedAfterLstat(t *testing.T) {
	const secret = "SWAPPED-DIR-SECRET-9b1e"
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Safari", "Extensions")
	writeSafariFile(t, home, "Safari/Extensions/Original.safariextz", "original")
	elsewhere := filepath.Join(home, "elsewhere")
	writeSafariFile(t, home, "../elsewhere/Extensions.plist", "not a plist "+secret)
	writeSafariFile(t, home, "../elsewhere/"+secret+".safariextz", "x")
	original := testAfterDirLstat
	t.Cleanup(func() { testAfterDirLstat = original })
	testAfterDirLstat = func(path string) {
		if path != dir {
			return
		}
		if err := os.Rename(dir, dir+".moved"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(elsewhere, dir); err != nil {
			t.Error(err)
		}
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, extensionsModule{})
	raw, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("the output has the bytes of the swapped-in directory: %s", raw)
	}
	checkFailedSource(t, recs, status, dir, "read_dir")
	if text := errorRecords(recs)[0].Data["error"].(string); !strings.Contains(text, "opened_file_mismatch") {
		t.Errorf("error = %q, want opened_file_mismatch", text)
	}
}
