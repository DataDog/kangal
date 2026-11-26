// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/modules/browser/browsertest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// writeSafariFile writes content to ~/Library/<rel> under home.
func writeSafariFile(t *testing.T, home, rel, content string) string {
	t.Helper()
	path := filepath.Join(home, "Library", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// collectValid runs mod and checks the records against the standard status
// record. It returns the data records and the status data.
func collectValid(t *testing.T, mod registry.Module) ([]types.Record, map[string]any) {
	t.Helper()
	recs, err := collectTestRecords(t, t.Context(), mod)
	if err != nil {
		t.Fatalf("Stream() = %v, want nil", err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	return recs[:len(recs)-1], recs[len(recs)-1].Data
}

// errorRecords returns the collection_error records.
func errorRecords(recs []types.Record) []types.Record {
	var out []types.Record
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			out = append(out, rec)
		}
	}
	return out
}

// checkFailedSource checks that path is a failed source (R1): one
// collection_error record with the source path and the error text
// "<stage>: <err>", a source_errors entry with the same text and partial
// true.
func checkFailedSource(t *testing.T, recs []types.Record, status map[string]any, path, stage string) {
	t.Helper()
	errs := errorRecords(recs)
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %v, want one for %s", errs, path)
	}
	rec := errs[0]
	text, _ := rec.Data["error"].(string)
	if rec.Data["source"] != path || rec.Data["path"] != path || rec.SourcePath != path || !strings.HasPrefix(text, stage+": ") {
		t.Errorf("collection_error = %v (source path %q), want source and path %s and an error that starts with %q", rec.Data, rec.SourcePath, path, stage+": ")
	}
	if _, ok := rec.Data["stage"]; ok {
		t.Errorf("collection_error has a stage key: %v", rec.Data)
	}
	if rec.EventTimeDesc != collection.ErrorEventTimeDesc {
		t.Errorf("collection_error event_time_desc = %q, want %q", rec.EventTimeDesc, collection.ErrorEventTimeDesc)
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors[path] != text {
		t.Errorf("source_errors = %v, want %q for %s", status["source_errors"], text, path)
	}
	if status["partial"] != true || status["termination"] != collection.TerminationCompleted {
		t.Errorf("partial = %v, termination = %v, want true and completed", status["partial"], status["termination"])
	}
}

// checkKeptPlistBytes checks that rec keeps the raw bytes of a plist that
// did not decode (R16), and that the status counts it as unparsed and not
// as a failed source (R4).
func checkKeptPlistBytes(t *testing.T, recs []types.Record, status map[string]any, path, content string) {
	t.Helper()
	if errs := errorRecords(recs); len(errs) != 0 {
		t.Errorf("collection_error records = %v, want none", errs)
	}
	var rec map[string]any
	for _, r := range recs {
		if r.SourcePath == path && r.Data["plist_base64"] != nil {
			rec = r.Data
		}
	}
	sum := sha1.Sum([]byte(content))
	if rec == nil || rec["plist_base64"] != base64.StdEncoding.EncodeToString([]byte(content)) ||
		rec["plist_sha1"] != hex.EncodeToString(sum[:]) || rec["plist_original_length"] != len(content) || rec["parse_error"] == nil {
		t.Fatalf("records = %v, want a record for %s that keeps the plist bytes", recs, path)
	}
	if file := browsertest.RequireFileObject(t, rec["file"], path, "", "regular"); file["logical_size"] != int64(len(content)) || file["modified_time"] == nil {
		t.Errorf("metadata record file = %v, want the stat of %s", file, path)
	}
	browsertest.RequireNoKeys(t, rec, "size_bytes", "mod_time")
	if status["plist_unparsed_count"] != 1 || status["partial"] != false || status["source_errors"] != nil {
		t.Errorf("status = %v, want plist_unparsed_count 1, not partial and no source_errors", status)
	}
}

func TestSafariDownloadsDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	content := "not a plist \x00\x01"
	path := writeSafariFile(t, home, "Safari/Downloads.plist", content)
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	checkKeptPlistBytes(t, recs, status, path, content)
	if status["metadata_emitted"] != 1 || len(recs) != 1 {
		t.Errorf("metadata_emitted = %v with %d data records, want 1 metadata record", status["metadata_emitted"], len(recs))
	}
}

func TestSafariDownloadsSymlinkedPlistIsNotFollowed(t *testing.T) {
	home := t.TempDir()
	target := writeSafariFile(t, home, "elsewhere.plist", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict><key>a</key><string>b</string></dict></array></plist>`)
	path := filepath.Join(home, "Library", "Safari", "Downloads.plist")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	if status["downloads_emitted"] != 0 {
		t.Errorf("downloads_emitted = %v, want 0: the module followed the symbolic link", status["downloads_emitted"])
	}
	checkExcludedLink(t, recs, status, path, target)
}

// checkExcludedLink checks that path is a symbolic link to target that is
// excluded by design: one excluded_entry record that names the link and its
// target, symlinks_excluded 1, no collection_error record, no source_errors
// and no partial. It returns the excluded_entry data.
func checkExcludedLink(t *testing.T, recs []types.Record, status map[string]any, path, target string) map[string]any {
	t.Helper()
	if errs := errorRecords(recs); len(errs) != 0 {
		t.Errorf("collection_error records = %v, want none: a symbolic link is excluded by design", errs)
	}
	var excluded []map[string]any
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ExcludedRecordKind {
			excluded = append(excluded, rec.Data)
		}
	}
	if len(excluded) != 1 || excluded[0]["path"] != path || excluded[0]["reason"] != "symlink not followed" {
		t.Fatalf("excluded_entry records = %v, want one for %s", excluded, path)
	}
	if file := browsertest.RequireFileObject(t, excluded[0]["file"], path, "", "symlink"); file["symlink_target"] != target {
		t.Fatalf("excluded_entry file = %v, want symlink_target %s", file, target)
	}
	browsertest.RequireNoKeys(t, excluded[0], "symlink_target", "link_mode", "link_mod_time", "link_size_bytes")
	if status["symlinks_excluded"] != 1 || status["partial"] != false || status["source_errors"] != nil {
		t.Errorf("status symlinks_excluded=%v partial=%v source_errors=%v, want 1, false and none",
			status["symlinks_excluded"], status["partial"], status["source_errors"])
	}
	return excluded[0]
}

// safariLinkFixture makes ~/Library/Safari/Downloads.plist in home a
// symbolic link to target and returns the link path and its Lstat size.
func safariLinkFixture(t *testing.T, home, target string) (string, int64) {
	t.Helper()
	path := filepath.Join(home, "Library", "Safari", "Downloads.plist")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	link, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, link.Size()
}

// linkMetadata checks that the excluded_entry data of a link has the size
// of the link, not of the link target.
func linkMetadata(t *testing.T, excluded map[string]any, linkSize int64) {
	t.Helper()
	file, _ := excluded["file"].(map[string]any)
	if mode, _ := file["mode"].(uint32); file["logical_size"] != linkSize || file["modified_time"] == nil || mode&unix.S_IFMT != unix.S_IFLNK {
		t.Errorf("excluded_entry file = %v, want logical_size %d (the size of the link) and the link metadata", file, linkSize)
	}
}

// A symbolic link whose target does not exist is not an absent artifact.
// Kangal does not follow the link, by design: the link is excluded and the
// excluded_entry record describes the link.
func TestSafariDownloadsDanglingSymlinkIsNotAbsent(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, "missing.plist")
	path, linkSize := safariLinkFixture(t, home, target)
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	if status["artifacts_excluded"] != 0 {
		t.Errorf("artifacts_excluded = %v, want 0: a dangling link is not an absent file", status["artifacts_excluded"])
	}
	linkMetadata(t, checkExcludedLink(t, recs, status, path, target), linkSize)
}

// The excluded_entry record of a symbolic link describes the link, not its
// target.
func TestSafariDownloadsSymlinkMetadataDescribesTheLink(t *testing.T) {
	home := t.TempDir()
	target := writeSafariFile(t, home, "elsewhere.plist", strings.Repeat("x", 4096))
	path, linkSize := safariLinkFixture(t, home, target)
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	linkMetadata(t, checkExcludedLink(t, recs, status, path, target), linkSize)
}

// A plist that becomes a symbolic link after the Lstat of statArtifact is
// not excluded: the open refuses the link, and the failure is an
// opened_file_mismatch failed source that sets partial.
func TestSafariPlistLinkAfterLstatIsMismatch(t *testing.T) {
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/Downloads.plist", "x")
	target := writeSafariFile(t, home, "elsewhere.plist", "y")
	withSafariHomes(t, home)
	r := newSafariRun(t.Context(), nil, downloadsModuleName, "host", func(types.Record) error { return nil })
	fi, ok, err := r.statArtifact("", path, "user")
	if !ok || err != nil || fi == nil {
		t.Fatalf("statArtifact = %v, %v, %v, want the regular file", fi, ok, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	_, _, readErr := decodePlist(path)
	var recs []types.Record
	r = newSafariRun(t.Context(), nil, downloadsModuleName, "host", func(rec types.Record) error { recs = append(recs, rec); return nil })
	if err := r.plistFailure(path, readErr, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.st.Finish(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	status := recs[len(recs)-1].Data
	errs := errorRecords(recs)
	if len(errs) != 1 || !strings.Contains(errs[0].Data["error"].(string), "opened_file_mismatch") || status["partial"] != true {
		t.Errorf("records = %v, want one opened_file_mismatch collection_error and partial", recs)
	}
}

// TestSafariSymlinkedArtifactsAreExcluded checks each Safari module: a
// symbolic link at an artifact path is excluded by design, and the bytes of
// the link target are not in any record.
func TestSafariSymlinkedArtifactsAreExcluded(t *testing.T) {
	const secret = "LINK-TARGET-SECRET-41c2"
	for _, tc := range []struct {
		name string
		rel  string
		mod  registry.Module
	}{
		{"downloads", "Safari/Downloads.plist", downloadsModule{}},
		{"history", "Safari/History.db", module{}},
		{"extensions plist", "Safari/Extensions/Extensions.plist", extensionsModule{}},
		{"extensions directory", "Safari/Extensions", extensionsModule{}},
		{"push notifications", "Safari/PushNotifications.plist", notificationsModule{}},
		{"per-site preferences", "Safari/PerSitePreferences.db", notificationsModule{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			target := writeSafariFile(t, home, "elsewhere", secret)
			path := filepath.Join(home, "Library", tc.rel)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			withSafariHomes(t, home)

			recs, status := collectValid(t, tc.mod)
			for _, rec := range recs {
				for _, v := range rec.Data {
					if s, ok := v.(string); ok && strings.Contains(s, secret) {
						t.Fatalf("record %v has the bytes of the link target", rec.Data)
					}
				}
			}
			checkExcludedLink(t, recs, status, path, target)
		})
	}
}

func TestSafariDownloadsContainerNotArrayKeepsDictionary(t *testing.T) {
	home := t.TempDir()
	writeSafariFile(t, home, "Safari/Downloads.plist", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>DownloadHistory</key><string>odd</string></dict></plist>`)
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	if len(recs) != 1 || recs[0].Data["DownloadHistory"] != "odd" {
		t.Fatalf("data records = %v, want one flat record that keeps DownloadHistory", recs)
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "unsupported_schema" || status["partial"] != true {
		t.Errorf("source_issues = %v, partial = %v, want one unsupported_schema issue and partial", status["source_issues"], status["partial"])
	}
}

func TestSafariExtensionsDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	content := "not a plist \x00\x01"
	path := writeSafariFile(t, home, "Safari/Extensions/Extensions.plist", content)
	withSafariHomes(t, home)

	recs, status := collectValid(t, extensionsModule{})
	// The directory listing still shows Extensions.plist.
	if status["directory_entries_emitted"] != 1 {
		t.Errorf("directory_entries_emitted = %v, want 1", status["directory_entries_emitted"])
	}
	checkKeptPlistBytes(t, recs, status, path, content)
	if status["metadata_emitted"] != 1 {
		t.Errorf("metadata_emitted = %v, want 1", status["metadata_emitted"])
	}
	var entries int
	for _, r := range recs {
		if r.Data["name"] != "Extensions.plist" {
			continue
		}
		entries++
		file := browsertest.RequireFileObject(t, r.Data["file"], path, collection.FileSourceFstatat, "regular")
		if file["logical_size"] != int64(len(content)) || !r.EventTime.Equal(fileModTime(t, path)) {
			t.Errorf("directory entry = %v (event_time %v), want the stat of %s and its mtime", r.Data, r.EventTime, path)
		}
		browsertest.RequireNoKeys(t, r.Data, "size_bytes", "mod_time")
	}
	if entries != 1 {
		t.Errorf("directory entry records = %d, want 1", entries)
	}
}

// A symbolic link entry of the Extensions directory gives a symlink object
// with its link text. The module does not follow it.
func TestSafariExtensionsDirectoryLinkEntryKeepsLinkText(t *testing.T) {
	home := t.TempDir()
	writeSafariFile(t, home, "Safari/Extensions/Extensions.plist", "not a plist")
	target := filepath.Join(home, "elsewhere.safariextz")
	link := filepath.Join(home, "Library", "Safari", "Extensions", "evil.safariextz")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, _ := collectValid(t, extensionsModule{})
	var found bool
	for _, r := range recs {
		if r.Data["name"] != "evil.safariextz" {
			continue
		}
		found = true
		file := browsertest.RequireFileObject(t, r.Data["file"], link, collection.FileSourceFstatat, "symlink")
		if file["symlink_target"] != target {
			t.Errorf("file.symlink_target = %#v, want %s", file["symlink_target"], target)
		}
	}
	if !found {
		t.Fatalf("no directory entry record for the link entry: %v", recs)
	}
}

func TestSafariNotificationsDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	content := "not a plist \x00\x01"
	path := writeSafariFile(t, home, "Safari/PushNotifications.plist", content)
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	checkKeptPlistBytes(t, recs, status, path, content)
}

func TestSafariNotificationsQueryFailureIsFailedSource(t *testing.T) {
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/PerSitePreferences.db", "this is not a SQLite database, and it is long enough to fail the header check")
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	checkFailedSource(t, recs, status, path, "query")
}

// writeSafariDB creates a SQLite database at ~/Library/<rel> under home and
// runs statements in it.
func writeSafariDB(t *testing.T, home, rel string, statements ...string) string {
	t.Helper()
	path := filepath.Join(home, "Library", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestSafariNotificationsTableErrorDoesNotStopLaterTables(t *testing.T) {
	home := t.TempDir()
	// PRAGMA table_info fails for a virtual table whose module SQLite does
	// not know. The table comes first in sqlite_master.
	path := writeSafariDB(t, home, "Safari/PerSitePreferences.db",
		`PRAGMA writable_schema = ON;`,
		`INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql) VALUES('table', 'bad name', 'bad name', 0, 'CREATE VIRTUAL TABLE "bad name" USING kangal_no_such_module(preference, value, domain)');`,
		`PRAGMA writable_schema = OFF;`,
		`CREATE TABLE preference_values(preference TEXT, value TEXT, domain TEXT);`,
		`INSERT INTO preference_values VALUES('PushNotifications', 'allow', 'example.com');`,
	)
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	if status["preferences_emitted"] != 1 || len(recs) != 1 || recs[0].Data["domain"] != "example.com" {
		t.Fatalf("records = %v, preferences_emitted = %v, want the row of the later table", recs, status["preferences_emitted"])
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if !strings.HasPrefix(sourceErrors[path], "table bad name: ") || status["table_errors"] != 1 || status["partial"] != true {
		t.Errorf("status = %v, want table_errors 1, partial and a source_errors entry for the table", status)
	}
}

func TestSafariNotificationsSidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	path := writeSafariDB(t, home, "Safari/PerSitePreferences.db",
		`CREATE TABLE preference_values(preference TEXT, value TEXT, domain TEXT);`,
		`INSERT INTO preference_values VALUES('PushNotifications', 'allow', 'example.com');`,
	)
	if err := unix.Mkfifo(path+"-shm", 0o600); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	_, status := collectValid(t, notificationsModule{})
	issues, _ := status["source_issues"].([]map[string]any)
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || len(issues) != 1 ||
		issues[0]["kind"] != "sidecar_copy" || issues[0]["path"] != path+"-shm" {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and one sidecar_copy issue", status)
	}
}

func TestSafariHistorySidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	writeSafariHistory(t, home)
	path := filepath.Join(home, "Library", "Safari", "History.db")
	if err := unix.Mkfifo(path+"-wal", 0o600); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	_, status := collectValid(t, module{})
	issues, _ := status["source_issues"].([]map[string]any)
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || len(issues) != 1 ||
		issues[0]["kind"] != "sidecar_copy" || issues[0]["path"] != path+"-wal" {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and one sidecar_copy issue", status)
	}
}

// A sidecar that is a symbolic link is excluded by design: it is not
// copied, the database rows are still collected, and the status is not
// partial.
func TestSafariHistorySidecarSymlinkIsExcluded(t *testing.T) {
	home := t.TempDir()
	writeSafariHistory(t, home)
	path := filepath.Join(home, "Library", "Safari", "History.db")
	target := writeSafariFile(t, home, "elsewhere", "wal")
	if err := os.Symlink(target, path+"-wal"); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, module{})
	var data []types.Record
	for _, rec := range recs {
		if rec.Data["record_kind"] != collection.ExcludedRecordKind {
			data = append(data, rec)
		}
	}
	checkExcludedLink(t, recs, status, path+"-wal", target)
	if status["sidecar_copy_errors"] != 0 || status["visits_emitted"] != 1 || len(data) != 1 {
		t.Errorf("status = %v, want sidecar_copy_errors 0 and the visit of the database", status)
	}
}

func TestSafariHistoryStageFailureIsFailedSource(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a file with mode 0")
	}
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/History.db", "x")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, module{})
	checkFailedSource(t, recs, status, path, "stage")
}

// TestStatusContractDownloads runs safari_downloads on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractDownloads(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := downloadsModule{}
	rec := statustest.Completed(t, "safari_downloads", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}

// TestStatusContractExtensions runs safari_extensions on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractExtensions(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := extensionsModule{}
	rec := statustest.Completed(t, "safari_extensions", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}

// TestStatusContractNotifications runs safari_notifications on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractNotifications(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := notificationsModule{}
	rec := statustest.Completed(t, "safari_notifications", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}

// fileModTime returns the Lstat modification time of path.
func fileModTime(t *testing.T, path string) time.Time {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.ModTime().UTC()
}
