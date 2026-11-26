// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package browser

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser/browsertest"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

func TestCopyFileDoesNotFollowSymlinkedSource(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	if err := CopyFile(link, dst); err == nil {
		t.Fatal("CopyFile(symlink) = nil, want an error")
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("destination exists after a refused copy: %v", err)
	}
}

func TestCopyFileRefusesNonRegularSource(t *testing.T) {
	dir := t.TempDir()
	if err := CopyFile(dir, filepath.Join(t.TempDir(), "dst")); err == nil {
		t.Fatal("CopyFile(directory) = nil, want an error")
	}
}

func TestCopyFileDoesNotOverwriteDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CopyFile(src, dst); err == nil {
		t.Fatal("CopyFile(existing destination) = nil, want an error")
	}
	if got, _ := os.ReadFile(dst); string(got) != "old" {
		t.Errorf("destination = %q, want the old content", got)
	}
}

func TestCopyDBWithSidecarsReturnsSidecarFailures(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "History.db")
	if err := os.WriteFile(db, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db+"-shm", []byte("shm"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, db+"-wal"); err != nil {
		t.Fatal(err)
	}

	tmp, cleanup, sidecarErrs, err := CopyDBWithSidecars(db, "kangal_test")
	if err != nil {
		t.Fatalf("CopyDBWithSidecars = %v, want nil", err)
	}
	t.Cleanup(cleanup)
	if len(sidecarErrs) != 1 || sidecarErrs[0].Path != db+"-wal" || sidecarErrs[0].Err == nil || sidecarErrs[0].Link == nil {
		t.Fatalf("sidecar errors = %v, want one symbolic link entry for %s", sidecarErrs, db+"-wal")
	}
	if notRegular := LinkAtLstat(sidecarErrs[0].Err); notRegular == nil || notRegular.Target != target {
		t.Fatalf("sidecar error = %v, want the link target %s", sidecarErrs[0].Err, target)
	}
	if got, _ := os.ReadFile(tmp + "-shm"); string(got) != "shm" {
		t.Errorf("shm copy = %q, want shm", got)
	}
	if _, err := os.Lstat(tmp + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("wal copy exists after a refused copy: %v", err)
	}
	cleanup()
	if _, err := os.Lstat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary copy exists after cleanup: %v", err)
	}
}

func TestAddUnparsedBytesKeepsRawBytes(t *testing.T) {
	raw := []byte("not json \x00")
	data := map[string]any{}
	AddUnparsedBytes(data, "manifest", raw, errors.New("bad"))
	sum := sha1.Sum(raw)
	if data["manifest_base64"] != base64.StdEncoding.EncodeToString(raw) || data["manifest_sha1"] != hex.EncodeToString(sum[:]) ||
		data["manifest_original_length"] != len(raw) || data["parse_error"] != "bad" {
		t.Errorf("data = %v", data)
	}
}

// TestRecordSidecarCopyErrorsExcludesLinks checks that a sidecar that is a
// symbolic link becomes an excluded_entry record that counts in
// symlinks_excluded and does not set partial, and that another sidecar
// failure still counts in sidecar_copy_errors and sets partial.
func TestRecordSidecarCopyErrorsExcludesLinks(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "db-wal")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	linkErr := &os.PathError{Op: "open", Path: link, Err: &safefile.NotRegularError{Mode: fi.Mode(), Target: "target"}}
	for _, tc := range []struct {
		name    string
		errs    []SidecarCopyError
		partial bool
	}{
		{"link", []SidecarCopyError{{Path: link, Err: linkErr, Link: fi}}, false},
		{"other", []SidecarCopyError{{Path: link, Err: errors.New("copy failed")}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recs []types.Record
			st := collection.NewStatus(collection.StatusEnvelope{Module: "m", Category: "browser"}, func(rec types.Record) error {
				recs = append(recs, rec)
				return nil
			})
			st.Add(SymlinksExcludedCounter, 0)
			st.Add(SidecarCopyErrorsCounter, 0)
			if err := RecordSidecarCopyErrors(st, "user", tc.errs, map[string]any{"extra": 1}); err != nil {
				t.Fatal(err)
			}
			if err := st.Finish(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			status := recs[len(recs)-1].Data
			if status["partial"] != tc.partial {
				t.Errorf("partial = %v, want %v", status["partial"], tc.partial)
			}
			if !tc.partial {
				rec := recs[0]
				if status["symlinks_excluded"] != 1 || status["sidecar_copy_errors"] != 0 || rec.Data["record_kind"] != collection.ExcludedRecordKind ||
					rec.Data["reason"] != SymlinkExcludedReason || rec.Username != "user" || rec.Data["extra"] != 1 {
					t.Errorf("records = %v, want one excluded_entry for the link", recs)
				}
				file := browsertest.RequireFileObject(t, rec.Data["file"], link, collection.FileSourceLstat, "symlink")
				if file["symlink_target"] != "target" || file["logical_size"] != fi.Size() {
					t.Errorf("file = %v, want the link target and the Lstat size of the link", file)
				}
				browsertest.RequireNoKeys(t, rec.Data, "symlink_target", "link_mode", "link_mod_time", "link_size_bytes")
			} else if status["sidecar_copy_errors"] != 1 || status["symlinks_excluded"] != 0 {
				t.Errorf("status = %v, want sidecar_copy_errors 1", status)
			}
		})
	}
}

// TestChangedAfterLstatMarksMismatch checks that a symbolic link that the
// open finds after a regular Lstat is an opened_file_mismatch, not an
// excluded link.
func TestChangedAfterLstatMarksMismatch(t *testing.T) {
	notRegularLink := &safefile.NotRegularError{Mode: os.ModeSymlink, Target: "t"}
	for _, inner := range []error{unix.ELOOP, safefile.ErrFileChanged, safefile.ErrLinkChanged, notRegularLink} {
		err := ChangedAfterLstat(&os.PathError{Op: "open", Path: "f", Err: inner})
		if !strings.HasPrefix(err.Error(), "opened_file_mismatch: ") || !errors.Is(err, inner) {
			t.Errorf("ChangedAfterLstat(%v) = %v, want an opened_file_mismatch error that wraps it", inner, err)
		}
		if again := ChangedAfterLstat(err); again.Error() != err.Error() {
			t.Errorf("ChangedAfterLstat twice = %v, want the prefix once", again)
		}
	}
	plain := errors.New("permission denied")
	if got := ChangedAfterLstat(plain); got != plain {
		t.Errorf("ChangedAfterLstat(%v) = %v, want the error as it is", plain, got)
	}
}

// TestExcludeSymlinkPathRefusesChangedLink checks that a path that was a
// symbolic link at the Lstat, but is a regular file at the Readlink, is a
// failed source marked opened_file_mismatch. It must not become an
// excluded_entry record (R1, R6).
func TestExcludeSymlinkPathRefusesChangedLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "History")
	if err := os.Symlink("/elsewhere", path); err != nil {
		t.Fatal(err)
	}
	link, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("real file"), 0o600); err != nil {
		t.Fatal(err)
	}
	var recs []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: "m", Category: "browser"}, func(rec types.Record) error {
		recs = append(recs, rec)
		return nil
	})
	st.Add(SymlinksExcludedCounter, 0)
	var failed error
	sentinel := errors.New("recorded")
	err = ExcludeSymlinkPath(st, path, "user", link, nil, func(err error) error {
		failed = err
		return sentinel
	})
	if err != sentinel {
		t.Fatalf("ExcludeSymlinkPath = %v, want the error of the failure callback", err)
	}
	if failed == nil || !strings.HasPrefix(failed.Error(), "opened_file_mismatch: ") || !errors.Is(failed, safefile.ErrLinkChanged) {
		t.Fatalf("failure = %v, want an opened_file_mismatch that wraps ErrLinkChanged", failed)
	}
	if len(recs) != 0 {
		t.Errorf("records = %v, want no excluded_entry record for a changed link", recs)
	}
}
