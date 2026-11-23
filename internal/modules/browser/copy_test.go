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
	"testing"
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
	if len(sidecarErrs) != 1 || sidecarErrs[0].Path != db+"-wal" || sidecarErrs[0].Err == nil {
		t.Fatalf("sidecar errors = %v, want one for %s", sidecarErrs, db+"-wal")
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
