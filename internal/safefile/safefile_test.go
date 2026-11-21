// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadRegularNoFollowDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret")
	if err := os.WriteFile(target, []byte("ROOT-ONLY-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	raw, fi, err := ReadRegularNoFollow(link, 1<<20)
	if err == nil || len(raw) != 0 || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), target) {
		t.Fatalf("ReadRegularNoFollow(link) = %q, %v, want no bytes and an error that names the link target", raw, err)
	}
	var notRegular *NotRegularError
	if !errors.As(err, &notRegular) || !notRegular.IsSymlink() || notRegular.Target != target {
		t.Errorf("error = %#v, want a *NotRegularError for a symbolic link to %s", err, target)
	}
	if fi == nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("file info = %v, want the Lstat metadata of the link", fi)
	}
}

func TestReadRegularNoFollowDoesNotBlockOnFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := ReadRegularNoFollow(path, 1<<20)
		done <- err
	}()
	select {
	case err := <-done:
		var notRegular *NotRegularError
		if err == nil || !strings.Contains(err.Error(), "not a regular file") || !errors.As(err, &notRegular) || notRegular.IsSymlink() {
			t.Errorf("ReadRegularNoFollow(fifo) = %v, want a not a regular file *NotRegularError", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadRegularNoFollow blocked on a FIFO")
	}
}

func TestReadRegularNoFollowKeepsPrefixOfLargeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _, err := ReadRegularNoFollow(path, 4)
	var truncated *TruncatedError
	if !errors.As(err, &truncated) || string(raw) != "0123" || string(truncated.Raw) != "0123" || truncated.Size != 10 || truncated.Limit != 4 {
		t.Fatalf("ReadRegularNoFollow = %q, %#v, want the first 4 bytes and a TruncatedError", raw, err)
	}
	data := map[string]any{}
	AddTruncatedBytes(data, "plist", truncated)
	if data["plist_base64"] != "MDEyMw==" || data["plist_original_length"] != 4 || data["plist_file_size"] != int64(10) ||
		data["plist_truncated"] != true || data["evidence_partial"] != true || data["skip_reason"] == nil {
		t.Errorf("AddTruncatedBytes data = %v", data)
	}
	raw, _, err = ReadRegularNoFollow(path, 10)
	if err != nil || string(raw) != "0123456789" {
		t.Errorf("ReadRegularNoFollow at the limit = %q, %v, want all bytes", raw, err)
	}
}

func TestAddUnparsedBytesKeepsRawAndParseError(t *testing.T) {
	data := map[string]any{}
	AddUnparsedBytes(data, "manifest", []byte("{x"), errors.New("bad"))
	if data["manifest_base64"] != "e3g=" || data["manifest_original_length"] != 2 || data["parse_error"] != "bad" || data["manifest_sha1"] == "" {
		t.Errorf("AddUnparsedBytes data = %v", data)
	}
}
