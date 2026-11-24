// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// systemFileObjectKeys is the key set of the shared file metadata object.
var systemFileObjectKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid",
	"owner_user", "owner_group", "device", "inode", "link_count", "logical_size",
	"flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

func assertSystemFileObjectKeys(t *testing.T, label string, object map[string]any, extra ...string) {
	t.Helper()
	want := append(slices.Clone(systemFileObjectKeys), extra...)
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(object)); !slices.Equal(got, want) {
		t.Errorf("%s keys = %v, want %v", label, got, want)
	}
}

func TestFileMetadataToMapIsTheFileObject(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("abcd"), 0o640); err != nil {
		t.Fatal(err)
	}
	mtime := time.Unix(1_600_000_123, 456_000_000)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	meta := buildFileMetadata(path, info)
	meta.SHA1 = "81fe8bfe87576c3ecb22426f8e57847382917acf"
	object := meta.toMap()
	assertSystemFileObjectKeys(t, "toMap()", object, "sha1")
	for key, want := range map[string]any{
		"path": path, "source": "lstat", "object_type": "regular", "mode": uint32(stat.Mode),
		"access_mask": uint32(0o640), "uid": stat.Uid, "gid": stat.Gid, "inode": stat.Ino,
		"device": uint64(stat.Dev), "logical_size": int64(4), "link_count": uint64(1),
		"modified_time": "2020-09-13T12:28:43.456Z", "modified_time_raw": "1600000123.456000000",
		"changed_time_raw": fmt.Sprintf("%d.%09d", stat.Ctimespec.Sec, stat.Ctimespec.Nsec),
		"sha1":             meta.SHA1,
	} {
		if object[key] != want {
			t.Errorf("toMap()[%q] = %#v, want %#v", key, object[key], want)
		}
	}
	for _, old := range []string{"size", "mod_time", "hostname"} {
		if _, ok := object[old]; ok {
			t.Errorf("toMap() has the old key %q", old)
		}
	}
}

// A symbolic link that another link replaces after the Lstat gives a symlink
// object with a null target and the reason in symlink_target_error.
func TestFileMetadataToMapSymlinkChangedAfterLstat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("first", path); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second", path); err != nil {
		t.Fatal(err)
	}
	object := buildFileMetadata(path, baseline).toMap()
	if object["object_type"] != "symlink" || object["symlink_target"] != nil || object["symlink_target_error"] != "changed after lstat" {
		t.Errorf("toMap() object_type, symlink_target, symlink_target_error = %#v, %#v, %#v; want symlink, nil, changed after lstat",
			object["object_type"], object["symlink_target"], object["symlink_target_error"])
	}
}

func TestFileMetadataToMapSymlinkAndPlaceholder(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	meta, changed := buildFileMetadataSame(link, info)
	if changed != nil {
		t.Fatalf("buildFileMetadataSame() changed = %v", changed)
	}
	object := meta.toMap()
	assertSystemFileObjectKeys(t, "symlink toMap()", object, "symlink_target")
	if object["object_type"] != "symlink" || object["symlink_target"] != "target" {
		t.Errorf("object_type, symlink_target = %#v, %#v", object["object_type"], object["symlink_target"])
	}

	placeholder := fileMetadata{Path: "/missing", Hostname: "h", ModTime: time.Now()}.toMap()
	assertSystemFileObjectKeys(t, "placeholder toMap()", placeholder)
	if placeholder["source"] != "not_observed" || placeholder["path"] != "/missing" || placeholder["modified_time"] != nil {
		t.Errorf("placeholder source, path, modified_time = %#v, %#v, %#v", placeholder["source"], placeholder["path"], placeholder["modified_time"])
	}
}
