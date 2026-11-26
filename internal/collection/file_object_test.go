// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package collection

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fileObjectBaseKeys is the key set that every file object has (spec section 1).
var fileObjectBaseKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid",
	"owner_user", "owner_group", "device", "inode", "link_count", "logical_size",
	"flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

func assertFileObjectKeys(t *testing.T, label string, object map[string]any, extra ...string) {
	t.Helper()
	want := append(slices.Clone(fileObjectBaseKeys), extra...)
	slices.Sort(want)
	got := slices.Sorted(maps.Keys(object))
	if !slices.Equal(got, want) {
		t.Errorf("%s keys = %v, want %v", label, got, want)
	}
}

// stubOwnerLookups replaces the owner-name lookups for one test and resets
// the cache before and after it.
func stubOwnerLookups(t *testing.T, user func(uint32) (string, error), group func(uint32) (string, error)) {
	t.Helper()
	oldUser, oldGroup := lookupOwnerUser, lookupOwnerGroup
	resetOwnerNameCache()
	lookupOwnerUser, lookupOwnerGroup = user, group
	t.Cleanup(func() {
		lookupOwnerUser, lookupOwnerGroup = oldUser, oldGroup
		resetOwnerNameCache()
	})
}

func fullTestMetadata(t *testing.T) FilesystemMetadata {
	t.Helper()
	identity := FileIdentity{
		Device: 16777230, Inode: 42, Generation: 3, Mode: 0o100644, LinkCount: 2,
		UID: 501, GID: 20, Size: 0, Flags: 0x20,
		ATimeSec: 1_700_000_001, ATimeNsec: 2,
		MTimeSec: 1_700_000_003, MTimeNsec: 400_000_000,
		CTimeSec: 1_700_000_005, CTimeNsec: 6,
		BTimeSec: 1_700_000_007, BTimeNsec: 8,
	}
	metadata, err := NewFilesystemMetadata("fstat", identity, 1, 9, filesystemMetadataAllFields)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	return metadata
}

func TestFileObjectHasTheSpecKeySetAndValues(t *testing.T) {
	stubOwnerLookups(t,
		func(uint32) (string, error) { return "alice", nil },
		func(uint32) (string, error) { return "staff", nil },
	)
	object := FileObject("/Users/alice/file", FileSourceFstat, fullTestMetadata(t), FileObjectOptions{SHA1: "da39a3ee5e6b4b0d3255bfef95601890afd80709"})
	assertFileObjectKeys(t, "FileObject()", object, "sha1")

	want := map[string]any{
		"path":              "/Users/alice/file",
		"source":            "fstat",
		"object_type":       "regular",
		"mode":              uint32(0o100644),
		"access_mask":       uint32(0o644),
		"uid":               uint32(501),
		"gid":               uint32(20),
		"owner_user":        "alice",
		"owner_group":       "staff",
		"device":            uint64(16777230),
		"inode":             uint64(42),
		"link_count":        uint64(2),
		"logical_size":      int64(0),
		"flags":             uint32(0x20),
		"stat_generation":   uint32(3),
		"write_generation":  uint32(9),
		"modified_time":     "2023-11-14T22:13:23.4Z",
		"modified_time_raw": "1700000003.400000000",
		"changed_time":      "2023-11-14T22:13:25.000000006Z",
		"changed_time_raw":  "1700000005.000000006",
		"accessed_time":     "2023-11-14T22:13:21.000000002Z",
		"accessed_time_raw": "1700000001.000000002",
		"birth_time":        "2023-11-14T22:13:27.000000008Z",
		"birth_time_raw":    "1700000007.000000008",
		"sha1":              "da39a3ee5e6b4b0d3255bfef95601890afd80709",
	}
	for key, value := range want {
		if object[key] != value {
			t.Errorf("FileObject()[%q] = %#v, want %#v", key, object[key], value)
		}
	}
}

func TestFileObjectMarksUnavailableValuesNull(t *testing.T) {
	stubOwnerLookups(t,
		func(uint32) (string, error) { return "", errors.New("no user") },
		func(uint32) (string, error) { return "", errors.New("no group") },
	)
	metadata, err := NewFilesystemMetadata("fstat", FileIdentity{Device: 7, UID: 0}, 0, 0, FilesystemMetadataDevice|FilesystemMetadataUID)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	object := FileObject("/tmp/x", FileSourceFstat, metadata, FileObjectOptions{})
	assertFileObjectKeys(t, "FileObject()", object)
	if object["device"] != uint64(7) || object["uid"] != uint32(0) {
		t.Errorf("device, uid = %#v, %#v; want 7 and a valid zero", object["device"], object["uid"])
	}
	for _, key := range []string{
		"object_type", "mode", "access_mask", "gid", "owner_user", "owner_group", "inode",
		"link_count", "logical_size", "flags", "stat_generation", "write_generation",
		"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
		"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
	} {
		if object[key] != nil {
			t.Errorf("FileObject()[%q] = %#v, want nil", key, object[key])
		}
	}
}

func TestFileObjectNotObserved(t *testing.T) {
	object := FileObjectNotObserved("/missing")
	assertFileObjectKeys(t, "FileObjectNotObserved()", object)
	if object["path"] != "/missing" || object["source"] != "not_observed" {
		t.Errorf("path, source = %#v, %#v; want /missing and not_observed", object["path"], object["source"])
	}
	for _, key := range fileObjectBaseKeys[2:] {
		if object[key] != nil {
			t.Errorf("FileObjectNotObserved()[%q] = %#v, want nil", key, object[key])
		}
	}
}

func TestFileObjectTimeOutOfRangeKeepsRaw(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	const year10000 = int64(253402300800) // 10000-01-01T00:00:00Z
	identity := FileIdentity{MTimeSec: year10000, MTimeNsec: 1, ATimeSec: -1, ATimeNsec: 5}
	metadata, err := NewFilesystemMetadata("lstat", identity, 0, 0, FilesystemMetadataModificationTime|FilesystemMetadataAccessTime)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	object := FileObject("/x", FileSourceLstat, metadata, FileObjectOptions{})
	assertFileObjectKeys(t, "FileObject()", object, "modified_time_error")
	if object["modified_time"] != nil || object["modified_time_raw"] != "253402300800.000000001" || object["modified_time_error"] != "out of range" {
		t.Errorf("modified_time, _raw, _error = %#v, %#v, %#v; want nil, the raw value, out of range",
			object["modified_time"], object["modified_time_raw"], object["modified_time_error"])
	}
	if object["accessed_time"] != "1969-12-31T23:59:59.000000005Z" || object["accessed_time_raw"] != "-0.999999995" {
		t.Errorf("accessed_time, _raw = %#v, %#v; want the pre-1970 value", object["accessed_time"], object["accessed_time_raw"])
	}
}

func TestFileTimeRawIsSignedDecimal(t *testing.T) {
	tests := []struct {
		sec, nsec int64
		want      string
	}{
		{sec: 1700000003, nsec: 400000000, want: "1700000003.400000000"},
		{sec: 0, nsec: 5, want: "0.000000005"},
		{sec: 0, nsec: 0, want: "0.000000000"},
		{sec: -1, nsec: 0, want: "-1.000000000"},
		{sec: -2, nsec: 500000000, want: "-1.500000000"},
		{sec: -1, nsec: 500000000, want: "-0.500000000"},
		{sec: -1, nsec: 999999999, want: "-0.000000001"},
		{sec: -86400, nsec: 1, want: "-86399.999999999"},
	}
	for _, test := range tests {
		if got := fileTimeRaw(test.sec, test.nsec); got != test.want {
			t.Errorf("fileTimeRaw(%d, %d) = %q, want %q", test.sec, test.nsec, got, test.want)
		}
	}
}

func TestFileObjectBirthTimeZeroIsUnavailable(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	metadata, err := NewFilesystemMetadata("fstat", FileIdentity{}, 0, 0, FilesystemMetadataBirthTime)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	object := FileObject("/x", FileSourceFstat, metadata, FileObjectOptions{})
	if object["birth_time"] != nil || object["birth_time_raw"] != nil {
		t.Errorf("birth_time, _raw = %#v, %#v; want nil when the volume gives no birth time", object["birth_time"], object["birth_time_raw"])
	}
}

func TestFileObjectSymlinkKeys(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	link, err := NewFilesystemMetadata("lstat", FileIdentity{Mode: 0o120755}, 0, 0, FilesystemMetadataMode)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	object := FileObject("/l", FileSourceLstat, link, FileObjectOptions{SymlinkTarget: "../t"})
	assertFileObjectKeys(t, "symlink object", object, "symlink_target")
	if object["object_type"] != "symlink" || object["symlink_target"] != "../t" {
		t.Errorf("object_type, symlink_target = %#v, %#v", object["object_type"], object["symlink_target"])
	}
	failed := FileObject("/l", FileSourceLstat, link, FileObjectOptions{SymlinkTargetError: "readlink: denied"})
	assertFileObjectKeys(t, "failed symlink object", failed, "symlink_target", "symlink_target_error")
	if failed["symlink_target"] != nil || failed["symlink_target_error"] != "readlink: denied" {
		t.Errorf("symlink_target, _error = %#v, %#v", failed["symlink_target"], failed["symlink_target_error"])
	}
	regular := FileObject("/r", FileSourceFstat, fullTestMetadata(t), FileObjectOptions{SymlinkTarget: "ignored"})
	assertFileObjectKeys(t, "regular object", regular)
}

func TestFileObjectObjectTypes(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	for _, test := range []struct {
		vnode uint32
		mode  uint32
		want  string
	}{
		{1, 0o100000, "regular"}, {2, 0o040000, "directory"}, {5, 0o120000, "symlink"},
		{7, 0o010000, "fifo"}, {6, 0o140000, "socket"}, {4, 0o020000, "char_device"},
		{3, 0o060000, "block_device"}, {8, 0, "other"},
	} {
		byVnode, _ := NewFilesystemMetadata("walker", FileIdentity{}, test.vnode, 0, FilesystemMetadataObjectType)
		if got := FileObject("/x", FileSourceWalker, byVnode, FileObjectOptions{})["object_type"]; got != test.want {
			t.Errorf("vnode %d object_type = %#v, want %q", test.vnode, got, test.want)
		}
		if test.mode == 0 {
			continue
		}
		byMode, _ := NewFilesystemMetadata("fstat", FileIdentity{Mode: test.mode}, 0, 0, FilesystemMetadataMode)
		if got := FileObject("/x", FileSourceFstat, byMode, FileObjectOptions{})["object_type"]; got != test.want {
			t.Errorf("mode %#o object_type = %#v, want %q", test.mode, got, test.want)
		}
	}
}

func TestOwnerNameLookupIsCachedAndFailureIsNull(t *testing.T) {
	var userCalls, groupCalls atomic.Int32
	stubOwnerLookups(t,
		func(uint32) (string, error) { userCalls.Add(1); return "", errors.New("unknown uid") },
		func(uint32) (string, error) { groupCalls.Add(1); return "wheel", nil },
	)
	metadata, err := NewFilesystemMetadata("fstat", FileIdentity{UID: 9999, GID: 0}, 0, 0, FilesystemMetadataUID|FilesystemMetadataGID)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	for range 3 {
		object := FileObject("/x", FileSourceFstat, metadata, FileObjectOptions{})
		if object["owner_user"] != nil || object["owner_group"] != "wheel" {
			t.Errorf("owner_user, owner_group = %#v, %#v; want nil and wheel", object["owner_user"], object["owner_group"])
		}
	}
	if userCalls.Load() != 1 || groupCalls.Load() != 1 {
		t.Errorf("lookup calls = %d user, %d group; want 1 each (cached)", userCalls.Load(), groupCalls.Load())
	}
}

func TestFileObjectFromInfoUsesTheLstat(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("abc"), 0o640); err != nil {
		t.Fatal(err)
	}
	mtime := time.Unix(1_600_000_123, 456_000_000)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("file", link); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	object := FileObjectFromInfo(path, FileSourceLstat, info, FileObjectOptions{})
	assertFileObjectKeys(t, "FileObjectFromInfo()", object)
	for key, want := range map[string]any{
		"source": "lstat", "object_type": "regular", "mode": uint32(stat.Mode), "access_mask": uint32(0o640),
		"inode": stat.Ino, "device": uint64(stat.Dev), "logical_size": int64(3), "link_count": uint64(1),
		"uid": stat.Uid, "gid": stat.Gid, "flags": stat.Flags, "stat_generation": stat.Gen, "write_generation": nil,
		"modified_time": "2020-09-13T12:28:43.456Z", "modified_time_raw": "1600000123.456000000",
	} {
		if object[key] != want {
			t.Errorf("FileObjectFromInfo()[%q] = %#v, want %#v", key, object[key], want)
		}
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	linkObject := FileObjectFromInfo(link, FileSourceLstat, linkInfo, FileObjectOptions{SymlinkTarget: "file"})
	assertFileObjectKeys(t, "link object", linkObject, "symlink_target")
	if linkObject["object_type"] != "symlink" {
		t.Errorf("link object_type = %#v, want symlink", linkObject["object_type"])
	}
	if got := FileObjectFromInfo("/nil", FileSourceLstat, nil, FileObjectOptions{}); got["source"] != "not_observed" {
		t.Errorf("nil info source = %#v, want not_observed", got["source"])
	}
}

func TestFileObjectFromInfoWithoutStatKeepsModeSizeAndTime(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	info := fakeFileInfo{mode: fs.ModeDir | 0o755, size: 64, mtime: time.Unix(10, 0)}
	object := FileObjectFromInfo("/d", FileSourceLstat, info, FileObjectOptions{})
	assertFileObjectKeys(t, "fake info object", object)
	if object["object_type"] != "directory" || object["mode"] != uint32(0o040755) || object["logical_size"] != int64(64) || object["modified_time_raw"] != "10.000000000" || object["inode"] != nil {
		t.Errorf("fake info object = %#v", object)
	}
}

type fakeFileInfo struct {
	mode  fs.FileMode
	size  int64
	mtime time.Time
}

func (f fakeFileInfo) Name() string       { return "fake" }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return f.mtime }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestEvidenceHasTheFileObjectKeys(t *testing.T) {
	stubOwnerLookups(t, func(uint32) (string, error) { return "u", nil }, func(uint32) (string, error) { return "g", nil })
	evidence := fullTestMetadata(t).Evidence()
	assertFileObjectKeys(t, "Evidence()", evidence)
	if evidence["path"] != nil || evidence["source"] != "fstat" || evidence["modified_time_raw"] != "1700000003.400000000" {
		t.Errorf("Evidence() path, source, modified_time_raw = %#v, %#v, %#v", evidence["path"], evidence["source"], evidence["modified_time_raw"])
	}
}

func TestSymlinkTargetErrorText(t *testing.T) {
	readErr := errors.New("readlink /x: permission denied")
	changed := errors.New("link changed")
	for _, test := range []struct {
		readlinkErr, changed error
		want                 string
	}{
		{want: ""},
		{readlinkErr: readErr, want: "readlink /x: permission denied"},
		{changed: changed, want: SymlinkTargetChangedAfterLstat},
		{readlinkErr: readErr, changed: changed, want: SymlinkTargetChangedAfterLstat},
	} {
		if got := SymlinkTargetErrorText(test.readlinkErr, test.changed); got != test.want {
			t.Errorf("SymlinkTargetErrorText(%v, %v) = %q, want %q", test.readlinkErr, test.changed, got, test.want)
		}
	}
}
