// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package execution

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

// TestShellHistoryFileObject asserts the shared file object on a read history
// file (fstat of the read descriptor, with the content SHA-1) and on a
// symlinked home (fstatat without following the link).
func TestShellHistoryFileObject(t *testing.T) {
	home := t.TempDir()
	historyPath := filepath.Join(home, ".bash_history")
	writeShellHistoryFixture(t, historyPath, []byte("echo one\n"))

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	anchor, ok := shellHistoryRecordByPath(records, historyPath)
	if !ok {
		t.Fatal("history file has no anchor record")
	}
	file := assertFileObject(t, "history file", anchor.Data["file"], collection.FileSourceFstat)
	info, err := os.Stat(historyPath)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if file["path"] != historyPath || file["object_type"] != "regular" {
		t.Errorf("file path/object_type = %v/%v, want %s/regular", file["path"], file["object_type"], historyPath)
	}
	if file["mode"] != uint32(stat.Mode) || file["access_mask"] != uint32(stat.Mode)&0o7777 {
		t.Errorf("file mode/access_mask = %v/%v, want %v/%v", file["mode"], file["access_mask"], uint32(stat.Mode), uint32(stat.Mode)&0o7777)
	}
	if file["inode"] != stat.Ino || file["logical_size"] != stat.Size {
		t.Errorf("file inode/logical_size = %v/%v, want %v/%v", file["inode"], file["logical_size"], stat.Ino, stat.Size)
	}
	if want := fmt.Sprintf("%d.%09d", stat.Mtimespec.Sec, stat.Mtimespec.Nsec); file["modified_time_raw"] != want {
		t.Errorf("file.modified_time_raw = %v, want %s", file["modified_time_raw"], want)
	}
	if file["sha1"] == nil || file["sha1"] != anchor.Data["sha1"] {
		t.Errorf("file.sha1 = %v, want the content sha1 %v", file["sha1"], anchor.Data["sha1"])
	}

	targetHome := t.TempDir()
	homePath := filepath.Join(t.TempDir(), "bob")
	if err := os.Symlink(targetHome, homePath); err != nil {
		t.Fatal(err)
	}
	records = collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"bob"}, path: homePath}))
	linked, ok := shellHistoryRecordByPath(records, homePath)
	if !ok {
		t.Fatal("symlinked home has no anchor record")
	}
	link := assertFileObject(t, "symlinked home file", linked.Data["file"], collection.FileSourceFstatat)
	if link["object_type"] != "symlink" || link["symlink_target"] != targetHome {
		t.Errorf("symlinked home object_type/symlink_target = %v/%v, want symlink/%s", link["object_type"], link["symlink_target"], targetHome)
	}
	if _, exists := link["sha1"]; exists {
		t.Errorf("symlinked home file has sha1 %v, want none (content not read)", link["sha1"])
	}
}
