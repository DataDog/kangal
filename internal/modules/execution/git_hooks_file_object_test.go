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
	"github.com/DataDog/kangal/internal/types"
)

// TestStream_hookFileObjects asserts the shared file object on a regular hook
// (data.file from the fstat of the read descriptor), on a symlinked hook
// (data.entry_file from the lstat of the directory entry) and on a
// non-regular hook entry (data.file from the stat of the entry). The content
// keys are record keys, not file object keys. Omits t.Parallel(); mutates the
// useSearchRoots seam.
func TestStream_hookFileObjects(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(filepath.Join(hooksDir, "post-merge"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(regular, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "real-hook.sh")
	if err := os.WriteFile(target, []byte("#!/bin/sh\necho linked\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(hooksDir, "pre-push")); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(root, "hook-dir")
	if err := os.Mkdir(linkedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkedDir, filepath.Join(hooksDir, "pre-rebase")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repo := theRepoRecord(t, records)

	hook := findHookMap(t, records, repo, "pre-commit")
	file := assertFileObject(t, "pre-commit file", hook["file"], collection.FileSourceFstat)
	if file["path"] != hook["hook_path"] {
		t.Errorf("file.path = %v, want hook_path %v", file["path"], hook["hook_path"])
	}
	if file["object_type"] != "regular" {
		t.Errorf("file.object_type = %v, want regular", file["object_type"])
	}
	if file["sha1"] == nil || file["sha1"] != hook["sha1"] {
		t.Errorf("file.sha1 = %v, want the hook sha1 %v", file["sha1"], hook["sha1"])
	}
	info, err := os.Stat(regular)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if file["mode"] != uint32(stat.Mode) || file["inode"] != stat.Ino {
		t.Errorf("file mode/inode = %v/%v, want %v/%v", file["mode"], file["inode"], uint32(stat.Mode), stat.Ino)
	}
	if want := fmt.Sprintf("%d.%09d", stat.Mtimespec.Sec, stat.Mtimespec.Nsec); file["modified_time_raw"] != want {
		t.Errorf("file.modified_time_raw = %v, want %s", file["modified_time_raw"], want)
	}
	if hook["shebang"] != "#!/bin/sh" || hook["content_preview"] != "#!/bin/sh\necho hi\n" {
		t.Errorf("hook shebang/content_preview = %v/%v, want record keys", hook["shebang"], hook["content_preview"])
	}
	if _, exists := hook["entry_file"]; exists {
		t.Errorf("regular hook has entry_file %v, want it only for a symlinked entry", hook["entry_file"])
	}

	linked := findHookMap(t, records, repo, "pre-push")
	assertFileObject(t, "pre-push file", linked["file"], collection.FileSourceFstat)
	entry := assertFileObject(t, "pre-push entry_file", linked["entry_file"], collection.FileSourceLstat)
	if entry["object_type"] != "symlink" || entry["symlink_target"] != target {
		t.Errorf("entry_file object_type/symlink_target = %v/%v, want symlink/%s", entry["object_type"], entry["symlink_target"], target)
	}
	if entry["path"] != linked["hook_entry_path"] {
		t.Errorf("entry_file.path = %v, want hook_entry_path %v", entry["path"], linked["hook_entry_path"])
	}

	nonRegular := findHookMap(t, records, repo, "post-merge")
	dirFile := assertFileObject(t, "post-merge file", nonRegular["file"], collection.FileSourceStat)
	if dirFile["object_type"] != "directory" {
		t.Errorf("non-regular file.object_type = %v, want directory", dirFile["object_type"])
	}
	if _, exists := nonRegular["entry_file"]; exists {
		t.Errorf("non-regular hook that is not a link has entry_file %v", nonRegular["entry_file"])
	}

	// A link to a directory: data.file is the followed stat and entry_file
	// is the lstat of the link with the link text. No flat symlink_target.
	linkedNonRegular := findHookMap(t, records, repo, "pre-rebase")
	linkedDirFile := assertFileObject(t, "pre-rebase file", linkedNonRegular["file"], collection.FileSourceStat)
	if linkedDirFile["object_type"] != "directory" {
		t.Errorf("linked non-regular file.object_type = %v, want directory", linkedDirFile["object_type"])
	}
	linkEntry := assertFileObject(t, "pre-rebase entry_file", linkedNonRegular["entry_file"], collection.FileSourceLstat)
	if linkEntry["object_type"] != "symlink" || linkEntry["symlink_target"] != linkedDir {
		t.Errorf("pre-rebase entry_file object_type/symlink_target = %v/%v, want symlink/%s", linkEntry["object_type"], linkEntry["symlink_target"], linkedDir)
	}
	if _, exists := linkedNonRegular["symlink_target"]; exists {
		t.Errorf("non-regular hook has a flat symlink_target %v outside entry_file", linkedNonRegular["symlink_target"])
	}
	for _, key := range []string{"mode", "mode_perm"} {
		if _, exists := nonRegular[key]; exists {
			t.Errorf("non-regular hook has stat key %q outside the file object", key)
		}
	}
}
