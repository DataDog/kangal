// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeArchiveTree creates <root>/collection with files in two categories and
// returns the directory path and the expected member contents.
func makeArchiveTree(t *testing.T, root string) (string, map[string]string) {
	t.Helper()
	dir := filepath.Join(root, "20250101-000000-kangal")
	files := map[string]string{
		"browser/safari-history.json.gz": strings.Repeat("safari-history ", 200),
		"collection_meta/manifest.json":  `{"status":"completed"}`,
		"system/launchd.json":            strings.Repeat("launchd ", 500),
	}
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, files
}

type tarMember struct {
	name    string
	isDir   bool
	content string
}

func readTar(t *testing.T, r io.Reader) []tarMember {
	t.Helper()
	tr := tar.NewReader(r)
	var members []tarMember
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return members
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar member %s: %v", header.Name, err)
		}
		members = append(members, tarMember{
			name:    header.Name,
			isDir:   header.Typeflag == tar.TypeDir,
			content: string(data),
		})
	}
}

func partPaths(parts []archivePart) []string {
	paths := make([]string, len(parts))
	for i, part := range parts {
		paths[i] = part.path
	}
	return paths
}

func joinParts(t *testing.T, paths []string) []byte {
	t.Helper()
	var joined bytes.Buffer
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		joined.Write(data)
	}
	return joined.Bytes()
}

func TestArchiveDirWritesOneTarAndRemovesSource(t *testing.T) {
	root := t.TempDir()
	dir, files := makeArchiveTree(t, root)

	parts, err := archiveDir(dir, 0, false)
	if err != nil {
		t.Fatalf("archiveDir() error = %v", err)
	}
	paths := partPaths(parts)
	if want := []string{dir + ".tar"}; len(paths) != 1 || paths[0] != want[0] {
		t.Fatalf("archiveDir() paths = %v, want %v", paths, want)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("source directory still exists; stat error = %v", err)
	}
	info, err := os.Stat(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("archive mode = %04o, want 0600", got)
	}

	f, err := os.Open(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	members := readTar(t, f)

	wantNames := []string{
		"20250101-000000-kangal/",
		"20250101-000000-kangal/browser/",
		"20250101-000000-kangal/browser/safari-history.json.gz",
		"20250101-000000-kangal/collection_meta/",
		"20250101-000000-kangal/collection_meta/manifest.json",
		"20250101-000000-kangal/system/",
		"20250101-000000-kangal/system/launchd.json",
	}
	if len(members) != len(wantNames) {
		t.Fatalf("tar has %d members, want %d: %+v", len(members), len(wantNames), members)
	}
	for i, member := range members {
		if member.name != wantNames[i] {
			t.Errorf("member %d name = %q, want %q", i, member.name, wantNames[i])
		}
		if member.isDir != strings.HasSuffix(wantNames[i], "/") {
			t.Errorf("member %q isDir = %v", member.name, member.isDir)
		}
		if member.isDir {
			continue
		}
		rel := strings.TrimPrefix(member.name, "20250101-000000-kangal/")
		if member.content != files[rel] {
			t.Errorf("member %q content differs from source", member.name)
		}
	}
}

func TestArchiveDirSplitsIntoExactParts(t *testing.T) {
	// The reference archive is built from an identical tree. Tar headers
	// carry mtimes, so copy the reference tree's mtimes to the split tree.
	refDir, _ := makeArchiveTree(t, t.TempDir())
	splitDir, _ := makeArchiveTree(t, t.TempDir())
	if err := filepath.WalkDir(refDir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(refDir, path)
		return os.Chtimes(filepath.Join(splitDir, rel), info.ModTime(), info.ModTime())
	}); err != nil {
		t.Fatal(err)
	}

	refParts, err := archiveDir(refDir, 0, false)
	if err != nil {
		t.Fatalf("archiveDir(reference) error = %v", err)
	}
	refPaths := partPaths(refParts)
	want, err := os.ReadFile(refPaths[0])
	if err != nil {
		t.Fatal(err)
	}

	const splitSize = 1000
	parts, err := archiveDir(splitDir, splitSize, false)
	if err != nil {
		t.Fatalf("archiveDir(split) error = %v", err)
	}
	paths := partPaths(parts)
	for _, part := range parts {
		info, err := os.Lstat(part.path)
		if err != nil || !os.SameFile(info, part.info) {
			t.Errorf("part %s identity does not match the created file: %v", part.path, err)
		}
	}
	wantParts := (len(want) + splitSize - 1) / splitSize
	if len(paths) != wantParts {
		t.Fatalf("got %d parts, want %d", len(paths), wantParts)
	}
	for i, path := range paths {
		if wantName := fmt.Sprintf("%s.tar.%03d", splitDir, i+1); path != wantName {
			t.Errorf("part %d = %q, want %q", i, path, wantName)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if i < len(paths)-1 && info.Size() != splitSize {
			t.Errorf("part %d size = %d, want %d", i, info.Size(), splitSize)
		}
	}
	if got := joinParts(t, paths); !bytes.Equal(got, want) {
		t.Error("joined parts differ from the unsplit archive")
	}
	if _, err := os.Stat(splitDir); !os.IsNotExist(err) {
		t.Errorf("source directory still exists; stat error = %v", err)
	}
}

func TestPartWriterBoundaryDoesNotCreateEmptyPart(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out.tar")
	w := &partWriter{base: base, splitSize: 4}
	if _, err := w.Write([]byte("abcdefgh")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	paths := partPaths(w.parts)
	if want := []string{base + ".001", base + ".002"}; len(paths) != 2 || paths[0] != want[0] || paths[1] != want[1] {
		t.Fatalf("paths = %v, want %v", paths, want)
	}
	if got := string(joinParts(t, paths)); got != "abcdefgh" {
		t.Errorf("joined = %q, want %q", got, "abcdefgh")
	}
}

func TestPartWriterRejectsTooManyParts(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out.tar")
	w := &partWriter{base: base, splitSize: 1}
	_, err := w.Write(make([]byte, maxArchiveParts+1))
	if err == nil || !strings.Contains(err.Error(), "use a larger split size") {
		t.Fatalf("Write() error = %v, want too-many-parts error", err)
	}
	if err := w.abort(); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(base + ".*")
	if len(matches) != 0 {
		t.Errorf("abort left %d part files", len(matches))
	}
}

func TestArchiveDirFailureKeepsSourceAndRemovesPartialArchive(t *testing.T) {
	root := t.TempDir()
	dir, files := makeArchiveTree(t, root)
	// A symlink is not expected in Kangal output; archiving must fail
	// instead of dropping it, after some parts are already written.
	if err := os.Symlink("launchd.json", filepath.Join(dir, "system", "zz-link")); err != nil {
		t.Fatal(err)
	}

	parts, err := archiveDir(dir, 512, false)
	if err == nil || !strings.Contains(err.Error(), "unsupported file type") {
		t.Fatalf("archiveDir() error = %v, want unsupported file type", err)
	}
	if parts != nil {
		t.Errorf("archiveDir() parts = %v, want nil", parts)
	}
	matches, _ := filepath.Glob(dir + ".tar*")
	if len(matches) != 0 {
		t.Errorf("partial archive files remain: %v", matches)
	}
	for name, content := range files {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || string(data) != content {
			t.Errorf("source file %s changed or missing: %v", name, err)
		}
	}
}

func TestArchiveDirDoesNotOverwriteExistingArchive(t *testing.T) {
	root := t.TempDir()
	dir, _ := makeArchiveTree(t, root)
	existing := dir + ".tar"
	if err := os.WriteFile(existing, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := archiveDir(dir, 0, false); err == nil {
		t.Fatal("archiveDir() error = nil, want error for existing archive")
	}
	data, err := os.ReadFile(existing)
	if err != nil || string(data) != "keep me" {
		t.Errorf("existing archive changed: %q, %v", data, err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("source directory removed after failure: %v", err)
	}
}
