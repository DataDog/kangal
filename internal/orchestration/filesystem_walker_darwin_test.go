// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/collection"
)

func TestGetattrlistbulkWalkDirSkipDirPrunesChildSubtree(t *testing.T) {
	root := t.TempDir()
	skippedDirectory := filepath.Join(root, "skip")
	skippedChild := filepath.Join(skippedDirectory, "not-visited.txt")
	visitedDirectory := filepath.Join(root, "visit")
	visitedChild := filepath.Join(visitedDirectory, "visited.txt")
	for _, path := range []string{skippedDirectory, visitedDirectory} {
		if err := os.Mkdir(path, 0o750); err != nil {
			t.Fatalf("Mkdir(%q) error = %v", path, err)
		}
	}
	for _, path := range []string{skippedChild, visitedChild} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("WriteFile(%q) error = %v", path, err)
		}
	}

	visited := make(map[string]bool)
	err := getattrlistbulkWalkDir(root, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		visited[path] = true
		if path == skippedDirectory {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDir() error = %v", err)
	}
	if !visited[skippedDirectory] {
		t.Errorf("walk did not return pruned directory %q", skippedDirectory)
	}
	if visited[skippedChild] {
		t.Errorf("walk returned %q from the pruned subtree", skippedChild)
	}
	if !visited[visitedChild] {
		t.Errorf("walk did not return control path %q", visitedChild)
	}
}

func TestGetattrlistbulkWalkDirReturnsEveryEntryAcrossBatches(t *testing.T) {
	root := t.TempDir()
	const entryCount = 300
	nameSuffix := strings.Repeat("x", 160)
	want := make(map[string]struct{}, entryCount+1)
	want[root] = struct{}{}
	minimumResultBytes := 0
	for index := 0; index < entryCount; index++ {
		name := fmt.Sprintf("artifact-%03d-%s", index, nameSuffix)
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("WriteFile(%q) error = %v", path, err)
		}
		want[path] = struct{}{}
		minimumResultBytes += filesystemBulkFixedBytes + len(name) + 1
	}
	if minimumResultBytes <= filesystemBulkBufferBytes {
		t.Fatalf("test data needs %d bytes, want more than the %d-byte bulk buffer", minimumResultBytes, filesystemBulkBufferBytes)
	}

	got := make(map[string]struct{}, len(want))
	err := getattrlistbulkWalkDir(root, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		got[path] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDir() error = %v", err)
	}
	if len(got) != len(want) {
		t.Errorf("walk returned %d unique paths, want %d", len(got), len(want))
	}
	for path := range want {
		if _, ok := got[path]; !ok {
			t.Errorf("walk did not return %q", path)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("walk returned unexpected path %q", path)
		}
	}
}

func TestGetattrlistbulkWalkDirReturnsMetadataWithoutFollowingSymlinks(t *testing.T) {
	root := t.TempDir()
	regularPath := filepath.Join(root, "regular.txt")
	directoryPath := filepath.Join(root, "nested")
	nestedPath := filepath.Join(directoryPath, "inside.txt")
	symlinkPath := filepath.Join(root, "linked-directory")

	if err := os.WriteFile(regularPath, []byte("regular contents"), 0o640); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", regularPath, err)
	}
	if err := os.Mkdir(directoryPath, 0o750); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", directoryPath, err)
	}
	if err := os.WriteFile(nestedPath, []byte("nested contents"), 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", nestedPath, err)
	}
	if err := os.Symlink("nested", symlinkPath); err != nil {
		t.Fatalf("Symlink(%q) error = %v", symlinkPath, err)
	}

	wantStats := make(map[string]unix.Stat_t, 3)
	for _, path := range []string{regularPath, directoryPath, symlinkPath} {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			t.Fatalf("Lstat(%q) error = %v", path, err)
		}
		wantStats[path] = stat
	}

	walked := make(map[string]filesystemBulkDirEntry)
	err := getattrlistbulkWalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			t.Errorf("walk callback for %q received error = %v", path, walkErr)
			return nil
		}
		bulkEntry, ok := entry.(filesystemBulkDirEntry)
		if !ok {
			t.Errorf("walk callback entry for %q has type %T, want filesystemBulkDirEntry", path, entry)
			return nil
		}
		walked[path] = bulkEntry
		return nil
	})
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDir() error = %v", err)
	}

	wantPaths := []string{root, regularPath, directoryPath, nestedPath, symlinkPath}
	for _, path := range wantPaths {
		if _, ok := walked[path]; !ok {
			t.Errorf("walk did not return %q", path)
		}
	}
	linkedChildPath := filepath.Join(symlinkPath, filepath.Base(nestedPath))
	if _, ok := walked[linkedChildPath]; ok {
		t.Errorf("walk followed symlink and returned %q", linkedChildPath)
	}
	if got, want := walked[symlinkPath].Type(), fs.ModeSymlink; got != want {
		t.Errorf("symlink Type() = %v, want %v", got, want)
	}
	if got := walked[root].metadata.Source(); got != "fstat" {
		t.Errorf("root metadata source = %q, want fstat", got)
	}
	if got := walked[regularPath].metadata.Source(); got != "getattrlistbulk" {
		t.Errorf("child metadata source = %q, want getattrlistbulk", got)
	}

	for _, path := range []string{regularPath, directoryPath, symlinkPath} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			entry, ok := walked[path]
			if !ok {
				t.Skip("entry was not available after the earlier failure")
			}
			if entry.observationError != "" {
				t.Fatalf("observation error = %q, want empty", entry.observationError)
			}
			assertFilesystemBulkMetadataParity(t, entry.metadata, wantStats[path])
		})
	}
}

func TestGetattrlistbulkWalkDirClassifiesUnclassifiedDirectoryAndVisitsSubtree(t *testing.T) {
	root := t.TempDir()
	directoryPath := filepath.Join(root, "unclassified")
	matchPath := filepath.Join(directoryPath, "tasks.json")
	if err := os.Mkdir(directoryPath, 0o750); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", directoryPath, err)
	}
	if err := os.WriteFile(matchPath, []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", matchPath, err)
	}

	mutated := false
	reader := func(
		directoryFD int,
		commonAttributes uint32,
		directoryAttributes uint32,
		fileAttributes uint32,
		buffer []byte,
		options uint64,
	) (int, error) {
		count, err := bulkattr.Getattrlistbulk(
			directoryFD,
			commonAttributes,
			directoryAttributes,
			fileAttributes,
			buffer,
			options,
		)
		if err != nil {
			return 0, err
		}
		offset := 0
		for index := 0; index < count; index++ {
			recordLength := int(binary.LittleEndian.Uint32(buffer[offset : offset+4]))
			record := buffer[offset : offset+recordLength]
			name, parseErr := parseFilesystemBulkName(record)
			if parseErr != nil {
				t.Fatalf("parseFilesystemBulkName(record %d) error = %v", index, parseErr)
			}
			if name == filepath.Base(directoryPath) {
				returnedCommon := binary.LittleEndian.Uint32(record[4:8])
				binary.LittleEndian.PutUint32(record[4:8], returnedCommon&^uint32(unix.ATTR_CMN_OBJTYPE))
				binary.LittleEndian.PutUint32(record[12:16], 0)
				binary.LittleEndian.PutUint32(record[16:20], 0)
				mutated = true
			}
			offset += recordLength
		}
		return count, nil
	}

	visited := make(map[string]filesystemBulkDirEntry)
	err := getattrlistbulkWalkDirWithReader(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			t.Errorf("walk callback for %q received error = %v", path, walkErr)
			return nil
		}
		visited[path] = entry.(filesystemBulkDirEntry)
		return nil
	}, reader)
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDirWithReader() error = %v", err)
	}
	if !mutated {
		t.Fatal("test reader did not remove the directory object type")
	}
	directoryEntry, ok := visited[directoryPath]
	if !ok {
		t.Fatalf("walk did not return %q", directoryPath)
	}
	if !directoryEntry.IsDir() {
		t.Errorf("unclassified directory Type() = %v, want directory after fstatat fallback", directoryEntry.Type())
	}
	var directoryStat unix.Stat_t
	if err := unix.Lstat(directoryPath, &directoryStat); err != nil {
		t.Fatalf("Lstat(%q) error = %v", directoryPath, err)
	}
	assertFilesystemFallbackClassification(t, directoryEntry.metadata, directoryStat)
	if !strings.Contains(directoryEntry.observationError, "object type unavailable") {
		t.Errorf("observation error = %q, want partial bulk metadata notice", directoryEntry.observationError)
	}
	if _, ok := visited[matchPath]; !ok {
		t.Errorf("walk did not visit %q below the unclassified directory", matchPath)
	}
}

func TestGetattrlistbulkWalkDirClassifiesReturnedVnodeNoneAndVisitsSubtree(t *testing.T) {
	root := t.TempDir()
	directoryPath := filepath.Join(root, "vnode-none")
	matchPath := filepath.Join(directoryPath, "tasks.json")
	if err := os.Mkdir(directoryPath, 0o750); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", directoryPath, err)
	}
	if err := os.WriteFile(matchPath, []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", matchPath, err)
	}

	mutated := false
	reader := func(
		directoryFD int,
		commonAttributes uint32,
		directoryAttributes uint32,
		fileAttributes uint32,
		buffer []byte,
		options uint64,
	) (int, error) {
		count, err := bulkattr.Getattrlistbulk(
			directoryFD,
			commonAttributes,
			directoryAttributes,
			fileAttributes,
			buffer,
			options,
		)
		if err != nil {
			return 0, err
		}
		offset := 0
		for index := 0; index < count; index++ {
			recordLength := int(binary.LittleEndian.Uint32(buffer[offset : offset+4]))
			record := buffer[offset : offset+recordLength]
			name, parseErr := parseFilesystemBulkName(record)
			if parseErr != nil {
				t.Fatalf("parseFilesystemBulkName(record %d) error = %v", index, parseErr)
			}
			if name == filepath.Base(directoryPath) {
				binary.LittleEndian.PutUint32(record[40:44], filesystemVnodeNone)
				mutated = true
			}
			offset += recordLength
		}
		return count, nil
	}

	visited := make(map[string]filesystemBulkDirEntry)
	err := getattrlistbulkWalkDirWithReader(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			t.Errorf("walk callback for %q received error = %v", path, walkErr)
			return nil
		}
		visited[path] = entry.(filesystemBulkDirEntry)
		return nil
	}, reader)
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDirWithReader() error = %v", err)
	}
	if !mutated {
		t.Fatal("test reader did not replace the directory object type with VNON")
	}
	directoryEntry, ok := visited[directoryPath]
	if !ok {
		t.Fatalf("walk did not return %q", directoryPath)
	}
	if !directoryEntry.IsDir() {
		t.Errorf("VNON directory Type() = %v, want directory after fstatat fallback", directoryEntry.Type())
	}
	var directoryStat unix.Stat_t
	if err := unix.Lstat(directoryPath, &directoryStat); err != nil {
		t.Fatalf("Lstat(%q) error = %v", directoryPath, err)
	}
	assertFilesystemFallbackClassification(t, directoryEntry.metadata, directoryStat)
	if !strings.Contains(directoryEntry.observationError, "object type 0 has no known vnode mapping") {
		t.Errorf("observation error = %q, want VNON mapping error", directoryEntry.observationError)
	}
	if _, ok := visited[matchPath]; !ok {
		t.Errorf("walk did not visit %q below the returned VNON directory", matchPath)
	}
}

func TestClassifyFilesystemBulkEntryUsesNoFollowParentRelativeFallback(t *testing.T) {
	root := t.TempDir()
	directoryPath := filepath.Join(root, "directory")
	regularPath := filepath.Join(root, "regular")
	symlinkPath := filepath.Join(root, "link")
	if err := os.Mkdir(directoryPath, 0o750); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", directoryPath, err)
	}
	if err := os.WriteFile(regularPath, nil, 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", regularPath, err)
	}
	if err := os.Symlink(filepath.Base(directoryPath), symlinkPath); err != nil {
		t.Fatalf("Symlink(%q) error = %v", symlinkPath, err)
	}

	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", root, err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("Close(%q) error = %v", root, err)
		}
	})

	for _, tt := range []struct {
		name     string
		wantType fs.FileMode
	}{
		{name: filepath.Base(directoryPath), wantType: fs.ModeDir},
		{name: filepath.Base(regularPath), wantType: 0},
		{name: filepath.Base(symlinkPath), wantType: fs.ModeSymlink},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stat unix.Stat_t
			if err := unix.Fstatat(fd, tt.name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				t.Fatalf("Fstatat(%q) error = %v", tt.name, err)
			}
			metadata, err := collection.NewFilesystemMetadata(
				"getattrlistbulk",
				collection.FileIdentity{Device: uint64(stat.Dev) + 3, Inode: stat.Ino},
				0,
				0,
				collection.FilesystemMetadataDevice|collection.FilesystemMetadataInode,
			)
			if err != nil {
				t.Fatalf("NewFilesystemMetadata() error = %v", err)
			}
			entry, err := classifyFilesystemBulkEntry(t.Context(), fd, filesystemBulkDirEntry{
				name:      tt.name,
				entryType: fs.ModeIrregular,
				metadata:  metadata,
			})
			if err != nil {
				t.Fatalf("classifyFilesystemBulkEntry() error = %v", err)
			}
			if got := entry.Type(); got != tt.wantType {
				t.Errorf("Type() = %v, want %v", got, tt.wantType)
			}
			if entry.observationError != "" {
				t.Errorf("observation error = %q, want empty", entry.observationError)
			}
			if got, want := entry.metadata.Identity().Device, metadata.Identity().Device; got != want {
				t.Errorf("classified device = %d, want preserved bulk device %d", got, want)
			}
		})
	}

	missing, err := classifyFilesystemBulkEntry(t.Context(), fd, filesystemBulkDirEntry{name: "missing", entryType: fs.ModeIrregular})
	if err == nil {
		t.Fatal("classifyFilesystemBulkEntry(missing) error = nil, want visible fallback failure")
	}
	if got, want := missing.Type(), fs.ModeIrregular; got != want {
		t.Errorf("missing entry Type() = %v, want %v", got, want)
	}
	if !strings.Contains(missing.observationError, "fstatat entry classification") {
		t.Errorf("missing entry observation error = %q, want visible fallback failure", missing.observationError)
	}

	knownMetadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{},
		filesystemVnodeRegular,
		0,
		collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	known, err := classifyFilesystemBulkEntry(t.Context(), fd, filesystemBulkDirEntry{
		name:      "not-on-disk",
		entryType: 0,
		metadata:  knownMetadata,
	})
	if err != nil {
		t.Fatalf("classifyFilesystemBulkEntry(known type) error = %v, want no fallback", err)
	}
	if got := known.Type(); got != 0 {
		t.Errorf("known regular entry Type() = %v, want regular", got)
	}

	const unknownObjectType = uint32(99)
	unknownRecord := filesystemBulkTestRecord(t, filepath.Base(directoryPath), unknownObjectType)
	var directoryStat unix.Stat_t
	if err := unix.Lstat(directoryPath, &directoryStat); err != nil {
		t.Fatalf("Lstat(%q) error = %v", directoryPath, err)
	}
	binary.LittleEndian.PutUint32(unknownRecord[36:40], uint32(directoryStat.Dev))
	binary.LittleEndian.PutUint64(unknownRecord[128:136], directoryStat.Ino)
	unknown, err := parseFilesystemBulkEntry(unknownRecord)
	if err != nil {
		t.Fatalf("parseFilesystemBulkEntry(unknown type) error = %v", err)
	}
	bulkMetadata := unknown.metadata
	unknown, err = classifyFilesystemBulkEntry(t.Context(), fd, unknown)
	if err != nil {
		t.Fatalf("classifyFilesystemBulkEntry(unknown type) error = %v", err)
	}
	if !unknown.IsDir() {
		t.Errorf("unknown object type Type() = %v, want directory from fallback", unknown.Type())
	}
	assertFilesystemFallbackClassification(t, unknown.metadata, directoryStat)
	assertFilesystemFallbackPreservesBulkFields(t, bulkMetadata, unknown.metadata)
	if !strings.Contains(unknown.observationError, "object type 99 has no known vnode mapping") {
		t.Errorf("observation error = %q, want unknown vnode mapping error", unknown.observationError)
	}
}

func TestClassifyFilesystemBulkEntryUsesComparableIdentity(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "entry")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}

	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", root, err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("Close(%q) error = %v", root, err)
		}
	})

	var stat unix.Stat_t
	if err := unix.Fstatat(fd, filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatalf("Fstatat(%q) error = %v", path, err)
	}

	t.Run("physical device differs from logical stat device", func(t *testing.T) {
		physicalDevice := uint64(stat.Dev) + 3
		metadata, err := collection.NewFilesystemMetadata(
			"getattrlistbulk",
			collection.FileIdentity{Device: physicalDevice, Inode: stat.Ino},
			0,
			0,
			collection.FilesystemMetadataDevice|collection.FilesystemMetadataInode,
		)
		if err != nil {
			t.Fatalf("NewFilesystemMetadata() error = %v", err)
		}
		entry := filesystemBulkDirEntry{
			name:             filepath.Base(path),
			entryType:        fs.ModeIrregular,
			metadata:         metadata,
			observationError: "getattrlistbulk entry metadata: object type unavailable",
		}

		classified, err := classifyFilesystemBulkEntry(t.Context(), fd, entry)
		if err != nil {
			t.Fatalf("classifyFilesystemBulkEntry() error = %v", err)
		}
		if classified.metadata.Identity().Device != physicalDevice {
			t.Errorf("classified device = %d, want preserved bulk device %d", classified.metadata.Identity().Device, physicalDevice)
		}
		if got, want := classified.metadata.Source(), filesystemBulkFallbackMetadataSource; got != want {
			t.Errorf("metadata source = %q, want %q", got, want)
		}
	})

	for _, tt := range []struct {
		name      string
		identity  collection.FileIdentity
		available collection.FilesystemMetadataField
		want      string
	}{
		{
			name:      "inode changed",
			identity:  collection.FileIdentity{Device: uint64(stat.Dev), Inode: stat.Ino + 1},
			available: collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode,
			want:      "inode changed",
		},
		{
			name:      "inode unavailable",
			identity:  collection.FileIdentity{Device: uint64(stat.Dev)},
			available: collection.FilesystemMetadataDevice,
			want:      "bulk inode unavailable",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata, err := collection.NewFilesystemMetadata(
				"getattrlistbulk",
				tt.identity,
				0,
				0,
				tt.available,
			)
			if err != nil {
				t.Fatalf("NewFilesystemMetadata() error = %v", err)
			}
			entry := filesystemBulkDirEntry{
				name:             filepath.Base(path),
				entryType:        fs.ModeIrregular,
				metadata:         metadata,
				observationError: "getattrlistbulk entry metadata: object type unavailable",
			}

			classified, err := classifyFilesystemBulkEntry(t.Context(), fd, entry)
			if err == nil {
				t.Fatal("classifyFilesystemBulkEntry() error = nil, want identity validation failure")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want %q", err, tt.want)
			}
			if !strings.Contains(classified.observationError, tt.want) {
				t.Errorf("observation error = %q, want %q", classified.observationError, tt.want)
			}
			if got, want := classified.Type(), entry.Type(); got != want {
				t.Errorf("Type() = %v, want unchanged %v", got, want)
			}
			if !reflect.DeepEqual(classified.metadata.Evidence(), metadata.Evidence()) {
				t.Errorf("metadata = %#v, want unchanged %#v", classified.metadata.Evidence(), metadata.Evidence())
			}
		})
	}
}

func TestGetattrlistbulkWalkDirectoryReportsFailedClassificationAndKeepsPartialEntry(t *testing.T) {
	root := t.TempDir()
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", root, err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("Close(%q) error = %v", root, err)
		}
	})

	record := filesystemBulkTestRecord(t, "missing", 99)
	readCalls := 0
	reader := func(
		_ int,
		_ uint32,
		_ uint32,
		_ uint32,
		buffer []byte,
		_ uint64,
	) (int, error) {
		readCalls++
		if readCalls > 1 {
			return 0, nil
		}
		copy(buffer, record)
		return 1, nil
	}

	var callbacks int
	err = getattrlistbulkWalkDirectory(
		root,
		fd,
		make([]byte, filesystemBulkBufferBytes),
		func(path string, entry fs.DirEntry, walkErr error) error {
			callbacks++
			if path != filepath.Join(root, "missing") {
				t.Errorf("callback path = %q, want missing entry path", path)
			}
			var classificationErr *filesystemClassificationError
			if !errors.As(walkErr, &classificationErr) || !errors.Is(walkErr, unix.ENOENT) {
				t.Errorf("callback error = %v, want typed classification error wrapping ENOENT", walkErr)
			}
			bulkEntry := entry.(filesystemBulkDirEntry)
			if objectType, available := bulkEntry.metadata.ObjectType(); !available || objectType != 99 {
				t.Errorf("ObjectType() = (%d, %t), want (99, true)", objectType, available)
			}
			if got, want := bulkEntry.metadata.Source(), "getattrlistbulk"; got != want {
				t.Errorf("metadata source = %q, want unchanged source %q", got, want)
			}
			if bulkEntry.metadata.Has(collection.FilesystemMetadataMode) {
				t.Error("mode is available after failed classification")
			}
			for _, want := range []string{
				"object type 99 has no known vnode mapping",
				"fstatat entry classification",
			} {
				if !strings.Contains(bulkEntry.observationError, want) {
					t.Errorf("partial entry observation error = %q, want text %q", bulkEntry.observationError, want)
				}
			}
			return nil
		},
		reader,
	)
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDirectory() error = %v", err)
	}
	if callbacks != 1 {
		t.Errorf("callback count = %d, want one partial-entry callback", callbacks)
	}
}

func TestGetattrlistbulkWalkDirectoryReportsMalformedBatchAndContinues(t *testing.T) {
	root := t.TempDir()
	childPath := filepath.Join(root, "child")
	insidePath := filepath.Join(childPath, "inside.txt")
	if err := os.Mkdir(childPath, 0o750); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", childPath, err)
	}
	if err := os.WriteFile(insidePath, nil, 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", insidePath, err)
	}

	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", root, err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("Close(%q) error = %v", root, err)
		}
	})

	childRecord := filesystemBulkTestRecord(t, filepath.Base(childPath), filesystemVnodeDirectory)
	badFrame := make([]byte, 8)
	binary.LittleEndian.PutUint32(badFrame[:4], uint32(len(badFrame)))
	firstBatch := append(slices.Clone(childRecord), badFrame...)
	afterRecord := filesystemBulkTestRecord(t, "after-bad-batch", filesystemVnodeRegular)
	parentReadCalls := 0
	reader := func(
		directoryFD int,
		commonAttributes uint32,
		directoryAttributes uint32,
		fileAttributes uint32,
		buffer []byte,
		options uint64,
	) (int, error) {
		if directoryFD != fd {
			return bulkattr.Getattrlistbulk(
				directoryFD,
				commonAttributes,
				directoryAttributes,
				fileAttributes,
				buffer,
				options,
			)
		}
		parentReadCalls++
		switch parentReadCalls {
		case 1:
			copy(buffer, firstBatch)
			return 2, nil
		case 2:
			copy(buffer, afterRecord)
			return 1, nil
		default:
			return 0, nil
		}
	}

	visited := make(map[string]bool)
	var framingCallbacks int
	err = getattrlistbulkWalkDirectory(
		root,
		fd,
		make([]byte, filesystemBulkBufferBytes),
		func(path string, _ fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				framingCallbacks++
				var framingErr *filesystemBulkFramingError
				if !errors.As(walkErr, &framingErr) {
					t.Errorf("callback error = %v, want typed framing error", walkErr)
				}
				if got, want := path, root; got != want {
					t.Errorf("framing callback path = %q, want %q", got, want)
				}
				if !strings.Contains(walkErr.Error(), "discarded 1 record(s)") {
					t.Errorf("callback error = %v, want discarded-record count", walkErr)
				}
				return nil
			}
			visited[path] = true
			return nil
		},
		reader,
	)
	if err != nil {
		t.Fatalf("getattrlistbulkWalkDirectory() error = %v", err)
	}
	if got, want := parentReadCalls, 3; got != want {
		t.Errorf("parent reader calls = %d, want %d", got, want)
	}
	if got, want := framingCallbacks, 1; got != want {
		t.Errorf("framing callbacks = %d, want %d", got, want)
	}
	for _, path := range []string{childPath, insidePath, filepath.Join(root, "after-bad-batch")} {
		if !visited[path] {
			t.Errorf("walk did not return %q", path)
		}
	}
}

func TestGetattrlistbulkWalkDirectoryDoesNotSwallowFramingCallbackError(t *testing.T) {
	root := t.TempDir()
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", root, err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("Close(%q) error = %v", root, err)
		}
	})

	badFrame := make([]byte, 8)
	binary.LittleEndian.PutUint32(badFrame[:4], uint32(len(badFrame)))
	readCalls := 0
	reader := func(
		_ int,
		_ uint32,
		_ uint32,
		_ uint32,
		buffer []byte,
		_ uint64,
	) (int, error) {
		readCalls++
		copy(buffer, badFrame)
		return 1, nil
	}
	wantErr := errors.New("stop after reported framing error")
	err = getattrlistbulkWalkDirectory(
		root,
		fd,
		make([]byte, filesystemBulkBufferBytes),
		func(_ string, _ fs.DirEntry, walkErr error) error {
			if walkErr == nil {
				t.Fatal("callback error = nil, want framing error")
			}
			return wantErr
		},
		reader,
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("getattrlistbulkWalkDirectory() error = %v, want %v", err, wantErr)
	}
	if got, want := readCalls, 1; got != want {
		t.Errorf("reader calls = %d, want %d after callback failure", got, want)
	}
}

func TestParseFilesystemBulkEntriesRejectsMalformedRecords(t *testing.T) {
	valid := filesystemBulkTestRecord(t, "entry", filesystemVnodeRegular)
	tests := []struct {
		name      string
		buffer    []byte
		count     int
		mutate    func([]byte)
		wantError string
	}{
		{
			name:      "no entries",
			buffer:    valid,
			count:     0,
			wantError: "entry count must be positive",
		},
		{
			name:      "negative entry count",
			buffer:    valid,
			count:     -1,
			wantError: "entry count must be positive",
		},
		{
			name:      "missing record length",
			buffer:    []byte{1, 2, 3},
			count:     1,
			wantError: "record 0 has no length field",
		},
		{
			name:      "short record",
			buffer:    make([]byte, 16),
			count:     1,
			mutate:    func(data []byte) { binary.LittleEndian.PutUint32(data[:4], 16) },
			wantError: "is smaller than fixed data length",
		},
		{
			name:      "record exceeds buffer",
			buffer:    slices.Clone(valid),
			count:     1,
			mutate:    func(data []byte) { binary.LittleEndian.PutUint32(data[:4], uint32(len(data)+1)) },
			wantError: "exceeds remaining buffer length",
		},
		{
			name:   "record has only four-byte alignment",
			buffer: slices.Clone(valid[:len(valid)-4]),
			count:  1,
			mutate: func(data []byte) {
				binary.LittleEndian.PutUint32(data[:4], uint32(len(data)))
			},
			wantError: "is not eight-byte aligned",
		},
		{
			name:      "name offset before variable data",
			buffer:    slices.Clone(valid),
			count:     1,
			mutate:    func(data []byte) { binary.LittleEndian.PutUint32(data[28:32], 1) },
			wantError: "name offset 1 is outside record data",
		},
		{
			name:      "name length exceeds record",
			buffer:    slices.Clone(valid),
			count:     1,
			mutate:    func(data []byte) { binary.LittleEndian.PutUint32(data[32:36], uint32(len(data))) },
			wantError: "name length",
		},
		{
			name:      "name is not terminated",
			buffer:    slices.Clone(valid),
			count:     1,
			mutate:    func(data []byte) { data[filesystemBulkFixedBytes+len("entry")] = 'x' },
			wantError: "name is not NUL-terminated",
		},
		{
			name:      "name has embedded NUL",
			buffer:    slices.Clone(valid),
			count:     1,
			mutate:    func(data []byte) { data[filesystemBulkFixedBytes+1] = 0 },
			wantError: "name contains an embedded NUL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.mutate != nil {
				tt.mutate(tt.buffer)
			}
			_, err := parseFilesystemBulkEntries(tt.buffer, tt.count)
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("parseFilesystemBulkEntries() error = %v, want text %q", err, tt.wantError)
			}
		})
	}
}

func TestParseFilesystemBulkEntriesReportsSemanticErrorAndContinues(t *testing.T) {
	first := filesystemBulkTestRecord(t, "first", filesystemVnodeRegular)
	invalid := filesystemBulkTestRecord(t, "invalid", filesystemVnodeRegular)
	returnedCommon := binary.LittleEndian.Uint32(invalid[4:8])
	binary.LittleEndian.PutUint32(invalid[4:8], returnedCommon&^uint32(unix.ATTR_CMN_NAME))
	last := filesystemBulkTestRecord(t, "last", filesystemVnodeRegular)
	buffer := append(append(slices.Clone(first), invalid...), last...)

	entries, err := parseFilesystemBulkEntries(buffer, 3)
	if err == nil || !strings.Contains(err.Error(), "record 1: required name attribute is unavailable") {
		t.Fatalf("parseFilesystemBulkEntries() error = %v, want record 1 semantic error", err)
	}
	gotNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		gotNames = append(gotNames, entry.Name())
	}
	if got, want := gotNames, []string{"first", "last"}; !slices.Equal(got, want) {
		t.Errorf("parsed names = %v, want %v", got, want)
	}
}

func TestParseFilesystemBulkEntryUsesReturnedAttributeMasks(t *testing.T) {
	record := filesystemBulkTestRecord(t, "entry", filesystemVnodeRegular)
	returnedCommon := uint32(unix.ATTR_CMN_RETURNED_ATTRS | unix.ATTR_CMN_NAME | unix.ATTR_CMN_FILEID | unix.ATTR_CMN_GEN_COUNT | unix.ATTR_CMN_ACCESSMASK)
	binary.LittleEndian.PutUint32(record[4:8], returnedCommon)
	binary.LittleEndian.PutUint32(record[12:16], 0)
	binary.LittleEndian.PutUint32(record[16:20], filesystemBulkFileAttributes)
	binary.LittleEndian.PutUint32(record[124:128], 0)

	entry, err := parseFilesystemBulkEntry(record)
	if err != nil {
		t.Fatalf("parseFilesystemBulkEntry() error = %v", err)
	}
	metadata := entry.metadata
	if !metadata.Has(collection.FilesystemMetadataInode) {
		t.Error("inode is unavailable, want available from the returned mask")
	}
	if metadata.Has(collection.FilesystemMetadataUID) || !metadata.Has(collection.FilesystemMetadataLogicalSize) {
		t.Errorf("metadata fields = %v, want omitted UID and returned file logical size", metadata.AvailableFields())
	}
	if metadata.Has(collection.FilesystemMetadataWriteGeneration) {
		t.Error("zero write generation is available, want unavailable because zero is invalid")
	}
	if metadata.Has(collection.FilesystemMetadataObjectType) {
		t.Error("object type is available, want unavailable from the returned mask")
	}
	if got, ok := metadata.AccessMask(); !ok || got != 0o640 {
		t.Errorf("AccessMask() = (%#o, %t), want (0640, true)", got, ok)
	}
	if metadata.Has(collection.FilesystemMetadataMode) {
		t.Error("mode is available without an object type")
	}
	if !metadata.Has(collection.FilesystemMetadataLinkCount | collection.FilesystemMetadataLogicalSize) {
		t.Errorf("metadata fields = %v, want returned file link count and logical size", metadata.AvailableFields())
	}
	if got, want := entry.Type(), fs.ModeIrregular; got != want {
		t.Errorf("entry Type() = %v, want %v", got, want)
	}
	if !strings.Contains(entry.observationError, "object type unavailable") {
		t.Errorf("observation error = %q, want object type unavailable", entry.observationError)
	}

	binary.LittleEndian.PutUint32(record[124:128], 9)
	entry, err = parseFilesystemBulkEntry(record)
	if err != nil {
		t.Fatalf("parseFilesystemBulkEntry() with generation error = %v", err)
	}
	if got, ok := entry.metadata.WriteGeneration(); !ok || got != 9 {
		t.Errorf("WriteGeneration() = (%d, %t), want (9, true)", got, ok)
	}

	record = filesystemBulkTestRecord(t, "entry", filesystemVnodeDirectory)
	binary.LittleEndian.PutUint32(record[4:8], returnedCommon)
	binary.LittleEndian.PutUint32(record[12:16], filesystemBulkDirectoryAttributes)
	binary.LittleEndian.PutUint32(record[16:20], 0)
	entry, err = parseFilesystemBulkEntry(record)
	if err != nil {
		t.Fatalf("parseFilesystemBulkEntry() with directory group error = %v", err)
	}
	if !entry.IsDir() {
		t.Errorf("entry Type() = %v, want directory inferred from the returned directory group", entry.Type())
	}
	if !entry.metadata.Has(collection.FilesystemMetadataLinkCount | collection.FilesystemMetadataLogicalSize) {
		t.Errorf("metadata fields = %v, want returned directory link count and logical size", entry.metadata.AvailableFields())
	}
}

func TestParseFilesystemBulkEntryKeepsReturnedGroupFieldsIndependently(t *testing.T) {
	tests := []struct {
		name              string
		returnedDirectory uint32
		returnedFile      uint32
		wantDirectory     bool
		wantLinkCount     bool
		wantLogicalSize   bool
	}{
		{
			name:              "directory link count",
			returnedDirectory: filesystemAttrDirLinkCount,
			wantDirectory:     true,
			wantLinkCount:     true,
		},
		{
			name:            "file logical size",
			returnedFile:    unix.ATTR_FILE_DATALENGTH,
			wantLogicalSize: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objectType := uint32(filesystemVnodeRegular)
			if tt.wantDirectory {
				objectType = filesystemVnodeDirectory
			}
			record := filesystemBulkTestRecord(t, "entry", objectType)
			returnedCommon := binary.LittleEndian.Uint32(record[4:8])
			binary.LittleEndian.PutUint32(record[4:8], returnedCommon&^uint32(unix.ATTR_CMN_OBJTYPE))
			binary.LittleEndian.PutUint32(record[12:16], tt.returnedDirectory)
			binary.LittleEndian.PutUint32(record[16:20], tt.returnedFile)

			entry, err := parseFilesystemBulkEntry(record)
			if err != nil {
				t.Fatalf("parseFilesystemBulkEntry() error = %v", err)
			}
			if got := entry.IsDir(); got != tt.wantDirectory {
				t.Errorf("IsDir() = %t, want %t", got, tt.wantDirectory)
			}
			if got := entry.metadata.Has(collection.FilesystemMetadataLinkCount); got != tt.wantLinkCount {
				t.Errorf("link count availability = %t, want %t", got, tt.wantLinkCount)
			}
			if got := entry.metadata.Has(collection.FilesystemMetadataLogicalSize); got != tt.wantLogicalSize {
				t.Errorf("logical size availability = %t, want %t", got, tt.wantLogicalSize)
			}
		})
	}
}

func TestFilesystemMetadataWithFstatatClassificationNeedsBulkAccessMaskForMode(t *testing.T) {
	metadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{UID: 501},
		0,
		0,
		collection.FilesystemMetadataUID,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}

	classified, err := filesystemMetadataWithFstatatClassification(metadata, unix.Stat_t{Mode: unix.S_IFREG | 0o640})
	if err != nil {
		t.Fatalf("filesystemMetadataWithFstatatClassification() error = %v", err)
	}
	if got, want := classified.Source(), filesystemBulkFallbackMetadataSource; got != want {
		t.Errorf("metadata source = %q, want %q", got, want)
	}
	if objectType, available := classified.ObjectType(); !available || objectType != filesystemVnodeRegular {
		t.Errorf("ObjectType() = (%d, %t), want (%d, true)", objectType, available, filesystemVnodeRegular)
	}
	if classified.Has(collection.FilesystemMetadataMode) {
		t.Error("mode is available without a bulk access mask")
	}
	if classified.Has(collection.FilesystemMetadataAccessMask) {
		t.Error("access mask is available when the bulk observation omitted it")
	}
	if got := classified.Identity().UID; got != 501 {
		t.Errorf("UID = %d, want preserved bulk value 501", got)
	}
}

func assertFilesystemFallbackClassification(t *testing.T, metadata collection.FilesystemMetadata, stat unix.Stat_t) {
	t.Helper()
	if got, want := metadata.Source(), filesystemBulkFallbackMetadataSource; got != want {
		t.Errorf("metadata source = %q, want %q", got, want)
	}
	if objectType, available := metadata.ObjectType(); !available || objectType != filesystemVnodeFromUnixMode(stat.Mode) {
		t.Errorf(
			"ObjectType() = (%d, %t), want (%d, true)",
			objectType,
			available,
			filesystemVnodeFromUnixMode(stat.Mode),
		)
	}
	accessMask, accessMaskAvailable := metadata.AccessMask()
	if !accessMaskAvailable {
		t.Fatal("fallback metadata access mask is unavailable")
	}
	if !metadata.Has(collection.FilesystemMetadataMode) {
		t.Fatal("fallback metadata mode is unavailable with a bulk access mask")
	}
	if got, want := metadata.Identity().Mode, uint32(stat.Mode)&uint32(unix.S_IFMT)|accessMask; got != want {
		t.Errorf("mode = %#o, want fallback type with bulk access mask %#o", got, want)
	}
}

func assertFilesystemFallbackPreservesBulkFields(
	t *testing.T,
	before collection.FilesystemMetadata,
	after collection.FilesystemMetadata,
) {
	t.Helper()
	beforeEvidence := before.Evidence()
	afterEvidence := after.Evidence()
	for key, want := range beforeEvidence {
		switch key {
		case "source", "object_type", "mode":
			continue
		}
		if got := afterEvidence[key]; !reflect.DeepEqual(got, want) {
			t.Errorf("metadata %s = %#v, want preserved bulk value %#v", key, got, want)
		}
	}
}

func assertFilesystemBulkMetadataParity(t *testing.T, metadata collection.FilesystemMetadata, stat unix.Stat_t) {
	t.Helper()
	if got, want := metadata.Source(), "getattrlistbulk"; got != want {
		t.Errorf("metadata source = %q, want %q", got, want)
	}
	required := collection.FilesystemMetadataDevice |
		collection.FilesystemMetadataInode |
		collection.FilesystemMetadataObjectType |
		collection.FilesystemMetadataAccessMask |
		collection.FilesystemMetadataMode |
		collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID |
		collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize |
		collection.FilesystemMetadataFlags |
		collection.FilesystemMetadataAccessTime |
		collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime |
		collection.FilesystemMetadataBirthTime
	if !metadata.Has(required) {
		t.Errorf("available fields = %v, want all requested stat-compatible fields", metadata.AvailableFields())
	}
	if metadata.Has(collection.FilesystemMetadataStatGeneration) {
		t.Error("stat generation is available, but getattrlistbulk does not supply stat.st_gen")
	}

	got := metadata.Identity()
	want := fileIdentityFromStat(stat)
	if metadata.Has(collection.FilesystemMetadataDevice) && got.Device != want.Device {
		t.Errorf("device = %d, want %d", got.Device, want.Device)
	}
	if metadata.Has(collection.FilesystemMetadataInode) && got.Inode != want.Inode {
		t.Errorf("inode = %d, want %d", got.Inode, want.Inode)
	}
	if metadata.Has(collection.FilesystemMetadataMode) && got.Mode != want.Mode {
		t.Errorf("mode = %#o, want %#o", got.Mode, want.Mode)
	}
	if accessMask, ok := metadata.AccessMask(); !ok || accessMask != uint32(stat.Mode)&^uint32(unix.S_IFMT) {
		t.Errorf(
			"AccessMask() = (%#o, %t), want (%#o, true)",
			accessMask,
			ok,
			uint32(stat.Mode)&^uint32(unix.S_IFMT),
		)
	}
	if metadata.Has(collection.FilesystemMetadataLinkCount) {
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			// ATTR_DIR_LINKCOUNT excludes the historical dot entries. Its value
			// does not have to equal stat.st_nlink.
			if got.LinkCount == 0 {
				t.Error("directory link count = 0, want a positive native value")
			}
		} else if got.LinkCount != want.LinkCount {
			t.Errorf("link count = %d, want %d", got.LinkCount, want.LinkCount)
		}
	}
	if metadata.Has(collection.FilesystemMetadataUID) && got.UID != want.UID {
		t.Errorf("UID = %d, want %d", got.UID, want.UID)
	}
	if metadata.Has(collection.FilesystemMetadataGID) && got.GID != want.GID {
		t.Errorf("GID = %d, want %d", got.GID, want.GID)
	}
	if metadata.Has(collection.FilesystemMetadataLogicalSize) && got.Size != want.Size {
		t.Errorf("logical size = %d, want %d", got.Size, want.Size)
	}
	if metadata.Has(collection.FilesystemMetadataFlags) && got.Flags != want.Flags {
		t.Errorf("flags = %#x, want %#x", got.Flags, want.Flags)
	}
	if metadata.Has(collection.FilesystemMetadataAccessTime) && (got.ATimeSec != want.ATimeSec || got.ATimeNsec != want.ATimeNsec) {
		t.Errorf("access time = (%d, %d), want (%d, %d)", got.ATimeSec, got.ATimeNsec, want.ATimeSec, want.ATimeNsec)
	}
	if metadata.Has(collection.FilesystemMetadataModificationTime) && (got.MTimeSec != want.MTimeSec || got.MTimeNsec != want.MTimeNsec) {
		t.Errorf("modification time = (%d, %d), want (%d, %d)", got.MTimeSec, got.MTimeNsec, want.MTimeSec, want.MTimeNsec)
	}
	if metadata.Has(collection.FilesystemMetadataChangeTime) && (got.CTimeSec != want.CTimeSec || got.CTimeNsec != want.CTimeNsec) {
		t.Errorf("change time = (%d, %d), want (%d, %d)", got.CTimeSec, got.CTimeNsec, want.CTimeSec, want.CTimeNsec)
	}
	if metadata.Has(collection.FilesystemMetadataBirthTime) && (got.BTimeSec != want.BTimeSec || got.BTimeNsec != want.BTimeNsec) {
		t.Errorf("birth time = (%d, %d), want (%d, %d)", got.BTimeSec, got.BTimeNsec, want.BTimeSec, want.BTimeNsec)
	}
	if objectType, ok := metadata.ObjectType(); !ok || objectType != filesystemVnodeFromUnixMode(stat.Mode) {
		t.Errorf("ObjectType() = (%d, %t), want (%d, true)", objectType, ok, filesystemVnodeFromUnixMode(stat.Mode))
	}
	if generation, ok := metadata.WriteGeneration(); ok && generation == 0 {
		t.Error("WriteGeneration() is available with invalid value zero")
	}
}

func filesystemBulkTestRecord(t *testing.T, name string, objectType uint32) []byte {
	t.Helper()
	recordLength := filesystemBulkFixedBytes + len(name) + 1
	fixedBytes := filesystemBulkFixedBytes
	if objectType == filesystemVnodeDirectory {
		fixedBytes += 4
		recordLength += 4
	}
	recordLength = (recordLength + 7) &^ 7
	record := make([]byte, recordLength)
	binary.LittleEndian.PutUint32(record[0:4], uint32(recordLength))
	binary.LittleEndian.PutUint32(record[4:8], filesystemBulkCommonAttributes)
	if objectType == filesystemVnodeDirectory {
		binary.LittleEndian.PutUint32(record[12:16], filesystemBulkDirectoryAttributes)
	} else {
		binary.LittleEndian.PutUint32(record[16:20], filesystemBulkFileAttributes)
	}
	binary.LittleEndian.PutUint32(record[28:32], uint32(fixedBytes-28))
	binary.LittleEndian.PutUint32(record[32:36], uint32(len(name)+1))
	binary.LittleEndian.PutUint32(record[36:40], 7)
	binary.LittleEndian.PutUint32(record[40:44], objectType)
	for offset, value := range map[int][2]uint64{
		44: {101, 1},
		60: {102, 2},
		76: {103, 3},
		92: {104, 4},
	} {
		binary.LittleEndian.PutUint64(record[offset:offset+8], value[0])
		binary.LittleEndian.PutUint64(record[offset+8:offset+16], value[1])
	}
	binary.LittleEndian.PutUint32(record[108:112], 501)
	binary.LittleEndian.PutUint32(record[112:116], 20)
	binary.LittleEndian.PutUint32(record[116:120], 0o640)
	binary.LittleEndian.PutUint32(record[120:124], 2)
	binary.LittleEndian.PutUint32(record[124:128], 8)
	binary.LittleEndian.PutUint64(record[128:136], 42)
	binary.LittleEndian.PutUint32(record[136:140], 3)
	binary.LittleEndian.PutUint64(record[fixedBytes-8:fixedBytes], 99)
	copy(record[fixedBytes:], name)
	return record
}
