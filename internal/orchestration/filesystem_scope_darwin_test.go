// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

func TestFilesystemTimelineNestedBoundaryStaysExcluded(t *testing.T) {
	kinds := []struct {
		name string
		kind filesystemTimelineBoundaryKind
	}{
		{name: "mount", kind: filesystemTimelineBoundaryMount},
		{name: "firmlink", kind: filesystemTimelineBoundaryFirmlink},
	}
	for _, outerPath := range []string{"/excluded", "/"} {
		for _, outer := range kinds {
			for _, inner := range kinds {
				t.Run(outerPath+"/"+outer.name+"/"+inner.name, func(t *testing.T) {
					innerPath := filepath.Join(outerPath, "nested")
					scope := filesystemTimelineScope{}
					scope.addBoundary(outerPath, outer.kind)
					scope.addBoundary(innerPath, inner.kind)
					observe, descend, kind := scope.disposition(outerPath)
					if !observe || descend || kind != outer.kind {
						t.Fatalf("outer boundary = (%v, %v, %v), want visible without descent", observe, descend, kind)
					}
					for _, path := range []string{innerPath, filepath.Join(innerPath, "file")} {
						observe, descend, _ := scope.disposition(path)
						if observe || descend {
							t.Errorf("disposition(%q) = (%v, %v), want hidden below excluded ancestor", path, observe, descend)
						}
					}
					if outerPath != "/" {
						observe, descend, _ := scope.disposition("/excluded-sibling")
						if !observe || !descend {
							t.Error("unrelated sibling must remain in scope")
						}
					}
				})
			}
		}
	}
}

func TestDiscoverFilesystemTimelineScope(t *testing.T) {
	const (
		logicalUsers = "/Users"
		dataUsers    = "/System/Volumes/Data/Users"
		logicalHome  = "/home"
		dataHome     = "/System/Volumes/Data/home"
	)
	identities := map[string]collection.FileIdentity{
		logicalUsers: {Device: 7, Inode: 100},
		dataUsers:    {Device: 7, Inode: 100},
		logicalHome:  {Device: 7, Inode: 200},
		dataHome:     {Device: 7, Inode: 200},
	}
	scope, issues := discoverFilesystemTimelineScope(t.Context(), filesystemTimelineScopeOperations{
		mounts: func() ([]filesystemMountInfo, error) {
			return []filesystemMountInfo{
				{path: "/", source: "com.apple.os.update-test@/dev/disk3s1s1", filesystem: "apfs", flags: unix.MNT_LOCAL},
				{path: filesystemDataRoot, source: "/dev/disk3s5", filesystem: "apfs", flags: unix.MNT_LOCAL},
				{path: dataHome, source: "map auto_home", filesystem: "autofs"},
				{path: "/dev", source: "devfs", filesystem: "devfs", flags: unix.MNT_LOCAL},
				{path: "/Volumes/Image", source: "/dev/disk8s1", filesystem: "apfs", flags: unix.MNT_LOCAL},
			}, nil
		},
		readFile: func(path string) ([]byte, error) {
			if path != filesystemFirmlinksPath {
				t.Fatalf("read path = %q, want %q", path, filesystemFirmlinksPath)
			}
			return []byte("/Users\tUsers\n/home\thome\n"), nil
		},
		lstat: func(path string) (collection.FilesystemMetadata, os.FileMode, error) {
			identity, ok := identities[path]
			if !ok {
				return collection.FilesystemMetadata{}, 0, errors.New("unexpected path")
			}
			metadata, err := collection.NewFilesystemMetadata(
				"lstat",
				identity,
				filesystemVnodeDirectory,
				0,
				collection.FilesystemMetadataDevice|collection.FilesystemMetadataInode|collection.FilesystemMetadataObjectType,
			)
			return metadata, os.ModeDir, err
		},
	})
	if len(issues) != 0 {
		t.Fatalf("scope issues = %+v, want none", issues)
	}

	tests := []struct {
		path         string
		wantObserve  bool
		wantDescend  bool
		wantBoundary filesystemTimelineBoundaryKind
	}{
		{path: "/", wantObserve: true, wantDescend: true},
		{path: logicalUsers, wantObserve: true, wantDescend: true},
		{path: dataUsers, wantObserve: true, wantDescend: false, wantBoundary: filesystemTimelineBoundaryFirmlink},
		{path: dataUsers + "/example", wantObserve: false, wantDescend: false, wantBoundary: filesystemTimelineBoundaryFirmlink},
		{path: filesystemDataRoot, wantObserve: true, wantDescend: true},
		{path: "/dev", wantObserve: true, wantDescend: false, wantBoundary: filesystemTimelineBoundaryMount},
		{path: "/dev/null", wantObserve: false, wantDescend: false, wantBoundary: filesystemTimelineBoundaryMount},
		{path: dataHome, wantObserve: true, wantDescend: false, wantBoundary: filesystemTimelineBoundaryMount},
		{path: logicalHome, wantObserve: true, wantDescend: false, wantBoundary: filesystemTimelineBoundaryMount},
		{path: "/Volumes/Image/file", wantObserve: false, wantDescend: false, wantBoundary: filesystemTimelineBoundaryMount},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			observe, descend, boundary := scope.disposition(test.path)
			if observe != test.wantObserve || descend != test.wantDescend || boundary != test.wantBoundary {
				t.Errorf(
					"disposition(%q) = (%t, %t, %d), want (%t, %t, %d)",
					test.path,
					observe,
					descend,
					boundary,
					test.wantObserve,
					test.wantDescend,
					test.wantBoundary,
				)
			}
		})
	}
	if got, want := scope.logicalRoutingRoot(dataUsers+"/alice/project"), logicalUsers+"/alice/project"; got != want {
		t.Errorf("logicalRoutingRoot(Data path) = %q, want %q", got, want)
	}
	if got, want := scope.logicalRoutingRoot(filesystemDataRoot+"/unique"), filesystemDataRoot+"/unique"; got != want {
		t.Errorf("logicalRoutingRoot(unique Data path) = %q, want unchanged %q", got, want)
	}
}

func TestDiscoverFilesystemTimelineScopeDoesNotSuppressUnverifiedFirmlink(t *testing.T) {
	scope, issues := discoverFilesystemTimelineScope(t.Context(), filesystemTimelineScopeOperations{
		mounts: func() ([]filesystemMountInfo, error) {
			return []filesystemMountInfo{{
				path: "/", source: "/dev/disk3s1s1", filesystem: "apfs", flags: unix.MNT_LOCAL,
			}}, nil
		},
		readFile: func(string) ([]byte, error) { return []byte("/Users\tUsers\n"), nil },
		lstat: func(string) (collection.FilesystemMetadata, os.FileMode, error) {
			return collection.FilesystemMetadata{}, 0, os.ErrNotExist
		},
	})
	if len(issues) != 1 || issues[0].Kind != collection.FilesystemIssueStat {
		t.Fatalf("scope issues = %+v, want one stat issue", issues)
	}
	observe, descend, boundary := scope.disposition("/System/Volumes/Data/Users/example")
	if !observe || !descend || boundary != filesystemTimelineBoundaryNone {
		t.Errorf("unverified Data target disposition = (%t, %t, %d), want included", observe, descend, boundary)
	}
}

func TestDiscoverFilesystemTimelineScopeStopsAtRootWhenMountSnapshotFails(t *testing.T) {
	scope, issues := discoverFilesystemTimelineScope(t.Context(), filesystemTimelineScopeOperations{
		mounts: func() ([]filesystemMountInfo, error) { return nil, errors.New("mount failure") },
	})
	if len(issues) != 1 || issues[0].Kind != collection.FilesystemIssueRootDiscovery {
		t.Fatalf("scope issues = %+v, want one root-discovery issue", issues)
	}
	rootObserve, rootDescend, _ := scope.disposition("/")
	childObserve, childDescend, _ := scope.disposition("/Users")
	if !rootObserve || rootDescend || childObserve || childDescend {
		t.Errorf(
			"root/child dispositions = (%t, %t) and (%t, %t), want root boundary only",
			rootObserve,
			rootDescend,
			childObserve,
			childDescend,
		)
	}
}

func TestFilesystemDiskFamily(t *testing.T) {
	tests := map[string]string{
		"/dev/disk3s5": "/dev/disk3",
		"com.apple.os.update-test@/dev/disk12s1s1": "/dev/disk12",
		"map auto_home": "",
		"/dev/disk":     "",
	}
	for source, want := range tests {
		if got := filesystemDiskFamily(source); got != want {
			t.Errorf("filesystemDiskFamily(%q) = %q, want %q", source, got, want)
		}
	}
}

func TestParseFilesystemFirmlinksSurfacesMalformedLines(t *testing.T) {
	firmlinks, issues := parseFilesystemFirmlinks([]byte(
		"# comment\n/Users\tUsers\ninvalid\n/private\t../private\n",
	))
	if len(firmlinks) != 1 || firmlinks[0].logicalPath != "/Users" || firmlinks[0].dataPath != "/System/Volumes/Data/Users" {
		t.Errorf("firmlinks = %+v, want one Users mapping", firmlinks)
	}
	if len(issues) != 2 {
		t.Errorf("issues = %+v, want two parse issues", issues)
	}
}
