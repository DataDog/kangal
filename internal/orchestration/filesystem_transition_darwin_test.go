// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/collection"
)

// Real temporary directories supply stat/open behavior. Only the bulk transition
// marker and its underlying inode are synthetic; no mount or firmlink is made.
func TestFilesystemTransitionTraversal(t *testing.T) {
	for _, marker := range []string{"firmlink", "mount", "unmarked"} {
		for _, capacity := range []int{0, 16} {
			for _, change := range []string{"none", "directory", "symlink", "missing", "pruned"} {
				t.Run(fmt.Sprintf("%s/cache%d/%s", marker, capacity, change), func(t *testing.T) {
					root, err := filepath.EvalSymlinks(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					target := filepath.Join(root, "transition")
					writeFilesystemTestFile(t, filepath.Join(target, "evidence"))
					var source unix.Stat_t
					if err := unix.Lstat(target, &source); err != nil {
						t.Fatal(err)
					}
					read := func(fd int, common, dirs, files uint32, buffer []byte, options uint64) (int, error) {
						n, err := bulkattr.Getattrlistbulk(fd, common, dirs, files, buffer, options)
						offset := 0
						for range n {
							length := int(binary.LittleEndian.Uint32(buffer[offset:]))
							record := buffer[offset : offset+length]
							offset += length
							name, parseErr := parseFilesystemBulkName(record)
							if parseErr != nil {
								return 0, parseErr
							}
							if name != "transition" {
								continue
							}
							binary.LittleEndian.PutUint64(record[128:136], source.Ino+1)
							switch marker {
							case "firmlink":
								flags := binary.LittleEndian.Uint32(record[120:124])
								binary.LittleEndian.PutUint32(record[120:124], flags|filesystemFlagFirmlink)
							case "mount":
								binary.LittleEndian.PutUint32(record[140:144], filesystemDirectoryMountPoint)
							}
							if change == "missing" {
								if err := os.Rename(target, target+"-moved"); err != nil {
									return 0, err
								}
							}
						}
						return n, err
					}
					observed, issues, children := 0, 0, 0
					probes := 0
					sourcePolicy := &filesystemSource{
						rootInterestMasks: map[string]uint8{root: filesystemInterestBit(collection.FilesystemInterestTimeline)},
						consumers:         []*filesystemConsumer{{interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}}},
					}
					if change == "pruned" {
						kind := filesystemTimelineBoundaryMount
						if marker == "firmlink" {
							kind = filesystemTimelineBoundaryFirmlink
						}
						sourcePolicy.timelineScope.addBoundary(target, kind)
					}
					options := filesystemWalkOptions{
						admitTransition: func(path string) bool { return sourcePolicy.anyActiveInterestDescends(root, path) },
						observeTransition: func(ctx context.Context, fd int, entry filesystemBulkDirEntry) (filesystemBulkDirEntry, error) {
							probes++
							return filesystemCaptureTransition(ctx, fd, entry)
						},
					}
					_, err = filesystemWalkWithOptions(t.Context(), root, 1, capacity, func(path string, entry fs.DirEntry, walkErr error) error {
						if path == target {
							bulk := entry.(filesystemBulkDirEntry)
							if bulk.metadata.Identity().Inode != source.Ino+1 {
								t.Error("target identity overwrote bulk evidence")
							}
							if walkErr != nil {
								issues++
								return nil
							}
							observed++
							if change == "pruned" {
								return fs.SkipDir
							}
							if change == "directory" || change == "symlink" {
								if err := os.Rename(target, target+"-moved"); err != nil {
									return err
								}
								if change == "symlink" {
									return os.Symlink(target+"-moved", target)
								}
								return os.Mkdir(target, 0o700)
							}
						}
						if walkErr != nil {
							return walkErr
						}
						if strings.HasPrefix(path, target+"/") {
							children++
						}
						return nil
					}, read, options)
					if err != nil {
						t.Fatal(err)
					}
					wantProbes := 1
					if marker == "unmarked" || change == "pruned" {
						wantProbes = 0
					}
					if probes != wantProbes {
						t.Fatalf("target probes=%d, want %d", probes, wantProbes)
					}
					wantChildren, wantIssues := 0, 1
					if change == "pruned" {
						wantIssues = 0
					}
					if marker != "unmarked" && change == "none" {
						wantChildren, wantIssues = 1, 0
					}
					if children != wantChildren || issues != wantIssues {
						t.Fatalf("children=%d issues=%d observations=%d, want children=%d issues=%d", children, issues, observed, wantChildren, wantIssues)
					}
				})
			}
		}
	}
}

func TestFilesystemTransitionAdmissionUsesActiveInterestUnion(t *testing.T) {
	const root = "/Users/test"
	const boundary = root + "/external"
	timeline := &filesystemConsumer{interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}}
	ide := &filesystemConsumer{interests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}}
	source := &filesystemSource{
		rootInterestMasks: map[string]uint8{root: filesystemInterestBit(collection.FilesystemInterestTimeline) | filesystemInterestBit(collection.FilesystemInterestIDEArtifacts)},
		consumers:         []*filesystemConsumer{timeline, ide},
	}
	source.timelineScope.addBoundary(boundary, filesystemTimelineBoundaryMount)
	if !source.anyActiveInterestDescends(root, boundary) {
		t.Fatal("timeline boundary suppressed permitted IDE descent")
	}
	ide.released.Store(true)
	if source.anyActiveInterestDescends(root, boundary) {
		t.Fatal("released consumer admitted excluded transition")
	}
	if !source.anyActiveInterestDescends(root, root+"/ordinary") {
		t.Fatal("ordinary directory was excluded")
	}
}

func TestFilesystemTransitionIdentityChecks(t *testing.T) {
	entry := filesystemBulkDirEntry{transition: true, targetIdentity: &filesystemDirectoryID{device: 7, inode: 42}}
	for _, test := range []struct {
		name  string
		stat  unix.Stat_t
		valid bool
	}{
		{"same", unix.Stat_t{Dev: 7, Ino: 42, Mode: unix.S_IFDIR}, true},
		{"other device", unix.Stat_t{Dev: 8, Ino: 42, Mode: unix.S_IFDIR}, false},
		{"other inode", unix.Stat_t{Dev: 7, Ino: 43, Mode: unix.S_IFDIR}, false},
		{"not directory", unix.Stat_t{Dev: 7, Ino: 42, Mode: unix.S_IFLNK}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateFilesystemEntryIdentity(entry, test.stat, "fstat"); (err == nil) != test.valid {
				t.Fatalf("validation = %v, valid=%v", err, test.valid)
			}
		})
	}
	entry.targetIdentity = nil
	if err := validateFilesystemEntryIdentity(entry, unix.Stat_t{}, "fstat"); err == nil {
		t.Fatal("missing target identity accepted")
	}
}

func TestFilesystemTransitionReturnedMasks(t *testing.T) {
	for _, marker := range []string{"firmlink", "mount"} {
		for _, available := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/available%v", marker, available), func(t *testing.T) {
				record := filesystemBulkTestRecord(t, "entry", filesystemVnodeDirectory)
				if marker == "firmlink" {
					binary.LittleEndian.PutUint32(record[120:124], filesystemFlagFirmlink)
					if !available {
						binary.LittleEndian.PutUint32(record[4:8], filesystemBulkCommonAttributes&^uint32(unix.ATTR_CMN_FLAGS))
					}
				} else {
					binary.LittleEndian.PutUint32(record[140:144], filesystemDirectoryMountPoint)
					if !available {
						binary.LittleEndian.PutUint32(record[12:16], filesystemBulkDirectoryAttributes&^uint32(filesystemAttrDirMountStatus))
					}
				}
				entry, err := parseFilesystemBulkEntry(record)
				if err != nil {
					t.Fatal(err)
				}
				if entry.transition != available {
					t.Fatalf("transition=%v, want %v", entry.transition, available)
				}
				if entry.metadata.Identity().Size != 99 {
					t.Fatal("directory size decoded at wrong offset")
				}
			})
		}
	}
}

func TestFilesystemBulkUnavailableTypeDoesNotChangeLayout(t *testing.T) {
	record := filesystemBulkTestRecord(t, "file", filesystemVnodeRegular)
	binary.LittleEndian.PutUint32(record[4:8], filesystemBulkCommonAttributes&^uint32(unix.ATTR_CMN_OBJTYPE))
	binary.LittleEndian.PutUint32(record[40:44], filesystemVnodeDirectory)
	entry, err := parseFilesystemBulkEntry(record)
	if err != nil {
		t.Fatal(err)
	}
	if entry.IsDir() || entry.metadata.Identity().Size != 99 {
		t.Fatalf("unavailable type changed file layout: %+v", entry)
	}
}
