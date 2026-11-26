// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
)

const (
	filesystemFirmlinksPath = "/usr/share/firmlinks"
	filesystemDataRoot      = "/System/Volumes/Data"
)

type filesystemTimelineBoundaryKind uint8

const (
	filesystemTimelineBoundaryNone filesystemTimelineBoundaryKind = iota
	filesystemTimelineBoundaryMount
	filesystemTimelineBoundaryFirmlink
)

type filesystemTimelineScope struct {
	boundaries map[string]filesystemTimelineBoundaryKind
	firmlinks  []filesystemFirmlink
}

// disposition reports whether the timeline route observes path and descends
// through it. An excluded boundary remains evidence, while its descendants do
// not enter the timeline route even when another filesystem interest keeps the
// physical walk open.
func (s filesystemTimelineScope) disposition(path string) (bool, bool, filesystemTimelineBoundaryKind) {
	path = filepath.Clean(path)
	current := path
	boundary := filesystemTimelineBoundaryNone
	for {
		if kind, ok := s.boundaries[current]; ok {
			if current != path {
				return false, false, kind
			}
			// A boundary is visible only when no excluded ancestor contains it.
			// Another consumer can keep the physical walk open below that ancestor.
			boundary = kind
		}
		if current == string(filepath.Separator) {
			break
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return true, boundary == filesystemTimelineBoundaryNone, boundary
}

func (s *filesystemTimelineScope) addBoundary(path string, kind filesystemTimelineBoundaryKind) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || kind == filesystemTimelineBoundaryNone {
		return
	}
	if s.boundaries == nil {
		s.boundaries = make(map[string]filesystemTimelineBoundaryKind)
	}
	// A mount boundary is more specific evidence than a duplicate firmlink
	// boundary when both policies name the same path.
	if existing := s.boundaries[path]; existing == filesystemTimelineBoundaryMount {
		return
	}
	s.boundaries[path] = kind
}

// logicalRoutingRoot translates a Data-side firmlink spelling to the verified
// logical spelling. Explicit user or npm partitions must use the logical path;
// otherwise directory-identity partitioning can move the timeline walk onto a
// Data-side subtree that the duplicate-suppression policy then excludes.
func (s filesystemTimelineScope) logicalRoutingRoot(path string) string {
	path = filepath.Clean(path)
	bestPath := path
	bestDataPathLength := -1
	for _, firmlink := range s.firmlinks {
		translated, ok := translateFilesystemBoundary(path, firmlink.dataPath, firmlink.logicalPath)
		if !ok || len(firmlink.dataPath) <= bestDataPathLength {
			continue
		}
		bestPath = translated
		bestDataPathLength = len(firmlink.dataPath)
	}
	return bestPath
}

type filesystemMountInfo struct {
	path       string
	source     string
	filesystem string
	flags      uint32
}

type filesystemFirmlink struct {
	logicalPath string
	dataPath    string
}

type filesystemTimelineScopeOperations struct {
	mounts   func() ([]filesystemMountInfo, error)
	readFile func(string) ([]byte, error)
	lstat    func(string) (collection.FilesystemMetadata, os.FileMode, error)
}

func defaultFilesystemTimelineScope(ctx context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
	return discoverFilesystemTimelineScope(ctx, filesystemTimelineScopeOperations{
		mounts:   func() ([]filesystemMountInfo, error) { return currentFilesystemMounts(ctx) },
		readFile: os.ReadFile,
		lstat:    lstatFilesystemCandidate,
	})
}

func discoverFilesystemTimelineScope(
	ctx context.Context,
	operations filesystemTimelineScopeOperations,
) (filesystemTimelineScope, []collection.FilesystemIssue) {
	scope := filesystemTimelineScope{boundaries: make(map[string]filesystemTimelineBoundaryKind)}
	var issues []collection.FilesystemIssue
	if err := context.Cause(ctx); err != nil {
		return scope, []collection.FilesystemIssue{{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  string(filepath.Separator),
			Error: err.Error(),
		}}
	}

	mounts, err := operations.mounts()
	if err != nil {
		// Without a mount snapshot, a broad walk can enter an unrelated or
		// network filesystem. Keep only the root boundary and make the loss
		// explicit instead of allowing an unbounded external traversal.
		scope.addBoundary(string(filepath.Separator), filesystemTimelineBoundaryMount)
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  string(filepath.Separator),
			Error: fmt.Sprintf("discover mounted filesystems: %v", err),
		})
		return scope, issues
	}

	rootFamily := ""
	for _, mount := range mounts {
		if filepath.Clean(mount.path) == string(filepath.Separator) {
			rootFamily = filesystemDiskFamily(mount.source)
			break
		}
	}
	if rootFamily == "" {
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  string(filepath.Separator),
			Error: "identify startup disk family from root mount",
		})
	}

	for _, mount := range mounts {
		path := filepath.Clean(mount.path)
		if path == string(filepath.Separator) {
			continue
		}
		if rootFamily != "" &&
			mount.filesystem == "apfs" &&
			mount.flags&unix.MNT_LOCAL != 0 &&
			filesystemDiskFamily(mount.source) == rootFamily {
			continue
		}
		scope.addBoundary(path, filesystemTimelineBoundaryMount)
	}

	firmlinkData, err := operations.readFile(filesystemFirmlinksPath)
	if err != nil {
		// Do not suppress an unverified Data path. Possible duplicate evidence is
		// safer than silently losing a unique Data-only path.
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  filesystemFirmlinksPath,
			Error: fmt.Sprintf("read firmlink map: %v", err),
		})
		return scope, issues
	}

	firmlinks, parseIssues := parseFilesystemFirmlinks(firmlinkData)
	issues = append(issues, parseIssues...)
	validated := make([]filesystemFirmlink, 0, len(firmlinks))
	for _, firmlink := range firmlinks {
		if err := context.Cause(ctx); err != nil {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  firmlink.dataPath,
				Error: err.Error(),
			})
			break
		}
		logicalMetadata, logicalMode, logicalErr := operations.lstat(firmlink.logicalPath)
		dataMetadata, dataMode, dataErr := operations.lstat(firmlink.dataPath)
		if logicalErr != nil || dataErr != nil || !logicalMode.IsDir() || !dataMode.IsDir() {
			kind := collection.FilesystemIssueStat
			errorText := filesystemFirmlinkValidationError(
				logicalErr,
				dataErr,
				logicalMode.IsDir(),
				dataMode.IsDir(),
			)
			// /usr/share/firmlinks lists entries that only some Macs have,
			// for example /AppleInternal, where both sides are missing. A
			// missing side loses no evidence when the other side is also
			// missing or is a directory: the walk still reaches the side
			// that exists. Only the duplicate check is not set for this
			// firmlink. Any other error stays a coverage error.
			if filesystemFirmlinkSideAbsent(logicalErr, dataErr, dataMode.IsDir()) ||
				filesystemFirmlinkSideAbsent(dataErr, logicalErr, logicalMode.IsDir()) {
				kind = collection.FilesystemIssueFirmlinkNotPresent
				errorText = "firmlink not present on this Mac: " + errorText
			}
			issues = append(issues, collection.FilesystemIssue{
				Kind:  kind,
				Path:  firmlink.dataPath,
				Error: errorText,
			})
			continue
		}
		logicalID, logicalOK := filesystemDirectoryIDFromMetadata(logicalMetadata)
		dataID, dataOK := filesystemDirectoryIDFromMetadata(dataMetadata)
		if !logicalOK || !dataOK || logicalID != dataID {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueStat,
				Path:  firmlink.dataPath,
				Error: "firmlink source and Data target identities do not match",
			})
			continue
		}
		validated = append(validated, firmlink)
		scope.addBoundary(firmlink.dataPath, filesystemTimelineBoundaryFirmlink)
	}
	scope.firmlinks = slices.Clone(validated)

	// A mount can be visible through either side of a firmlink. Mirror only
	// exact mount boundaries through validated mappings so both spellings obey
	// the same no-descent policy.
	boundaries := make([]string, 0, len(scope.boundaries))
	for path, kind := range scope.boundaries {
		if kind == filesystemTimelineBoundaryMount {
			boundaries = append(boundaries, path)
		}
	}
	for _, boundary := range boundaries {
		for _, firmlink := range validated {
			if translated, ok := translateFilesystemBoundary(boundary, firmlink.dataPath, firmlink.logicalPath); ok {
				scope.addBoundary(translated, filesystemTimelineBoundaryMount)
			}
			if translated, ok := translateFilesystemBoundary(boundary, firmlink.logicalPath, firmlink.dataPath); ok {
				scope.addBoundary(translated, filesystemTimelineBoundaryMount)
			}
		}
	}
	return scope, issues
}

// currentFilesystemMounts lists the mounted filesystems. Each getfsstat
// repeats after EINTR (sysretry).
func currentFilesystemMounts(ctx context.Context) ([]filesystemMountInfo, error) {
	count, err := sysretry.Getfsstat(ctx, nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 8; attempt++ {
		buffer := make([]unix.Statfs_t, count+8)
		observed, err := sysretry.Getfsstat(ctx, buffer, unix.MNT_NOWAIT)
		if err != nil {
			return nil, err
		}
		if observed < len(buffer) {
			mounts := make([]filesystemMountInfo, 0, observed)
			for _, stat := range buffer[:observed] {
				mounts = append(mounts, filesystemMountInfo{
					path:       unix.ByteSliceToString(stat.Mntonname[:]),
					source:     unix.ByteSliceToString(stat.Mntfromname[:]),
					filesystem: unix.ByteSliceToString(stat.Fstypename[:]),
					flags:      stat.Flags,
				})
			}
			return mounts, nil
		}
		count = observed
	}
	return nil, fmt.Errorf("mount table changed during 8 consecutive reads")
}

func filesystemDiskFamily(source string) string {
	const marker = "/dev/disk"
	index := strings.LastIndex(source, marker)
	if index < 0 {
		return ""
	}
	end := index + len(marker)
	for end < len(source) && source[end] >= '0' && source[end] <= '9' {
		end++
	}
	if end == index+len(marker) {
		return ""
	}
	return source[index:end]
}

func parseFilesystemFirmlinks(data []byte) ([]filesystemFirmlink, []collection.FilesystemIssue) {
	var firmlinks []filesystemFirmlink
	var issues []collection.FilesystemIssue
	for lineNumber, rawLine := range bytes.Split(data, []byte{'\n'}) {
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, "\t", 2)
		if len(fields) != 2 {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  filesystemFirmlinksPath,
				Error: fmt.Sprintf("parse firmlink line %d: expected two tab-separated paths", lineNumber+1),
			})
			continue
		}
		logicalPath := filepath.Clean(strings.TrimSpace(fields[0]))
		dataRelative := strings.TrimSpace(fields[1])
		if !filepath.IsAbs(logicalPath) || logicalPath == string(filepath.Separator) ||
			dataRelative == "" || filepath.IsAbs(dataRelative) ||
			filepath.Clean(dataRelative) == ".." || strings.HasPrefix(filepath.Clean(dataRelative), ".."+string(filepath.Separator)) {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  filesystemFirmlinksPath,
				Error: fmt.Sprintf("parse firmlink line %d: invalid source or target path", lineNumber+1),
			})
			continue
		}
		firmlinks = append(firmlinks, filesystemFirmlink{
			logicalPath: logicalPath,
			dataPath:    filepath.Join(filesystemDataRoot, filepath.Clean(dataRelative)),
		})
	}
	slices.SortFunc(firmlinks, func(a, b filesystemFirmlink) int {
		if compared := strings.Compare(a.dataPath, b.dataPath); compared != 0 {
			return compared
		}
		return strings.Compare(a.logicalPath, b.logicalPath)
	})
	return slices.Compact(firmlinks), issues
}

// filesystemFirmlinkSideAbsent tells if one firmlink side does not exist
// (sideErr) and the other side (otherErr, otherDir) is missing too or is a
// directory.
func filesystemFirmlinkSideAbsent(sideErr, otherErr error, otherDir bool) bool {
	return errors.Is(sideErr, fs.ErrNotExist) && (errors.Is(otherErr, fs.ErrNotExist) || (otherErr == nil && otherDir))
}

func filesystemFirmlinkValidationError(
	logicalErr error,
	dataErr error,
	logicalDirectory bool,
	dataDirectory bool,
) string {
	var problems []string
	if logicalErr != nil {
		problems = append(problems, "observe logical path: "+logicalErr.Error())
	} else if !logicalDirectory {
		problems = append(problems, "logical path is not a directory")
	}
	if dataErr != nil {
		problems = append(problems, "observe Data path: "+dataErr.Error())
	} else if !dataDirectory {
		problems = append(problems, "Data path is not a directory")
	}
	return strings.Join(problems, "; ")
}

func translateFilesystemBoundary(path string, from string, to string) (string, bool) {
	path = filepath.Clean(path)
	from = filepath.Clean(from)
	if path != from && !strings.HasPrefix(path, from+string(filepath.Separator)) {
		return "", false
	}
	relative, err := filepath.Rel(from, path)
	if err != nil {
		return "", false
	}
	if relative == "." {
		return to, true
	}
	return filepath.Join(to, relative), true
}
