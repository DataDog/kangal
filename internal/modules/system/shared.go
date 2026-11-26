// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package system collects macOS system-level forensic artifacts: cron tabs,
// at jobs, launchd persistence items, emond rules, BTM login items, and shell
// startup files.
package system

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

// =============================================================================
// File metadata
// =============================================================================

// fileMetadata is the stat of one file. toMap returns its shared file
// metadata object (collection.FileObject). The other fields serve event
// times and usernames.
type fileMetadata struct {
	Path       string
	Mode       string
	Size       int64
	ModTime    time.Time
	Birth      time.Time
	UID        uint64
	GID        uint64
	OwnerUser  string
	OwnerGroup string
	SHA1       string
	Symlink    string
	// SymlinkError is the Readlink failure of a symbolic link: the error
	// text, or "changed after lstat".
	SymlinkError string
	Hostname     string
	// Source is the stat that produced info, as a collection.FileSource
	// value. buildFileMetadata sets lstat.
	Source string
	// info is the stat result. A placeholder without it gives a
	// not_observed object.
	info os.FileInfo
}

// buildFileMetadata returns the metadata of fi, the Lstat of path. For a
// symbolic link, Symlink is the target that safefile.ReadlinkSame read.
// When the Readlink fails, or the path is not the same link after it,
// Symlink is empty and SymlinkError gives the reason.
func buildFileMetadata(path string, fi os.FileInfo) fileMetadata {
	meta, changed := buildFileMetadataSame(path, fi)
	if changed != nil {
		log.Debug().Err(changed).Str("path", path).Msg("system: symbolic link changed after lstat; symlink_target null in record")
	}
	if meta.SymlinkError != "" {
		log.Debug().Str("error", meta.SymlinkError).Str("path", path).Msg("system: readlink failed; symlink_target null in record")
	}
	return meta
}

// buildFileMetadataSame returns the metadata of fi, the Lstat of path. For
// a symbolic link, it reads the target with safefile.ReadlinkSame: Symlink
// is the target, or SymlinkError is the Readlink error. When the path is
// not the same symbolic link after the Readlink, changed wraps
// safefile.ErrLinkChanged, Symlink is empty and SymlinkError is
// "changed after lstat": the caller must record opened_file_mismatch.
func buildFileMetadataSame(path string, fi os.FileInfo) (meta fileMetadata, changed error) {
	meta = fileMetadata{
		Path:    path,
		Mode:    fmt.Sprintf("%#o", fi.Mode().Perm()),
		Size:    fi.Size(),
		ModTime: fi.ModTime().UTC(),
		Source:  collection.FileSourceLstat,
		info:    fi,
	}

	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		meta.UID = uint64(stat.Uid)
		meta.GID = uint64(stat.Gid)
		// Only populate Birth when the kernel reports a real (positive) birth
		// time. time.Unix(0,0) is the Unix epoch, not Go's zero Time, so IsZero()
		// would be false for a {0,0} birthtimespec; filesystems that do not record
		// birth time (some network mounts) report {0,0}, and a synthetic/networked
		// FS can report a negative Sec — both would yield a false 1969/1970
		// "file creation time". Requiring Sec > 0 leaves Birth as the zero Time
		// in those cases, so eventTime() correctly falls back to the modification time.
		if stat.Birthtimespec.Sec > 0 {
			meta.Birth = time.Unix(stat.Birthtimespec.Sec, stat.Birthtimespec.Nsec).UTC()
		}
		if name, ok := collection.OwnerUserName(stat.Uid); ok {
			meta.OwnerUser = name
		}
		if name, ok := collection.OwnerGroupName(stat.Gid); ok {
			meta.OwnerGroup = name
		}
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		var readlinkErr error
		meta.Symlink, readlinkErr, changed = safefile.ReadlinkSame(path, fi)
		meta.SymlinkError = collection.SymlinkTargetErrorText(readlinkErr, changed)
	}

	meta.Hostname = cachedHostname()
	return meta, changed
}

func (m fileMetadata) eventTime() (time.Time, string) {
	if !m.Birth.IsZero() {
		return m.Birth, "file creation time"
	}
	return m.ModTime, "file modification time"
}

// withSource returns m with the stat source set to source, for a caller
// whose info does not come from an Lstat.
func (m fileMetadata) withSource(source string) fileMetadata {
	m.Source = source
	return m
}

// toMap returns the shared file metadata object of m. A placeholder without
// a stat gives a not_observed object.
func (m fileMetadata) toMap() map[string]any {
	if m.info == nil {
		return collection.FileObjectNotObserved(m.Path)
	}
	source := m.Source
	if source == "" {
		source = collection.FileSourceLstat
	}
	return collection.FileObjectFromInfo(m.Path, source, m.info, collection.FileObjectOptions{
		SHA1:               m.SHA1,
		SymlinkTarget:      m.Symlink,
		SymlinkTargetError: m.SymlinkError,
	})
}

// setFileObjectSHA1 sets sha1 in the file object data[key]: the SHA-1 of the
// whole content of that file. A caller that hashed only a prefix, or read a
// descriptor that does not match the stat of the object (open integrity
// issues), does not call it.
func setFileObjectSHA1(data map[string]any, key, digest string) {
	if object, ok := data[key].(map[string]any); ok && digest != "" {
		object["sha1"] = digest
	}
}

// =============================================================================
// File I/O
// =============================================================================

func sha1Sum(b []byte) string {
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

func canonicalPath(path string) string {
	real, err := filepath.EvalSymlinks(path)
	if err == nil && real != "" {
		return real
	}
	return path
}

func stripMatchingQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// =============================================================================
// Host / env
// =============================================================================

var cachedHostname = sync.OnceValue(func() string {
	h, err := os.Hostname()
	if err != nil {
		log.Debug().Err(err).Msg("shared: os.Hostname failed; hostname will be empty in records")
		return ""
	}
	return h
})

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

// unquoteShellValue strips a matching outer "..." or '...' pair from val and
// returns (inner, true). Returns (val, false) if val is not quoted.
func unquoteShellValue(val string) (string, bool) {
	if len(val) < 2 {
		return val, false
	}
	first, last := val[0], val[len(val)-1]
	if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
		return val[1 : len(val)-1], true
	}
	return val, false
}

// =============================================================================
// SQLite helpers
// =============================================================================

// copyDBWithSidecars copies a SQLite database and its WAL/SHM sidecars to a
// temp file so the original is never opened for writing. Returns the temp path
// and a cleanup function. If sidecar files do not exist they are skipped.
func copyDBWithSidecars(srcPath, prefix string) (string, func(), error) {
	tmp, err := os.CreateTemp("", prefix+"_*.db")
	if err != nil {
		return "", func() {}, err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()

	cleanup := func() {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
		_ = os.Remove(tmpPath + "-journal")
	}
	if err := copyFile(srcPath, tmpPath, 0600); err != nil {
		cleanup()
		return "", func() {}, err
	}
	for _, suf := range []string{"-wal", "-shm", "-journal"} {
		if err := copyFile(srcPath+suf, tmpPath+suf, 0600); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanup()
			return "", func() {}, fmt.Errorf("system: failed to copy DB sidecar %s: %w", suf, err)
		}
	}
	return tmpPath, cleanup, nil
}

func copyFile(src, dst string, mode os.FileMode) (retErr error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// anySlice normalizes plist array values. The howett plist decoder produces
// []map[string]any when it infers uniform dict elements, or []any otherwise;
// this function collapses both into []any. Returns (nil, nil) for a nil value.
func anySlice(v any) ([]any, error) {
	switch t := v.(type) {
	case []any:
		return t, nil
	case []map[string]any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out, nil
	default:
		// A nil interface reaches default (not any typed-nil case above); it is
		// not an error — the plist key is present but holds no value.
		if v == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected %T for plist array", v)
	}
}

// newRecord constructs a types.Record populated with all standard fields.
// It is shared by all modules in this package to avoid repeated boilerplate.
//
// Parameters, in order (several are same-typed strings — keep them in this
// order):
//   - module:      module name (e.g. "tal_apps_relaunch")
//   - category:    module category (e.g. "system")
//   - tool:        emitting tool name (e.g. "kangal")
//   - collectedAt: wall-clock time the record was collected (UTC)
//   - eventTime:   forensically meaningful event time for the artifact
//   - eventDesc:   human description of what eventTime represents
//   - sourcePath:  absolute path to the source artifact
//   - hostname:    host the artifact was collected from
//   - username:    user the artifact is attributed to (may be empty)
//   - data:        module-specific payload map
func newRecord(module, category, tool string, collectedAt, eventTime time.Time, eventDesc, sourcePath, hostname, username string, data map[string]any) types.Record {
	return types.Record{
		Module:        module,
		Category:      category,
		Hostname:      hostname,
		Username:      username,
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    sourcePath,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          data,
	}
}
