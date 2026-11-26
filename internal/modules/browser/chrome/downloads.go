// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const downloadsModuleName = "chrome_downloads"

type downloadsModule struct {
	homes           []string
	readProfiles    func(*os.File) ([]os.DirEntry, error)
	readProfileLink func(int, string) (string, error)
}

func (downloadsModule) Name() string { return downloadsModuleName }
func (downloadsModule) Description() string {
	return "Chrome download records, URL chains, and transfer slices"
}
func (downloadsModule) Category() string            { return "browser" }
func (downloadsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }
func init()                                         { registry.Register(downloadsModule{}) }

type downloadsState struct {
	ctx                                                                  context.Context
	snapshot                                                             collection.Snapshot
	st                                                                   *collection.Status
	profiles, downloads, chains, slices, orphans, recovery, unassociated int
	incompleteCounts                                                     bool
}

func (s *downloadsState) record(info profileInfo, path, kind string, data map[string]any, event time.Time, desc string) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	data["record_kind"] = kind
	data["chrome_profile"] = map[string]any{"directory": info.profileName, "browser": info.browserName}
	// Emit returns a *collection.SinkError when the sink fails.
	return s.st.Emit(types.Record{Module: downloadsModuleName, Category: "browser", CollectionID: s.snapshot.CollectionID(), Hostname: s.snapshot.Hostname(), Username: info.username, Collected: time.Now().UTC(), EventTime: event, EventTimeDesc: desc, SourcePath: path, Tool: "kangal", ToolVersion: types.Version, Data: data})
}

// incompleteCountStages are the failed stages after which the companion
// row counts can be incomplete.
var incompleteCountStages = map[string]bool{
	"browser_discovery": true, "profile_discovery": true,
	"acquisition": true, "sqlite_open": true, "sqlite_integrity": true,
}

func (s *downloadsState) logFailure(path, stage string, err error) {
	if incompleteCountStages[stage] {
		s.incompleteCounts = true
	}
	log.Debug().Str("module", downloadsModuleName).Str("path", path).Str("stage", stage).Err(err).Msg("chrome_downloads: source evidence is partial")
}

// sourceFailure records one whole source that failed (R1, R10): a browser
// root, a profile directory or a History database that Kangal could not
// acquire or open. The collection_error record has the account, the
// chrome_profile and, for a refused symlink path component of any stage,
// refused_component_file. A source_evidence record keeps the evidence after the
// collection_error record. It returns only a sink error.
func (s *downloadsState) sourceFailure(info profileInfo, path, stage string, err error, evidence map[string]any) error {
	return s.sourceFailureWith(info, path, stage, err, evidence, nil)
}

// sourceFailureWith is sourceFailure with more fields on the
// collection_error record. extra can be nil.
func (s *downloadsState) sourceFailureWith(info profileInfo, path, stage string, err error, evidence, extra map[string]any) error {
	s.logFailure(path, stage, err)
	fields := map[string]any{"chrome_profile": map[string]any{"directory": info.profileName, "browser": info.browserName}}
	for k, v := range extra {
		fields[k] = v
	}
	if refused := refusedComponentFile(err); refused != nil {
		fields["refused_component_file"] = refused
	}
	if e := s.st.Fail(collection.Failure{Source: path, Path: path, Stage: stage, Err: err, Username: info.username, Fields: fields}); e != nil {
		return e
	}
	return s.evidenceRecord(info, path, stage, err, evidence)
}

// sourceError records a failure of one part of a source whose other parts
// Kangal read: the source keeps its records, and source_errors gets the
// text. No collection_error record is written (R2). A source_evidence record
// keeps the evidence. It returns only a sink error.
func (s *downloadsState) sourceError(info profileInfo, path, stage string, err error, evidence map[string]any) error {
	s.logFailure(path, stage, err)
	s.st.SourceError(path, stage+": "+err.Error())
	return s.evidenceRecord(info, path, stage, err, evidence)
}

// schemaIssue records a table or a column that the History schema does not
// have. It becomes an issue of kind unsupported_schema, and a
// source_evidence record keeps the evidence. It returns only a sink error.
func (s *downloadsState) schemaIssue(info profileInfo, path string, err error, evidence map[string]any) error {
	s.logFailure(path, "schema", err)
	s.st.Issue(collection.Issue{Kind: "unsupported_schema", Path: path, Error: err.Error()})
	return s.evidenceRecord(info, path, "schema", err, evidence)
}

// evidenceRecord emits a source_evidence record for a failed stage. The
// record keeps the evidence that the failure has, for example the
// acquisition data or the table. It does nothing when evidence is nil. It
// returns only a sink error.
func (s *downloadsState) evidenceRecord(info profileInfo, path, stage string, err error, evidence map[string]any) error {
	if refused := refusedComponentFile(err); refused != nil {
		if evidence == nil {
			evidence = map[string]any{}
		}
		evidence["refused_component_file"] = refused
	}
	if evidence == nil {
		return nil
	}
	evidence["failed_stage"] = stage
	evidence["error"] = err.Error()
	return s.record(info, path, "source_evidence", evidence, s.snapshot.StartedAt(), "collection start time; source event time unavailable")
}

// itemError counts one download item that failed (R2). The download record
// keeps the error text and evidence_partial true.
func (s *downloadsState) itemError(path, kind string, err error) {
	s.logFailure(path, kind, err)
	s.st.Add("download_errors", 1)
	s.st.Issue(collection.Issue{Kind: kind, Path: path, Error: err.Error()})
}

// acquisitionEvidence returns the evidence of a source_evidence record for
// the acquisition data, or nil when there is none.
func acquisitionEvidence(acquired map[string]any) map[string]any {
	if acquired == nil {
		return nil
	}
	return map[string]any{"acquisition": acquired}
}

// refusedComponentFile returns the file object of a path component that is
// a symlink, which Kangal did not follow, or nil for another error. It is
// the fstatat of the link, with the link target.
func refusedComponentFile(err error) map[string]any {
	var link *collection.FileSymlinkError
	if !errors.As(err, &link) {
		return nil
	}
	options := collection.FileObjectOptions{SymlinkTarget: link.Target}
	if link.Target == "" {
		options.SymlinkTargetError = collection.SymlinkTargetNotRead
	}
	return downloadFileObject(link.Component, link.Identity, options)
}

// excludedProfileSymlink records one symlinked profile directory, which
// Kangal does not follow by design (R6). A symlink_not_followed record keeps
// the link evidence, and an excluded_entry record counts the path in
// profiles_excluded. The link record has evidence_partial true when Kangal
// could not observe the link. It returns only a sink error.
func (s *downloadsState) excludedProfileSymlink(info profileInfo, path string, err error, evidence map[string]any) error {
	s.logFailure(path, "profile_symlink", err)
	if _, failed := evidence["symlink_observation_error"]; failed {
		evidence["evidence_partial"] = true
	}
	evidence["path"] = path
	if e := s.record(info, path, "symlink_not_followed", evidence, s.snapshot.StartedAt(), "collection start time; source event time unavailable"); e != nil {
		return e
	}
	return s.st.Excluded(profilesExcludedCounter, path, symlinkedProfileReason)
}

// excludedLinks records each History path or sidecar of source that is a
// stable symbolic link (excluded_reason in its acquisition entry). Kangal
// does not follow it, by design (R6, R18). Each link becomes an
// excluded_entry record with the link evidence and counts in
// symlinks_excluded, which does not set partial. It returns only a sink
// error.
func (s *downloadsState) excludedLinks(info profileInfo, source string, acquired map[string]any) error {
	files, _ := acquired["files"].(map[string]any)
	for _, suffix := range downloadSidecars {
		evidence, _ := files["History"+suffix].(map[string]any)
		if evidence["excluded_reason"] == nil {
			continue
		}
		fields := chromeProfileFields(info)
		for _, key := range []string{"post_read_file", "target_followed"} {
			fields[key] = evidence[key]
		}
		file, _ := evidence["file"].(map[string]any)
		if err := browser.ExcludeSymlink(s.st, browser.SymlinkExclusion{Path: source + suffix, Username: info.username, File: file, Fields: fields}); err != nil {
			return err
		}
	}
	return nil
}

// Stream calls emit for each download, companion row, collection_error,
// source_evidence, symlink_not_followed and excluded_entry record. The last
// record is the collection_status record.
func (m downloadsModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
	snapshot := run.Snapshot()
	st := collection.NewStatus(collection.StatusEnvelope{Module: downloadsModuleName, Category: "browser", Hostname: snapshot.Hostname(), CollectionID: snapshot.CollectionID()}, emit)
	s := &downloadsState{ctx: ctx, snapshot: snapshot, st: st}
	st.Add("download_errors", 0)
	st.Add(profilesExcludedCounter, 0)
	st.Add(browser.SymlinksExcludedCounter, 0)
	addProtectedCounters(st)
	err := s.collect(m)
	st.Add("profiles_count", s.profiles)
	st.Add("downloads_emitted", s.downloads)
	st.Add("url_chain_rows_count", s.chains)
	st.Add("slice_rows_count", s.slices)
	st.Add("orphans_emitted", s.orphans)
	st.Add("recoveries_emitted", s.recovery)
	st.Add("unassociated_emitted", s.unassociated)
	st.Set("acquisition_is_atomic", false)
	st.Set("companion_counts_complete", !s.incompleteCounts)
	log.Debug().Str("module", downloadsModuleName).Int("profiles", s.profiles).Int("downloads", s.downloads).Msg("chrome_downloads: collection finished")
	return st.Finish(ctx, err)
}

// collect visits every browser root of every home. It returns only a
// context error or a sink error.
func (s *downloadsState) collect(m downloadsModule) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	log.Debug().Str("module", downloadsModuleName).Msg("chrome_downloads: starting collection")
	homes := m.homes
	if homes == nil {
		homes = browser.BuildCandidateHomes("")
	}
	for _, home := range homes {
		for _, variant := range chromeVariants {
			root := filepath.Join(home, "Library", "Application Support", variant.dir)
			info := profileInfo{username: filepath.Base(home), browserName: variant.name}
			dir, err := downloadsOpenRoot(root)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				// A browser root that macOS protects is not partial.
				protected, fields := protectedRead(s.ctx, err, root, home, info.username, "browser_discovery", nil)
				if protected != nil {
					if err := s.st.Exclude(*protected); err != nil {
						return err
					}
					continue
				}
				if err = s.sourceFailureWith(info, root, "browser_discovery", err, nil, fields); err != nil {
					return err
				}
				continue
			}
			if err := s.profileRoot(info, root, dir, m.readProfiles, m.readProfileLink); err != nil {
				return err
			}
		}
	}
	return nil
}

// Each root descriptor stays open through enumeration and relative link reads,
// and closes before another browser root is opened, including on sink failure.
func (s *downloadsState) profileRoot(info profileInfo, root string, dir *os.File, readProfiles func(*os.File) ([]os.DirEntry, error), readlink func(int, string) (string, error)) (retErr error) {
	rootInfo := info
	defer func() {
		if err := dir.Close(); err != nil {
			if retErr != nil {
				retErr = errors.Join(retErr, err)
			} else {
				retErr = s.sourceFailure(rootInfo, root, "profile_discovery", err, nil)
			}
		}
	}()
	if readProfiles == nil {
		readProfiles = func(f *os.File) ([]os.DirEntry, error) { return f.ReadDir(-1) }
	}
	if readlink == nil {
		readlink = downloadsReadlink
	}
	entries, readErr := readProfiles(dir)
	if readErr != nil {
		record := s.sourceFailure
		if len(entries) > 0 {
			// The read gave a prefix of the entries: they are collected (R2).
			record = s.sourceError
		}
		if err := record(info, root, "profile_discovery", readErr, nil); err != nil {
			return err
		}
	}
	for _, entry := range entries {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		info.profileName = entry.Name()
		info.profilePath = filepath.Join(root, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 {
			evidence, err := downloadsProfileLink(dir, entry.Name(), readlink)
			if err := s.excludedProfileSymlink(info, info.profilePath, errors.Join(errors.New("profile symlink not traversed"), err), evidence); err != nil {
				return err
			}
			continue
		}
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(info.profilePath, "History")
		// A History-only profile remains discoverable after Preferences deletion.
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		s.profiles++
		log.Debug().Str("module", downloadsModuleName).Str("path", path).Msg("chrome_downloads: processing profile")
		if err := s.profile(info, path); err != nil {
			return err
		}
	}
	return nil
}

// downloadsProfileLink returns the evidence of the profile entry name of dir
// that the listing showed as a symbolic link. file is the file object of
// the fstatat of the entry (a not_observed object when it failed), and
// post_read_file is the fstatat after the Readlink, or nil.
func downloadsProfileLink(dir *os.File, name string, readlink func(int, string) (string, error)) (map[string]any, error) {
	path := filepath.Join(dir.Name(), name)
	evidence := map[string]any{"target_followed": false, "file": collection.FileObjectNotObserved(path), "post_read_file": nil, "target_association_unknown": true}
	st, err := downloadStat(dir, name)
	if err == nil {
		if downloadIdentity(st).Mode&unix.S_IFMT != unix.S_IFLNK {
			evidence["file"] = downloadStatObject(path, st, collection.FileObjectOptions{})
			err = errors.New("enumerated profile is no longer a symlink")
		}
	}
	if err != nil {
		evidence["symlink_observation_error"] = err.Error()
		return evidence, err
	}
	return downloadsLinkObservation(dir, name, st, readlink)
}

// downloadsLinkObservation returns the evidence of the symbolic link name
// of dir, whose fstatat is st: file is its file object with the link
// target, and post_read_file is the fstatat after the Readlink, or nil
// when it failed.
func downloadsLinkObservation(dir *os.File, name string, st unix.Stat_t, readlink func(int, string) (string, error)) (map[string]any, error) {
	path := filepath.Join(dir.Name(), name)
	target, readErr := readlink(int(dir.Fd()), name)
	options := collection.FileObjectOptions{SymlinkTarget: target}
	if readErr != nil {
		options.SymlinkTargetError = readErr.Error()
	}
	evidence := map[string]any{"target_followed": false, "file": downloadStatObject(path, st, options), "post_read_file": nil}
	afterStat, statErr := downloadStat(dir, name)
	if statErr == nil {
		// The link text is in file; this stat does not read it again.
		evidence["post_read_file"] = downloadStatObject(path, afterStat, collection.FileObjectOptions{SymlinkTargetError: collection.SymlinkTargetNotRead})
	}
	err := errors.Join(readErr, statErr)
	id, after := downloadIdentity(st), downloadIdentity(afterStat)
	if statErr == nil && id != after {
		err = errors.Join(err, errors.New("source link identity changed during target observation"))
	}
	evidence["target_association_unknown"] = err != nil
	if err != nil {
		evidence["symlink_observation_error"] = err.Error()
	}
	return evidence, err
}

// downloadsOpenRoot opens a browser root. Tests replace it.
var downloadsOpenRoot = downloadsOpenDirectory

// downloadsOpenDirectory opens every component without following symlinks.
func downloadsOpenDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("directory path must be absolute and clean")
	}
	fd, err := sysretry.Open(context.Background(), "/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	components := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range components {
		if part == "" {
			continue
		}
		next, e := sysretry.Openat(context.Background(), fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			var st unix.Stat_t
			if sysretry.Fstatat(context.Background(), fd, part, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK {
				target, linkErr := downloadsReadlink(fd, part)
				_ = unix.Close(fd)
				return nil, errors.Join(&collection.FileSymlinkError{Path: path, Component: filepath.Join("/", filepath.Join(components[:index+1]...)), Target: target, Identity: statFileIdentity(st)}, linkErr)
			}
			_ = unix.Close(fd)
			return nil, fmt.Errorf("open directory component %q: %w", part, e)
		}
		_ = unix.Close(fd)
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// downloadFileIdentity is the part of a stat that the acquisition compares
// to detect a change. The records do not have it: they have the file object
// of the whole stat (downloadStatObject).
type downloadFileIdentity struct {
	Device uint64
	Inode  uint64
	Size   int64
	Mode   uint32
	UID    uint32
	GID    uint32
	Mtime  unix.Timespec
	Ctime  unix.Timespec
}

func downloadIdentity(st unix.Stat_t) downloadFileIdentity {
	return downloadFileIdentity{uint64(st.Dev), st.Ino, st.Size, uint32(st.Mode), st.Uid, st.Gid, st.Mtim, st.Ctim}
}

// downloadStat returns the fstatat of the entry name of dir, without
// following a symbolic link.
func downloadStat(dir *os.File, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := sysretry.Fstatat(context.Background(), int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	return st, err
}

// statFileIdentity returns every field of st as a collection.FileIdentity.
func statFileIdentity(st unix.Stat_t) collection.FileIdentity {
	return collection.FileIdentity{Device: uint64(st.Dev), Inode: st.Ino, Generation: st.Gen, Mode: uint32(st.Mode), LinkCount: uint64(st.Nlink), UID: st.Uid, GID: st.Gid, Size: st.Size, Flags: st.Flags, ATimeSec: st.Atim.Sec, ATimeNsec: st.Atim.Nsec, MTimeSec: st.Mtim.Sec, MTimeNsec: st.Mtim.Nsec, CTimeSec: st.Ctim.Sec, CTimeNsec: st.Ctim.Nsec, BTimeSec: st.Btim.Sec, BTimeNsec: st.Btim.Nsec}
}

// downloadStatFields are the fields of a stat: all fields except the
// walker-only object type and write generation.
const downloadStatFields = collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode |
	collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask |
	collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
	collection.FilesystemMetadataUID | collection.FilesystemMetadataGID |
	collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags |
	collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
	collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime

// downloadFileObject returns the file object of path for identity, the
// fstatat of path (source fstatat).
func downloadFileObject(path string, identity collection.FileIdentity, options collection.FileObjectOptions) map[string]any {
	metadata, err := collection.NewFilesystemMetadata(collection.FileSourceFstatat, identity, 0, 0, downloadStatFields)
	if err != nil {
		// The source and the fields are constants, so this does not
		// happen. Keep the path with no stat values.
		return collection.FileObjectNotObserved(path)
	}
	return collection.FileObject(path, collection.FileSourceFstatat, metadata, options)
}

// downloadStatObject is downloadFileObject for the stat st.
func downloadStatObject(path string, st unix.Stat_t, options collection.FileObjectOptions) map[string]any {
	return downloadFileObject(path, statFileIdentity(st), options)
}

var downloadSidecars = []string{"", "-wal", "-shm", "-journal"}

// errDownloadsHistoryLink reports a History path that is a stable symbolic
// link. Kangal does not follow it, by design. The acquisition data has the
// link evidence.
var errDownloadsHistoryLink = errors.New("History is a symbolic link; not followed")

// stageDownloads owns all source bytes. SQLite receives only the private copy.
// A History path or a sidecar that is a stable symbolic link has
// excluded_reason in its acquisition entry. A History link returns
// errDownloadsHistoryLink. A sidecar link is not copied.
func stageDownloads(ctx context.Context, source string, afterCopy func()) (string, map[string]any, func(), error) {
	return stageDownloadsWithReadlink(ctx, source, afterCopy, downloadsReadlink)
}

// The readlink seam permits deterministic entry-replacement tests without host overrides.
func stageDownloadsWithReadlink(ctx context.Context, source string, afterCopy func(), readlink func(int, string) (string, error)) (string, map[string]any, func(), error) {
	dir, err := downloadsOpenDirectory(filepath.Dir(source))
	if err != nil {
		return "", nil, func() {}, err
	}
	defer dir.Close()
	temp, err := os.MkdirTemp("", "kangal-chrome-downloads-copy-")
	if err != nil {
		return "", nil, func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(temp) }
	acquired := map[string]any{"acquisition_is_atomic": false, "method": "no_follow_byte_copy", "files": map[string]any{}}
	fail := func(e error) (string, map[string]any, func(), error) { cleanup(); return "", acquired, func() {}, e }
	before := map[string]downloadFileIdentity{}
	// beforeStat holds the fstatat of each regular file, for its file object.
	beforeStat := map[string]unix.Stat_t{}
	// links holds the identity of each sidecar that is a symbolic link.
	links := map[string]downloadFileIdentity{}
	name := filepath.Base(source)
	for _, suffix := range downloadSidecars {
		st, e := downloadStat(dir, name+suffix)
		if errors.Is(e, os.ErrNotExist) && suffix != "" {
			acquired["files"].(map[string]any)["History"+suffix] = map[string]any{"present": false}
			continue
		}
		if e != nil {
			return fail(e)
		}
		id := downloadIdentity(st)
		if id.Mode&unix.S_IFMT != unix.S_IFREG {
			evidence := map[string]any{"present": true, "file": downloadStatObject(source+suffix, st, collection.FileObjectOptions{}), "target_followed": false}
			var linkErr error
			if id.Mode&unix.S_IFMT == unix.S_IFLNK {
				evidence, linkErr = downloadsLinkObservation(dir, name+suffix, st, readlink)
				evidence["present"] = true
				if linkErr == nil {
					// A stable symbolic link is excluded by design (R6,
					// R18): Kangal does not read its target. A sidecar
					// link is not copied, and the database is staged
					// without it.
					evidence["excluded_reason"] = browser.SymlinkExcludedReason
					acquired["files"].(map[string]any)["History"+suffix] = evidence
					if suffix == "" {
						return fail(errDownloadsHistoryLink)
					}
					links[suffix] = id
					continue
				}
			}
			acquired["files"].(map[string]any)["History"+suffix] = evidence
			return fail(errors.Join(fmt.Errorf("History%s is not a regular file; target not read", suffix), linkErr))
		}
		before[suffix] = id
		beforeStat[suffix] = st
	}
	for _, suffix := range downloadSidecars {
		id, present := before[suffix]
		if !present {
			continue
		}
		fd, e := sysretry.Openat(ctx, int(dir.Fd()), name+suffix, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if e != nil {
			return fail(e)
		}
		in := os.NewFile(uintptr(fd), name+suffix)
		var st unix.Stat_t
		e = sysretry.Fstat(ctx, fd, &st)
		if e != nil || downloadIdentity(st) != id {
			_ = in.Close()
			return fail(errors.New("source identity changed before copy"))
		}
		out, e := os.OpenFile(filepath.Join(temp, "History"+suffix), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if e != nil {
			_ = in.Close()
			return fail(e)
		}
		// SHA-1 identifies acquired bytes for forensic correlation, not authentication.
		// no-dd-sa:datadog/go-weakhash
		hash := sha1.New()
		n, e := downloadsCopy(ctx, io.MultiWriter(out, hash), in)
		closeErr := out.Close()
		postErr := sysretry.Fstat(ctx, fd, &st)
		_ = in.Close()
		digest := fmt.Sprintf("%x", hash.Sum(nil))
		fileObject := downloadStatObject(source+suffix, beforeStat[suffix], collection.FileObjectOptions{})
		acquired["files"].(map[string]any)["History"+suffix] = map[string]any{"present": true, "file": fileObject, "copied_bytes": n, "sha1": digest}
		if e != nil {
			return fail(e)
		}
		if closeErr != nil {
			return fail(closeErr)
		}
		if postErr != nil || downloadIdentity(st) != id || n != id.Size {
			return fail(errors.New("source changed during copy"))
		}
		// The copy is whole and of the file that the object describes.
		fileObject["sha1"] = digest
	}
	if afterCopy != nil {
		afterCopy()
	}
	for _, suffix := range downloadSidecars {
		afterStat, e := downloadStat(dir, name+suffix)
		after := downloadIdentity(afterStat)
		if link, excluded := links[suffix]; excluded {
			if e != nil || link != after {
				// The link changed, so it is not excluded by design: the
				// acquisition fails and the entry keeps no excluded_reason.
				if entry, ok := acquired["files"].(map[string]any)["History"+suffix].(map[string]any); ok {
					delete(entry, "excluded_reason")
				}
				return fail(errors.Join(fmt.Errorf("History%s: the symbolic link changed during acquisition", suffix), e))
			}
			continue
		}
		id, present := before[suffix]
		if !present && errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil || !present || id != after {
			return fail(errors.New("database or sidecar set changed during acquisition"))
		}
	}
	// Reopen the complete parent path to detect an ancestor rename or replacement.
	verify, e := downloadsOpenDirectory(filepath.Dir(source))
	if e != nil {
		return fail(e)
	}
	a, statErr := dir.Stat()
	b, e := verify.Stat()
	_ = verify.Close()
	if statErr != nil || e != nil || !os.SameFile(a, b) {
		return fail(errors.New("source parent identity changed"))
	}
	return filepath.Join(temp, "History"), acquired, cleanup, nil
}
func downloadsCopy(ctx context.Context, out io.Writer, in io.Reader) (int64, error) {
	buf := make([]byte, 64*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, e := in.Read(buf)
		if n > 0 {
			w, err := out.Write(buf[:n])
			total += int64(w)
			if err != nil {
				return total, err
			}
			if w != n {
				return total, io.ErrShortWrite
			}
		}
		if e == io.EOF {
			return total, nil
		}
		if e != nil {
			return total, e
		}
	}
}

func (s *downloadsState) profile(info profileInfo, source string) error {
	staged, acquired, cleanup, err := stageDownloads(s.ctx, source, nil)
	defer cleanup()
	if e := s.excludedLinks(info, source, acquired); e != nil {
		return e
	}
	if errors.Is(err, errDownloadsHistoryLink) {
		return nil
	}
	if err != nil {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		return s.sourceFailure(info, source, "acquisition", err, acquisitionEvidence(acquired))
	}
	uri := url.URL{Scheme: "file", Path: staged}
	db, err := sql.Open("sqlite", uri.String()+"?mode=rw")
	if err != nil {
		return s.sourceFailure(info, source, "sqlite_open", err, acquisitionEvidence(acquired))
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var integrity string
	if err = db.QueryRowContext(s.ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		// SQLite cannot read the copy at all: the whole source failed.
		return s.sourceFailure(info, source, "sqlite_integrity", err, acquisitionEvidence(acquired))
	}
	if integrity != "ok" {
		// The check found damage; the readable rows are still collected.
		if err = s.sourceError(info, source, "sqlite_integrity", fmt.Errorf("SQLite integrity check: %s", integrity), acquisitionEvidence(acquired)); err != nil {
			return err
		}
	}
	// Preserve table rows separately first; bounded per-download queries avoid a full result catalog.
	tables := map[string][]browser.ColumnInfo{}
	for _, table := range []string{"downloads", "downloads_url_chains", "downloads_slices"} {
		cols, e := downloadsTableColumns(s.ctx, db, table)
		if e != nil || len(cols) == 0 {
			if table != "downloads" {
				s.incompleteCounts = true
			}
			if e == nil {
				e = fmt.Errorf("missing or unsupported table %s", table)
			}
			if err = s.schemaIssue(info, source, e, map[string]any{"table": table, "acquisition": acquired}); err != nil {
				return err
			}
			continue
		}
		tables[table] = cols
		key := "id"
		if table == "downloads_slices" {
			key = "download_id"
		}
		if !downloadsHasColumn(cols, key) {
			e := fmt.Errorf("table %s lacks association column %s; rows remain unassociated", table, key)
			if err = s.schemaIssue(info, source, e, map[string]any{"table": table, "association_column": key, "acquisition": acquired}); err != nil {
				return err
			}
		}
		if table != "downloads" {
			var n int
			if err = db.QueryRowContext(s.ctx, "SELECT count(*) FROM "+downloadsQuote(table)).Scan(&n); err != nil {
				s.incompleteCounts = true
				if s.ctx.Err() != nil {
					return s.ctx.Err()
				}
				if err = s.sourceError(info, source, "companion_count", fmt.Errorf("table %s: %w", table, err), map[string]any{"table": table, "acquisition": acquired}); err != nil {
					return err
				}
				continue
			}
			if table == "downloads_url_chains" {
				s.chains += n
			} else {
				s.slices += n
			}
		}
	}
	secondary, openErr := sql.Open("sqlite", uri.String()+"?mode=ro")
	if openErr != nil {
		return s.sourceFailure(info, source, "sqlite_open", openErr, acquisitionEvidence(acquired))
	}
	defer secondary.Close()
	secondary.SetMaxOpenConns(1)
	var primaryScanError error
	if cols := tables["downloads"]; len(cols) > 0 {
		err = s.eachRow(db, "downloads", cols, "", nil, func(row map[string]any) error {
			data := map[string]any{"download": row, "state_name": downloadsStateName(row["state"]), "url_chains": []map[string]any{}, "slices": []map[string]any{}, "acquisition": acquired}
			id, validID := row["id"].(int64)
			if !validID {
				data["association_error"] = "download id is not an integer"
				data["evidence_partial"] = true
				s.itemError(source, "association", errors.New("download id is not an integer"))
			}
			if validID {
				var matchingDownloads int
				if e := secondary.QueryRowContext(s.ctx, "SELECT count(*) FROM downloads WHERE typeof(id) = 'integer' AND id = ?", id).Scan(&matchingDownloads); e != nil {
					if s.ctx.Err() != nil {
						return s.ctx.Err()
					}
					data["evidence_partial"] = true
					data["association_summary_error"] = e.Error()
					s.itemError(source, "association_summary", fmt.Errorf("download %d: %w", id, e))
				} else if matchingDownloads > 1 {
					data["association_ambiguous"] = true
					data["matching_download_rows"] = matchingDownloads
				}
			}
			// Companion rows are read using another connection to the same owned copy.
			for _, comp := range []struct{ table, key, field string }{{"downloads_url_chains", "id", "url_chains"}, {"downloads_slices", "download_id", "slices"}} {
				cc, ok := tables[comp.table]
				if !ok || !validID {
					continue
				}
				if !downloadsHasColumn(cc, comp.key) {
					continue
				}
				other := secondary
				var e error
				var attached []map[string]any
				order := ""
				if comp.field == "url_chains" && downloadsHasColumn(cc, "chain_index") {
					order = " ORDER BY \"chain_index\""
				}
				if comp.field == "slices" && downloadsHasColumn(cc, "offset") {
					order = " ORDER BY \"offset\""
				}
				e = s.eachRow(other, comp.table, cc, " WHERE typeof(\""+comp.key+"\") = 'integer' AND \""+comp.key+"\" = ?"+order, []any{id}, func(r map[string]any) error { attached = append(attached, r); return nil })
				if e != nil {
					if s.ctx.Err() != nil {
						return s.ctx.Err()
					}
					data["evidence_partial"] = true
					diagnostics, ok := data["companion_errors"].(map[string]any)
					if !ok {
						diagnostics = map[string]any{}
						data["companion_errors"] = diagnostics
					}
					diagnostics[comp.table] = e.Error()
					s.itemError(source, "companion_query", fmt.Errorf("download %d table %s: %w", id, comp.table, e))
				}
				if attached != nil {
					data[comp.field] = attached
				}
				if comp.field == "url_chains" {
					for i, r := range attached {
						index, ok := r["chain_index"].(int64)
						if !ok || index != int64(i) {
							data["url_chain_anomaly"] = true
						}
					}
				}
			}
			timestamps := map[string]any{}
			event := s.snapshot.StartedAt()
			desc := "collection start time; download start time unavailable"
			for _, key := range []string{"start_time", "end_time", "last_access_time"} {
				if raw, ok := row[key]; ok {
					micros, valid := raw.(int64)
					var formatted any
					if valid && micros > 0 && !(downloadsHasColumn(cols, "full_path") && downloadsHasColumn(cols, "url") && !downloadsHasColumn(cols, "current_path")) {
						tt := chromeTimeToUTC(micros)
						if tt.Year() >= 1601 && tt.Year() <= 9999 {
							formatted = tt.Format(time.RFC3339Nano)
							if key == "start_time" {
								event = tt
								desc = "browser download start time"
							}
						}
					}
					timestamps[key] = map[string]any{"value": raw, "formatted": formatted}
				}
			}
			data["timestamps"] = timestamps
			s.downloads++
			return s.record(info, source, "download", data, event, desc)
		})
		if err != nil {
			var cb *collection.SinkError
			if errors.As(err, &cb) {
				return err
			}
			if s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			primaryScanError = err
			if err = s.sourceError(info, source, "downloads_query", err, map[string]any{"table": "downloads", "acquisition": acquired}); err != nil {
				return err
			}
		}
	}
	for _, comp := range []struct{ table, key, kind string }{{"downloads_url_chains", "id", "orphan_chain"}, {"downloads_slices", "download_id", "orphan_slice"}} {
		cols := tables[comp.table]
		if len(cols) == 0 {
			continue
		}
		clause := ""
		reason, associationTable, associationColumn := "", comp.table, comp.key
		if !downloadsHasColumn(cols, comp.key) {
			reason = "missing_companion_association_column"
		} else if !downloadsHasColumn(tables["downloads"], "id") {
			reason, associationTable, associationColumn = "primary_association_column_unavailable", "downloads", "id"
		}
		if primaryScanError == nil && reason == "" {
			clause = " WHERE typeof(\"" + comp.key + "\") != 'integer' OR NOT EXISTS (SELECT 1 FROM downloads d WHERE typeof(d.id) = 'integer' AND d.id = \"" + comp.table + "\".\"" + comp.key + "\")"
		}
		err = s.eachRow(db, comp.table, cols, clause, nil, func(row map[string]any) error {
			data := map[string]any{"row": row, "acquisition": acquired}
			kind, desc := comp.kind, "collection start time; unmatched companion event time unavailable"
			if reason != "" {
				kind = "unassociated_chain"
				if comp.table == "downloads_slices" {
					kind = "unassociated_slice"
				}
				data["association_uncertain"] = true
				data["association_reason"] = reason
				data["association_table"], data["association_column"] = associationTable, associationColumn
				data["evidence_partial"] = true
				s.unassociated++
				desc = "collection start time; companion association unavailable because a required key is missing"
			} else if primaryScanError != nil {
				kind = "recovery_chain"
				if comp.table == "downloads_slices" {
					kind = "recovery_slice"
				}
				data["association_uncertain"] = true
				data["primary_scan_error"] = primaryScanError.Error()
				data["evidence_partial"] = true
				s.recovery++
				desc = "collection start time; companion association unavailable after incomplete primary scan"
			} else {
				s.orphans++
			}
			return s.record(info, source, kind, data, s.snapshot.StartedAt(), desc)
		})
		if err != nil {
			var cb *collection.SinkError
			if errors.As(err, &cb) {
				return err
			}
			if s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			if err = s.sourceError(info, source, "companion_query", fmt.Errorf("table %s: %w", comp.table, err), map[string]any{"table": comp.table, "acquisition": acquired}); err != nil {
				return err
			}
		}
	}
	log.Debug().Str("module", downloadsModuleName).Str("path", source).Msg("chrome_downloads: profile parsing finished")
	return nil
}
func downloadsHasColumn(cols []browser.ColumnInfo, name string) bool {
	for _, c := range cols {
		if c.Name == name {
			return true
		}
	}
	return false
}
func downloadsQuote(name string) string { return browser.QuoteIdentifier(name) }
func (s *downloadsState) eachRow(db *sql.DB, table string, cols []browser.ColumnInfo, clause string, args []any, fn func(map[string]any) error) error {
	names := make([]string, len(cols))
	for i, c := range cols {
		// SQLite unary + is a no-op for every storage class, but removes the
		// declared column type that would trigger driver date/time parsing.
		names[i] = "+" + downloadsQuote(c.Name) + " AS " + downloadsQuote(c.Name)
	}
	rows, err := db.QueryContext(s.ctx, "SELECT "+strings.Join(names, ",")+" FROM "+downloadsQuote(table)+clause, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	values := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range ptrs {
		ptrs[i] = &values[i]
	}
	for rows.Next() {
		if err = s.ctx.Err(); err != nil {
			return err
		}
		if err = rows.Scan(ptrs...); err != nil {
			return err
		}
		row := map[string]any{}
		for i, c := range cols {
			row[c.Name] = downloadsRawValue(values[i])
		}
		if err = fn(row); err != nil {
			return err
		}
	}
	return rows.Err()
}

func downloadsRawValue(value any) any {
	if raw, ok := value.([]byte); ok {
		return browser.FormatBinaryData(raw)
	}
	if real, ok := value.(float64); ok && (math.IsInf(real, 0) || math.IsNaN(real)) {
		label := "NaN"
		if math.IsInf(real, 1) {
			label = "+Inf"
		} else if math.IsInf(real, -1) {
			label = "-Inf"
		}
		return map[string]any{"type": "sqlite_real", "value": label, "ieee754_binary64": fmt.Sprintf("%016x", math.Float64bits(real))}
	}
	return value
}

// table_xinfo includes generated columns which table_info omits.
func downloadsTableColumns(ctx context.Context, db *sql.DB, table string) ([]browser.ColumnInfo, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_xinfo("+downloadsQuote(table)+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []browser.ColumnInfo
	for rows.Next() {
		var cid, notNull, pk, hidden int
		var name, kind string
		var def any
		if err = rows.Scan(&cid, &name, &kind, &notNull, &def, &pk, &hidden); err != nil {
			return nil, err
		}
		result = append(result, browser.ColumnInfo{Name: name, DBType: kind})
	}
	return result, rows.Err()
}

// downloadsStateName uses the persisted History enum from Chromium's
// components/history/core/browser/download_constants.h, not DownloadItem's
// runtime enum. Unknown and non-integer values have no derived label.
func downloadsStateName(value any) any {
	state, ok := value.(int64)
	if !ok {
		return nil
	}
	switch state {
	case 0:
		return "in_progress"
	case 1:
		return "complete"
	case 2:
		return "cancelled"
	case 3:
		return "legacy_bug_140687"
	case 4:
		return "interrupted"
	default:
		return nil
	}
}

func downloadsReadlink(fd int, name string) (string, error) {
	for size := 256; size <= 1<<20; size *= 2 {
		buffer := make([]byte, size)
		n, err := sysretry.Readlinkat(context.Background(), fd, name, buffer)
		if err != nil {
			return "", err
		}
		if n < len(buffer) {
			return string(buffer[:n]), nil
		}
	}
	return "", errors.New("symlink target exceeds 1 MiB")
}
