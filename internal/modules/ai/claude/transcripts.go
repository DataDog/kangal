// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package claude collects artifacts written by Anthropic's Claude Code CLI.
//
// The claude_transcripts module walks ~/.claude/projects and emits one record
// per newline-delimited JSON entry in every session transcript, plus one record
// for each subagent metadata object and each tool result Claude Code wrote to
// its own file because it was too large to inline. Every source field is
// preserved verbatim: Anthropic documents the entry format as internal and
// version-unstable, so cherry-picking a fixed field set would silently drop
// evidence on any release.
//
// The session tree is deeper than it first appears. A session is a top-level
// <session-id>.jsonl file AND a sibling <session-id>/ directory holding
// subagents/ (delegated-agent transcripts) and tool-results/ (large tool
// outputs, each kept in its own file). Anthropic documents all of these as one
// retention unit, and they can carry the bulk of the bytes, so a one-level glob
// is silently incomplete. subagents/ nests in turn: the agents a workflow
// spawns sit in subagents/workflows/wf_<id>/, so that subtree is walked
// recursively rather than reported and left.
package claude

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	moduleName = "claude_transcripts"
	category   = "ai"
	tool       = "kangal"

	// Layout of the artifact tree, relative to a user home.
	claudeDirName      = ".claude"
	projectsDirName    = "projects"
	subagentsDirName   = "subagents"
	toolResultsDirName = "tool-results"
	settingsFileName   = "settings.json"

	transcriptExt   = ".jsonl"
	subagentPrefix  = "agent-"
	subagentMetaExt = ".meta.json"

	// record_kind values. Consumers filter on these.
	recordKindEntry          = "transcript_entry"
	recordKindSubagentMeta   = "subagent_metadata"
	recordKindToolResultFile = "tool_result_file"
	recordKindNotCollected   = "not_collected_entry"
	recordKindStatus         = collection.StatusRecordKind

	// source_kind values, describing which part of the session tree a record
	// came from.
	sourceKindMain           = "main_transcript"
	sourceKindSubagent       = "subagent_transcript"
	sourceKindSubagentMeta   = "subagent_metadata"
	sourceKindToolResultFile = "tool_result_file"

	// reason values on not_collected_entry records. They are also the
	// excluded_entry reason, the collection_error stage or the issue kind.
	reasonSymlink        = "symlink"
	reasonNonRegular     = "non_regular_file"
	reasonUnreadable     = "unreadable"
	reasonUnrecognized   = "unrecognized_entry"
	reasonDirUnreadable  = "directory_unreadable"
	reasonDirIdentity    = "directory_identity_mismatch"
	reasonMaxDepth       = "max_subagent_depth_exceeded"
	reasonNonUserAccount = "non_user_account"
	reasonHomeUnresolved = "home_unresolved"

	// usersDir and rootHomeDir are the macOS home-directory roots enumerated
	// when running as root.
	usersDir    = "/Users"
	rootHomeDir = "/var/root"

	// readerBufferBytes is the initial per-file read buffer. bufio.Reader's
	// ReadBytes grows beyond it as needed, so no line is ever truncated.
	// bufio.Scanner is deliberately not used: its 64 KiB default cap is smaller
	// than transcript lines routinely are, and it fails the read rather than
	// growing.
	readerBufferBytes = 1 << 20

	// maxSubagentDepth bounds how far below subagents/ the walk descends.
	// Claude Code nests the agents a workflow spawns, so the level count is not
	// fixed and the walk has to recurse; the bound only keeps a pathological tree
	// from stalling a collection. A directory beyond it is reported, never
	// silently skipped.
	maxSubagentDepth = 8

	// maxSymlinkTargetBytes bounds the buffer readlinkAt grows to. PATH_MAX is
	// the kernel's own limit on darwin, so the headroom above it only exists so
	// a target is never reported truncated.
	maxSymlinkTargetBytes = 1 << 16

	// defaultCleanupPeriodDays is Anthropic's documented default transcript
	// retention when settings.json does not set cleanupPeriodDays. Reported in
	// the status record so an analyst can tell a quiet host from a swept one.
	defaultCleanupPeriodDays = 30
)

// nonUserAccountDirs are entries under /Users that are not a person's home
// directory. They are reported as skipped rather than scanned.
var nonUserAccountDirs = []string{"Shared", "Guest"}

// entryTimestampLayouts are tried in order against an entry's "timestamp".
// Claude Code writes RFC3339 with millisecond precision and a Z suffix; the
// remaining layouts are defensive against format drift.
var entryTimestampLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999",
}

type module struct{}

var _ registry.Module = module{}

func (module) Name() string { return moduleName }

func (module) Description() string {
	return "Claude Code CLI session transcripts under ~/.claude/projects, preserved verbatim: every prompt, response, subagent transcript, and every command, file edit, or fetch Claude Code ran, with its result — including results too large to inline, written to separate files."
}

func (module) Category() string { return category }

func (module) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(module{}) }

// collectStats accumulates the counters surfaced in the status record, so a
// run that emits no entries is still self-describing evidence. status sends
// every record and writes the status record.
type collectStats struct {
	status *collection.Status
	// ctx is the context of the run. The system calls repeat after EINTR
	// with it, and the protected-path rule uses it.
	ctx context.Context
	// home is the home that the run collects now, or "" outside a home.
	home             string
	homesScanned     int
	projectDirs      int
	sessionDirs      int
	subagentDirs     int
	mainTranscripts  int
	subagentScripts  int
	subagentMetadata int
	toolResultFiles  int
	linesRead        int
	entries          int
	linesUnparsed    int
	metadataUnparsed int
	timestampMissing int
	sourceReadErrors int
	directoryErrors  int
	subagentDirsSkip int
	keyCollisions    int
	retention        []map[string]any
}

func (m module) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	st := &collectStats{status: collection.NewStatus(collection.StatusEnvelope{
		Module:      moduleName,
		Category:    category,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, fn), ctx: ctx}

	log.Debug().Msg(moduleName + ": starting collection")

	// Every record goes through the status, so the status counts it and never
	// calls fn again after a consumer error.
	err := collectAll(ctx, collectedAt, st, st.status.Emit)

	log.Debug().
		Int("homes_scanned_count", st.homesScanned).
		Int("entries_emitted", st.entries).
		Int("lines_unparsed_count", st.linesUnparsed).
		Int("source_read_errors", st.sourceReadErrors).
		Msg(moduleName + ": collection complete")

	// The status record is written on every exit path, also on cancellation
	// and after an unreadable artifact. Finish does not write it after a
	// consumer error.
	addStatusFields(st)
	return st.status.Finish(ctx, err)
}

func collectAll(ctx context.Context, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	homes, skipped := resolveHomes()
	log.Debug().Int("candidate_homes", len(homes)).Int("skipped_homes", len(skipped)).
		Msg(moduleName + ": built home list")

	// A home that could not be scanned is evidence in its own right: an entire
	// user's transcript tree is missing from this run, and that must be visible
	// in the output rather than inferred from a smaller-than-expected result.
	for _, s := range skipped {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emitNotCollected(fn, collectedAt, st, pathLoc(s.path), artifactOrigin{}, s.reason, s.err, true); err != nil {
			return err
		}
	}

	for _, home := range homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Counted as the home is entered, not from the candidate list: a run
		// that stops early must not report a complete scan.
		st.homesScanned++
		st.home = home
		err := collectFromHome(ctx, home, collectedAt, st, fn)
		st.home = ""
		if err != nil {
			return err
		}
	}
	return nil
}

// skippedHome is a candidate home directory that was not scanned, with the
// reason it was left out and the underlying error when there was one.
type skippedHome struct {
	path   string
	reason string
	err    error
}

// testHomeDirs is a test-only seam: set only by tests to override the scanned
// homes; nil in production. There is no environment knob — the shipped binary
// always enumerates real user homes. It is written without synchronization, so
// tests that set it must not call t.Parallel().
var testHomeDirs []string

func resolveHomes() ([]string, []skippedHome) {
	if testHomeDirs != nil {
		return testHomeDirs, nil
	}
	return candidateHomes()
}

// candidateHomes lists the home directories to scan, plus any candidate that
// was deliberately not scanned. Running as root, the list is every user under
// /Users plus root's own home; otherwise it is just the invoking user's home,
// since another user's ~/.claude is unreadable (home directories are mode
// 0700/0710 on macOS).
func candidateHomes() ([]string, []skippedHome) {
	if os.Geteuid() != 0 {
		home, err := os.UserHomeDir()
		if err != nil {
			// Returning nothing here would be indistinguishable from "this user
			// has no transcripts", so the failure is reported as a skipped home.
			log.Debug().Err(err).Msg(moduleName + ": cannot determine home directory")
			return nil, []skippedHome{{path: "", reason: reasonHomeUnresolved, err: err}}
		}
		return []string{home}, nil
	}

	entries, err := os.ReadDir(usersDir)
	if err != nil {
		log.Debug().Err(err).Str("path", usersDir).
			Msg(moduleName + ": cannot read users directory; enumeration incomplete")
		return rootOwnHome(nil), []skippedHome{{path: usersDir, reason: reasonDirUnreadable, err: err}}
	}

	homes, skipped := partitionHomeEntries(entries, usersDir)
	return rootOwnHome(homes), skipped
}

// partitionHomeEntries splits the entries of the users directory into homes to
// scan and candidates deliberately left out. Every entry lands in exactly one
// of the two, so a user can never disappear without a trace.
func partitionHomeEntries(entries []os.DirEntry, root string) ([]string, []skippedHome) {
	var homes []string
	var skipped []skippedHome

	for _, e := range entries {
		path := filepath.Join(root, e.Name())
		switch {
		case slices.Contains(nonUserAccountDirs, e.Name()):
			// Not real user homes, but recorded rather than dropped: Guest can
			// still hold data, and a silent exclusion is indistinguishable from
			// a missed one.
			skipped = append(skipped, skippedHome{path: path, reason: reasonNonUserAccount})
		case e.Type()&os.ModeSymlink != 0:
			// DirEntry.IsDir does not follow symlinks, so a relocated or
			// network-mounted home reports false here. It is not followed —
			// Kangal is root at this point, and following it would let a local
			// user aim a privileged walk anywhere — but it is reported so the
			// missing user is visible instead of vanishing.
			skipped = append(skipped, skippedHome{path: path, reason: reasonSymlink})
		case !e.IsDir():
			skipped = append(skipped, skippedHome{path: path, reason: reasonUnrecognized})
		default:
			homes = append(homes, path)
		}
	}
	return homes, skipped
}

// rootOwnHome appends root's own home when it exists.
func rootOwnHome(homes []string) []string {
	if fi, err := os.Stat(rootHomeDir); err == nil && fi.IsDir() {
		return append(homes, rootHomeDir)
	}
	return homes
}

// dirHandle is a directory pinned by an open descriptor.
//
// The walk descends by opening each child relative to its parent's descriptor
// instead of re-resolving a path. ~/.claude is user-writable while Kangal may be
// running as root, so a path resolved again on every read is a race the owner of
// the tree can win: os.ReadDir("<session>/tool-results") walks every component
// afresh, and a directory the walk already enumerated can be swapped for a
// symlink to /etc before the next read. O_NOFOLLOW guards only the last
// component of a path, so it cannot close that gap by itself. Once a directory
// is open, nothing substituted above it can reach the reads below it.
type dirHandle struct {
	f *os.File
	// ctx is the context of the run. The system calls through the handle
	// repeat after EINTR with it (internal/sysretry).
	ctx context.Context
	// path is for reporting only. Every read goes through the descriptor.
	path string
}

// dirOpenFlags refuse a symlink (O_NOFOLLOW) and anything that is not a
// directory (O_DIRECTORY), and keep the descriptor out of processes that other
// modules may spawn concurrently (O_CLOEXEC).
const dirOpenFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_CLOEXEC

// openDirNoFollow opens the directory a walk starts from. Only its final
// component is protected against being a symlink, so callers start as high in
// the tree as the module is given — the home directory — and descend from there
// with child.
func openDirNoFollow(ctx context.Context, path string) (*dirHandle, error) {
	fd, err := sysretry.Open(ctx, path, dirOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	return &dirHandle{f: os.NewFile(uintptr(fd), path), ctx: ctx, path: path}, nil
}

// Test seams. Production never changes them (ACQ-8). transcriptsOpenat
// opens a child directory. transcriptsReadDir lists an open directory.
// transcriptsEntryFlags and transcriptsRootWithFullDiskAccess run only after
// an EPERM below a home (collection.MacOSProtectionAt).
var (
	transcriptsOpenat                 = sysretry.Openat
	transcriptsReadDir                = func(f *os.File) ([]os.DirEntry, error) { return f.ReadDir(-1) }
	transcriptsEntryFlags             = collection.EntryFlags
	transcriptsRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// fd is the descriptor children are opened relative to.
func (d *dirHandle) fd() int { return int(d.f.Fd()) }

// child opens a subdirectory of d, then confirms that the descriptor it was
// given describes the same inode the pre-open stat saw. A symlink or a
// non-directory is refused by name; a directory replaced by another directory
// inside the window between the two calls is reported rather than read through.
func (d *dirHandle) child(name string) (*dirHandle, error) {
	var before unix.Stat_t
	if err := sysretry.Fstatat(d.ctx, d.fd(), name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	path := filepath.Join(d.path, name)
	if reason, bad := statDirReason(&before); bad {
		return nil, &artifactError{
			reason: reason,
			err:    fmt.Errorf("%s is a %s; not traversed", path, reason),
		}
	}

	fd, err := transcriptsOpenat(d.ctx, d.fd(), name, dirOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	sub := &dirHandle{f: os.NewFile(uintptr(fd), path), ctx: d.ctx, path: path}

	var opened unix.Stat_t
	if err := sysretry.Fstat(d.ctx, fd, &opened); err != nil {
		sub.close()
		return nil, err
	}
	if before.Dev != opened.Dev || before.Ino != opened.Ino {
		sub.close()
		return nil, &artifactError{
			reason: reasonDirIdentity,
			err:    fmt.Errorf("%s was replaced between stat and open (dev/ino changed); not traversed", path),
		}
	}
	return sub, nil
}

// entries lists d.
func (d *dirHandle) entries() ([]os.DirEntry, error) {
	// Each handle is listed once, but the descriptor is rewound anyway: reading
	// a directory leaves it positioned at the end, and a second listing coming
	// back empty would look like an empty directory rather than a bug.
	defer func() {
		if _, err := d.f.Seek(0, io.SeekStart); err != nil {
			log.Debug().Err(err).Str("path", d.path).Msg(moduleName + ": rewind of directory failed")
		}
	}()
	return transcriptsReadDir(d.f)
}

func (d *dirHandle) close() {
	if err := d.f.Close(); err != nil {
		log.Debug().Err(err).Str("path", d.path).Msg(moduleName + ": close of directory failed")
	}
}

// dirOpenReason classifies why a directory was not traversed, so a symlink
// planted where a directory belongs stays distinguishable in the output from a
// directory that merely could not be read.
func dirOpenReason(err error) string {
	var aerr *artifactError
	switch {
	case errors.As(err, &aerr):
		return aerr.reason
	// The pre-open stat in child classifies the common cases. These two are the
	// same conditions arriving as errno, from a swap inside the open itself.
	case errors.Is(err, unix.ELOOP):
		return reasonSymlink
	case errors.Is(err, unix.ENOTDIR):
		return reasonUnrecognized
	default:
		return reasonDirUnreadable
	}
}

// openClaudeDir opens ~/.claude by descending from the home directory, so
// neither component can be swapped for a symlink mid-walk. The returned path is
// the one that could not be opened when err is non-nil.
func openClaudeDir(ctx context.Context, home string) (*dirHandle, string, error) {
	homeDir, err := openDirNoFollow(ctx, home)
	if err != nil {
		return nil, home, err
	}
	defer homeDir.close()

	claudeDir, err := homeDir.child(claudeDirName)
	if err != nil {
		return nil, filepath.Join(home, claudeDirName), err
	}
	return claudeDir, claudeDir.path, nil
}

// sourceLoc names the artifact a not_collected_entry record is about, and pins the descriptor
// its metadata is read through so a record never describes a path that was
// swapped after the walk reached it. It is built by entryLoc, dirLoc, or
// pathLoc.
type sourceLoc struct {
	// dir is the descriptor the metadata is read through, or nil when the walk
	// never held one.
	dir *dirHandle
	// name is the entry inside dir, empty when the location is dir itself.
	name string
	// path is the full path, for reporting.
	path string
}

// entryLoc names an entry inside an open directory.
func entryLoc(dir *dirHandle, name string) sourceLoc {
	return sourceLoc{dir: dir, name: name, path: filepath.Join(dir.path, name)}
}

// dirLoc names the open directory itself.
func dirLoc(dir *dirHandle) sourceLoc {
	return sourceLoc{dir: dir, path: dir.path}
}

// pathLoc names a path reached before any descriptor was held — a home
// directory, or a candidate home that was never opened.
func pathLoc(path string) sourceLoc {
	return sourceLoc{path: path}
}

// metadata describes the artifact without reading its content. ctx is the
// context of the run, for a path with no descriptor.
func (l sourceLoc) metadata(ctx context.Context) (fileMetadata, error) {
	switch {
	case l.dir != nil && l.name == "":
		var st unix.Stat_t
		if err := sysretry.Fstat(l.dir.ctx, l.dir.fd(), &st); err != nil {
			return fileMetadata{}, err
		}
		return buildFileMetadata(l.path, collection.FileSourceFstat, &st), nil
	case l.dir != nil:
		_, meta, err := statArtifact(l.dir, l.name)
		return meta, err
	default:
		return statPath(ctx, l.path)
	}
}

func collectFromHome(ctx context.Context, home string, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	claudeDir, claudePath, err := openClaudeDir(ctx, home)
	// Retention is read from the same descriptor, and is still reported when
	// there is none to read: an analyst needs the window even for a home that
	// turned out to be empty.
	readRetention(home, claudeDir, err, st)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug().Str("home", home).Msg(moduleName + ": no Claude Code directory; skipping home")
			return nil
		}
		log.Debug().Err(err).Str("path", claudePath).Msg(moduleName + ": cannot open Claude Code directory")
		return emitSourceError(fn, collectedAt, st, pathLoc(claudePath), artifactOrigin{}, dirOpenReason(err), err)
	}
	defer claudeDir.close()

	projectsDir, err := claudeDir.child(projectsDirName)
	if err != nil {
		// A missing directory leaves nothing to read, so it is not a collection
		// failure — though it is not proof of no activity either, since the
		// directory can be deleted. Anything else (a permission error, an IO
		// fault, a symlink where the directory belongs) is an evidence gap and
		// becomes a durable record.
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug().Str("home", home).Msg(moduleName + ": no Claude Code projects directory; skipping home")
			return nil
		}
		log.Debug().Err(err).Str("path", filepath.Join(claudeDir.path, projectsDirName)).
			Msg(moduleName + ": cannot open projects directory")
		return emitSourceError(fn, collectedAt, st, entryLoc(claudeDir, projectsDirName), artifactOrigin{}, dirOpenReason(err), err)
	}
	defer projectsDir.close()

	projectDirs, err := projectsDir.entries()
	if err != nil {
		log.Debug().Err(err).Str("path", projectsDir.path).Msg(moduleName + ": cannot read projects directory")
		return emitSourceError(fn, collectedAt, st, dirLoc(projectsDir), artifactOrigin{}, reasonDirUnreadable, err)
	}

	log.Debug().Str("home", home).Int("project_dirs", len(projectDirs)).Msg(moduleName + ": found project directories")

	for _, pd := range projectDirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !pd.IsDir() {
			// A non-directory directly under projects/ is not part of any layout
			// Anthropic documents. Surface it rather than skipping it silently.
			if err := emitSourceError(fn, collectedAt, st, entryLoc(projectsDir, pd.Name()), artifactOrigin{projectDir: pd.Name()}, dirEntryReason(pd), nil); err != nil {
				return err
			}
			continue
		}
		projectDir, cerr := projectsDir.child(pd.Name())
		if cerr != nil {
			log.Debug().Err(cerr).Str("path", filepath.Join(projectsDir.path, pd.Name())).
				Msg(moduleName + ": cannot open project directory")
			if err := emitSourceError(fn, collectedAt, st, entryLoc(projectsDir, pd.Name()), artifactOrigin{projectDir: pd.Name()}, dirOpenReason(cerr), cerr); err != nil {
				return err
			}
			continue
		}
		// Counted once the directory is open, so the status record describes
		// what was walked rather than what was listed.
		st.projectDirs++
		err := collectProject(ctx, projectDir, artifactOrigin{projectDir: pd.Name()}, collectedAt, st, fn)
		projectDir.close()
		if err != nil {
			return err
		}
	}
	return nil
}

// artifactOrigin is where in the session tree a record was found, as opposed to
// what the file itself claims. The identifiers travel together through every
// level of the walk and are all strings, so they are grouped rather than passed
// positionally: a transposed pair would attribute evidence to the wrong session.
type artifactOrigin struct {
	projectDir string
	sessionID  string
	agentID    string
	// subagentDir is the directory chain below subagents/ holding the artifact,
	// empty when it sits directly in subagents/. Claude Code nests the agents a
	// workflow spawns, and which workflow ran an agent is itself evidence.
	subagentDir string
}

// withSession returns the origin for one session, named by its transcript file
// or its directory.
func (o artifactOrigin) withSession(sessionID string) artifactOrigin {
	o.sessionID = sessionID
	return o
}

// withAgent returns the origin for one subagent's transcript or metadata.
func (o artifactOrigin) withAgent(agentID string) artifactOrigin {
	o.agentID = agentID
	return o
}

// inSubagentDir returns the origin one directory deeper below subagents/.
func (o artifactOrigin) inSubagentDir(name string) artifactOrigin {
	o.subagentDir = filepath.Join(o.subagentDir, name)
	return o
}

// subagentDepth counts the directory levels below subagents/, 0 directly inside
// it.
func (o artifactOrigin) subagentDepth() int {
	if o.subagentDir == "" {
		return 0
	}
	return strings.Count(o.subagentDir, string(filepath.Separator)) + 1
}

// collectProject walks one encoded project directory. It holds the top-level
// <session-id>.jsonl transcripts and a <session-id>/ directory per session.
func collectProject(ctx context.Context, dir *dirHandle, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	entries, err := dir.entries()
	if err != nil {
		log.Debug().Err(err).Str("path", dir.path).Msg(moduleName + ": cannot read project directory")
		return emitSourceError(fn, collectedAt, st, dirLoc(dir), origin, reasonDirUnreadable, err)
	}

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}

		switch {
		case e.IsDir():
			sessionDir, cerr := dir.child(e.Name())
			if cerr != nil {
				log.Debug().Err(cerr).Str("path", filepath.Join(dir.path, e.Name())).
					Msg(moduleName + ": cannot open session directory")
				if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, e.Name()), origin.withSession(e.Name()), dirOpenReason(cerr), cerr); err != nil {
					return err
				}
				continue
			}
			st.sessionDirs++
			err := collectSessionDir(ctx, sessionDir, origin.withSession(e.Name()), collectedAt, st, fn)
			sessionDir.close()
			if err != nil {
				return err
			}
		case strings.HasSuffix(e.Name(), transcriptExt):
			sessionID := strings.TrimSuffix(e.Name(), transcriptExt)
			st.mainTranscripts++
			if err := streamTranscript(ctx, dir, e.Name(), origin.withSession(sessionID), sourceKindMain, collectedAt, st, fn); err != nil {
				return err
			}
		default:
			if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, e.Name()), origin, dirEntryReason(e), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// sessionSubdirCollector walks one of the two known subdirectories of a session
// through the descriptor that pins it.
type sessionSubdirCollector func(ctx context.Context, dir *dirHandle, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error

// collectSessionDir walks <project>/<session-id>/, which holds subagents/ and
// tool-results/. Any other child is surfaced as unrecognized rather than
// skipped, so a future Claude Code release that adds a directory here shows up
// as visible evidence instead of a silent gap.
func collectSessionDir(ctx context.Context, dir *dirHandle, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	children, err := dir.entries()
	if err != nil {
		log.Debug().Err(err).Str("path", dir.path).Msg(moduleName + ": cannot read session directory")
		return emitSourceError(fn, collectedAt, st, dirLoc(dir), origin, reasonDirUnreadable, err)
	}

	for _, c := range children {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !c.IsDir() {
			if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, c.Name()), origin, dirEntryReason(c), nil); err != nil {
				return err
			}
			continue
		}

		var collect sessionSubdirCollector
		switch c.Name() {
		case subagentsDirName:
			collect = collectSubagents
		case toolResultsDirName:
			collect = collectToolResults
		default:
			if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, c.Name()), origin, dirEntryReason(c), nil); err != nil {
				return err
			}
			continue
		}

		child, cerr := dir.child(c.Name())
		if cerr != nil {
			log.Debug().Err(cerr).Str("path", filepath.Join(dir.path, c.Name())).
				Msg(moduleName + ": cannot open session subdirectory")
			if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, c.Name()), origin, dirOpenReason(cerr), cerr); err != nil {
				return err
			}
			continue
		}
		err := collect(ctx, child, origin, collectedAt, st, fn)
		child.close()
		if err != nil {
			return err
		}
	}
	return nil
}

// collectSubagents walks subagents/ and every directory nested below it. The
// agents a workflow spawns are written one level deeper
// (subagents/workflows/wf_<id>/agent-<id>.jsonl), so reporting a directory here
// as unrecognized would leave those transcripts uncollected; the walk descends
// instead, bounded by maxSubagentDepth.
func collectSubagents(ctx context.Context, dir *dirHandle, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	entries, err := dir.entries()
	if err != nil {
		log.Debug().Err(err).Str("path", dir.path).Msg(moduleName + ": cannot read subagents directory")
		return emitSourceError(fn, collectedAt, st, dirLoc(dir), origin, reasonDirUnreadable, err)
	}

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := e.Name()

		switch {
		case e.IsDir():
			if err := collectNestedSubagents(ctx, dir, name, origin, collectedAt, st, fn); err != nil {
				return err
			}
		case strings.HasSuffix(name, subagentMetaExt):
			agentID := strings.TrimPrefix(strings.TrimSuffix(name, subagentMetaExt), subagentPrefix)
			st.subagentMetadata++
			if err := emitSubagentMetadata(dir, name, origin.withAgent(agentID), collectedAt, st, fn); err != nil {
				return err
			}
		case strings.HasSuffix(name, transcriptExt):
			agentID := strings.TrimPrefix(strings.TrimSuffix(name, transcriptExt), subagentPrefix)
			st.subagentScripts++
			if err := streamTranscript(ctx, dir, name, origin.withAgent(agentID), sourceKindSubagent, collectedAt, st, fn); err != nil {
				return err
			}
		default:
			if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, name), origin, dirEntryReason(e), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// collectNestedSubagents descends one directory below subagents/, through the
// descriptor that pins it, and walks it the same way as the level above.
func collectNestedSubagents(ctx context.Context, dir *dirHandle, name string, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	nested := origin.inSubagentDir(name)
	if nested.subagentDepth() > maxSubagentDepth {
		err := fmt.Errorf("more than %d directory levels below %s; not traversed", maxSubagentDepth, subagentsDirName)
		log.Debug().Err(err).Str("path", filepath.Join(dir.path, name)).
			Msg(moduleName + ": subagent nesting too deep")
		return emitSourceError(fn, collectedAt, st, entryLoc(dir, name), nested, reasonMaxDepth, err)
	}

	child, cerr := dir.child(name)
	if cerr != nil {
		log.Debug().Err(cerr).Str("path", filepath.Join(dir.path, name)).
			Msg(moduleName + ": cannot open nested subagent directory")
		return emitSourceError(fn, collectedAt, st, entryLoc(dir, name), nested, dirOpenReason(cerr), cerr)
	}
	defer child.close()

	st.subagentDirs++
	return collectSubagents(ctx, child, nested, collectedAt, st, fn)
}

func collectToolResults(ctx context.Context, dir *dirHandle, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	entries, err := dir.entries()
	if err != nil {
		log.Debug().Err(err).Str("path", dir.path).Msg(moduleName + ": cannot read tool-results directory")
		return emitSourceError(fn, collectedAt, st, dirLoc(dir), origin, reasonDirUnreadable, err)
	}

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.IsDir() {
			if err := emitSourceError(fn, collectedAt, st, entryLoc(dir, e.Name()), origin, dirEntryReason(e), nil); err != nil {
				return err
			}
			continue
		}
		st.toolResultFiles++
		if err := emitToolResultFile(dir, e.Name(), origin, collectedAt, st, fn); err != nil {
			return err
		}
	}
	return nil
}

// streamTranscript emits one record per newline-delimited JSON entry. Lines are
// read with a growing buffer so an arbitrarily long entry is never truncated,
// and a line that fails to parse is emitted with its raw bytes rather than
// dropped.
func streamTranscript(ctx context.Context, dir *dirHandle, name string, origin artifactOrigin, sourceKind string, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	loc := entryLoc(dir, name)
	path := loc.path

	pre, preMeta, err := statArtifact(dir, name)
	if err != nil {
		return emitSourceError(fn, collectedAt, st, loc, origin, reasonUnreadable, err)
	}
	if reason, bad := statIntegrityReason(&pre); bad {
		return emitSourceError(fn, collectedAt, st, loc, origin, reason, nil)
	}

	f, meta, integrityIssues, err := openArtifact(dir, name, preMeta)
	if err != nil {
		return emitSourceError(fn, collectedAt, st, loc, origin, reasonUnreadable, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg(moduleName + ": close of transcript failed")
		}
	}()

	log.Debug().Str("path", path).Str("source_kind", sourceKind).Msg(moduleName + ": streaming transcript")

	// Built once per file: every line shares the same file-level metadata, and a
	// transcript can run to many thousands of lines.
	src := newTranscriptSource(path, origin, sourceKind, meta, integrityIssues)
	entriesBefore := st.entries

	br := bufio.NewReaderSize(f, readerBufferBytes)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			st.linesRead++
			trimmed := trimLineTerminator(line)
			// Blank separator lines carry no evidence and are not counted as
			// entries, keeping the emitted count comparable with a non-blank
			// line count from an independent tool.
			if len(bytes.TrimSpace(trimmed)) > 0 {
				if err := handleLine(trimmed, src, collectedAt, st, fn); err != nil {
					return err
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				log.Debug().Str("path", path).Int("entries", st.entries-entriesBefore).
					Msg(moduleName + ": finished transcript")
				return nil
			}
			// A non-EOF read error means the transcript was truncated mid-stream.
			// Record it as evidence; the run continues with the next file so one
			// bad file cannot hide every other session.
			log.Debug().Err(readErr).Str("path", path).Int("lines_read", st.linesRead).Msg(moduleName + ": error reading transcript; stopping this file")
			return emitSourceError(fn, collectedAt, st, loc, origin, reasonUnreadable, readErr)
		}
	}
}

func handleLine(line []byte, src transcriptSource, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	var br bytes.Reader
	br.Reset(line)
	dec := json.NewDecoder(&br)
	// UseNumber keeps large integers exact; float64 would quietly round token
	// counts and identifiers.
	dec.UseNumber()

	var entry map[string]any
	if err := dec.Decode(&entry); err != nil {
		return emitRawLine(line, src, collectedAt, st, fn, err)
	}
	if entry == nil {
		// A line holding the JSON value null decodes into a nil map without
		// error. Emitting it as an entry would produce a record carrying only
		// the envelope, indistinguishable from an empty object, so the line is
		// kept as raw evidence instead.
		return emitRawLine(line, src, collectedAt, st, fn, errors.New("transcript line is JSON null, not an object"))
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values on one line")
		}
		return emitRawLine(line, src, collectedAt, st, fn, err)
	}

	eventTime, eventDesc, hasTimestamp := entryEventTime(entry, collectedAt)

	// Layer the Kangal envelope onto the decoded entry in place. The entry map
	// is local to handleLine and unused after this, so mutating it avoids a
	// per-line map allocation and full key-value copy on a hot path that runs
	// once per transcript line.
	collisions := applyEnvelope(entry, recordKindEntry, src)

	if err := emitRecord(fn, "emitting transcript entry record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Username:      src.meta.OwnerUser,
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    src.path,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          entry,
	}); err != nil {
		return err
	}

	// Counted only after the consumer accepted the record, so the status
	// record's totals describe what was actually emitted.
	st.entries++
	st.keyCollisions += collisions
	if !hasTimestamp {
		st.timestampMissing++
	}
	return nil
}

// emitRawLine preserves a line that could not be parsed. raw_line is
// best-effort printable text; raw_line_b64 is the lossless copy, because JSON
// encoding replaces invalid UTF-8 in raw_line with the replacement character.
func emitRawLine(line []byte, src transcriptSource, collectedAt time.Time, st *collectStats, fn func(types.Record) error, parseErr error) error {
	log.Debug().Err(parseErr).Str("path", src.path).Int("bytes", len(line)).
		Msg(moduleName + ": transcript line parse failed; emitting raw record")

	data := map[string]any{
		"parse_error":  parseErr.Error(),
		"raw_line":     string(line),
		"raw_line_b64": base64.StdEncoding.EncodeToString(line),
	}
	collisions := applyEnvelope(data, recordKindEntry, src)

	if err := emitRecord(fn, "emitting raw transcript line record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Username:      src.meta.OwnerUser,
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: "collection time (transcript line unparseable)",
		SourcePath:    src.path,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          data,
	}); err != nil {
		return err
	}

	st.linesUnparsed++
	st.entries++
	st.keyCollisions += collisions
	return nil
}

// decodeMetadataObject parses a subagent metadata file as a single JSON object.
// Anything else — a null, a non-object, or bytes trailing the object — is
// reported as an error so the caller preserves the whole file verbatim instead
// of emitting a partial parse with the remainder discarded.
func decodeMetadataObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	// UseNumber keeps large integers exact, as for transcript entries.
	dec.UseNumber()

	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	if parsed == nil {
		return nil, errors.New("subagent metadata is JSON null, not an object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("subagent metadata has content after the first JSON value")
		}
		return nil, fmt.Errorf("trailing content after subagent metadata object: %w", err)
	}
	return parsed, nil
}

// emitSubagentMetadata emits the small JSON object beside each subagent
// transcript. Its toolUseId is the join back to the tool call that spawned the
// subagent, and spawnDepth records how deeply nested the delegation was.
func emitSubagentMetadata(dir *dirHandle, name string, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	loc := entryLoc(dir, name)
	path := loc.path

	raw, meta, integrityIssues, err := readArtifact(dir, name)
	if err != nil {
		return emitSourceError(fn, collectedAt, st, loc, origin, artifactErrorReason(err), err)
	}

	data := make(map[string]any, 8)
	parseFailed := false
	parsed, decErr := decodeMetadataObject(raw)
	if decErr != nil {
		parseFailed = true
		log.Debug().Err(decErr).Str("path", path).Msg(moduleName + ": subagent metadata parse failed; emitting raw record")
		data["parse_error"] = decErr.Error()
		data["raw_content"] = string(raw)
		data["raw_content_b64"] = base64.StdEncoding.EncodeToString(raw)
	} else {
		maps.Copy(data, parsed)
	}

	src := newTranscriptSource(path, origin, sourceKindSubagentMeta, meta, integrityIssues)
	collisions := applyEnvelope(data, recordKindSubagentMeta, src)

	if err := emitRecord(fn, "emitting subagent metadata record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Username:      meta.OwnerUser,
		Collected:     collectedAt,
		EventTime:     meta.ModTime,
		EventTimeDesc: "subagent metadata file modification time",
		SourcePath:    path,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          data,
	}); err != nil {
		return err
	}

	st.keyCollisions += collisions
	if parseFailed {
		st.metadataUnparsed++
	}
	return nil
}

// emitToolResultFile emits a large tool output that Claude Code wrote to its
// own file instead of inlining. The contents are opaque and heterogeneous —
// some are a single JSON document, some are plain text — so they are preserved
// as bytes rather than parsed.
func emitToolResultFile(dir *dirHandle, name string, origin artifactOrigin, collectedAt time.Time, st *collectStats, fn func(types.Record) error) error {
	loc := entryLoc(dir, name)
	path := loc.path

	raw, meta, integrityIssues, err := readArtifact(dir, name)
	if err != nil {
		return emitSourceError(fn, collectedAt, st, loc, origin, artifactErrorReason(err), err)
	}

	data := map[string]any{
		"file_name":     name,
		"content":       string(raw),
		"content_bytes": len(raw),
	}
	// JSON encoding would replace invalid UTF-8 in content with the replacement
	// character, so a lossless copy is added only when the bytes actually need
	// it — always emitting base64 would double the output for every such file.
	if !utf8.Valid(raw) {
		data["content_b64"] = base64.StdEncoding.EncodeToString(raw)
		data["content_encoding_note"] = "content is not valid UTF-8; content_b64 holds the exact bytes"
	}

	src := newTranscriptSource(path, origin, sourceKindToolResultFile, meta, integrityIssues)
	collisions := applyEnvelope(data, recordKindToolResultFile, src)

	if err := emitRecord(fn, "emitting tool-result file record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Username:      meta.OwnerUser,
		Collected:     collectedAt,
		EventTime:     meta.ModTime,
		EventTimeDesc: "tool-result file modification time",
		SourcePath:    path,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          data,
	}); err != nil {
		return err
	}

	st.keyCollisions += collisions
	return nil
}

// emitSourceError records a path that exists but could not be collected, so an
// unreadable, symlinked, or unrecognized artifact is visible in the output
// instead of vanishing.
func emitSourceError(fn func(types.Record) error, collectedAt time.Time, st *collectStats, loc sourceLoc, origin artifactOrigin, reason string, cause error) error {
	return emitNotCollected(fn, collectedAt, st, loc, origin, reason, cause, false)
}

// emitNotCollected records one path that Kangal did not collect. It first
// writes a not_collected_entry record that keeps the reason, the location in
// the session tree and the path metadata (never drop data). Then it writes
// the standard record and counts the path in the status:
//   - a symlink, a non-user account or an entry of an unknown type is
//     excluded by design: an excluded_entry record and homes_excluded or
//     artifacts_excluded (R6). It does not set partial.
//   - a directory past the depth limit is skipped: subagent_dirs_skipped and
//     an issue. It sets partial.
//   - a read failure is a source failure: a collection_error record,
//     source_read_errors and a source_errors entry (R1). It sets partial.
//
// home is true for a candidate home directory.
func emitNotCollected(fn func(types.Record) error, collectedAt time.Time, st *collectStats, loc sourceLoc, origin artifactOrigin, reason string, cause error, home bool) error {
	path := loc.path
	log.Debug().Str("path", path).Str("reason", reason).Err(cause).Msg(moduleName + ": source not collected")

	data := map[string]any{
		"record_kind": recordKindNotCollected,
		"reason":      reason,
	}
	if path != "" {
		data["path"] = path
	}
	if cause != nil {
		data["error"] = cause.Error()
	}
	if origin.projectDir != "" {
		data["project_dir_name"] = origin.projectDir
	}
	if origin.sessionID != "" {
		data["session_id_from_path"] = origin.sessionID
	}
	if origin.agentID != "" {
		data["agent_id_from_path"] = origin.agentID
	}
	if origin.subagentDir != "" {
		data["subagent_dir_from_path"] = origin.subagentDir
	}

	eventTime := collectedAt
	eventDesc := "collection time (source not collected)"
	var file map[string]any
	if meta, err := loc.metadata(st.ctx); err == nil {
		file = meta.toMap()
		data["file"] = file
		eventTime = meta.ModTime
		eventDesc = "source file modification time"
	} else {
		data["file"] = collection.FileObjectNotObserved(path)
	}

	if err := emitRecord(fn, "emitting not-collected record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    path,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          data,
	}); err != nil {
		return err
	}
	return recordNotCollected(st, path, reason, cause, home, file)
}

// recordNotCollected writes the standard record for one path that was not
// collected and counts it in the status. See emitNotCollected. file is the
// file object of the not_collected_entry, or nil when Kangal could not stat
// the path.
//
// A read failure below a home that macOS protects (a data vault, or EPERM
// for root with Full Disk Access, collection.MacOSProtectionAt) is an
// excluded_entry in data_vaults_excluded or protected_by_macos_excluded. It
// does not set partial. A candidate home (home true) and a path that Kangal
// could not find are never classified.
func recordNotCollected(st *collectStats, path, reason string, cause error, home bool, file map[string]any) error {
	switch reason {
	case reasonMaxDepth:
		st.subagentDirsSkip++
		issue := collection.Issue{Kind: reasonMaxDepth, Path: path}
		if cause != nil {
			issue.Error = cause.Error()
		}
		st.status.Issue(issue)
		return nil
	case reasonSymlink, reasonNonRegular, reasonUnrecognized, reasonNonUserAccount:
		counter := "artifacts_excluded"
		if home {
			counter = "homes_excluded"
		}
		return st.status.Excluded(counter, path, reason)
	default:
		var protection collection.MacOSProtection
		if !home && path != "" && st.home != "" && cause != nil {
			var denied string
			var ok bool
			protection, denied, ok = collection.MacOSProtectionAt(st.ctx, cause, path, st.home, transcriptsEntryFlags, transcriptsRootWithFullDiskAccess)
			if ok {
				read := collection.ProtectedRead{Path: denied, Stage: reason, Error: cause.Error()}
				if denied == path {
					read.File = file
				}
				return st.status.Exclude(protection.Exclusion(read))
			}
		}
		st.sourceReadErrors++
		if reason == reasonDirUnreadable {
			st.directoryErrors++
		}
		// The path is the source_errors key (R3). A home that Kangal could
		// not find has no path.
		source := path
		if source == "" {
			source = "home_discovery"
		}
		return st.status.SourceFailureWith(source, path, reason, cause, protection.FailureFields())
	}
}

// addStatusFields writes the module counters and notes to the status.
func addStatusFields(st *collectStats) {
	s := st.status
	for _, c := range []struct {
		name string
		n    int
	}{
		{"homes_scanned_count", st.homesScanned},
		// Excluded adds to the two _excluded counters. Add 0 here so that
		// the keys are always there.
		{"homes_excluded", 0},
		{"project_dirs_count", st.projectDirs},
		{"session_dirs_count", st.sessionDirs},
		{"subagent_dirs_count", st.subagentDirs},
		{"subagent_dirs_skipped", st.subagentDirsSkip},
		{"main_transcripts_count", st.mainTranscripts},
		{"subagent_transcripts_count", st.subagentScripts},
		{"subagent_metadata_count", st.subagentMetadata},
		{"tool_result_files_count", st.toolResultFiles},
		{"lines_read_count", st.linesRead},
		{"entries_emitted", st.entries},
		{"lines_unparsed_count", st.linesUnparsed},
		{"subagent_metadata_unparsed_count", st.metadataUnparsed},
		{"timestamp_missing_count", st.timestampMissing},
		{"source_read_errors", st.sourceReadErrors},
		{"directory_errors", st.directoryErrors},
		{"artifacts_excluded", 0},
		{collection.DataVaultCounter, 0},
		{collection.ProtectedByMacOSCounter, 0},
		{"envelope_key_collisions_count", st.keyCollisions},
	} {
		s.Add(c.name, c.n)
	}
	if len(st.retention) > 0 {
		s.Set("retention", st.retention)
	}
	// Absence of transcripts is not absence of activity: Anthropic sweeps them
	// on a timer by default and ships a purge command, so a reviewer needs the
	// distinction spelled out rather than inferred from a zero count.
	if st.entries == 0 {
		s.Set("note", "Kangal collected no transcript entries. Claude Code may not be installed, the transcripts may have aged out (see retention), session persistence may be off, or a purge may have removed them.")
	}
}

// readRetention records the effective transcript retention for one home.
// settings.json itself is deliberately not emitted: only the retention context
// an analyst needs to interpret a short or empty history.
func readRetention(home string, claudeDir *dirHandle, dirErr error, st *collectStats) {
	path := filepath.Join(home, claudeDirName, settingsFileName)
	entry := map[string]any{"settings_path": path}

	// A ~/.claude that could not be opened is reported the same way an
	// unreadable settings.json is: the retention window is unknown, not default.
	var raw []byte
	rerr := dirErr
	if rerr == nil {
		raw, _, _, rerr = readArtifact(claudeDir, settingsFileName)
	}
	switch {
	case rerr != nil && errors.Is(rerr, fs.ErrNotExist):
		entry["cleanup_period_days"] = defaultCleanupPeriodDays
		entry["source"] = "default (no settings.json)"
	case rerr != nil:
		log.Debug().Err(rerr).Str("path", path).
			Msg(moduleName + ": cannot read settings.json; effective retention unknown")
		entry["source"] = "unknown (settings.json unreadable)"
		entry["error"] = rerr.Error()
	default:
		var parsed map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			log.Debug().Err(err).Str("path", path).
				Msg(moduleName + ": cannot parse settings.json; effective retention unknown")
			entry["source"] = "unknown (settings.json unparseable)"
			entry["error"] = err.Error()
			break
		}
		if v, ok := parsed["cleanupPeriodDays"]; ok {
			entry["cleanup_period_days"] = v
			entry["source"] = "settings.json"
		} else {
			entry["cleanup_period_days"] = defaultCleanupPeriodDays
			entry["source"] = "default (cleanupPeriodDays not set)"
		}
	}

	st.retention = append(st.retention, entry)
}

// transcriptSource identifies the file a record came from and carries its
// Kangal envelope fields precomputed. A transcript can hold many thousands of
// lines and the file-level metadata is identical for all of them, so the map
// and the formatted timestamps are built once per file and cloned per record
// rather than rebuilt per line.
type transcriptSource struct {
	path            string
	origin          artifactOrigin
	sourceKind      string
	meta            fileMetadata
	integrityIssues []string

	fileMap map[string]any
}

func newTranscriptSource(path string, origin artifactOrigin, sourceKind string, meta fileMetadata, issues []string) transcriptSource {
	src := transcriptSource{
		path:            path,
		origin:          origin,
		sourceKind:      sourceKind,
		meta:            meta,
		integrityIssues: issues,
		fileMap:         meta.toMap(),
	}
	return src
}

// applyEnvelope writes Kangal's own keys into data. Source entries use
// camelCase keys and Kangal uses snake_case, so a clash is not expected; if one
// ever occurs the source value wins and Kangal's is preserved under a
// kangal_-prefixed key, so neither is lost and the run reports it.
func applyEnvelope(data map[string]any, recordKind string, src transcriptSource) int {
	collisions := 0
	set := func(key string, val any) {
		if _, exists := data[key]; !exists {
			data[key] = val
			return
		}
		// The source already uses this key, so it keeps it. Kangal's value moves
		// to a prefixed name, and the prefix is repeated until a free key is
		// found: transcript content is fully attacker-controllable, so an entry
		// could contain "kangal_record_kind" too, and a single fixed fallback
		// would overwrite that source value instead of preserving it.
		fallback := "kangal_" + key
		for {
			if _, exists := data[fallback]; !exists {
				break
			}
			fallback = "kangal_" + fallback
		}
		data[fallback] = val
		collisions++
		log.Debug().Str("key", key).Str("stored_as", fallback).
			Msg(moduleName + ": source entry already had a Kangal envelope key; source value preserved")
	}

	set("record_kind", recordKind)
	set("source_kind", src.sourceKind)
	// The encoded directory name is preserved exactly as written. Anthropic maps
	// every non-alphanumeric character to a dash, so the transform is
	// many-to-one and cannot be reversed; the entry's own cwd field is the
	// authoritative working directory and is already present verbatim.
	set("project_dir_name", src.origin.projectDir)
	set("session_id_from_path", src.origin.sessionID)
	if src.origin.agentID != "" {
		set("agent_id_from_path", src.origin.agentID)
	}
	// Only set for a nested subagent, so its presence is itself the signal that
	// a workflow spawned the agent. Without it an analyst would have to parse
	// source_path to tell a workflow's agents apart from a session's own.
	if src.origin.subagentDir != "" {
		set("subagent_dir_from_path", src.origin.subagentDir)
	}
	// Cloned so each record owns its copy and a consumer mutating one record
	// cannot alter every other record from the same file.
	// Entries of some types carry no timestamp of their own. The file's
	// modification time (file.modified_time) is not the entry time, but it lets
	// an analyst sort those entries near their real session instead of at
	// collection time.
	set("file", maps.Clone(src.fileMap))
	// A file that changed between lstat and open is a tampering signal, so it
	// rides on every record drawn from that file rather than only in the run log.
	if len(src.integrityIssues) > 0 {
		// Cloned like the file map: every record from this file would otherwise
		// share one backing array.
		set("integrity_issues", slices.Clone(src.integrityIssues))
	}
	return collisions
}

// entryEventTime resolves an entry's event time from its own timestamp field.
// Several bookkeeping entry types carry none; those fall back to collection
// time, labelled so the fallback is never mistaken for a real event time.
func entryEventTime(entry map[string]any, fallback time.Time) (time.Time, string, bool) {
	entryType, _ := entry["type"].(string)

	rawTS, present := entry["timestamp"]
	ts, isString := rawTS.(string)
	if !present || (!isString && rawTS == nil) || (isString && ts == "") {
		desc := "collection time (entry has no timestamp)"
		if entryType != "" {
			desc = fmt.Sprintf("collection time (entry type %q has no timestamp)", entryType)
		}
		return fallback, desc, false
	}
	if !isString {
		// A non-string timestamp is format drift, not absence. Say so precisely;
		// the original value is still preserved verbatim in the record.
		log.Debug().Str("type", entryType).
			Msg(moduleName + ": entry timestamp is not a string; original preserved, event_time set to collection time")
		return fallback, "collection time (entry timestamp is not a string)", false
	}
	for _, layout := range entryTimestampLayouts {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.UTC(), "transcript entry timestamp", true
		}
	}
	log.Debug().Str("timestamp", ts).Msg(moduleName + ": could not parse entry timestamp; original preserved, event_time set to collection time")
	return fallback, "collection time (unparseable entry timestamp)", false
}

// emitRecord sends one record. The error wraps the *collection.SinkError
// from the status, so Finish knows that the consumer failed.
func emitRecord(fn func(types.Record) error, desc string, rec types.Record) error {
	if err := fn(rec); err != nil {
		return fmt.Errorf("%s: %w", desc, err)
	}
	return nil
}

func trimLineTerminator(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

// dirEntryReason classifies a directory entry that does not fit the documented
// layout. A symlink is named specifically rather than lumped in with
// unrecognized entries: DirEntry.IsDir reports the entry's own type without
// following it, so a symlinked directory looks like a non-directory here, and
// an analyst filtering not_collected_entry records for symlink tampering would
// otherwise never see it.
func dirEntryReason(e os.DirEntry) string {
	if e.Type()&os.ModeSymlink != 0 {
		return reasonSymlink
	}
	return reasonUnrecognized
}

// statIntegrityReason reports why an artifact must not be read, based on a stat
// taken without following symlinks. Symlinks are surfaced but never followed:
// ~/.claude is user-writable and Kangal often runs as root, so following one
// would let a local user redirect a privileged read to any file on the system.
func statIntegrityReason(st *unix.Stat_t) (string, bool) {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return reasonSymlink, true
	case unix.S_IFREG:
		return "", false
	default:
		return reasonNonRegular, true
	}
}

// statDirReason reports why a stat'd entry must not be traversed as a
// directory. Symlinks are surfaced but never followed, for the same reason.
func statDirReason(st *unix.Stat_t) (string, bool) {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return reasonSymlink, true
	case unix.S_IFDIR:
		return "", false
	default:
		return reasonUnrecognized, true
	}
}

// statArtifact stats an entry of dir without following symlinks, returning both
// the raw stat for classification and the forensic metadata derived from it. No
// content is read.
func statArtifact(dir *dirHandle, name string) (unix.Stat_t, fileMetadata, error) {
	var st unix.Stat_t
	if err := sysretry.Fstatat(dir.ctx, dir.fd(), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, fileMetadata{}, err
	}
	meta := buildFileMetadata(filepath.Join(dir.path, name), collection.FileSourceFstatat, &st)
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		meta.Symlink, meta.SymlinkError = readlinkAt(dir, name)
	}
	return st, meta, nil
}

// readlinkAt reads a symlink's target through the parent descriptor. The target
// is recorded as evidence; it is never opened. A failure gives an empty target
// and the cause.
func readlinkAt(dir *dirHandle, name string) (string, string) {
	path := filepath.Join(dir.path, name)
	// The buffer grows until the target fits: readlinkat fills what it is given
	// and reports no overflow, and a target silently cut short is misleading
	// evidence rather than partial evidence.
	for size := unix.PathMax; size <= maxSymlinkTargetBytes; size *= 2 {
		buf := make([]byte, size)
		readlink := func() (int, error) { return unix.Readlinkat(dir.fd(), name, buf) }
		n, err := readlink()
		if err == unix.EINTR {
			n, err = sysretry.AgainValue(dir.ctx, readlink)
		}
		if err != nil {
			log.Debug().Err(err).Str("path", path).
				Msg(moduleName + ": readlink failed; symlink_target is null in record")
			return "", err.Error()
		}
		if n < size {
			return string(buf[:n]), ""
		}
	}
	log.Debug().Str("path", path).Int("limit_bytes", maxSymlinkTargetBytes).
		Msg(moduleName + ": symlink target exceeds the read limit; symlink_target is null in record")
	return "", fmt.Sprintf("the symlink target is longer than %d bytes", maxSymlinkTargetBytes)
}

// statPath is the path-based stat used where no parent descriptor is held: a
// home directory, or a candidate home that was never opened. It reads metadata
// only, never content.
func statPath(ctx context.Context, path string) (fileMetadata, error) {
	var st unix.Stat_t
	lstat := func() error { return unix.Lstat(path, &st) }
	err := lstat()
	if err == unix.EINTR {
		err = sysretry.Again(ctx, lstat)
	}
	if err != nil {
		return fileMetadata{}, err
	}
	meta := buildFileMetadata(path, collection.FileSourceLstat, &st)
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if target, err := os.Readlink(path); err == nil {
			meta.Symlink = target
		} else {
			meta.SymlinkError = err.Error()
			log.Debug().Err(err).Str("path", path).Msg(moduleName + ": readlink failed; symlink_target is null in record")
		}
	}
	return meta, nil
}

// artifactError pairs a read failure with the not_collected_entry reason that explains
// it, so callers emit an accurate record without re-deriving the cause.
type artifactError struct {
	reason string
	err    error
}

func (e *artifactError) Error() string { return e.err.Error() }
func (e *artifactError) Unwrap() error { return e.err }

// artifactErrorReason returns the not_collected_entry reason carried by err, falling
// back to a plain unreadable classification for any other error.
func artifactErrorReason(err error) string {
	var aerr *artifactError
	if errors.As(err, &aerr) {
		return aerr.reason
	}
	return reasonUnreadable
}

// readArtifact reads a whole artifact named inside dir, with the same safety
// checks as openArtifact. Any error it returns wraps an *artifactError, so
// callers can recover the not_collected_entry reason with artifactErrorReason.
func readArtifact(dir *dirHandle, name string) (raw []byte, meta fileMetadata, issues []string, err error) {
	path := filepath.Join(dir.path, name)

	pre, preMeta, serr := statArtifact(dir, name)
	if serr != nil {
		return nil, fileMetadata{}, nil, &artifactError{reason: reasonUnreadable, err: serr}
	}
	if reason, bad := statIntegrityReason(&pre); bad {
		return nil, preMeta, nil, &artifactError{
			reason: reason,
			err:    fmt.Errorf("%s is a %s; content not read", path, reason),
		}
	}
	f, meta, issues, oerr := openArtifact(dir, name, preMeta)
	if oerr != nil {
		return nil, meta, issues, &artifactError{reason: reasonUnreadable, err: oerr}
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg(moduleName + ": close of artifact failed")
		}
	}()

	// Pre-size from the size fstat already reported, so a multi-megabyte file
	// does not walk io.ReadAll's doubling growth. The read is still unbounded:
	// truncating forensic evidence is not an option.
	buf := bytes.NewBuffer(make([]byte, 0, meta.Size))
	if _, rerr := buf.ReadFrom(f); rerr != nil {
		return nil, meta, issues, &artifactError{reason: reasonUnreadable, err: rerr}
	}
	return buf.Bytes(), meta, issues, nil
}

// testHookArtifactFD is set only by tests; nil in production. It receives the
// raw descriptor openArtifact just opened, so a test can assert the production
// open really requested close-on-exec. Written without synchronization, so
// tests that set it must not call t.Parallel().
var testHookArtifactFD func(fd int)

// openArtifact opens a transcript or companion file named inside dir.
//
// Opening by name relative to dir's descriptor means no component of the path is
// resolved again, so a directory the walk already passed cannot be swapped to
// redirect this read. preMeta is the caller's no-follow stat of the same entry,
// which already gated symlinks and non-regular files; the flags below defend
// against a swap of the entry itself in the window between that stat and this
// open — ~/.claude is user-writable while Kangal may be running as root:
//   - O_NOFOLLOW: the kernel refuses the open if the name became a symlink.
//   - O_NONBLOCK: prevents hanging if a FIFO was substituted in.
//   - O_CLOEXEC: os.Open sets close-on-exec itself, but a raw openat passes
//     flags straight through, so it must be requested explicitly. Modules run
//     concurrently, so without it this descriptor could leak into a child
//     process spawned by another module.
//
// The post-open fstat confirms the descriptor really is a regular file rather
// than trusting the pre-open stat.
func openArtifact(dir *dirHandle, name string, preMeta fileMetadata) (*os.File, fileMetadata, []string, error) {
	path := filepath.Join(dir.path, name)

	fd, err := sysretry.Openat(dir.ctx, dir.fd(), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, preMeta, nil, fmt.Errorf("openat %s (O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC): %w", path, err)
	}
	if h := testHookArtifactFD; h != nil {
		h(fd)
	}
	f := os.NewFile(uintptr(fd), path)

	closeAfterFailure := func(reason string) {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg(moduleName + ": close after " + reason)
		}
	}

	var fst unix.Stat_t
	if err := sysretry.Fstat(dir.ctx, fd, &fst); err != nil {
		closeAfterFailure("failed fstat")
		return nil, preMeta, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	if reason, bad := statIntegrityReason(&fst); bad {
		closeAfterFailure("non-regular fstat")
		return nil, preMeta, nil, fmt.Errorf("%s is a %s; content not read", path, reason)
	}

	// Describe the file whose bytes are actually about to be read. Only the
	// post-open fstat is bound to this descriptor: O_NOFOLLOW stops a symlink
	// swap between the caller's stat and the open, but not a regular-file swap,
	// and reporting the pre-open stat would attribute the content read here to
	// the wrong owner, size, and timestamps.
	meta := buildFileMetadata(path, collection.FileSourceFstat, &fst)
	issues := fileIntegrityIssues(preMeta, meta)
	if len(issues) > 0 {
		log.Debug().Str("path", path).Strs("integrity_issues", issues).
			Msg(moduleName + ": file changed between stat and open; record describes the opened file")
	}
	return f, meta, issues, nil
}

// fileIntegrityIssues reports how a file changed between the caller's
// lstat and the descriptor that was actually opened. Any difference means the
// path was swapped mid-read, which is a tampering signal an analyst must see
// rather than a detail to smooth over. This mirrors the pre/post comparison in
// internal/modules/system/at_jobs.go.
func fileIntegrityIssues(lstatMeta, opened fileMetadata) []string {
	var issues []string
	if lstatMeta.Dev != opened.Dev {
		issues = append(issues, "opened_file_dev_mismatch")
	}
	if lstatMeta.Ino != opened.Ino {
		issues = append(issues, "opened_file_ino_mismatch")
	}
	if lstatMeta.UID != opened.UID {
		issues = append(issues, "opened_file_uid_mismatch")
	}
	if lstatMeta.GID != opened.GID {
		issues = append(issues, "opened_file_gid_mismatch")
	}
	if lstatMeta.Size != opened.Size {
		issues = append(issues, "opened_file_size_mismatch")
	}
	return issues
}

// fileMetadata is the forensic metadata recorded for every source file. The
// record gets it as the shared file metadata object (toMap); the struct keeps
// the values that the module compares and uses for event times and usernames.
type fileMetadata struct {
	Path         string
	Source       string
	Size         int64
	ModTime      time.Time
	Dev          uint64
	Ino          uint64
	UID          uint64
	GID          uint64
	OwnerUser    string
	Symlink      string
	SymlinkError string
	stat         collection.FilesystemMetadata
}

// buildFileMetadata captures the forensic metadata recorded for a source file.
// source names the stat (one of the collection.FileSource constants). Callers
// reading content should pass the post-open fstat, not a pre-open stat, so the
// metadata describes the bytes actually read. A symlink's target is filled in
// by the caller that stat'd it, since resolving it needs the descriptor the
// name was read through.
func buildFileMetadata(path, source string, st *unix.Stat_t) fileMetadata {
	meta := fileMetadata{
		Path:    path,
		Source:  source,
		Size:    st.Size,
		ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		Dev:     uint64(st.Dev),
		Ino:     st.Ino,
		UID:     uint64(st.Uid),
		GID:     uint64(st.Gid),
		stat:    statFileMetadata(source, st),
	}
	// A failed lookup is an enrichment gap, not partial evidence.
	if name, ok := collection.OwnerUserName(st.Uid); ok {
		meta.OwnerUser = name
	}
	return meta
}

// statFileMetadata returns the metadata of a stat result for the shared file
// object. The Darwin write generation and the vnode type do not come from a
// stat; the object type comes from the mode.
func statFileMetadata(source string, st *unix.Stat_t) collection.FilesystemMetadata {
	identity := collection.FileIdentity{
		Device: uint64(st.Dev), Inode: st.Ino, Generation: st.Gen, Mode: uint32(st.Mode),
		LinkCount: uint64(st.Nlink), UID: st.Uid, GID: st.Gid, Size: st.Size, Flags: st.Flags,
		ATimeSec: st.Atim.Sec, ATimeNsec: st.Atim.Nsec,
		MTimeSec: st.Mtim.Sec, MTimeNsec: st.Mtim.Nsec,
		CTimeSec: st.Ctim.Sec, CTimeNsec: st.Ctim.Nsec,
		BTimeSec: st.Btim.Sec, BTimeNsec: st.Btim.Nsec,
	}
	available := collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode |
		collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask |
		collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID | collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags |
		collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime
	// The source is set and the write generation is not available, so the
	// constructor cannot fail.
	metadata, _ := collection.NewFilesystemMetadata(source, identity, 0, 0, available)
	return metadata
}

// toMap returns the shared file metadata object of the file.
func (m fileMetadata) toMap() map[string]any {
	return collection.FileObject(m.Path, m.Source, m.stat, collection.FileObjectOptions{
		SymlinkTarget:      m.Symlink,
		SymlinkTargetError: m.SymlinkError,
	})
}

var cachedHostname = sync.OnceValue(func() string {
	h, err := os.Hostname()
	if err != nil {
		log.Debug().Err(err).Msg(moduleName + ": os.Hostname failed; records will have an empty hostname field")
		return ""
	}
	return h
})
