// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"cmp"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic output contract.
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// tcc_grants collects macOS TCC privacy grants from the system-wide and
// per-user TCC databases. It does not read the Unified Log. Each grant keeps
// client, client_type and username, so an analyst can join the grants with
// other evidence at query time.
//
// TCC grant rows are complete dynamic captures: every column the live schema
// exposes is emitted, so macOS version drift cannot lose fields. Grant
// creation time is not recorded anywhere in durable TCC sources; event_time
// for grant records is the access row's last_modified value, which is the last
// row change and not the first grant.
//
// auth_value labels use the Fleet osquery tcc_access mapping (0 denied,
// 1 unknown, 2 allowed, 3 limited — limited is service-scoped, e.g. Photos).
// auth_reason labels use the Apple-published es_tcc_authorization_reason_t
// enum from EndpointSecurity/ESTypes.h (macOS 15.4+), including
// PROMPT_CANCEL=13. That enum is Apple-documented for EndpointSecurity TCC
// update events; its equality with TCC.db auth_reason integers on other macOS
// versions is community-correlated, not Apple-stated. Both label maps are
// therefore emitted alongside the raw integer and every unmapped value is
// labeled as unmapped.
const (
	tccGrantsModuleName = "tcc_grants"
	tccGrantsCategory   = "system"

	systemTCCPath = "/Library/Application Support/com.apple.TCC/TCC.db"
	userTCCPath   = "Library/Application Support/com.apple.TCC/TCC.db"

	// tccGrantsTableAccess and tccGrantsTableMDMOverride are the grant tables,
	// read first in every database that has them (tccGrantTables).
	tccGrantsTableAccess      = "access"
	tccGrantsTableMDMOverride = "mdm_overrides"

	// tccGrantsBlobCap bounds retained blob representations. The original
	// length and a SHA-256 over the complete bytes are always emitted, so
	// retention loss is visible but complete content identity is preserved.
	tccGrantsBlobCap = 4096

	// tccMaxComponentBytes is the BOUNDS bytes-read limit for one staged
	// component (database, -wal, -shm, -journal).
	tccMaxComponentBytes = 8 << 20

	// tccMaxRowsPerDatabase is the BOUNDS items-per-artifact limit on rows
	// retained from one database across all tables. Rows past it are counted,
	// never silently dropped.
	tccMaxRowsPerDatabase = 4096

	// maxTCCGrantsIdentifierBytes is the longest table name interpolated into
	// SQL (an approved specification exception).
	maxTCCGrantsIdentifierBytes = 128
)

// tccGrantsStagingParent is the parent of the mode-0700 staging directory. It
// is never taken from the environment. Before each use, queryTCCScope
// verifies it with tccGrantsParentTrusted. It is a variable only as a
// test seam, written without synchronization, so tests that set it must not
// call t.Parallel().
var tccGrantsStagingParent = "/private/tmp"

// Scope outcome states. A missing database is absent; other initial Lstat
// failures and permission-denied reads are blocked. Staging, open,
// table-discovery, and schema failures are malformed, as is a database whose
// every grant table failed without a recovered row. A grant table that fails
// mid-read otherwise is partial: recovered rows are emitted with the table
// error. Observed symlinks and non-regular components are refused without
// reading them; a component that changes during staging is integrity
// refused. A scope cancelled mid-read is interrupted. A database that macOS
// protects (an EPERM that macOSProtection classifies) is protected_by_macos:
// an excluded_entry, not a failed source.
const (
	tccScopeRead         = "read"
	tccScopePartial      = "partial"
	tccScopeAbsent       = "absent"
	tccScopeBlocked      = "blocked"
	tccScopeMalformed    = "malformed"
	tccSymlinkRefused    = "symlink_refused"
	tccNonregularRefused = "non_regular_refused"
	tccIntegrityRefused  = "integrity_refused"
	tccScopeInterrupted  = "interrupted"
	tccScopeProtected    = "protected_by_macos"
)

// tccPreviewBytes bounds the preview of a value that repeats across records
// (BOUNDS): the envelope source path and untrusted names in error text.
const tccPreviewBytes = 4096

// tccPreview bounds one string to tccPreviewBytes on a rune boundary and
// reports whether it was cut.
func tccPreview(s string) (string, bool) {
	if len(s) <= tccPreviewBytes {
		return s, false
	}
	n := tccPreviewBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

// tccUserHomes is the tcc_grants test seam over the shared user-home
// discovery in launchd.go. Production always uses the shared detailed
// discovery, which retains directory-service issues as durable evidence.
var tccUserHomes = userHomes

// Test seams of the macOS protected-path rule. tccGrantsLstat is the
// no-follow stat of a home and of a database path. tccGrantsEntryFlags and
// tccGrantsRootWithFullDiskAccess run only after an EPERM
// (collection.MacOSProtectionFor).
var (
	tccGrantsLstat                  = tccLstat
	tccGrantsEntryFlags             = collection.EntryFlags
	tccGrantsRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// tccSystemPath is the production system TCC database path; tests override
// it through this seam so unit runs never touch the host's real database.
var tccSystemPath = systemTCCPath

// tccLookupID resolves the owner of an unlisted or unusable-UID home by the
// directory's UID. Account names of directory-service records come from
// their RecordName instead (ACQ-6). Production uses os/user; tests override
// this seam for deterministic resolved/unresolved coverage.
var tccLookupID = user.LookupId

type tccGrantsModule struct{}

func (tccGrantsModule) Name() string { return tccGrantsModuleName }
func (tccGrantsModule) Description() string {
	return "Collect TCC privacy grants from system and per-user TCC databases with dynamic schema capture."
}
func (tccGrantsModule) Category() string { return tccGrantsCategory }

// Plan declares no Unified Log interest: the module reads only the TCC
// databases.
func (tccGrantsModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}

func init() { registry.Register(tccGrantsModule{}) }

// Compile-time interface verification.
var _ registry.Module = tccGrantsModule{}

// tccGrantsScope is one TCC database candidate: the system database or one
// user's per-user database. The owning account name comes from directory
// services; when resolution fails the username stays empty and the UID and
// resolution error are retained instead of fabricating an identity from the
// home-directory basename.
type tccGrantsScope struct {
	kind          string // "system" or "user"
	path          string
	origin        string // user scopes: "directory_services", "unusable_uid", or "unlisted_home" (a home without an account)
	uid           uint64
	uidKnown      bool
	username      string
	usernameKind  string // "directory_services", "directory_owner", "unresolved", or "system_scope"
	usernameError string
	// owner is the account owning an unlisted or unusable_uid home directory
	// (read without following links). It is not the database's user, so it
	// never becomes the record username.
	owner string
}

// tccGrantsAcquisition records how one scope was read. Staging uses sequential
// file copies, not an atomic SQLite snapshot; concurrent writer commits can
// still tear the staged triplet (accepted residual risk). Every acquisition
// component is observed before any read, and staged reads use verified no-follow opens.
type tccGrantsAcquisition struct {
	ReadPath      string // "staged_copy" or "refused"
	StagedCopy    bool
	CopyError     string
	RefusalKind   string // "symlink", "non_regular", or "integrity" when refused
	RefusalPath   string
	RefusalTarget string
	WALPresent    bool
	SHMPresent    bool
	Tables        []string
	FailurePhase  string // "stage", "open", "list_tables", or "schema" for read failures
	// ChangedDuringStaging is set when a component's size changed or a
	// sidecar vanished during staging; the staged set may be torn.
	ChangedDuringStaging bool
	// Components holds one observation per acquisition component (the
	// database and every sidecar suffix the reader touches), including
	// refused ones, so "present but refused" is never represented as
	// absent.
	Components []map[string]any
	// AncestorSymlinks records symlinked directories on the path chain:
	// the root-owned top-level system link the walk starts beneath, and a
	// refused symlinked component (tccAncestorSymlinks). Every open walks
	// the components, so a symlinked ancestor refuses the scope.
	AncestorSymlinks []map[string]any
	// StagedFiles holds the ACQ-3 keys of every component that was staged:
	// <file>_sha1 and <file>_original_length of its copied bytes, with
	// <file> from tccStagedFileNames. Records copy them to their top level.
	StagedFiles map[string]any
}

func (a tccGrantsAcquisition) toMap() map[string]any {
	tables := slices.Clone(a.Tables)
	if tables == nil {
		tables = []string{}
	}
	components := slices.Clone(a.Components)
	if components == nil {
		components = []map[string]any{}
	}
	ancestors := slices.Clone(a.AncestorSymlinks)
	if ancestors == nil {
		ancestors = []map[string]any{}
	}
	return map[string]any{
		"read_path":              a.ReadPath,
		"staged_copy":            a.StagedCopy,
		"copy_error":             a.CopyError,
		"refusal_kind":           a.RefusalKind,
		"refusal_path":           a.RefusalPath,
		"refusal_target":         a.RefusalTarget,
		"wal_present":            a.WALPresent,
		"shm_present":            a.SHMPresent,
		"tables":                 tables,
		"failure_phase":          a.FailurePhase,
		"changed_during_staging": a.ChangedDuringStaging,
		"components":             components,
		"ancestor_symlinks":      ancestors,
	}
}

// tccSidecarSuffixes is the exact sidecar set SQLite reads alongside the
// database file; observation and staging must cover every one of them.
var tccSidecarSuffixes = []string{"-wal", "-shm", "-journal"}

// tccStagedFileNames is the ACQ-3 <file> name of each staged component, in
// staging order: the database, then each tccSidecarSuffixes entry.
var tccStagedFileNames = []string{"database", "wal", "shm", "journal"}

// observeTCCComponents observes the database and every sidecar suffix
// without following links, returning one observation per component in fixed
// order, and the first symlinked-ancestor refusal. Each observation goes
// through tccLstat, so a component under a symlinked ancestor is never
// observed through the link: it records the refusal as its observe_error.
func observeTCCComponents(ctx context.Context, dbPath string) ([]map[string]any, *collection.FileSymlinkError) {
	paths := []string{dbPath}
	for _, suffix := range tccSidecarSuffixes {
		paths = append(paths, dbPath+suffix)
	}
	var out []map[string]any
	var refusal *collection.FileSymlinkError
	for _, path := range paths {
		obs := map[string]any{"path": path}
		fi, err := tccLstat(ctx, path)
		var link *collection.FileSymlinkError
		switch {
		case err == nil && fi.Mode()&os.ModeSymlink != 0:
			obs["state"] = "symlink"
			if target, rlErr := tccReadlink(ctx, path); rlErr == nil {
				obs["link_target"] = target
			} else {
				obs["readlink_error"] = rlErr.Error()
			}
		case err == nil && !fi.Mode().IsRegular():
			obs["state"] = "non_regular"
		case err == nil:
			obs["state"] = "regular"
		case errors.As(err, &link):
			obs["state"] = "observe_error"
			obs["error"] = err.Error()
			if refusal == nil {
				refusal = link
			}
		case errors.Is(err, os.ErrNotExist):
			obs["state"] = "absent"
		default:
			obs["state"] = "observe_error"
			obs["error"] = err.Error()
		}
		out = append(out, obs)
	}
	return out, refusal
}

// tccAncestorSymlinks records the symlinked directories on the path chain as
// durable acquisition evidence: the top-level root-owned system link the walk
// starts beneath (tccWalkPath), and the first symlinked component the walk
// refuses. Components beyond a refused link are never examined.
func tccAncestorSymlinks(ctx context.Context, dbPath string) []map[string]any {
	var out []map[string]any
	if _, systemLink := tccWalkPath(filepath.Dir(dbPath)); systemLink != nil {
		out = append(out, systemLink)
	}
	dir, err := tccOpenParent(ctx, dbPath)
	if err == nil {
		_ = dir.Close()
		return out
	}
	var link *collection.FileSymlinkError
	if errors.As(err, &link) {
		out = append(out, map[string]any{"path": link.Component, "link_target": link.Target})
	}
	return out
}

// tccWalkPath maps a path beneath a top-level root-owned system link to
// /private/<name> (for example /var -> private/var, where service-account
// homes such as /var/root live), so the component walk starts on the real
// directory and returns that link as evidence. Only a link directly under
// "/" that is owned by root and names private/<name> is mapped; "/" is
// root-owned, so no user can plant one. Every other symlinked component is
// refused by the walk.
func tccWalkPath(path string) (string, map[string]any) {
	first, rest, ok := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if !filepath.IsAbs(path) || first == "" || first == "private" {
		return path, nil
	}
	top := "/" + first
	fi, err := os.Lstat(top)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	if stat, isStat := fi.Sys().(*syscall.Stat_t); !isStat || stat.Uid != 0 {
		return path, nil
	}
	target, err := os.Readlink(top)
	if err != nil || target != "private/"+first {
		return path, nil
	}
	walked := "/private/" + first
	if ok {
		walked += "/" + rest
	}
	return walked, map[string]any{"path": top, "link_target": target}
}

// tccOpenParent opens the directory holding path by walking every component
// with search-only Openat through the package's ACQ-2 reader (openPathWalk): a symlinked
// component is refused with a *collection.FileSymlinkError naming it, before
// anything beneath it is examined. Other failures are *os.PathError values
// with operation "open" around the walker's error.
func tccOpenParent(ctx context.Context, path string) (*os.File, error) {
	parent := filepath.Dir(path)
	walked, _ := tccWalkPath(parent)
	dir, err := openPathWalk(ctx, walked, true, true, pluginReadlinkAt)
	if err == nil {
		return dir, nil
	}
	var link *collection.FileSymlinkError
	if errors.As(err, &link) {
		if walked != parent && strings.HasPrefix(link.Component, "/private/") {
			// Report the component in the caller's namespace.
			link.Component = strings.TrimPrefix(link.Component, "/private")
		}
		link.Path = path
	}
	return nil, &os.PathError{Op: "open", Path: path, Err: err}
}

// tccLstat is a no-follow stat of path whose ancestors are walked with
// tccOpenParent; the leaf is examined with Fstatat on the opened parent.
func tccLstat(ctx context.Context, path string) (os.FileInfo, error) {
	dir, err := tccOpenParent(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	var stat unix.Stat_t
	if err := sysretry.Fstatat(ctx, int(dir.Fd()), filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, &os.PathError{Op: "lstat", Path: path, Err: err}
	}
	return newTCCStatInfo(filepath.Base(path), stat), nil
}

// tccReadlink reads the symlink at path relative to its walked parent.
func tccReadlink(ctx context.Context, path string) (string, error) {
	dir, err := tccOpenParent(ctx, path)
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()
	target, err := pluginReadlinkAt(int(dir.Fd()), filepath.Base(path))
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: path, Err: err}
	}
	return target, nil
}

// tccOpenLeaf opens path read-only without following its last component,
// relative to its walked parent (ACQ-2 flags).
func tccOpenLeaf(ctx context.Context, path string) (*os.File, error) {
	dir, err := tccOpenParent(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	fd, err := sysretry.Openat(ctx, int(dir.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// tccStatInfo is an os.FileInfo over an Fstatat result, so the leaf observed
// beneath a walked parent feeds the same identity checks as an os.Lstat.
type tccStatInfo struct {
	name string
	stat syscall.Stat_t
}

func newTCCStatInfo(name string, s unix.Stat_t) tccStatInfo {
	return tccStatInfo{name: name, stat: syscall.Stat_t{
		Dev: s.Dev, Mode: s.Mode, Nlink: s.Nlink, Ino: s.Ino, Uid: s.Uid, Gid: s.Gid, Rdev: s.Rdev,
		Atimespec: syscall.Timespec(s.Atim), Mtimespec: syscall.Timespec(s.Mtim),
		Ctimespec: syscall.Timespec(s.Ctim), Birthtimespec: syscall.Timespec(s.Btim),
		Size: s.Size, Blocks: s.Blocks, Blksize: s.Blksize, Flags: s.Flags, Gen: s.Gen,
	}}
}

func (i tccStatInfo) Name() string       { return i.name }
func (i tccStatInfo) Size() int64        { return i.stat.Size }
func (i tccStatInfo) ModTime() time.Time { return time.Unix(i.stat.Mtimespec.Unix()) }
func (i tccStatInfo) IsDir() bool        { return i.Mode().IsDir() }
func (i tccStatInfo) Sys() any           { return &i.stat }

func (i tccStatInfo) Mode() os.FileMode {
	mode := os.FileMode(i.stat.Mode & 0o777)
	switch i.stat.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		mode |= os.ModeDir
	case syscall.S_IFLNK:
		mode |= os.ModeSymlink
	case syscall.S_IFIFO:
		mode |= os.ModeNamedPipe
	case syscall.S_IFSOCK:
		mode |= os.ModeSocket
	case syscall.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	case syscall.S_IFBLK:
		mode |= os.ModeDevice
	case syscall.S_IFREG:
	default:
		mode |= os.ModeIrregular
	}
	if i.stat.Mode&syscall.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if i.stat.Mode&syscall.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if i.stat.Mode&syscall.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// tccTableResult is how many rows of one table were emitted, how many were
// past the row limit, and the table's read error.
// A partial row set from an interrupted iteration is kept alongside the error.
type tccTableResult struct {
	table   string
	emitted int
	skipped int
	err     error
}

// tccScopeOutcome is the durable per-scope result: state, acquisition
// metadata, per-scope counts, and every error observed for that scope.
// sourceErr is set when the database is a failed source (OUT-7): the text of
// its collection_error record and source_errors entry.
type tccScopeOutcome struct {
	scope      tccGrantsScope
	state      string
	linkTarget string
	// file is the file metadata object of a database path that is a
	// symbolic link (the fstatat and the readlink), otherwise nil.
	file        map[string]any
	acquisition *tccGrantsAcquisition
	errors      []string
	sourceErr   string
	// sourceFields are more keys of the collection_error of a failed
	// source: uf_datavault_error after an EPERM (FailureFields).
	sourceFields map[string]any
	// excluded is the excluded_entry of a database that macOS protects.
	excluded    *collection.Exclusion
	grantRows   int
	tableRows   int
	rowsSkipped int
	tablesRead  int
}

// failSource records text as one of the scope's errors and marks the
// database a failed source with that text.
func (o *tccScopeOutcome) failSource(text string) {
	o.errors = append(o.errors, text)
	o.sourceErr = text
}

// tccReadFailure is a scope read error as "<phase>: <error>", or the error
// alone when the failure has no phase (an observation failure).
func tccReadFailure(phase string, err error) string {
	if phase == "" {
		return err.Error()
	}
	return phase + ": " + err.Error()
}

// tccGrantsStats carries the counters and retained source metadata emitted on
// the terminal status record.
type tccGrantsStats struct {
	scopesTotal      int
	outcomes         []tccScopeOutcome
	accountsExcluded int
	homesExcluded    int
	sourceIssues     []tccSourceIssue
	// st is the module status. Stream sets it. A failed source goes
	// through st.Fail.
	st *collection.Status
}

// scopeStateCount returns the number of outcomes in one state.
func (s *tccGrantsStats) scopeStateCount(state string) int {
	n := 0
	for _, o := range s.outcomes {
		if o.state == state {
			n++
		}
	}
	return n
}

// Stream implements the registry.Module streaming contract. It reads the TCC
// databases and emits one tcc_grant record per access/mdm_overrides row, one
// scope_outcome record per scope, one collection_error record per failed
// source (a database that could not be read, or a failed home discovery
// source), and exactly one terminal collection_status record on every exit
// where the callback remains usable.
//
// Error contract (finalize): a callback error stops the stream immediately
// without further callbacks and is returned as is; after cancellation the
// cause is returned, after at most one best-effort status emission.
func (m tccGrantsModule) Stream(ctx context.Context, run *collection.Run, sink func(types.Record) error) error {
	snapshot := run.Snapshot()
	collectedAt := snapshot.StartedAt().UTC()
	// The data records use the snapshot start as their collected time, so
	// the status uses the same time.
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      tccGrantsModuleName,
		Category:    tccGrantsCategory,
		Hostname:    snapshot.Hostname(),
		CollectedAt: collectedAt,
		SourcePath:  systemTCCPath,
	}, sink)
	stats := &tccGrantsStats{st: st}
	// The Status counts every record the sink accepts, and it counts the
	// records with evidence_partial: true. A rejection is typed so that
	// per-item fail-open handling cannot swallow it (ACQ-8).
	fn := func(rec types.Record) error {
		if err := st.Emit(rec); err != nil {
			return &tccCallbackError{err: err}
		}
		return nil
	}
	finalize := func(err error) error { return m.finalize(ctx, st, stats, err) }
	log.Debug().Msg("tcc_grants: the collection started")

	if ctx.Err() != nil {
		// A cancelled run starts no source work.
		return finalize(nil)
	}
	scopes, rawIssues := m.buildScopes(ctx)
	if ctx.Err() != nil {
		// A home walk stopped by the cancellation is not a discovery issue.
		return finalize(nil)
	}
	discovery := classifyTCCDiscovery(scopes, rawIssues)
	stats.scopesTotal = len(scopes)
	stats.sourceIssues = discovery.issues
	stats.accountsExcluded = discovery.accountsExcluded
	stats.homesExcluded = discovery.homesExcluded
	log.Debug().Int("candidate_scopes", len(scopes)).Int("source_issues", len(discovery.issues)).
		Int("accounts_excluded", discovery.accountsExcluded).Int("homes_excluded", discovery.homesExcluded).
		Msg("tcc_grants: the TCC database scope list is ready")
	for _, failure := range discovery.failures {
		// A discovery source that failed is a collection_error record;
		// collection continues with the homes the other source found.
		if ctx.Err() != nil {
			return finalize(nil)
		}
		if err := m.emitCollectionError(failure, stats); err != nil {
			return finalize(err)
		}
	}
	for _, exclusion := range discovery.exclusions {
		if err := st.Exclude(exclusion); err != nil {
			return finalize(&tccCallbackError{err: err})
		}
	}

	for _, scope := range scopes {
		if ctx.Err() != nil {
			return finalize(nil)
		}
		// collectScope returns only a callback rejection or the
		// cancellation cause; finalize tells them apart.
		if err := m.collectScope(ctx, collectedAt, snapshot, scope, stats, fn); err != nil {
			return finalize(err)
		}
	}

	log.Debug().
		Int("scope_count", stats.scopesTotal).
		Int("scopes_read_count", stats.scopeStateCount(tccScopeRead)).
		Int("artifacts_excluded", stats.scopeStateCount(tccScopeAbsent)).
		Int("scopes_blocked_count", stats.scopeStateCount(tccScopeBlocked)).
		Int("grants_emitted", stats.grantTotal()).
		Msg("tcc_grants: the collection finished")
	return finalize(nil)
}

// outcomeTotal sums one per-scope count across scope outcomes.
func (s *tccGrantsStats) outcomeTotal(count func(tccScopeOutcome) int) int {
	n := 0
	for _, o := range s.outcomes {
		n += count(o)
	}
	return n
}

// grantTotal sums grant rows across scope outcomes.
func (s *tccGrantsStats) grantTotal() int {
	n := 0
	for _, o := range s.outcomes {
		n += o.grantRows
	}
	return n
}

// tccCallbackError marks a sink rejection so per-item fail-open handling
// cannot swallow it (ACQ-8). It wraps the *collection.SinkError of the
// Status, so Finish knows it.
type tccCallbackError struct{ err error }

func (e *tccCallbackError) Error() string { return e.err.Error() }
func (e *tccCallbackError) Unwrap() error { return e.err }

// finalize owns every exit path (OUT-4). It writes the module fields to st
// and lets Finish write the one status record. After a sink rejection,
// Finish does not call the sink again.
func (tccGrantsModule) finalize(ctx context.Context, st *collection.Status, stats *tccGrantsStats, err error) error {
	if ctx.Err() != nil {
		log.Debug().Err(tccStripPath(context.Cause(ctx))).Msg("tcc_grants: the collection was interrupted")
	}
	addTCCStatus(st, stats)
	return st.Finish(ctx, err)
}

// tccIsCancellation reports whether err is the collection context's own
// cancellation rather than a failure of the source
// (collection.CancelledFailure, R12).
func tccIsCancellation(ctx context.Context, err error) bool {
	return collection.CancelledFailure(ctx, err)
}

// tccSourceFailure is one whole source that failed (OUT-7): the
// source_errors key, the error text ("<phase>: <error>"), the path when
// there is one, and the account of a user database.
type tccSourceFailure struct {
	key      string // source_errors key: "dscl", "/Users", or the database path
	err      string
	path     string
	username string // the user database's account; empty for the other sources
	fields   map[string]any
}

// emitCollectionError records one failed source with st.Fail (R1, R10).
// It writes source_errors[key] and emits the collection_error record. A sink
// rejection is typed like the rejections of fn.
func (tccGrantsModule) emitCollectionError(failure tccSourceFailure, stats *tccGrantsStats) error {
	log.Debug().Msg("tcc_grants: a source failed, so the module emits a collection_error record")
	if err := stats.st.Fail(collection.Failure{Source: failure.key, Path: failure.path, Err: errors.New(failure.err), Username: failure.username, Fields: failure.fields}); err != nil {
		return &tccCallbackError{err: err}
	}
	return nil
}

// tccEnvelopePath is the record envelope's source path: the database path's
// 4 KiB preview. Every record that uses it also carries the full path in
// data (path, or file.path on rows, which exist only for a path
// the module could open), so the envelope keeps only the preview.
func tccEnvelopePath(path string) string {
	preview, _ := tccPreview(path)
	return preview
}

// buildScopes enumerates the system TCC database and each user's per-user
// database with the shared user-home discovery. Account names resolve
// through directory services; unresolved accounts retain their UID and the
// resolution error instead of a fabricated name. The returned issues are the
// discovery issues plus the ones raised here (refused homes, relative
// homes, shared databases); classifyTCCDiscovery turns them into status
// evidence.
func (tccGrantsModule) buildScopes(ctx context.Context) ([]tccGrantsScope, []dsclDiscoveryIssue) {
	scopes := []tccGrantsScope{{kind: "system", path: tccSystemPath, usernameKind: "system_scope"}}
	seen := map[string]int{homeKey(tccSystemPath): 0} // database path in its /private form -> scope index
	var discoveryIssues []dsclDiscoveryIssue
	add := func(scope tccGrantsScope) {
		key := homeKey(scope.path)
		i, dup := seen[key]
		if !dup {
			seen[key] = len(scopes)
			scopes = append(scopes, scope)
			return
		}
		// One database is one scope (ACQ-6): a home several accounts share
		// is collected once, as the account with the lowest UniqueID, and
		// every other account is reported in a shared_home issue.
		dropped := scope
		if i > 0 && tccLowerAccountUID(scope, scopes[i]) {
			dropped, scopes[i] = scopes[i], scope
		}
		// The issue has the home as discovery reports it (sharedHomeIssue).
		discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: tccHomeOf(dropped.path), Reason: "shared_home", Account: dropped.username, ParseError: tccAccountLabel(dropped)})
	}
	homes, issues := tccUserHomes(ctx)
	discoveryIssues = append(discoveryIssues, issues...)
	// A union home with Username "" was found only on the filesystem when
	// discovery reported it as home_without_account, or when the directory
	// service failed: the union then emits no such issue (ACQ-6). Any other
	// nameless home is a directory-service record with no RecordName value.
	withoutAccount := map[string]bool{}
	dsclFailed := ctx.Err() != nil
	for _, issue := range issues {
		switch {
		case issue.Reason == "home_without_account":
			withoutAccount[homeKey(issue.Home)] = true
		case dsclFailureKinds[issue.Reason] != "":
			dsclFailed = true
		}
	}
	for _, uh := range homes {
		if !filepath.IsAbs(uh.Home) {
			// A home outside the filesystem is not a home (ACQ-6): the
			// account is counted in accounts_skipped.
			discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: uh.Home, UIDRaw: strconv.FormatUint(uh.UID, 10), Reason: "relative_home"})
			continue
		}
		if uh.Username == "" && (dsclFailed || withoutAccount[homeKey(uh.Home)]) {
			if scope, refusal := tccHomeWithoutAccountScope(ctx, uh.Home); refusal != nil {
				if !slices.ContainsFunc(discoveryIssues, func(issue dsclDiscoveryIssue) bool {
					return issue.Reason == refusal.Reason && homeKey(issue.Home) == homeKey(refusal.Home)
				}) {
					discoveryIssues = append(discoveryIssues, *refusal)
				}
			} else {
				add(scope)
			}
			continue
		}
		if reason, detail, _, excluded := tccHomeRefusal(ctx, uh.Home); reason != "" {
			if excluded != nil {
				excluded.Username = uh.Username
			}
			discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: uh.Home, UIDRaw: strconv.FormatUint(uh.UID, 10), Reason: reason, ParseError: detail, Account: uh.Username, Excluded: excluded})
			continue
		}
		add(resolveTCCAccount(tccGrantsScope{kind: "user", path: filepath.Join(uh.Home, userTCCPath), origin: "directory_services", uid: uh.UID, uidKnown: true}, uh.Username))
	}
	// An account whose UniqueID is unusable is surfaced as a discovery
	// issue; its per-user database is examined too. Appended refusals are
	// not revisited: range reads the slice once.
	for _, issue := range discoveryIssues {
		// A relative home is not a home (ACQ-6); classifyTCCDiscovery
		// counts its account.
		if !filepath.IsAbs(issue.Home) || issue.Reason != "unusable_uid" {
			continue
		}
		scope := tccGrantsScope{kind: "user", path: filepath.Join(issue.Home, userTCCPath), origin: issue.Reason, usernameKind: "unresolved"}
		reason, detail, fi, excluded := tccHomeRefusal(ctx, issue.Home)
		if reason != "" {
			discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: issue.Home, UIDRaw: issue.UIDRaw, Reason: reason, ParseError: detail, Account: issue.Account, Excluded: excluded})
			continue
		}
		// The account's UID is unknown, so the database's user stays
		// unresolved; the raw UniqueID text stays with the scope, which has
		// no discovery issue of its own.
		scope.usernameError = "the account is unknown: " + cmp.Or(issue.ParseError, "the directory-service record has no UID")
		if issue.UIDRaw != "" {
			scope.usernameError += " (UniqueID " + strconv.Quote(issue.UIDRaw) + ")"
		}
		// The directory owner is recorded beside the scope, never as its
		// username.
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid := strconv.FormatUint(uint64(st.Uid), 10)
			account, lookupErr := tccLookupID(uid)
			if lookupErr == nil {
				scope.owner = account.Username
			} else {
				scope.usernameError += ", and the lookup of directory owner uid " + uid + " failed: " + lookupErr.Error()
			}
		}
		add(scope)
	}
	return scopes, discoveryIssues
}

// tccHomeWithoutAccountScope is the scope of a home found only on the
// filesystem (ACQ-6: Username ""). Its scope_origin is "unlisted_home". The
// no-follow walk observes the directory owner again, whatever UID discovery
// advertised: the owner is recorded beside the scope, never as its username,
// because a filesystem owner is not an account identity, even for root or
// the process user. An unobservable owner never becomes uid 0: its cause
// stays on the scope. A symlinked home is refused (an unlisted_home_symlink
// issue) before any database beneath it is opened.
func tccHomeWithoutAccountScope(ctx context.Context, home string) (tccGrantsScope, *dsclDiscoveryIssue) {
	scope := tccGrantsScope{kind: "user", path: filepath.Join(home, userTCCPath), origin: "unlisted_home", usernameKind: "unresolved"}
	fi, err := tccGrantsLstat(ctx, home)
	switch {
	case err != nil:
		scope.usernameError = "the account is unknown: " + err.Error()
		return scope, nil
	case fi.Mode()&os.ModeSymlink != 0:
		return scope, &dsclDiscoveryIssue{Home: home, Reason: "unlisted_home_symlink"}
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		scope.usernameError = "the account is unknown: the directory owner UID is unavailable"
		return scope, nil
	}
	scope.uid, scope.uidKnown = uint64(st.Uid), true
	if account, err := tccLookupID(strconv.FormatUint(scope.uid, 10)); err != nil {
		scope.usernameError = err.Error()
	} else if account.Username != "" {
		scope.owner = account.Username
		scope.usernameKind = "directory_owner"
	}
	return scope, nil
}

// tccHomeRefusal examines a directory-service home with the no-follow walk
// before any database beneath it is opened (ACQ-6). It returns why the home
// is not a scope, with the walk error's text: "nonexistent_home" (its
// account is skipped), "home_unreadable" (any other walk failure, a
// symlinked ancestor included), "home_symlink" or "home_not_directory".
// Otherwise the reason is "" and fi is the home, for the owner lookup. For a
// home_unreadable home that macOS protects (macOSProtection), excluded is
// its excluded_entry, without a username.
func tccHomeRefusal(ctx context.Context, home string) (reason, detail string, fi os.FileInfo, excluded *collection.Exclusion) {
	fi, err := tccGrantsLstat(ctx, filepath.Clean(home))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "nonexistent_home", err.Error(), nil, nil
	case err != nil:
		if protection, denied, ok := macOSProtection(ctx, err, home, tccGrantsEntryFlags, tccGrantsRootWithFullDiskAccess); ok {
			exclusion := protection.Exclusion(collection.ProtectedRead{Path: denied, Stage: "lstat", Error: err.Error()})
			excluded = &exclusion
		}
		return "home_unreadable", err.Error(), nil, excluded
	case fi.Mode()&os.ModeSymlink != 0:
		return "home_symlink", "", nil, nil
	case !fi.IsDir():
		return "home_not_directory", "", nil, nil
	}
	return "", "", fi, nil
}

// resolveTCCAccount names a scope's account with its directory-service
// record's own name, the first RecordName value (ACQ-6). A UID lookup could
// name another record that shares the UID. A record with no name keeps its
// UID and stays unresolved instead of getting a fabricated name.
func resolveTCCAccount(scope tccGrantsScope, name string) tccGrantsScope {
	if name == "" {
		scope.usernameKind = "unresolved"
		scope.usernameError = "the directory-service record has no RecordName value"
		return scope
	}
	scope.username = name
	scope.usernameKind = "directory_services"
	return scope
}

// tccLowerAccountUID reports whether scope is an account whose UniqueID is
// lower than kept's. Only directory-service UIDs compare: the UID of a
// home without an account is its directory owner, not an account.
func tccLowerAccountUID(scope, kept tccGrantsScope) bool {
	isAccount := func(s tccGrantsScope) bool {
		return s.uidKnown && s.origin == "directory_services"
	}
	return isAccount(scope) && (!isAccount(kept) || scope.uid < kept.uid)
}

// tccAccountLabel names the account behind a dropped user scope for a
// shared_home issue (the system scope is never dropped).
func tccAccountLabel(scope tccGrantsScope) string {
	switch {
	case scope.username != "":
		return scope.username
	case scope.owner != "":
		return "a home owned by " + scope.owner
	case scope.uidKnown:
		return "uid " + strconv.FormatUint(scope.uid, 10)
	}
	return "an unidentified account"
}

// tccHomeOf returns the home directory of a per-user database path.
func tccHomeOf(dbPath string) string {
	return filepath.Clean(strings.TrimSuffix(dbPath, userTCCPath))
}

// tccSourceIssue is one source_issues entry of the status record (OUT-4).
// partial marks an issue whose home was not collected.
type tccSourceIssue struct {
	kind    string
	path    string
	err     string
	account string
	partial bool
}

// tccDiscovery is the status evidence of home discovery (ACQ-6): issues,
// failed sources, and the accounts that are not homes.
type tccDiscovery struct {
	issues           []tccSourceIssue
	failures         []tccSourceFailure
	exclusions       []collection.Exclusion // homes that macOS protects
	accountsExcluded int
	homesExcluded    int
}

// classifyTCCDiscovery turns the discovery issues buildScopes returned into
// status evidence (ACQ-6, OUT-4, OUT-7). The classes are the ones
// addHomeDiscovery and homeDiscoveryFailures give; the status keys are
// tcc_grants' own:
//   - a dscl failure, timeout or undecodable output is a failed dscl source,
//     and an unreadable users directory a failed "/Users" source;
//   - an account with no home, a /var/empty home in either spelling, a
//     relative home, or a home that does not exist (home_absent from
//     discovery, nonexistent_home from the no-follow walk) is counted in
//     accounts_excluded;
//   - /Users/Shared (users_shared), and a users-directory entry that is
//     neither a directory nor a symlink (users_entry_not_directory), is
//     counted in homes_excluded;
//   - a home found only on the filesystem, still collected, is a
//     home_without_account issue that does not set partial;
//   - a shared database is one shared_home issue (sharedHomeIssue) for each
//     account not collected as its owner, which does not set partial;
//   - any other home that was not collected (a symlinked home, the
//     /dev/null home, or a home that is not a directory or fails the
//     no-follow walk) is an issue of its own kind that sets partial, as is
//     any other discovery issue, current_user_unavailable included.
//
// An unusable-UID home that became a scope needs no issue.
func classifyTCCDiscovery(scopes []tccGrantsScope, raw []dsclDiscoveryIssue) tccDiscovery {
	var d tccDiscovery
	scanned := map[string]bool{}
	for _, scope := range scopes {
		scanned[homeKey(scope.path)] = true
	}
	refused := map[string]bool{} // homes buildScopes reported as not scopes
	for _, issue := range raw {
		if issue.Excluded != nil {
			refused[homeKey(issue.Home)] = true
		}
		switch issue.Reason {
		case "unlisted_home_symlink", "home_symlink", "home_not_directory", "home_unreadable", "nonexistent_home":
			refused[homeKey(issue.Home)] = true
		}
	}
	var dsclErr string
	for _, issue := range raw {
		if issue.Excluded != nil {
			// A home that macOS protects is not partial (macOSProtection).
			d.exclusions = append(d.exclusions, *issue.Excluded)
			continue
		}
		switch issue.Reason {
		case "dscl_exec_failed", "dscl_deadline_exceeded", "dscl_decode_failed":
			if dsclErr == "" {
				dsclErr = cmp.Or(issue.ParseError, issue.Reason)
			}
		case "users_dir_unreadable":
			d.failures = append(d.failures, tccSourceFailure{key: cmp.Or(issue.Home, "/Users"),
				err: cmp.Or(issue.ParseError, "the users directory is unreadable"), path: issue.Home})
		case "missing_home", "var_empty_home", "relative_home", "home_absent", "nonexistent_home":
			d.accountsExcluded++
		case "users_shared", "users_entry_not_directory":
			d.homesExcluded++
		case "shared_home":
			shared := sharedHomeIssue(issue)
			d.issues = append(d.issues, tccSourceIssue{kind: shared.Kind, path: shared.Path, err: shared.Error, account: shared.Account})
		case "home_without_account":
			// Reported once, by the refusal buildScopes recorded, when the
			// home was refused.
			if !refused[homeKey(issue.Home)] {
				d.issues = append(d.issues, tccSourceIssue{kind: issue.Reason, path: issue.Home,
					err: tccIssueText("no directory-service account publishes this home", issue)})
			}
		case "unusable_uid":
			switch {
			case !filepath.IsAbs(issue.Home):
				d.accountsExcluded++
			case scanned[homeKey(filepath.Join(issue.Home, userTCCPath))]:
			case refused[homeKey(issue.Home)]:
				// Reported once, by the refusal buildScopes recorded.
			default:
				d.issues = append(d.issues, tccSourceIssue{kind: issue.Reason, path: issue.Home,
					err: tccIssueText("the home's database was not collected", issue), partial: true})
			}
		case "unlisted_home_symlink", "home_symlink":
			d.issues = append(d.issues, tccSourceIssue{kind: issue.Reason, path: issue.Home,
				err: tccIssueText("the home is a symlink, which is not followed, so its database was not collected", issue), partial: true})
		case "home_not_directory":
			d.issues = append(d.issues, tccSourceIssue{kind: issue.Reason, path: issue.Home,
				err: tccIssueText("the home is not a directory, so its database was not collected", issue), partial: true})
		default:
			d.issues = append(d.issues, tccSourceIssue{kind: issue.Reason, path: issue.Home,
				err: tccIssueText("the home's database was not collected", issue), partial: true})
		}
	}
	if dsclErr != "" {
		d.failures = append([]tccSourceFailure{{key: "dscl", err: dsclErr, path: "/usr/bin/dscl"}}, d.failures...)
	}
	return d
}

// tccIssueText is the error text of one source issue: what happened, the
// discovery error, and the raw UID when the record has one (for a home
// without an account, the directory owner's).
func tccIssueText(what string, issue dsclDiscoveryIssue) string {
	parts := []string{what}
	if issue.ParseError != "" {
		parts = append(parts, issue.ParseError)
	}
	switch {
	case issue.UIDRaw == "":
	case issue.Reason == "home_without_account":
		parts = append(parts, "directory owner uid "+issue.UIDRaw)
	default:
		parts = append(parts, "uid_raw "+strconv.Quote(issue.UIDRaw))
	}
	return strings.Join(parts, ", ")
}

// scopeLabel is the durable per-scope identity used in records and errors.
func (s tccGrantsScope) label() string {
	if s.username != "" {
		return s.kind + ":" + s.username
	}
	return s.kind
}

// collectScope reads one TCC database scope: it refuses symlinked or
// non-regular acquisition components without reading them, stages the
// database triplet when possible, reads every supported grant table with
// dynamic column capture, emits one grant record per row, and finally one
// scope_outcome record with the complete per-scope result.
func (m tccGrantsModule) collectScope(
	ctx context.Context,
	collectedAt time.Time,
	snapshot collection.Snapshot,
	scope tccGrantsScope,
	stats *tccGrantsStats,
	fn func(types.Record) error,
) error {
	label := scope.label()
	// Diagnostic context uses scope identity, never the private per-user
	// database path.
	log.Debug().
		Str("scope", label).
		Str("user", scope.username).
		Msg("tcc_grants: the TCC database scope check started")

	outcome := tccScopeOutcome{scope: scope}

	fi, statErr := tccGrantsLstat(ctx, scope.path)
	if statErr != nil {
		var link *collection.FileSymlinkError
		if errors.As(statErr, &link) {
			// A symlinked ancestor (for example a linked ~/Library) would
			// redirect the read to another file: the scope is refused
			// before anything beneath the link is examined (ACQ-2).
			outcome.state = tccSymlinkRefused
			components, _ := observeTCCComponents(ctx, scope.path)
			outcome.acquisition = &tccGrantsAcquisition{
				ReadPath:         "refused",
				RefusalKind:      "symlink",
				RefusalPath:      link.Component,
				RefusalTarget:    link.Target,
				Components:       components,
				AncestorSymlinks: tccAncestorSymlinks(ctx, scope.path),
			}
			outcome.failSource("the module refused acquisition at " + link.Component + ": " + statErr.Error())
			log.Debug().Str("scope", scope.label()).Msg("tcc_grants: the TCC database path has a symlinked ancestor, so the module refused acquisition")
			return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
		}
		if cause := context.Cause(ctx); cause != nil {
			// The walk checks the context: a cancellation before the
			// first stat is an interrupted scope, not a denial.
			outcome.state = tccScopeInterrupted
			outcome.errors = append(outcome.errors, cause.Error())
			if emitErr := m.finishScope(collectedAt, snapshot, outcome, stats, fn); emitErr != nil {
				return emitErr
			}
			return cause
		}
		if errors.Is(statErr, os.ErrNotExist) {
			outcome.state = tccScopeAbsent
			log.Debug().Err(tccStripPath(statErr)).Str("scope", scope.label()).Msg("tcc_grants: the TCC database is not present, so the scope is absent")
		} else {
			outcome.failOrExclude(ctx, tccScopeBlocked, "lstat", statErr, nil)
			log.Debug().Err(tccStripPath(statErr)).Str("scope", scope.label()).Msg("tcc_grants: the module cannot access the TCC database, so the scope is blocked")
		}
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		// Surface the symlink as metadata and refuse acquisition; the
		// resolved target is never read under this contract.
		outcome.state = tccSymlinkRefused
		outcome.failSource("the module refused acquisition because the database path is a symlink and it does not follow symlinks")
		var linkOptions collection.FileObjectOptions
		if target, rlErr := tccReadlink(ctx, scope.path); rlErr == nil {
			outcome.linkTarget = target
			linkOptions.SymlinkTarget = target
		} else {
			outcome.errors = append(outcome.errors, "readlink: "+rlErr.Error())
			linkOptions.SymlinkTargetError = rlErr.Error()
		}
		outcome.file = collection.FileObjectFromInfo(scope.path, collection.FileSourceFstatat, fi, linkOptions)
		// The symlink target is durable record evidence, never a log
		// field: it can name an arbitrary private location.
		log.Debug().
			Str("scope", scope.label()).
			Msg("tcc_grants: the TCC database path is a symlink, so the module refused acquisition")
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}
	if !fi.Mode().IsRegular() {
		outcome.state = tccNonregularRefused
		outcome.failSource("the module refused acquisition because the database path is not a regular file (mode " + fi.Mode().String() + ")")
		log.Debug().Str("scope", scope.label()).Str("mode", fi.Mode().String()).Msg("tcc_grants: the TCC database path is not a regular file, so the module refused acquisition")
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}

	// Rows are emitted as they are read, so memory holds one row, not the
	// database. The scope outcome still comes last.
	var databaseFile, acqMap, stagedFiles map[string]any
	var emitErr error
	emitRow := func(acq *tccGrantsAcquisition, table string, row, columnNames, columnValues map[string]any) error {
		if ctx.Err() != nil {
			return errTCCRowsInterrupted
		}
		if acqMap == nil {
			databaseFile = buildFileMetadata(scope.path, fi).withSource(collection.FileSourceFstatat).toMap()
			// The table inventory is per-scope evidence: it stays on the
			// scope outcome and is never multiplied onto row records.
			acqMap = acq.toMap()
			delete(acqMap, "tables")
			stagedFiles = maps.Clone(acq.StagedFiles)
		}
		if err := m.emitGrant(collectedAt, snapshot, scope, table, row, columnNames, columnValues, databaseFile, acqMap, stagedFiles, &outcome, fn); err != nil {
			emitErr = err
			return err
		}
		return nil
	}
	tableResults, acq, readErr := m.queryTCCScope(ctx, scope, emitRow)
	outcome.acquisition = &acq
	if emitErr != nil {
		// The callback rejected a record: no further callbacks.
		return emitErr
	}
	// The per-table accounting holds for complete and interrupted scopes
	// alike, so it is taken before the interruption branch.
	failed, recovered := tallyTCCTables(&outcome, tableResults, acq, scope)
	if cause := context.Cause(ctx); cause != nil {
		// Cancellation during table discovery or a table query is an
		// interrupted scope, retaining the acquisition metadata, the tables
		// read so far, the cancellation cause, and every independently
		// observed query error before the early return.
		outcome.state = tccScopeInterrupted
		if readErr != nil && !tccIsCancellation(ctx, readErr) {
			// A read failure observed before the interruption is a failed
			// source. The cancellation itself is not, even when staging or a
			// query returned it as its error.
			outcome.failSource(tccReadFailure(acq.FailurePhase, readErr))
		}
		outcome.errors = append(outcome.errors, cause.Error())
		if emitErr := m.finishScope(collectedAt, snapshot, outcome, stats, fn); emitErr != nil {
			return emitErr
		}
		return cause
	}
	if acq.ReadPath == "refused" {
		outcome.state = tccSymlinkRefused
		switch acq.RefusalKind {
		case "non_regular":
			outcome.state = tccNonregularRefused
		case "integrity":
			outcome.state = tccIntegrityRefused
		}
		refusal := "the module refused acquisition at " + acq.RefusalPath
		if acq.CopyError != "" {
			refusal += ": " + acq.CopyError
		}
		outcome.failSource(refusal)
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}
	if readErr != nil {
		// Access denial is blocked; every other read failure (format,
		// schema, staging) is malformed. Both retain the failure phase
		// and error text.
		state := tccScopeMalformed
		if errors.Is(readErr, os.ErrPermission) {
			state = tccScopeBlocked
		}
		outcome.failOrExclude(ctx, state, acq.FailurePhase, readErr,
			collection.FileObjectFromInfo(scope.path, collection.FileSourceFstatat, fi, collection.FileObjectOptions{}))
		// Flattened copy errors and SQLite schema errors can embed
		// private paths or untrusted identifiers; the full error stays
		// in the durable outcome record only.
		log.Debug().
			Err(errors.New("the TCC read failed, so the scope outcome holds the details")).
			Str("scope", scope.label()).
			Str("phase", acq.FailurePhase).
			Msg("tcc_grants: the TCC database is present but unreadable, so the scope outcome records the read failure")
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}

	// Success: every row was emitted while its table was read.
	outcome.state = tccScopeRead
	switch {
	case failed == len(tableResults) && recovered == 0:
		// Nothing was readable from any table: a failed source whose error
		// is every table error.
		outcome.state = tccScopeMalformed
		outcome.sourceErr = strings.Join(outcome.errors, ". ")
	case failed > 0:
		outcome.state = tccScopePartial
	}
	if outcome.state == tccScopeRead && (acq.ChangedDuringStaging || outcome.rowsSkipped > 0) {
		// A torn staged set or rows past the limit is never a complete read.
		outcome.state = tccScopePartial
	}

	return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
}

// tallyTCCTables records what each table yielded on the outcome — tables
// read, rows past the limit, table errors, and the limit and torn-copy
// notes — and returns the failed-table and emitted-row counts. A table
// stopped by an interruption is neither read nor failed.
func tallyTCCTables(outcome *tccScopeOutcome, results []tccTableResult, acq tccGrantsAcquisition, scope tccGrantsScope) (failed, recovered int) {
	for _, result := range results {
		recovered += result.emitted
		outcome.rowsSkipped += result.skipped
		switch {
		case result.err == nil:
			// A table counts as read once all of its rows were emitted.
			outcome.tablesRead++
		case errors.Is(result.err, errTCCRowsInterrupted):
		default:
			failed++
			// Rows emitted before a table's read error stay evidence
			// alongside it, and the scope is never reported as complete.
			name := result.table
			if preview, cut := tccPreview(name); cut {
				name = fmt.Sprintf("%q (%d bytes)", preview, len(name))
			}
			outcome.errors = append(outcome.errors, "table "+name+": "+result.err.Error())
			// The full error stays in the durable outcome record only:
			// schema-derived error text can embed untrusted identifiers.
			log.Debug().Err(errors.New("the table read failed, so the scope outcome holds the details")).Str("scope", scope.label()).Int("rows_recovered", result.emitted).Msg("tcc_grants: the module could not read a TCC table in full, so it emitted the recovered rows and the error")
		}
	}
	if acq.ChangedDuringStaging {
		outcome.errors = append(outcome.errors, "a component changed during staging, so the staged copy may be torn")
	}
	if outcome.rowsSkipped > 0 {
		outcome.errors = append(outcome.errors, fmt.Sprintf("%d rows past the %d-row limit were not emitted", outcome.rowsSkipped, tccMaxRowsPerDatabase))
	}
	return failed, recovered
}

// finishScope records the outcome in stats and emits its durable
// scope_outcome record.
func (m tccGrantsModule) finishScope(
	collectedAt time.Time,
	snapshot collection.Snapshot,
	outcome tccScopeOutcome,
	stats *tccGrantsStats,
	fn func(types.Record) error,
) error {
	stats.outcomes = append(stats.outcomes, outcome)

	data := map[string]any{
		"evidence_kind":      "tcc_scope_outcome",
		"scope":              outcome.scope.kind,
		"scope_state":        outcome.state,
		"path":               outcome.scope.path,
		"grants_emitted":     outcome.grantRows,
		"table_rows_emitted": outcome.tableRows,
		"rows_skipped":       outcome.rowsSkipped,
		"tables_read_count":  outcome.tablesRead,
	}
	if outcome.scope.kind == "user" {
		data["scope_origin"] = outcome.scope.origin
		if outcome.scope.uidKnown {
			data["uid"] = outcome.scope.uid
		}
		if outcome.scope.owner != "" {
			data["directory_owner"] = outcome.scope.owner
		}
		data["username"] = outcome.scope.username
		data["username_kind"] = outcome.scope.usernameKind
		if outcome.scope.usernameError != "" {
			data["username_resolution_error"] = outcome.scope.usernameError
		}
	}
	if outcome.file != nil {
		data["file"] = outcome.file
	}
	if outcome.acquisition != nil {
		data["acquisition"] = outcome.acquisition.toMap()
		maps.Copy(data, outcome.acquisition.StagedFiles)
	}
	if len(outcome.errors) > 0 {
		data["errors"] = slices.Clone(outcome.errors)
	}

	rec := newRecord(tccGrantsModuleName, tccGrantsCategory, "kangal", collectedAt, collectedAt,
		"collection_time (scope outcome)", tccEnvelopePath(outcome.scope.path), snapshot.Hostname(), outcome.scope.username, data)
	if err := fn(rec); err != nil {
		return err
	}
	log.Debug().
		Str("scope", outcome.scope.label()).
		Str("scope_state", outcome.state).
		Int("scope_grant_rows", outcome.grantRows).
		Int("scope_tables_read", outcome.tablesRead).
		Msg("tcc_grants: the TCC database scope check finished")
	if outcome.excluded != nil {
		if err := stats.st.Exclude(*outcome.excluded); err != nil {
			return &tccCallbackError{err: err}
		}
	}
	if outcome.sourceErr != "" {
		// A database that could not be read is a failed source (OUT-7).
		return m.emitCollectionError(tccSourceFailure{
			key: outcome.scope.path, err: outcome.sourceErr, path: outcome.scope.path, username: outcome.scope.username,
			fields: outcome.sourceFields,
		}, stats)
	}
	return nil
}

// failOrExclude ends a scope whose read failed with err at stage. A
// database that macOS protects (macOSProtectionBelow, with the home of a
// user database) gets the scope state protected_by_macos and an
// excluded_entry; file is its file metadata object, or nil. Any other
// failure gets the scope state state and is a failed source. An error of Kangal's own
// staging (a path in the staging parent) is never a protected path.
func (o *tccScopeOutcome) failOrExclude(ctx context.Context, state, stage string, err error, file map[string]any) {
	text := tccReadFailure(stage, err)
	home := ""
	if o.scope.kind == "user" {
		home = tccHomeOf(o.scope.path)
	}
	var protection collection.MacOSProtection
	denied, ok := "", false
	if !tccOwnStagingError(err) {
		protection, denied, ok = macOSProtectionBelow(ctx, err, o.scope.path, home, tccGrantsEntryFlags, tccGrantsRootWithFullDiskAccess)
	}
	if !ok {
		o.state = state
		o.failSource(text)
		o.sourceFields = protection.FailureFields()
		return
	}
	o.state = tccScopeProtected
	o.errors = append(o.errors, text)
	if denied != o.scope.path {
		file = nil // the file metadata object is of the database
	}
	exclusion := protection.Exclusion(collection.ProtectedRead{Path: denied, Username: o.scope.username, Stage: stage, Error: err.Error(), File: file})
	o.excluded = &exclusion
}

// tccOwnStagingError tells if err names a path in the staging parent: the
// staging directory or a staged copy that Kangal writes, not the source.
func tccOwnStagingError(err error) bool {
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		return false
	}
	parent := filepath.Clean(tccGrantsStagingParent) + string(filepath.Separator)
	return strings.HasPrefix(filepath.Clean(pathErr.Path)+string(filepath.Separator), parent)
}

// tccGrantsParentTrusted reports whether a staging parent with this mode and
// owner uid is a root-owned directory, not a symlink, with the sticky bit or
// without group or world write, so a non-root user cannot swap the staging
// directory. The sticky or write check is a deliberate addition to the
// createKeychainSnapshot checks.
func tccGrantsParentTrusted(mode os.FileMode, uid uint32) bool {
	return mode.IsDir() && mode&os.ModeSymlink == 0 && uid == 0 &&
		(mode&os.ModeSticky != 0 || mode.Perm()&0o022 == 0)
}

// queryTCCScope stages the database with its WAL/SHM sidecars when every
// component is a regular non-symlink file (a planted sidecar link could
// otherwise inject content into the staged copy or a direct read), opens the
// staged copy read-only, and returns every row of every supported grant table
// plus the complete table list. Staging uses sequential file copies, not an
// atomic SQLite snapshot. Staging failures and integrity refusals stop
// acquisition without a direct-read fallback. Column sets are discovered
// dynamically per database and table.
func (tccGrantsModule) queryTCCScope(ctx context.Context, scope tccGrantsScope, emit func(acq *tccGrantsAcquisition, table string, row, columnNames, columnValues map[string]any) error) ([]tccTableResult, tccGrantsAcquisition, error) {
	components, ancestorRefusal := observeTCCComponents(ctx, scope.path)
	acq := tccGrantsAcquisition{Components: components, AncestorSymlinks: tccAncestorSymlinks(ctx, scope.path)}
	if ancestorRefusal != nil {
		// An ancestor became a symlink after the scope's first check.
		acq.ReadPath = "refused"
		acq.RefusalKind = "symlink"
		acq.RefusalPath = ancestorRefusal.Component
		acq.RefusalTarget = ancestorRefusal.Target
		return nil, acq, nil
	}

	// Component presence is derived from the complete observation, so a
	// component that is present but refused still reports present.
	for _, component := range acq.Components {
		switch state, _ := component["state"].(string); {
		case state == "symlink" || state == "non_regular":
			acq.ReadPath = "refused"
			acq.RefusalKind = state
			acq.RefusalPath, _ = component["path"].(string)
			if target, ok := component["link_target"].(string); ok {
				acq.RefusalTarget = target
			}
		}
		if path, _ := component["path"].(string); strings.HasSuffix(path, "-wal") {
			acq.WALPresent = componentStatePresent(component)
		}
		if path, _ := component["path"].(string); strings.HasSuffix(path, "-shm") {
			acq.SHMPresent = componentStatePresent(component)
		}
	}
	if acq.ReadPath == "refused" {
		return nil, acq, nil
	}
	if ctx.Err() != nil {
		// The walk checks the context, so an observation error may be the
		// cancellation itself: an interrupted scope, not a failed source.
		return nil, acq, context.Cause(ctx)
	}
	for _, component := range acq.Components {
		if state, _ := component["state"].(string); state == "observe_error" {
			// An observation failure on a possibly-present component
			// is surfaced; staging is not attempted blind.
			acq.CopyError = "observe " + fmt.Sprint(component["path"]) + ": " + fmt.Sprint(component["error"])
			return nil, acq, errors.New(acq.CopyError)
		}
	}

	// Stage every present component through verified no-follow opens.
	// There is deliberately no unchecked direct-read fallback: a failed
	// or mismatched staging is durable evidence, never a reason to open
	// the live source through an unverified path. The staging directory
	// lives for the whole read and is removed on return. Its parent is
	// /private/tmp, not the environment's TMPDIR, and the literal path never
	// crosses the /tmp symlink. The parent must pass tccGrantsParentTrusted.
	// The new directory must be a mode-0700 directory, not a symlink, owned
	// by the effective user.
	parent := tccGrantsStagingParent
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		acq.CopyError = "the module cannot examine the staging parent: " + err.Error()
		acq.FailurePhase = "stage"
		return nil, acq, fmt.Errorf("staging parent: %w", err)
	}
	parentStat, parentOK := parentInfo.Sys().(*syscall.Stat_t)
	if !parentOK {
		acq.CopyError = fmt.Sprintf("the module cannot use the staging parent %s (mode %s): the module cannot read its owner", parent, parentInfo.Mode())
		acq.FailurePhase = "stage"
		return nil, acq, errors.New(acq.CopyError)
	}
	if !tccGrantsParentTrusted(parentInfo.Mode(), parentStat.Uid) {
		acq.CopyError = fmt.Sprintf("the module cannot use the staging parent %s (mode %s, owner uid %d): the parent must be a directory, not a symlink, with owner uid 0, and with the sticky bit or with no write permission for group and others", parent, parentInfo.Mode(), parentStat.Uid)
		acq.FailurePhase = "stage"
		return nil, acq, errors.New(acq.CopyError)
	}
	stagingDir, err := os.MkdirTemp(parent, "kangal_tcc_grants")
	if err != nil {
		acq.CopyError = "the module cannot create the staging directory: " + err.Error()
		acq.FailurePhase = "stage"
		return nil, acq, fmt.Errorf("staging directory: %w", err)
	}
	defer func() {
		if removeErr := os.RemoveAll(stagingDir); removeErr != nil {
			log.Debug().Err(tccStripPath(removeErr)).Str("scope", scope.kind).Msg("tcc_grants: the module cannot remove the staging directory")
		}
	}()
	stagingInfo, err := os.Lstat(stagingDir)
	if err != nil {
		acq.CopyError = "the module cannot examine the staging directory: " + err.Error()
		acq.FailurePhase = "stage"
		return nil, acq, fmt.Errorf("staging directory: %w", err)
	}
	stagingStat, stagingOK := stagingInfo.Sys().(*syscall.Stat_t)
	if !stagingOK {
		acq.CopyError = fmt.Sprintf("the module cannot use the staging directory %s (mode %s): the module cannot read its owner", stagingDir, stagingInfo.Mode())
		acq.FailurePhase = "stage"
		return nil, acq, errors.New(acq.CopyError)
	}
	if !stagingInfo.IsDir() || stagingInfo.Mode()&os.ModeSymlink != 0 || stagingStat.Uid != uint32(os.Geteuid()) || stagingInfo.Mode().Perm() != 0o700 {
		acq.CopyError = fmt.Sprintf("the module cannot use the staging directory %s (mode %s, owner uid %d): it must be a directory, not a symlink, with owner uid %d and mode 0700", stagingDir, stagingInfo.Mode(), stagingStat.Uid, os.Geteuid())
		acq.FailurePhase = "stage"
		return nil, acq, errors.New(acq.CopyError)
	}
	stagingErr := stageTCCComponents(ctx, scope.path, stagingDir, &acq)
	// The refusal verdict is enforced independently of the returned error:
	// a racing substitution or identity failure sets ReadPath=refused and
	// must never be overwritten by success metadata or opened as an
	// incomplete staged set.
	if acq.ReadPath == "refused" {
		return nil, acq, stagingErr
	}
	if stagingErr != nil {
		return nil, acq, stagingErr
	}
	acq.StagedCopy = true
	acq.ReadPath = "staged_copy"

	stagedPath := filepath.Join(stagingDir, filepath.Base(scope.path))
	dsn := fmt.Sprintf("file:%s?mode=ro", stagedPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		acq.FailurePhase = "open"
		return nil, acq, fmt.Errorf("open read-only: %w", err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			log.Debug().Err(closeErr).Str("scope", scope.kind).Msg("tcc_grants: the module cannot close the read-only TCC database")
		}
	}()

	// One connection carries the engine's length limit at the staging
	// bound: a value stored in one component file cannot exceed it, so such
	// cells still read (and are bounded by the reader), while a computed
	// generated or default value past it fails its table read instead of
	// being built in memory.
	conn, err := db.Conn(ctx)
	if err != nil {
		acq.FailurePhase = "open"
		return nil, acq, fmt.Errorf("open connection: %w", err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			log.Debug().Err(closeErr).Str("scope", scope.kind).Msg("tcc_grants: the module cannot close the TCC database connection")
		}
	}()
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, tccMaxComponentBytes); err != nil {
		acq.FailurePhase = "open"
		return nil, acq, fmt.Errorf("set value length limit: %w", err)
	}

	tableList, err := sqliteTableNames(ctx, conn)
	if err != nil {
		acq.FailurePhase = "list_tables"
		return nil, acq, fmt.Errorf("list tables: %w", err)
	}
	acq.Tables = tableList
	log.Debug().Str("scope", scope.kind).Int("table_count", len(tableList)).Msg("tcc_grants: the TCC database is open and its tables are known")

	// Grant tables are read first so the row limit never starves them; every
	// other table follows in name order.
	var order []string
	for _, table := range []string{tccGrantsTableAccess, tccGrantsTableMDMOverride} {
		if slices.Contains(tableList, table) {
			order = append(order, table)
		}
	}
	if len(order) == 0 {
		// A readable database with no supported grant tables is an
		// unsupported TCC schema, not a successful empty read.
		acq.FailurePhase = "schema"
		return nil, acq, errors.New("the database has no supported TCC grant tables")
	}
	for _, table := range tableList {
		if !tccGrantTables[table] {
			order = append(order, table)
		}
	}
	var results []tccTableResult
	remaining := tccMaxRowsPerDatabase
	for _, table := range order {
		stopped := false
		emitted, skipped, err := sqliteDynamicRows(ctx, conn, table, remaining, func(row, columnNames, columnValues map[string]any) error {
			if err := emit(&acq, table, row, columnNames, columnValues); err != nil {
				stopped = true
				return err
			}
			return nil
		})
		remaining -= emitted
		results = append(results, tccTableResult{table: table, emitted: emitted, skipped: skipped, err: err})
		if stopped {
			// A rejected record or an interruption stops the scope.
			break
		}
	}
	return results, acq, nil
}

// componentStatePresent reports whether an observed component exists
// (including refused-but-present states).
func componentStatePresent(component map[string]any) bool {
	state, _ := component["state"].(string)
	return state == "regular" || state == "symlink" || state == "non_regular"
}

// stageTCCComponents copies the database and every present sidecar into a
// fresh mode-0700 staging directory using verified no-follow opens. Each
// opened file is compared against its pre-open Lstat (device, inode, UID,
// GID, size, regular type) before and after the read, so a replaced or
// racing component becomes an integrity refusal instead of read evidence.
func stageTCCComponents(ctx context.Context, sourcePath, stagingDir string, acq *tccGrantsAcquisition) error {
	// The component order matches observeTCCComponents exactly, so the
	// pre-read observation can be compared per component during staging.
	components := []string{sourcePath}
	for _, suffix := range tccSidecarSuffixes {
		components = append(components, sourcePath+suffix)
	}
	for i, component := range components {
		fi, statErr := tccLstat(ctx, component)
		var link *collection.FileSymlinkError
		if errors.As(statErr, &link) {
			// An ancestor became a symlink between observation and staging.
			acq.ReadPath = "refused"
			acq.RefusalKind = "symlink"
			acq.RefusalPath = link.Component
			acq.RefusalTarget = link.Target
			acq.CopyError = statErr.Error()
			return nil
		}
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) && !componentStatePresent(acq.Components[i]) {
				// Absent at observation too: a normal missing sidecar.
				continue
			}
			if errors.Is(statErr, os.ErrNotExist) && i > 0 {
				// A sidecar observed present was removed before staging,
				// as a checkpoint does. The set may be torn (accepted
				// residual risk): stage the rest and mark it.
				acq.Components[i]["vanished_before_staging"] = true
				acq.ChangedDuringStaging = true
				continue
			}
			acq.FailurePhase = "stage"
			acq.CopyError = "lstat " + filepath.Base(component) + ": " + statErr.Error()
			return fmt.Errorf("lstat %s: %w", filepath.Base(component), statErr)
		}
		if fi.Size() > tccMaxComponentBytes {
			// Above the bytes-read limit nothing is copied; the size stays
			// visible in the scope outcome.
			acq.FailurePhase = "stage"
			acq.CopyError = fmt.Sprintf("%s is %d bytes, above the %d-byte staging limit", filepath.Base(component), fi.Size(), tccMaxComponentBytes)
			return errors.New(acq.CopyError)
		}
		if !fi.Mode().IsRegular() {
			// The pre-staging observation should have refused this;
			// guard against a racing substitution.
			acq.ReadPath = "refused"
			acq.RefusalKind = "integrity"
			acq.RefusalPath = component
			acq.CopyError = "the component became a non-regular file between its observation and its staging"
			return nil
		}
		if i > 0 && !componentStatePresent(acq.Components[i]) {
			// A sidecar absent at observation appeared before staging, as
			// SQLite does when a writer opens the database. Its bytes can
			// change the grants, so the set may be torn: mark it.
			acq.ChangedDuringStaging = true
			acq.WALPresent = acq.WALPresent || strings.HasSuffix(component, "-wal")
			acq.SHMPresent = acq.SHMPresent || strings.HasSuffix(component, "-shm")
		}
		sum, copied, err := tccStageComponent(ctx, component, fi, stagingDir)
		if err == nil || errors.Is(err, errTCCChangedDuringStaging) {
			// The copy is kept in both cases, so its bytes are evidence.
			if acq.StagedFiles == nil {
				acq.StagedFiles = map[string]any{}
			}
			acq.StagedFiles[tccStagedFileNames[i]+"_sha1"] = sum
			acq.StagedFiles[tccStagedFileNames[i]+"_original_length"] = copied
		}
		switch {
		case err == nil:
		case errors.As(err, &link):
			// The staging walk met a symlinked ancestor: nothing was read.
			acq.ReadPath = "refused"
			acq.RefusalKind = "symlink"
			acq.RefusalPath = link.Component
			acq.RefusalTarget = link.Target
			acq.CopyError = err.Error()
			return nil
		case errors.Is(err, errTCCVanished) && i > 0:
			// Removed between the Lstat and the open: the same checkpoint
			// case as a sidecar missing at the Lstat.
			acq.Components[i]["vanished_before_staging"] = true
			acq.ChangedDuringStaging = true
		case errors.Is(err, errTCCChangedDuringStaging):
			// Same file, new size: a writer committed during the copy. The
			// copy is kept and marked (accepted residual risk).
			acq.Components[i]["changed_during_staging"] = true
			acq.ChangedDuringStaging = true
		case errors.Is(err, errTCCIdentity):
			// A different file than the one observed: substitution.
			acq.ReadPath = "refused"
			acq.RefusalKind = "integrity"
			acq.RefusalPath = component
			acq.CopyError = err.Error()
			return nil
		default:
			// Permission denials become blocked scopes; disk-full, I/O and
			// other copy failures are malformed reads, never tampering.
			acq.FailurePhase = "stage"
			acq.CopyError = err.Error()
			return err
		}
	}
	return nil
}

// errTCCIdentity marks a staged component that is not the file observed
// before staging (type, device, inode, UID or GID changed).
var errTCCIdentity = errors.New("the component identity changed")

// errTCCRowsInterrupted stops row emission when the collection is cancelled.
var errTCCRowsInterrupted = errors.New("the cancellation interrupted the row emission")

// errTCCVanished marks a component removed between its Lstat and its open.
var errTCCVanished = errors.New("the component vanished before the module opened it")

// errTCCChangedDuringStaging marks a component whose identity held but whose
// size changed: a writer committed while it was being staged.
var errTCCChangedDuringStaging = errors.New("the component size changed while the module staged it")

// tccStageComponent is the production verified-open stage helper; tests
// override this seam to force deterministic integrity failures.
var tccStageComponent = stageOneComponent

// stageOneComponent opens one component without following links in any
// path component (tccOpenLeaf), verifies its identity against the pre-open
// observation, copies it into the staging directory, and verifies the source
// again after the read. It returns the SHA-1 (hex) and length of the copied
// bytes, also with errTCCChangedDuringStaging, whose copy is kept.
func stageOneComponent(ctx context.Context, component string, pre os.FileInfo, stagingDir string) (string, int64, error) {
	src, err := tccOpenLeaf(ctx, component)
	if err != nil {
		base := filepath.Base(component)
		var link *collection.FileSymlinkError
		switch {
		case errors.As(err, &link):
			// A symlinked ancestor: refused before the leaf is opened.
			return "", 0, fmt.Errorf("open %s: %w", base, err)
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ENXIO):
			// The path no longer leads to the regular file observed: a
			// symlink or another file type was swapped in after the Lstat.
			return "", 0, fmt.Errorf("open %s: %w: %w", base, err, errTCCIdentity)
		case errors.Is(err, syscall.ENOENT):
			return "", 0, fmt.Errorf("open %s: %w: %w", base, err, errTCCVanished)
		}
		return "", 0, fmt.Errorf("open %s: %w", base, err)
	}
	defer src.Close()

	opened, err := src.Stat()
	if err != nil {
		return "", 0, fmt.Errorf("fstat %s: %w", filepath.Base(component), err)
	}
	if err := verifyComponentIdentity(pre, opened); err != nil {
		return "", 0, fmt.Errorf("identity %s: %w", filepath.Base(component), err)
	}
	changed := pre.Size() != opened.Size()

	dstPath := filepath.Join(stagingDir, filepath.Base(component))
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create staged %s: %w", filepath.Base(component), err)
	}
	// The copy itself is bounded: a component that grows after its
	// pre-open size check never stages past the limit. The digest covers
	// exactly the bytes written to the staged copy.
	digest := sha1.New() // #nosec G401 -- SHA-1 is the required forensic output contract.
	n, err := io.Copy(io.MultiWriter(dst, digest), io.LimitReader(src, tccMaxComponentBytes+1))
	if err != nil {
		dst.Close()
		return "", 0, fmt.Errorf("copy %s: %w", filepath.Base(component), err)
	}
	if n > tccMaxComponentBytes {
		dst.Close()
		return "", 0, fmt.Errorf("%s grew past the %d-byte staging limit while it was copied", filepath.Base(component), tccMaxComponentBytes)
	}
	if err := dst.Close(); err != nil {
		return "", 0, fmt.Errorf("close staged %s: %w", filepath.Base(component), err)
	}
	sum := hex.EncodeToString(digest.Sum(nil))

	// The source must still be the observed file after the read.
	after, err := src.Stat()
	if err != nil {
		return "", 0, fmt.Errorf("post-read fstat %s: %w", filepath.Base(component), err)
	}
	if err := verifyComponentIdentity(pre, after); err != nil {
		return "", 0, fmt.Errorf("post-read identity %s: %w", filepath.Base(component), err)
	}
	if changed || after.Size() != opened.Size() {
		return sum, n, fmt.Errorf("%s had %d bytes before the read and %d bytes after it: %w", filepath.Base(component), pre.Size(), after.Size(), errTCCChangedDuringStaging)
	}
	return sum, n, nil
}

// verifyComponentIdentity compares an opened file against its pre-open
// Lstat: regular type, device, inode, UID, and GID. A size change is not an
// identity change; stageOneComponent reports it separately.
func verifyComponentIdentity(pre, opened os.FileInfo) error {
	if !opened.Mode().IsRegular() {
		return fmt.Errorf("the opened component is not a regular file: %w", errTCCIdentity)
	}
	preStat, ok1 := pre.Sys().(*syscall.Stat_t)
	openStat, ok2 := opened.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return fmt.Errorf("the stat data is unavailable for the identity check: %w", errTCCIdentity)
	}
	if preStat.Dev != openStat.Dev || preStat.Ino != openStat.Ino {
		return fmt.Errorf("the device or inode changed after the module observed the file and before it opened the file: %w", errTCCIdentity)
	}
	if preStat.Uid != openStat.Uid || preStat.Gid != openStat.Gid {
		return fmt.Errorf("the uid or gid changed after the module observed the file and before it opened the file: %w", errTCCIdentity)
	}
	return nil
}

// emitGrant builds and emits one tcc_grant record from a dynamically captured
// database row.
func (m tccGrantsModule) emitGrant(
	collectedAt time.Time,
	snapshot collection.Snapshot,
	scope tccGrantsScope,
	table string,
	row map[string]any,
	columnNames map[string]any,
	columnValues map[string]any,
	databaseFile map[string]any,
	acquisition map[string]any,
	stagedFiles map[string]any,
	outcome *tccScopeOutcome,
	fn func(types.Record) error,
) error {
	// The row map contains only source columns (already normalized with
	// bounded blob representations by the row reader): acquisition
	// metadata is carried out of band, so no reserved key can collide
	// with or suppress a real column.
	columns := row

	eventTime, eventDesc, outOfRange := tccGrantTime(columns, collectedAt, table)

	data := map[string]any{
		"scope":   scope.kind,
		"table":   table,
		"columns": columns,
	}
	// ACQ-3: the record is made from the staged copy, so it carries each
	// staged file's SHA-1 and length.
	maps.Copy(data, stagedFiles)
	if lastModified, ok := columns["last_modified"]; ok {
		data["last_modified_raw"] = lastModified
		if lastModified != nil && !outOfRange {
			data["last_modified_time"] = eventTime.Format(time.RFC3339Nano)
		}
	}
	if len(columnValues) > 0 {
		// FIELD stand-in rule: details of the cells replaced by a string.
		data["columns_values"] = columnValues
	}
	if len(columnNames) > 0 {
		// A column key stands in for a name that was cut or not valid UTF-8
		// (OUT-5): the original name is kept here and the row is marked.
		data["column_names_base64"] = maps.Clone(columnNames)
		data["evidence_partial"] = true
	}
	if tccRowCellTruncated(columns) {
		// A cell cut to its bounded form keeps its length and digest, but
		// the row no longer carries that cell's complete content.
		data["evidence_partial"] = true
	}
	if outOfRange {
		// OUT-2: the raw value is kept, so this is a value error that sets
		// neither evidence_partial nor partial.
		data["last_modified_error"] = "out of range"
	}
	if !tccGrantTables[table] {
		// Every other table is emitted verbatim: grant labels apply only to
		// grant rows.
		data["evidence_kind"] = "tcc_table_row"
		data["file"] = maps.Clone(databaseFile)
		data["acquisition"] = maps.Clone(acquisition)
		outcome.tableRows++
		rec := newRecord(tccGrantsModuleName, tccGrantsCategory, "kangal", collectedAt, eventTime,
			eventDesc, tccEnvelopePath(scope.path), snapshot.Hostname(), scope.username, data)
		return fn(rec)
	}

	data["evidence_kind"] = "tcc_grant"
	data["auth_value_label"] = tccAuthLabel(columns["auth_value"])
	data["allowed_label"] = tccAllowedLabel(columns["allowed"])
	data["auth_reason_label"] = tccReasonLabel(columns["auth_reason"])
	data["client_type_label"] = tccClientLabel(columns["client_type"])
	data["file"] = maps.Clone(databaseFile)
	data["acquisition"] = maps.Clone(acquisition)

	outcome.grantRows++
	rec := newRecord(tccGrantsModuleName, tccGrantsCategory, "kangal", collectedAt, eventTime,
		eventDesc, tccEnvelopePath(scope.path), snapshot.Hostname(), scope.username, data)
	return fn(rec)
}

// tccRowCellTruncated reports whether any cell was cut to its bounded form.
func tccRowCellTruncated(columns map[string]any) bool {
	for _, cell := range columns {
		if m, ok := cell.(map[string]any); ok && m["truncated"] == true {
			return true
		}
	}
	return false
}

// tccGrantTables are the tables whose rows are permission grants; rows of
// every other table are emitted as tcc_table_row records.
var tccGrantTables = map[string]bool{tccGrantsTableAccess: true, tccGrantsTableMDMOverride: true}

// The first second of year 0 and the last second of year 9999: the range
// encoding/json can encode. It is an encoding range, not a collection limit.
const (
	minEncodableUnixSeconds = -62167219200
	maxEncodableUnixSeconds = 253402300799
)

// tccGrantTime derives a row's event time from its last_modified value,
// integer Unix seconds. An absent value falls back to collection time. So
// does a present value that is not an integer within years 0–9999:
// a millisecond epoch, a forged value, or a REAL or TEXT value (never
// converted as seconds); outOfRange marks it, and it stays in
// last_modified_raw.
func tccGrantTime(columns map[string]any, collectedAt time.Time, table string) (eventTime time.Time, desc string, outOfRange bool) {
	v, ok := columns["last_modified"]
	if !ok || v == nil {
		return collectedAt, "collection_time (no last_modified value in this row)", false
	}
	if secs, ok := v.(int64); ok && secs >= minEncodableUnixSeconds && secs <= maxEncodableUnixSeconds {
		return time.Unix(secs, 0).UTC(),
			"TCC " + table + " row last_modified (last row change, not grant creation)", false
	}
	return collectedAt, "collection_time (last_modified is not integer Unix seconds in the encodable range, raw value kept in last_modified_raw)", true
}

// addTCCStatus writes the module counters and the source issues to st
// (OUT-4). A scope state that loses evidence is an _errors or _skipped
// counter, so it sets partial. Emit counts the records with
// evidence_partial: true. Finish keeps the record under the output limit.
func addTCCStatus(st *collection.Status, stats *tccGrantsStats) {
	for counter, n := range map[string]int{
		"scope_count":                        stats.scopesTotal,
		"scopes_read_count":                  stats.scopeStateCount(tccScopeRead),
		"scopes_partial_errors":              stats.scopeStateCount(tccScopePartial),
		"artifacts_excluded":                 stats.scopeStateCount(tccScopeAbsent),
		"scopes_blocked_errors":              stats.scopeStateCount(tccScopeBlocked),
		"scopes_malformed_errors":            stats.scopeStateCount(tccScopeMalformed),
		"scopes_symlink_refused_skipped":     stats.scopeStateCount(tccSymlinkRefused),
		"scopes_non_regular_refused_skipped": stats.scopeStateCount(tccNonregularRefused),
		"scopes_integrity_refused_skipped":   stats.scopeStateCount(tccIntegrityRefused),
		"scopes_interrupted_skipped":         stats.scopeStateCount(tccScopeInterrupted),
		"grants_emitted":                     stats.grantTotal(),
		"table_rows_emitted":                 stats.outcomeTotal(func(o tccScopeOutcome) int { return o.tableRows }),
		"rows_skipped":                       stats.outcomeTotal(func(o tccScopeOutcome) int { return o.rowsSkipped }),
		"accounts_excluded":                  stats.accountsExcluded,
		"homes_excluded":                     stats.homesExcluded,
		collection.DataVaultCounter:          0, // Exclude counts each one
		collection.ProtectedByMacOSCounter:   0,
	} {
		st.Add(counter, n)
	}
	// shared_home and home_without_account lose no evidence, so they do not
	// set partial. The other kinds do: a home's database was not collected.
	for _, issue := range stats.sourceIssues {
		st.Issue(collection.Issue{Kind: issue.kind, Path: issue.path, Error: issue.err, Account: issue.account})
	}
}

// --- label maps ---------------------------------------------------------------

// tccAuthLabel maps the modern auth_value column (Big Sur and later).
// Values are community-correlated via Fleet's tcc_access documentation;
// unmapped values stay raw with an explicit unmapped label.
func tccAuthLabel(v any) string {
	n, ok := v.(int64)
	if !ok {
		return "unmapped (non-integer auth_value)"
	}
	switch n {
	case 0:
		return "denied"
	case 1:
		return "unknown"
	case 2:
		return "allowed"
	case 3:
		return "limited (service-scoped partial access, for example Photos)"
	default:
		return fmt.Sprintf("unmapped (auth_value %d)", n)
	}
}

// tccAllowedLabel maps the legacy allowed column (Mojave/Catalina and
// earlier): 0 not allowed, 1 allowed; the community-reported value 2 for
// partial/special states stays labeled unmapped.
func tccAllowedLabel(v any) string {
	if v == nil {
		return "unavailable (no allowed column in this schema)"
	}
	n, ok := v.(int64)
	if !ok {
		return "unmapped (non-integer allowed)"
	}
	switch n {
	case 0:
		return "not_allowed"
	case 1:
		return "allowed"
	case 2:
		return "unmapped (community-reported partial state value 2)"
	default:
		return fmt.Sprintf("unmapped (allowed %d)", n)
	}
}

// tccReasonLabel maps auth_reason using the Apple-published
// es_tcc_authorization_reason_t enum (EndpointSecurity/ESTypes.h, macOS
// 15.4+), including PROMPT_CANCEL=13. Equality with TCC.db integers on other
// macOS versions is community-correlated; the raw integer is always emitted
// next to this label.
func tccReasonLabel(v any) string {
	if v == nil {
		return "unavailable (no auth_reason column in this schema)"
	}
	n, ok := v.(int64)
	if !ok {
		return "unmapped (non-integer auth_reason)"
	}
	switch n {
	case 0:
		return "none"
	case 1:
		return "error"
	case 2:
		return "user_consent"
	case 3:
		return "user_set"
	case 4:
		return "system_set"
	case 5:
		return "service_policy"
	case 6:
		return "mdm_policy"
	case 7:
		return "service_override_policy"
	case 8:
		return "missing_usage_string"
	case 9:
		return "prompt_timeout"
	case 10:
		return "preflight_unknown"
	case 11:
		return "entitled"
	case 12:
		return "app_type_policy"
	case 13:
		return "prompt_cancel"
	default:
		return fmt.Sprintf("unmapped (auth_reason %d)", n)
	}
}

// tccClientLabel maps the client_type cell: 0 bundle ID, 1 absolute path.
// Apple's es_tcc_identity_type_t (macOS 15.4+) corroborates these two
// values. An absent, NULL or non-integer cell is labeled as such, never as
// a bundle ID.
func tccClientLabel(v any) string {
	if v == nil {
		return "unavailable (no client_type value)"
	}
	clientType, ok := v.(int64)
	if !ok {
		return "unmapped (non-integer client_type)"
	}
	switch clientType {
	case 0:
		return "bundle_id"
	case 1:
		return "absolute_path"
	default:
		return fmt.Sprintf("unmapped (client_type %d)", clientType)
	}
}

// --- sqlite helpers -------------------------------------------------------------

// sqliteQueryer is the query surface shared by *sql.DB and *sql.Conn.
type sqliteQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// sqliteTableNames lists every table in the database in sorted order so the
// analyst sees what exists beyond what the module reads.
func sqliteTableNames(ctx context.Context, db sqliteQueryer) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// sqliteDynamicRows passes up to limit rows of one table, with every column
// the live schema exposes, to emit as each row is scanned, reusing one scan
// buffer, and counts the rows past the limit as skipped without decoding
// them. No row is retained.
// A mid-iteration failure returns after the rows already emitted; an emit
// error stops the scan and is returned. Column and table names are
// validated before use in SQL.
func sqliteDynamicRows(ctx context.Context, db sqliteQueryer, table string, limit int, emit func(row, columnNames, columnValues map[string]any) error) (emitted, skipped int, err error) {
	if !isSafeSQLiteIdentifier(table) {
		// The name is untrusted and unbounded: quote only its preview.
		preview, _ := tccPreview(table)
		return 0, 0, fmt.Errorf("the table name %q (%d bytes) is not a simple SQLite identifier", preview, len(table))
	}
	// SELECT * with rows.Columns() captures every column the live schema
	// returns, including generated columns that PRAGMA table_info hides.
	// Only rows within the budget are read; the rest are counted, never
	// decoded.
	rows, err := db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM %s LIMIT %d", quoteSQLiteIdentifier(table), max(limit, 0)))
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return 0, 0, err
	}
	// Column names are used only as record map keys — the query is a
	// literal SELECT * — so legal-but-unusual names (spaces, punctuation,
	// Unicode) are kept instead of rejecting the table; a name over the
	// cell cap is shortened once per table, keeping its complete length and
	// digest. Only the table name is interpolated into SQL and stays
	// validated.
	keys := make([]string, len(columns))
	used := make(map[string]bool, len(columns))
	// Reserve unchanged names first, so a generated key never claims an
	// existing column's identity, whatever the column order.
	for i, col := range columns {
		keys[i] = tccColumnKey(col)
		if keys[i] == col {
			used[col] = true
		}
	}
	var columnNames map[string]any
	for i, col := range columns {
		if keys[i] == col {
			continue
		}
		// The key is a bounded, JSON-safe stand-in (a long or invalid UTF-8
		// name); the original bytes stay recoverable from the row. A stand-in
		// equal to a real column name is numbered apart from it: SQLite
		// rejects duplicate column names, so only a stand-in can collide.
		key := keys[i]
		for n := 1; used[key]; n++ {
			key = fmt.Sprintf("%s [%d]", keys[i], n)
		}
		keys[i] = key
		used[key] = true
		if columnNames == nil {
			columnNames = map[string]any{}
		}
		columnNames[key] = base64.StdEncoding.EncodeToString([]byte(col))
	}

	// One scan buffer, reused across rows; each row still gets its own map.
	values := make([]any, len(columns))
	dests := make([]any, len(columns))
	for i := range dests {
		dests[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(dests...); err != nil {
			return emitted, skipped, err
		}
		// Values are normalized here so blob and text payloads are bounded
		// before the row is emitted.
		row := make(map[string]any, len(columns))
		var columnValues map[string]any
		for i, key := range keys {
			var standIn map[string]any
			row[key], standIn = sqliteNormalizeValue(values[i])
			if standIn != nil {
				if columnValues == nil {
					columnValues = map[string]any{}
				}
				columnValues["/"+jsonPointerEscaper.Replace(key)] = standIn
			}
		}
		if err := emit(row, columnNames, columnValues); err != nil {
			return emitted, skipped, err
		}
		emitted++
	}
	if err := rows.Err(); err != nil || emitted < limit {
		return emitted, skipped, err
	}
	var total int
	if err := db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM %s", quoteSQLiteIdentifier(table))).Scan(&total); err != nil {
		return emitted, skipped, fmt.Errorf("count rows past the limit: %w", err)
	}
	return emitted, max(total-emitted, 0), nil
}

// quoteSQLiteIdentifier quotes name as an SQLite identifier: it doubles
// each double quote and adds a double quote at each end. Go %q escaping is
// not SQLite quoting. Callers also check the name with
// isSafeSQLiteIdentifier first.
func quoteSQLiteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// isSafeSQLiteIdentifier accepts only simple identifiers so a hostile schema
// cannot steer SQL construction.
func isSafeSQLiteIdentifier(s string) bool {
	if s == "" || len(s) > maxTCCGrantsIdentifierBytes {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// jsonPointerEscaper escapes one JSON Pointer reference token (RFC 6901).
var jsonPointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

// sqliteNormalizeValue converts scanned SQLite driver values into
// JSON-ready shapes. Blobs, text that is not valid UTF-8 (as blobs, to keep
// its exact bytes), and text over the cell cap retain bounded
// representations plus their original length, full-content hash, and
// truncation flag, so no cell enters a record at full size.
//
// A NaN/±Inf float or a date outside years 0–9999 becomes an encodable
// string, and standIn is its columns_values entry (FIELD stand-in rule).
func sqliteNormalizeValue(v any) (normalized any, standIn map[string]any) {
	switch value := v.(type) {
	case []byte:
		return tccBlobMeta(value), nil
	case string:
		// Invalid UTF-8 would be replaced with U+FFFD at JSON encoding, so
		// its exact bytes keep the blob representation.
		if !utf8.ValidString(value) {
			return tccBlobMeta([]byte(value)), nil
		}
		if len(value) > tccGrantsBlobCap {
			return tccTextMeta(value), nil
		}
		return value, nil
	case time.Time:
		utc := value.UTC()
		if y := utc.Year(); y < 0 || y > 9999 {
			return utc.Format(time.RFC3339Nano), map[string]any{"value_type": "date", "error": "out of range"}
		}
		return utc.Format(time.RFC3339Nano), nil
	case float64:
		// encoding/json rejects NaN and ±Inf (a REAL such as 9e999).
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return strconv.FormatFloat(value, 'g', -1, 64), map[string]any{"value_type": "float", "error": "out of range"}
		}
		return value, nil
	default:
		return value, nil
	}
}

// tccBlobMeta formats one blob with bounded retained representations. The
// original length, a SHA-256 over the complete bytes, and the truncation
// flag are always present, so retention loss is visible while complete
// content identity is preserved.
func tccBlobMeta(data []byte) map[string]any {
	retained := data
	truncated := false
	if len(data) > tccGrantsBlobCap {
		retained = data[:tccGrantsBlobCap]
		truncated = true
	}
	return map[string]any{
		"value":     string(retained),
		"hex":       fmt.Sprintf("%X", retained),
		"base64":    base64.StdEncoding.EncodeToString(retained),
		"length":    len(data),
		"truncated": truncated,
		"sha256":    hex.EncodeToString(tccSHA256(data)),
	}
}

// tccTextMeta bounds one text cell over the cell cap to a valid-UTF-8
// prefix, with the original length and a SHA-256 over the complete text.
func tccTextMeta(text string) map[string]any {
	sum := sha256.Sum256([]byte(text))
	return map[string]any{
		"value":     tccUTF8Prefix(text, tccGrantsBlobCap),
		"length":    len(text),
		"truncated": true,
		"sha256":    hex.EncodeToString(sum[:]),
	}
}

// tccColumnKey bounds a column name used as a record key. A name over the
// cell cap, or that is not valid UTF-8, keeps a valid-UTF-8 prefix followed
// by its complete length and SHA-256, so two such names never collide. A
// key equal to another column's unchanged name is numbered apart from it
// by sqliteDynamicRows.
func tccColumnKey(name string) string {
	valid := utf8.ValidString(name)
	if len(name) <= tccGrantsBlobCap && valid {
		return name
	}
	// A name that is not valid UTF-8 would encode to U+FFFD and collide
	// with a sibling, so it gets the digest form at any length.
	sum := sha256.Sum256([]byte(name))
	prefix := name
	if len(name) > tccGrantsBlobCap {
		prefix = tccUTF8Prefix(name, tccGrantsBlobCap-128)
	}
	return fmt.Sprintf("%s…[%d bytes, sha256:%s]", strings.ToValidUTF8(prefix, "�"), len(name), hex.EncodeToString(sum[:]))
}

// tccUTF8Prefix returns the longest prefix of s of at most n bytes that
// ends on a rune boundary.
func tccUTF8Prefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func tccSHA256(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// tccStripPath unwraps path-bearing filesystem errors so structured log
// fields carry the cause without the private source path. The complete
// error remains in the durable record; only the diagnostic log is redacted.
func tccStripPath(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}
