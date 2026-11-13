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
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// tcc_sudo collects macOS TCC privacy grants from the system-wide and per-user
// TCC databases and enriches them with sudo command-execution evidence from the
// Unified Log.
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
//
// sudo evidence comes from the shared Unified Log source's sudo-command
// interest: the invocation may use a sudo-only predicate, a combined
// focused predicate, or an All query. Unified Log retention is bounded, so
// the absence of sudo evidence is never proof that a client was not used via
// sudo. Only grants whose client is an
// absolute path (client_type=1) join to a sudo COMMAND path; bundle-ID
// clients (client_type=0) join only weakly, by acting user. Split notices
// are reassembled from their "(command continued)" parts; rejection and
// error notices and exit events are emitted separately and never join.
const (
	tccSudoModuleName = "tcc_sudo"
	tccSudoCategory   = "system"

	systemTCCPath = "/Library/Application Support/com.apple.TCC/TCC.db"
	userTCCPath   = "Library/Application Support/com.apple.TCC/TCC.db"

	// tccSudoTableAccess and tccSudoTableMDMOverride are the grant tables,
	// read first in every database that has them (tccGrantTables).
	tccSudoTableAccess      = "access"
	tccSudoTableMDMOverride = "mdm_overrides"

	// tccSudoBlobCap bounds retained blob representations. The original
	// length and a SHA-256 over the complete bytes are always emitted, so
	// retention loss is visible but complete content identity is preserved.
	tccSudoBlobCap = 4096

	// tccMaxComponentBytes is the BOUNDS bytes-read limit for one staged
	// component (database, -wal, -shm, -journal).
	tccMaxComponentBytes = 8 << 20

	// tccMaxRowsPerDatabase is the BOUNDS items-per-artifact limit on rows
	// retained from one database across all tables. Rows past it are counted,
	// never silently dropped.
	tccMaxRowsPerDatabase = 4096

	// tccMaxDiscoveryIssues is the BOUNDS issues-listed limit on the status
	// record's source_issues.
	tccMaxDiscoveryIssues = 256

	// maxTCCSudoIdentifierBytes is the longest table name interpolated into
	// SQL (an approved specification exception).
	maxTCCSudoIdentifierBytes = 128

	// maxTCCSudoDigestBytes is the encoded size reserved for one in-place
	// cell digest; a cell at or below it is never digested.
	maxTCCSudoDigestBytes = 256
)

// tccSudoStagingParent is the parent of the mode-0700 staging directory. It
// is never taken from the environment. Before each use, queryTCCScope
// verifies it with tccSudoParentTrusted. It is a variable only as a
// test seam, written without synchronization, so tests that set it must not
// call t.Parallel().
var tccSudoStagingParent = "/private/tmp"

// Scope outcome states. A missing database is absent; other initial Lstat
// failures and permission-denied reads are blocked. Staging, open,
// table-discovery, and schema failures are malformed, as is a database whose
// every grant table failed without a recovered row. A grant table that fails
// mid-read otherwise is partial: recovered rows are emitted with the table
// error. Observed symlinks and non-regular components are refused without
// reading them; a component that changes during staging is integrity
// refused. A scope cancelled mid-read is interrupted.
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
)

// sudo log-format constants, from sudo's event log writer
// (lib/eventlog/eventlog.c, v1.9.17p2). sudo splits a notice longer than
// syslog_maxlen into an initial "%8s : %s" part and "%8s : (command
// continued) %s" parts. Each part breaks at the last space that fits,
// dropping the spaces at the break, or exactly at the budget when no space
// fits. A part that fills its budget is ambiguous: sudo can also drop spaces
// that follow a word ending exactly at the budget.
const (
	// sudoContinuationMarker starts the body of a continuation part. The
	// orchestration prefilter matches "(command continued)" independently
	// and must stay a superset of what this module recognizes.
	sudoContinuationMarker = "(command continued) "
	// sudoSyslogMaxLen is sudo's default syslog_maxlen (MAXSYSLOGLEN).
	sudoSyslogMaxLen = 960
	// sudoImagePath is the only process image whose executions join grants:
	// a binary named sudo elsewhere can log sudo-format lines.
	sudoImagePath = "/usr/bin/sudo"
	// sudoContinuationWindow bounds the log-time gap between parts of one
	// split notice; sudo emits them back to back.
	sudoContinuationWindow = 2 * time.Second
	// sudoMaxPendingNotices bounds the notices held for continuation parts.
	sudoMaxPendingNotices = 32
	// sudoMaxReassembledBytes bounds the retained reassembled message, from
	// which a record's command and argv are derived.
	sudoMaxReassembledBytes = 128 << 10
	// sudoMaxFragmentJoins bounds the retained per-boundary join marks of
	// one notice; later marks are counted, not kept.
	sudoMaxFragmentJoins = 1024
	// sudoMaxTrackedExecutions bounds the per-process execution digests kept
	// to corroborate exit events.
	sudoMaxTrackedExecutions = 1024
	// sudoFieldPreviewBytes bounds the command and argv copied into each
	// joined grant and any value capped by the record-size guard.
	sudoFieldPreviewBytes = 4096
	// tccSudoMaxIndexKeys is the most keys one join-index map holds (BOUNDS
	// items per artifact). tccSudoMaxPathKeyBytes is PATH_MAX, the longest
	// path a grant client can be; tccSudoMaxUserKeyBytes is the macOS
	// short-name limit, the longest scope username.
	tccSudoMaxIndexKeys    = 4096
	tccSudoMaxPathKeyBytes = 1024
	tccSudoMaxUserKeyBytes = 255
	// tccSudoMaxRecordEncodedBytes is the encoded-size guard for one sudo
	// record, below the 1 MiB streamed-record limit.
	tccSudoMaxRecordEncodedBytes = 920 << 10
	// sudoRawLineChunkBytes is the raw bytes one evidence_chunk record
	// carries (the BOUNDS chunk size).
	sudoRawLineChunkBytes = 192 << 10
)

// tccRowNestedFields are the nested maps of a tcc_grant or tcc_table_row
// record that the record guard may shrink.
var tccRowNestedFields = []string{"columns", "acquisition", "column_names_base64", "columns_values", "source_metadata"}

var (
	// sudoPathRE matches the initial non-space token of a COMMAND value.
	sudoPathRE = regexp.MustCompile(`^[^ ]+`)
	// sudoFieldKeyRE matches the KEY= prefix of one sudo log field.
	sudoFieldKeyRE = regexp.MustCompile(`^[A-Z]+=`)
	// sudoExitTrailerRE matches the SIGNAL and EXIT fields that sudo
	// appends after COMMAND on exit events (log_exit_status).
	sudoExitTrailerRE = regexp.MustCompile(`(?: ; SIGNAL=([A-Z0-9]+))?(?: ; EXIT=(-?[0-9]+))?$`)
)

// tccUserHomes is the tcc_sudo test seam over the shared user-home
// discovery in launchd.go. Production always uses the shared detailed
// discovery, which retains directory-service issues as durable evidence.
var tccUserHomes = userHomes

// tccSystemPath is the production system TCC database path; tests override
// it through this seam so unit runs never touch the host's real database.
var tccSystemPath = systemTCCPath

// tccLookupID resolves the owner of an unlisted or unusable-UID home by the
// directory's UID. Account names of directory-service records come from
// their RecordName instead (ACQ-6). Production uses os/user; tests override
// this seam for deterministic resolved/unresolved coverage.
var tccLookupID = user.LookupId

type tccSudoModule struct{}

func (tccSudoModule) Name() string { return tccSudoModuleName }
func (tccSudoModule) Description() string {
	return "Collect TCC privacy grants from system and per-user TCC databases with dynamic schema capture, enriched with sudo command-execution evidence from the Unified Log."
}
func (tccSudoModule) Category() string { return tccSudoCategory }

func (tccSudoModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		UnifiedLog: []collection.UnifiedLogInterest{
			collection.UnifiedLogInterestSudoCommands,
		},
	}
}

func init() { registry.Register(tccSudoModule{}) }

// Compile-time interface verification.
var _ registry.Module = tccSudoModule{}

// tccSudoScope is one TCC database candidate: the system database or one
// user's per-user database. The owning account name comes from directory
// services; when resolution fails the username stays empty and the UID and
// resolution error are retained instead of fabricating an identity from the
// home-directory basename.
type tccSudoScope struct {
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

// tccSudoUsage is one parsed sudo notice: a command execution, a
// reason-prefixed rejection or error notice, or an exit event.
type tccSudoUsage struct {
	actingUser  string
	tty         string
	cwd         string
	targetUser  string
	command     string
	commandPath string
	argv        string
	// reason is the text sudo puts before the fields of rejection and error
	// notices ("user NOT in sudoers", "3 incorrect password attempts").
	reason string
	// fields holds every KEY=value field except COMMAND.
	fields map[string]string
	// duplicates lists field keys that repeated; only the first is kept.
	duplicates []string
	// ambiguous marks a notice whose field boundaries are uncertain: a
	// repeated key, or more than one " COMMAND=" in the message.
	// A value an attacker chose (a working directory, ENV) can forge such
	// boundaries, so ambiguous notices never join by path.
	ambiguous bool
	// trailer is the SIGNAL/EXIT suffix when the command ends like an exit
	// event; it is applied only when corroborated.
	trailer *sudoExitTrailer
	// exitEvent marks a corroborated log_exit_status notice.
	exitEvent bool
	// exitTrailerAmbiguous marks an execution whose command ends like an
	// exit event that no accept notice corroborated: either arguments, or
	// an exit whose accept is no longer retained.
	exitTrailerAmbiguous bool
	// commandPathDecoded is commandPath with sudo's "#0nn" escapes
	// decoded, set only when decoding changes it.
	commandPathDecoded string
	// commandPathResolved is a relative command path joined to the logged
	// working directory.
	commandPathResolved string
	// cwdBoundaryUncertain marks a relative command that is not resolved
	// because a field other than USER follows PWD: an unescaped working
	// directory can hold " ; KEY=" and forge that field.
	cwdBoundaryUncertain bool
	// afterPWD lists the field keys parsed after PWD, in order.
	afterPWD []string
	// imagePath is the emitting process image; a binary named sudo
	// elsewhere can log sudo-format lines.
	imagePath string
	eventTime time.Time
	timeKnown bool
}

// sudoExitTrailer is the SIGNAL/EXIT suffix of an exit-event-shaped
// notice; command is the command line without it.
type sudoExitTrailer struct {
	command string
	fields  map[string]string
}

// applyExitTrailer turns a corroborated exit-shaped notice into an exit
// event: the suffix leaves the command and becomes SIGNAL/EXIT fields.
func (u *tccSudoUsage) applyExitTrailer() {
	u.command = u.trailer.command
	maps.Copy(u.fields, u.trailer.fields)
	u.exitEvent = true
	// The path token is unchanged (corroboration matched an execution with
	// a parsed path); argv loses the suffix.
	_ = u.splitCommand()
}

// joinPath is the command path used for joining: decoded when sudo escaped it.
func (u tccSudoUsage) joinPath() string {
	if u.commandPathDecoded != "" {
		return u.commandPathDecoded
	}
	return u.commandPath
}

// tccSudoJoinValue is what the index retains per notice: the bounded join
// map a matched grant emits (every sudo_join key except matched_by) and the
// time the latest-per-key rule needs. Maps that index one notice share one
// value; emission clones join and adds matched_by.
type tccSudoJoinValue struct {
	join      map[string]any
	eventTime time.Time
	timeKnown bool
}

// newSudoJoinValue precomputes the sudo_join of one notice, so the index
// keeps the bounded previews and never the full command line.
func newSudoJoinValue(u tccSudoUsage) *tccSudoJoinValue {
	join := map[string]any{
		"command_truncated": false,
		"timestamp_known":   u.timeKnown,
	}
	for _, field := range []struct{ key, value string }{
		{"acting_user", u.actingUser},
		{"command", u.command},
		{"command_path", u.commandPath},
		{"argv", u.argv},
		{"tty", u.tty},
		{"target_user", u.targetUser},
	} {
		putBoundedJoinValue(join, field.key, field.value)
	}
	for _, field := range []struct{ key, value string }{
		{"command_path_decoded", u.commandPathDecoded},
		{"command_path_resolved", u.commandPathResolved},
		{"process_image_path", u.imagePath},
	} {
		if field.value != "" {
			putBoundedJoinValue(join, field.key, field.value)
		}
	}
	if u.ambiguous {
		join["parse_ambiguous"] = true
	}
	if u.exitTrailerAmbiguous {
		join["exit_trailer_ambiguous"] = true
	}
	if u.timeKnown {
		join["unified_log_time"] = u.eventTime.Format(time.RFC3339Nano)
	} else {
		// The original log timestamp was unavailable; never present
		// collection time as an execution timestamp.
		join["unified_log_time"] = nil
	}
	return &tccSudoJoinValue{join: join, eventTime: u.eventTime, timeKnown: u.timeKnown}
}

// tccSudoIndex summarizes observed sudo usage for grant enrichment. It keeps
// only the latest compact value per join key. Each map holds at most
// tccSudoMaxIndexKeys keys, and a key longer than the platform limit for the
// name it carries is never stored, so the index stays bounded when the log
// holds a very large number of distinct clients or users.
type tccSudoIndex struct {
	byPath     map[string]*tccSudoJoinValue
	byResolved map[string]*tccSudoJoinValue
	byUser     map[string]*tccSudoJoinValue
}

func newSudoIndex() *tccSudoIndex {
	return &tccSudoIndex{
		byPath:     map[string]*tccSudoJoinValue{},
		byResolved: map[string]*tccSudoJoinValue{},
		byUser:     map[string]*tccSudoJoinValue{},
	}
}

// tccJoinKey normalizes a command path for joining: cleaned absolute paths
// only, so a malformed relative identity can never produce a strong match.
// A path with a ".." component never joins (see tccHasDotDot).
func tccJoinKey(path string) (string, bool) {
	if path == "" || !filepath.IsAbs(path) || tccHasDotDot(path) {
		return "", false
	}
	return filepath.Clean(path), true
}

// tccHasDotDot reports whether a path has a ".." component. Cleaning one
// lexically can cross a symlink: with link -> /opt/child, link/../tool
// names /opt/tool, not the tool beside link. The module never resolves
// links in a logged path, so such a path is never a join key.
func tccHasDotDot(path string) bool {
	return slices.Contains(strings.Split(path, "/"), "..")
}

// record keeps the latest observed usage per key. Insertion uses the same
// normalization as lookup so both sides of the join are comparable. Every
// parsed execution updates the acting-user key, whatever its path form. It
// returns the keys it did not store, in two counts: capped, new keys past
// the per-map cap, which loses join evidence; and tooLong, a path key over
// tccSudoMaxPathKeyBytes (PATH_MAX) or a user key over
// tccSudoMaxUserKeyBytes (the macOS short-name limit), which can never match
// a grant client or a scope username.
func (i *tccSudoIndex) record(u tccSudoUsage) (capped, tooLong int) {
	var value *tccSudoJoinValue
	put := func(m map[string]*tccSudoJoinValue, key string, maxKeyBytes int) {
		if len(key) > maxKeyBytes {
			tooLong++
			return
		}
		e, exists := m[key]
		if !exists && len(m) >= tccSudoMaxIndexKeys {
			capped++
			return
		}
		// The latest entry wins; an unknown time never replaces a stored one.
		if exists && (!u.timeKnown || (e.timeKnown && e.eventTime.After(u.eventTime))) {
			return
		}
		if value == nil {
			value = newSudoJoinValue(u)
		}
		// A key is a substring of the reassembled message; the clone keeps
		// the message from being pinned. Assigning to an existing string key
		// also replaces the stored key, so every store clones.
		m[strings.Clone(key)] = value
	}
	// A chrooted command's path names a file inside the chroot, never the
	// host client a grant refers to, so it keeps only the acting-user key.
	if !u.ambiguous && u.fields["CHROOT"] == "" {
		// Both the raw and the decoded path are keys: a literal "#0nn" in
		// a path logged by a sudo that does not escape stays joinable.
		for _, path := range []string{u.commandPath, u.commandPathDecoded} {
			if key, ok := tccJoinKey(path); ok {
				put(i.byPath, key, tccSudoMaxPathKeyBytes)
			}
		}
		if key, ok := tccJoinKey(u.commandPathResolved); ok {
			put(i.byResolved, key, tccSudoMaxPathKeyBytes)
		}
	}
	if u.actingUser != "" {
		put(i.byUser, u.actingUser, tccSudoMaxUserKeyBytes)
	}
	return capped, tooLong
}

// join returns the best matching observed sudo usage for one grant: a path
// match for absolute-path clients, then a match on a relative command path
// resolved against the logged working directory, otherwise the acting user's
// latest usage.
func (i *tccSudoIndex) join(clientType int64, client, username string) (*tccSudoJoinValue, string) {
	if clientType == 1 && client != "" {
		if key, ok := tccJoinKey(client); ok {
			if u, exists := i.byPath[key]; exists {
				return u, "command_path"
			}
			if u, exists := i.byResolved[key]; exists {
				return u, "resolved_command_path"
			}
		}
	}
	if username != "" {
		if u, exists := i.byUser[username]; exists {
			return u, "acting_user"
		}
	}
	return nil, ""
}

// tccSudoAcquisition records how one scope was read. Staging uses sequential
// file copies, not an atomic SQLite snapshot; concurrent writer commits can
// still tear the staged triplet (accepted residual risk). Every acquisition
// component is observed before any read, and staged reads use verified no-follow opens.
type tccSudoAcquisition struct {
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

func (a tccSudoAcquisition) toMap() map[string]any {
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
	if err := unix.Fstatat(int(dir.Fd()), filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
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
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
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
	scope       tccSudoScope
	state       string
	linkTarget  string
	acquisition *tccSudoAcquisition
	errors      []string
	sourceErr   string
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

// tccSudoStats carries the counters and retained source metadata emitted on
// the terminal status record.
type tccSudoStats struct {
	scopesTotal       int
	outcomes          []tccScopeOutcome
	sudoRouted        int // routed source lines; gap controls are not counted
	sudoEmitted       int
	sudoMalformed     int
	sudoUnparseable   int
	sudoGaps          int // gap controls: undecodable lines the provider withheld
	sudoNotices       int
	sudoExits         int
	sudoContinuations int
	sudoOrphans       int
	sudoReassembled   int
	sudoPendingBound  int
	joinsByPath       int
	joinsByResolved   int
	joinsByUser       int
	sudoIndexSkipped  int // join keys dropped at the per-map cap
	sudoIndexTooLong  int // join keys over the platform name limit, which never match
	sudoUnverified    int // parsed executions from another process image, kept out of the join index
	accountsSkipped   int
	homesSkipped      int
	logQuery          collection.UnifiedLogQuery
	logQuerySet       bool
	logSummary        collection.UnifiedLogSummary
	logSummarySet     bool
	cancelReason      string
	sourceIssues      []tccSourceIssue
	sourceErrors      map[string]string // source name -> error text (OUT-7)
	recordsEmitted    int               // records the callback accepted before the status record
	evidencePartial   bool              // an accepted record carried evidence_partial: true
	termination       string            // "completed", "cancelled" or "failed"
}

// Exit-path outcomes of one run.
const (
	tccTerminationCompleted = "completed"
	tccTerminationCancelled = "cancelled"
	tccTerminationFailed    = "failed"
)

// partial reports whether the run surfaced any failure or incomplete
// evidence (OUT-4): a scope not fully read (an absent scope has nothing to
// read), a failed source, an early end, a record marked evidence_partial,
// undecodable, withheld or unparsed sudo lines, truncated provider stderr,
// a join key dropped at the index cap, or a discovery issue whose home was
// not collected. A truncated issue list alone does not set it, nor does a
// join key too long to match any grant.
func (s *tccSudoStats) partial() bool {
	for _, o := range s.outcomes {
		if o.state != tccScopeRead && o.state != tccScopeAbsent {
			return true
		}
	}
	lostDiscovery := slices.ContainsFunc(s.sourceIssues, func(issue tccSourceIssue) bool { return issue.partial })
	stderrTruncated := s.logSummarySet && s.logSummary.StderrTruncated
	return len(s.sourceErrors) > 0 || s.cancelReason != "" ||
		s.termination != tccTerminationCompleted || s.evidencePartial ||
		s.sudoMalformed > 0 || s.sudoUnparseable > 0 || s.sudoGaps > 0 ||
		s.sudoIndexSkipped > 0 || stderrTruncated || lostDiscovery
}

// noteSourceError records one failed source in the status record's
// source_errors map.
func (s *tccSudoStats) noteSourceError(source, msg string) {
	if s.sourceErrors == nil {
		s.sourceErrors = map[string]string{}
	}
	s.sourceErrors[source] = msg
}

// scopeStateCount returns the number of outcomes in one state.
func (s *tccSudoStats) scopeStateCount(state string) int {
	n := 0
	for _, o := range s.outcomes {
		if o.state == state {
			n++
		}
	}
	return n
}

// Stream implements the registry.Module streaming contract. It consumes the
// focused sudo Unified Log interest first (emitting one record per sudo
// notice and continuation line and building the join index from parsed
// executions), then reads the TCC databases
// and emits one tcc_grant record per access/mdm_overrides row with join
// metadata, one scope_outcome record per scope, one collection_error record
// per failed source (a database that could not be read, or a failed home
// discovery source), and exactly one terminal collection_status record on
// every exit where the callback remains usable.
//
// Error contract (finalize): a callback error stops the stream immediately
// without further callbacks and is returned as is; after cancellation the
// cause is returned, after at most one best-effort status emission; a
// source-terminal unified-log failure is recorded only in the status
// record's source_errors and the independent grant collection still runs;
// a Consume handle error fails the run and is returned.
func (m tccSudoModule) Stream(ctx context.Context, run *collection.Run, sink func(types.Record) error) error {
	snapshot := run.Snapshot()
	collectedAt := snapshot.StartedAt().UTC()
	stats := &tccSudoStats{}
	// Count every record the sink accepts, and note incomplete evidence, so
	// the status record reports records_emitted and partial. A rejection is
	// typed so finalize can tell it from any other error (ACQ-8).
	fn := func(rec types.Record) error {
		if err := sink(rec); err != nil {
			return &tccCallbackError{err: err}
		}
		stats.recordsEmitted++
		if partial, _ := rec.Data["evidence_partial"].(bool); partial {
			stats.evidencePartial = true
		}
		return nil
	}
	log.Debug().Msg("tcc_sudo: the collection started")

	handle, err := run.UnifiedLog(m.Name())
	if err != nil {
		stats.noteSourceError("unified_log", err.Error())
		return m.finalize(ctx, collectedAt, snapshot, stats, fn,
			fmt.Errorf("tcc_sudo: acquire shared Unified Log stream: %w", err))
	}

	idx := newSudoIndex()
	consumeErr := m.consumeSudoLog(ctx, handle, collectedAt, snapshot, idx, stats, fn)
	log.Debug().
		Int("sudo_routed", stats.sudoRouted).
		Int("sudo_emitted", stats.sudoEmitted).
		Int("sudo_malformed", stats.sudoMalformed).
		Int("sudo_unparseable", stats.sudoUnparseable).
		Msg("tcc_sudo: the sudo log stream ended")

	if consumeErr != nil && consumeErr.isCallback {
		// Any callback rejection ends streaming, including after cancellation.
		return m.finalize(ctx, collectedAt, snapshot, stats, fn, consumeErr)
	}
	if consumeErr != nil && !tccIsCancellation(ctx, consumeErr.err) {
		if !stats.logSummarySet {
			// Consume itself returned the error, so it is this module's own
			// handle error (a released or reused handle), returned (OUT-7).
			return m.finalize(ctx, collectedAt, snapshot, stats, fn,
				fmt.Errorf("tcc_sudo: consume shared Unified Log stream: %w", consumeErr.err))
		}
		// A provider failure (the summary's failed phase, as
		// "<phase>: <error>") is a failed source, recorded only in the status
		// record (OUT-7): the shared worker owns the typed infrastructure
		// error and the grant collection is independent of the log source.
		// Cancellation itself is never a source failure.
		stats.noteSourceError("unified_log", consumeErr.Error())
		log.Debug().Err(consumeErr).Msg("tcc_sudo: the sudo log source failed, but the TCC collection continues")
	}
	if ctx.Err() != nil {
		return m.finalize(ctx, collectedAt, snapshot, stats, fn, nil)
	}

	scopes, rawIssues := m.buildScopes(ctx)
	if ctx.Err() != nil {
		// A home walk stopped by the cancellation is not a discovery issue.
		return m.finalize(ctx, collectedAt, snapshot, stats, fn, nil)
	}
	discovery := classifyTCCDiscovery(scopes, rawIssues)
	stats.scopesTotal = len(scopes)
	stats.sourceIssues = discovery.issues
	stats.accountsSkipped = discovery.accountsSkipped
	stats.homesSkipped = discovery.homesSkipped
	log.Debug().Int("candidate_scopes", len(scopes)).Int("source_issues", len(discovery.issues)).
		Int("accounts_skipped", discovery.accountsSkipped).Int("homes_skipped", discovery.homesSkipped).
		Msg("tcc_sudo: the TCC database scope list is ready")
	for _, failure := range discovery.failures {
		// A discovery source that failed is a collection_error record;
		// collection continues with the homes the other source found.
		if ctx.Err() != nil {
			return m.finalize(ctx, collectedAt, snapshot, stats, fn, nil)
		}
		if err := m.emitCollectionError(collectedAt, snapshot, failure, "", stats, fn); err != nil {
			return m.finalize(ctx, collectedAt, snapshot, stats, fn, err)
		}
	}

	for _, scope := range scopes {
		if ctx.Err() != nil {
			return m.finalize(ctx, collectedAt, snapshot, stats, fn, nil)
		}
		// collectScope returns only a callback rejection or the
		// cancellation cause; finalize tells them apart.
		if err := m.collectScope(ctx, collectedAt, snapshot, scope, idx, stats, fn); err != nil {
			return m.finalize(ctx, collectedAt, snapshot, stats, fn, err)
		}
	}

	log.Debug().
		Int("scope_count", stats.scopesTotal).
		Int("scopes_read_count", stats.scopeStateCount(tccScopeRead)).
		Int("artifacts_skipped", stats.scopeStateCount(tccScopeAbsent)).
		Int("scopes_blocked_count", stats.scopeStateCount(tccScopeBlocked)).
		Int("grants_emitted", stats.grantTotal()).
		Int("sudo_emitted", stats.sudoEmitted).
		Msg("tcc_sudo: the collection finished")
	return m.finalize(ctx, collectedAt, snapshot, stats, fn, nil)
}

// outcomeTotal sums one per-scope count across scope outcomes.
func (s *tccSudoStats) outcomeTotal(count func(tccScopeOutcome) int) int {
	n := 0
	for _, o := range s.outcomes {
		n += count(o)
	}
	return n
}

// grantTotal sums grant rows across scope outcomes.
func (s *tccSudoStats) grantTotal() int {
	n := 0
	for _, o := range s.outcomes {
		n += o.grantRows
	}
	return n
}

// tccCallbackError marks a sink rejection so per-item fail-open handling
// cannot swallow it (ACQ-8). Only finalize unwraps it.
type tccCallbackError struct{ err error }

func (e *tccCallbackError) Error() string { return e.err.Error() }
func (e *tccCallbackError) Unwrap() error { return e.err }

// finalize owns every exit path (OUT-4). After a sink rejection it never
// calls fn again and returns the callback's own error, or the cancellation
// cause once the context is done. Otherwise it emits the one status record
// and returns the cause after cancellation, or err.
func (m tccSudoModule) finalize(ctx context.Context, collectedAt time.Time, snapshot collection.Snapshot, stats *tccSudoStats, fn func(types.Record) error, err error) error {
	var callbackErr *tccCallbackError
	if errors.As(err, &callbackErr) {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return callbackErr.err
	}
	switch {
	case ctx.Err() != nil:
		cause := tccStripPath(context.Cause(ctx))
		log.Debug().Err(cause).Msg("tcc_sudo: the collection was interrupted")
		stats.cancelReason = cause.Error()
		stats.termination = tccTerminationCancelled
	case err != nil:
		stats.termination = tccTerminationFailed
	default:
		stats.termination = tccTerminationCompleted
	}
	if emitErr := fn(m.statusRecord(collectedAt, snapshot, stats)); emitErr != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx) // the production sink rejects after cancellation
		}
		return fmt.Errorf("tcc_sudo: emit collection status: %w", emitErr)
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

// tccIsCancellation reports whether err is the collection context's own
// cancellation rather than a failure of the source.
func tccIsCancellation(ctx context.Context, err error) bool {
	return ctx.Err() != nil && (errors.Is(err, ctx.Err()) || errors.Is(err, context.Cause(ctx)))
}

// tccSourceFailure is one whole source that failed (OUT-7): its
// collection_error source name, the source_errors key, the error text, and
// the path when there is one.
type tccSourceFailure struct {
	source string // "tcc_database", "dscl" or "users_directory"
	key    string // source_errors key: the source name, or the database path
	err    string
	path   string
}

// emitCollectionError records one failed source in source_errors and emits
// its collection_error record.
func (tccSudoModule) emitCollectionError(collectedAt time.Time, snapshot collection.Snapshot, failure tccSourceFailure, username string, stats *tccSudoStats, fn func(types.Record) error) error {
	stats.noteSourceError(failure.key, failure.err)
	log.Debug().Msg("tcc_sudo: a source failed, so the module emits a collection_error record")
	data := map[string]any{"record_kind": "collection_error", "source": failure.source, "error": failure.err}
	envelopePath := failure.source
	if failure.path != "" {
		data["path"] = failure.path
		envelopePath = tccEnvelopePath(failure.path)
	}
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", collectedAt, collectedAt,
		"collection_time (collection error)", envelopePath, snapshot.Hostname(), username, data)
	capRecordSize(&rec)
	return fn(rec)
}

// sudoConsumeError distinguishes callback aborts (stop the stream) from the
// other consume errors: the cancellation, a handle error (returned), and a
// provider failure from the summary (recorded; the module still collects
// grants).
type sudoConsumeError struct {
	err        error
	isCallback bool
}

func (e *sudoConsumeError) Error() string { return e.err.Error() }
func (e *sudoConsumeError) Unwrap() error { return e.err }

// consumeSudoLog drains the pre-registered focused sudo Unified Log queue and
// retains the query and terminal summary for the status record.
func (m tccSudoModule) consumeSudoLog(
	ctx context.Context,
	handle collection.UnifiedLogHandle,
	collectedAt time.Time,
	snapshot collection.Snapshot,
	idx *tccSudoIndex,
	stats *tccSudoStats,
	fn func(types.Record) error,
) *sudoConsumeError {
	stats.logQuery = handle.Query()
	stats.logQuerySet = true
	consumer := newSudoLogConsumer(collectedAt, snapshot, idx, stats, fn)
	var callbackErr error
	summary, consumeErr := handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
		if ctx.Err() != nil {
			return context.Cause(ctx) // not a callback rejection
		}
		// A gap control is not a routed source line.
		if item.Kind() != collection.UnifiedLogItemGap {
			stats.sudoRouted++
		}
		if err := consumer.handle(item); err != nil {
			callbackErr = err
			return err
		}
		return nil
	})
	stats.logSummary = summary
	// A failed or cancelled Consume has no terminal summary; the zero value
	// must not be published as one.
	stats.logSummarySet = consumeErr == nil
	if callbackErr == nil {
		// Held notices are completed once the source ends, fails, or is
		// cancelled; they captured their line evidence while the provider's
		// items were valid. After a cancellation the flush is best effort:
		// any callback rejection stops streaming without a later status
		// attempt.
		// A failed or cancelled source may have lost a held notice's
		// continuation (and its real COMMAND=), so such notices are marked
		// like any notice held across a gap and never join by path.
		if ctx.Err() != nil || sharedLogFailure(summary, consumeErr) != nil {
			consumer.suspectGap()
		}
		callbackErr = consumer.flushAll(sudoCompletedSourceEnd)
	}
	if callbackErr != nil {
		if consumeErr != nil && !errors.Is(callbackErr, consumeErr) {
			log.Debug().Err(tccStripPath(consumeErr)).Msg("tcc_sudo: the sudo log source also failed before the callback error")
		}
		return &sudoConsumeError{err: callbackErr, isCallback: true}
	}
	if consumeErr != nil {
		// The cancellation and handle errors both flow through here; Stream
		// separates them via context.Cause.
		return &sudoConsumeError{err: consumeErr, isCallback: false}
	}
	if ctx.Err() == nil {
		// The provider delivers a source failure inside the summary with a
		// nil error; it is still a failed source, not an empty window.
		if failure := sharedLogFailure(summary, nil); failure != nil {
			return &sudoConsumeError{err: failure, isCallback: false}
		}
	}
	return nil
}

// Reasons a held notice was completed, recorded as reassembly_completed_by.
const (
	sudoCompletedNextNotice   = "next_notice"
	sudoCompletedWindowGap    = "window_gap"
	sudoCompletedPendingBound = "pending_bound"
	sudoCompletedSourceEnd    = "source_end"
)

// sudoLogConsumer turns routed sudo log items into records. sudo splits a
// long notice into an initial part and "(command continued)" parts, so a
// notice from an identified process is held until its parts have arrived:
// the next notice from the same process, a log-time gap beyond
// sudoContinuationWindow, the pending bound, or the end of the source
// completes it. Every continuation line is also emitted as its own record,
// so reassembly never replaces source evidence.
type sudoLogConsumer struct {
	collectedAt time.Time
	snapshot    collection.Snapshot
	idx         *tccSudoIndex
	stats       *tccSudoStats
	fn          func(types.Record) error
	pending     []*sudoPendingNotice // arrival order
	// evicted remembers, for one continuation window, the processes whose
	// held notice was completed early at the pending bound, so their late
	// parts are labeled accurately.
	evicted map[string]time.Time
	// executed holds the SHA-256 of the latest execution command per
	// process (bounded, oldest first out) to corroborate exit events.
	executed      map[string][sha256.Size]byte
	executedOrder []string
}

func newSudoLogConsumer(collectedAt time.Time, snapshot collection.Snapshot, idx *tccSudoIndex, stats *tccSudoStats, fn func(types.Record) error) *sudoLogConsumer {
	return &sudoLogConsumer{
		collectedAt: collectedAt,
		snapshot:    snapshot,
		idx:         idx,
		stats:       stats,
		fn:          fn,
		evicted:     map[string]time.Time{},
		executed:    map[string][sha256.Size]byte{},
	}
}

// sudoLine is one routed line's evidence, captured while the provider's item
// is valid: the decoded fields, the raw-line evidence, and the log time.
type sudoLine struct {
	fields    map[string]any
	raw       map[string]any
	eventTime time.Time
	timeKnown bool
}

func (c *sudoLogConsumer) capture(item collection.UnifiedLogItem) sudoLine {
	fields := item.Fields()
	eventTime, timeKnown := sudoEventTime(fields, c.collectedAt)
	return sudoLine{fields: fields, raw: sudoRawEvidence(item), eventTime: eventTime, timeKnown: timeKnown}
}

func (l sudoLine) message() string {
	message, _ := l.fields["eventMessage"].(string)
	return message
}

// sudoPendingNotice is one notice held for its continuation parts.
type sudoPendingNotice struct {
	key          string // boot UUID and process ID of the emitting sudo
	actingUser   string // every part of one notice repeats it
	line         sudoLine
	message      strings.Builder // reassembled message, bounded
	digest       hash.Hash       // SHA-256 over the complete reassembled message
	length       int             // complete reassembled length
	truncated    bool
	gapSuspected bool // a positional undecodable (malformed) line or gap control arrived while the notice was held, or it was completed at a failed or cancelled source end
	fragments    int
	joins        []string // per part boundary: "space" or "unknown", the first sudoMaxFragmentJoins
	joinsOmitted int      // part boundaries past sudoMaxFragmentJoins
	unknownJoin  bool     // some part boundary has a join that is not known
	unknownAt    int      // message offset of the latest such boundary
	lastBody     int      // body length of the latest part
	last         time.Time
	lastKnown    bool
}

// appendText adds reassembled text. The retained message is always a prefix
// of the complete message, at most sudoMaxReassembledBytes long and cut on a
// rune boundary; the length and digest cover everything.
func (p *sudoPendingNotice) appendText(s string) {
	p.digest.Write([]byte(s)) // hash.Hash writes never fail
	p.length += len(s)
	if p.truncated {
		return
	}
	if room := sudoMaxReassembledBytes - p.message.Len(); len(s) > room {
		for room > 0 && !utf8.RuneStart(s[room]) {
			room--
		}
		s, p.truncated = s[:room], true
	}
	p.message.WriteString(s)
}

// handle processes one routed item: malformed lines are emitted at once,
// continuation parts attach to the held notice of their process, and other
// notices are held (or, without process identity, emitted as logged).
func (c *sudoLogConsumer) handle(item collection.UnifiedLogItem) error {
	switch item.Kind() {
	case collection.UnifiedLogItemMalformed:
		// An undecodable line may be a lost part of a held notice, so it marks
		// the held notices as possibly incomplete.
		c.suspectGap()
		return c.emitMalformed(item)
	case collection.UnifiedLogItemGap:
		// The provider withheld an undecodable line here (a broad source
		// cannot attribute it); it may still be a lost part of a held notice. The control has no evidence to emit; it is
		// counted, and the run is partial.
		c.stats.sudoGaps++
		c.suspectGap()
		return nil
	case collection.UnifiedLogItemEntry:
	default:
		// Trailers carry no sudo evidence.
		return nil
	}

	line := c.capture(item)
	if err := c.flushStale(line.eventTime, line.timeKnown); err != nil {
		return err
	}
	message := line.message()
	key := sudoProcessKey(line.fields)
	actingUser, body, _ := strings.Cut(message, " : ")
	actingUser = strings.TrimSpace(actingUser)
	if text, ok := strings.CutPrefix(body, sudoContinuationMarker); ok {
		return c.attach(line, key, actingUser, text)
	}
	if key == "" {
		// Without process identity no continuation part can be attributed
		// to this notice; it is complete as logged.
		return c.emitNotice(line, message, nil, "")
	}
	if i := c.find(key); i >= 0 {
		if err := c.flush(i, sudoCompletedNextNotice); err != nil {
			return err
		}
	}
	if len(c.pending) >= sudoMaxPendingNotices {
		if err := c.flush(0, sudoCompletedPendingBound); err != nil {
			return err
		}
	}
	delete(c.evicted, key)
	p := &sudoPendingNotice{
		key: key, actingUser: actingUser, line: line, digest: sha256.New(),
		fragments: 1, lastBody: len(body), last: line.eventTime, lastKnown: line.timeKnown,
	}
	p.appendText(message)
	c.pending = append(c.pending, p)
	return nil
}

// suspectGap marks every held notice as possibly missing a part.
func (c *sudoLogConsumer) suspectGap() {
	for _, p := range c.pending {
		p.gapSuspected = true
	}
}

// attach adds one "(command continued)" part to the held notice of the same
// process, or emits it as an orphan with the reason none applies.
func (c *sudoLogConsumer) attach(line sudoLine, key, actingUser, text string) error {
	i := c.find(key)
	switch {
	case key == "":
		return c.emitOrphan(line, actingUser, text, "the log entry has no process identity")
	case i < 0:
		reason := "the module holds no sudo notice from the same process within the continuation window"
		if _, ok := c.evicted[key]; ok {
			reason = "the held notice of the same process was completed early at the pending bound"
		}
		return c.emitOrphan(line, actingUser, text, reason)
	case c.pending[i].actingUser != actingUser:
		return c.emitOrphan(line, actingUser, text, "the continuation user differs from the user of the held notice of the same process")
	}
	p := c.pending[i]
	// sudo drops the spaces at a break. A part that filled its budget was
	// cut mid-word, or it ended a word exactly at the budget and sudo
	// dropped the spaces that followed. The two look the same, so the text
	// is joined without a space and the notice never joins by path.
	join := "space"
	if p.lastBody >= sudoFragmentBudget(p.actingUser, p.fragments > 1) {
		join = "unknown"
		p.unknownJoin, p.unknownAt = true, p.length
	} else {
		p.appendText(" ")
	}
	p.appendText(text)
	if len(p.joins) < sudoMaxFragmentJoins {
		p.joins = append(p.joins, join)
	} else {
		p.joinsOmitted++
	}
	p.fragments++
	p.lastBody = len(text)
	p.last, p.lastKnown = line.eventTime, line.timeKnown
	c.stats.sudoContinuations++
	return c.emitContinuation(line, actingUser, text, p, "")
}

// flushStale completes held notices whose latest part is older than the
// continuation window at the current item's log time, and forgets pending
// bound evictions of the same age.
func (c *sudoLogConsumer) flushStale(at time.Time, known bool) error {
	if !known {
		return nil
	}
	for key, last := range c.evicted {
		if at.Sub(last) > sudoContinuationWindow {
			delete(c.evicted, key)
		}
	}
	// flush(i) removes entry i, so i only advances past kept entries.
	for i := 0; i < len(c.pending); {
		if p := c.pending[i]; p.lastKnown && at.Sub(p.last) > sudoContinuationWindow {
			if err := c.flush(i, sudoCompletedWindowGap); err != nil {
				return err
			}
			continue
		}
		i++
	}
	return nil
}

// find returns the index of the held notice of one process, or -1.
func (c *sudoLogConsumer) find(key string) int {
	return slices.IndexFunc(c.pending, func(p *sudoPendingNotice) bool { return p.key == key })
}

// flush completes and emits one held notice.
func (c *sudoLogConsumer) flush(i int, completedBy string) error {
	p := c.pending[i]
	c.pending = slices.Delete(c.pending, i, i+1)
	if completedBy == sudoCompletedPendingBound {
		c.stats.sudoPendingBound++
		log.Debug().Str("source", "unified_log").Int("pending_bound", sudoMaxPendingNotices).Msg("tcc_sudo: the pending bound completed the oldest held sudo notice early")
		if len(c.evicted) >= sudoMaxPendingNotices {
			clear(c.evicted)
		}
		c.evicted[p.key] = p.last
	}
	return c.emitNotice(p.line, p.message.String(), p, completedBy)
}

// flushAll completes every held notice in arrival order.
func (c *sudoLogConsumer) flushAll(completedBy string) error {
	for len(c.pending) > 0 {
		if err := c.flush(0, completedBy); err != nil {
			return err
		}
	}
	return nil
}

// rememberExecution records the latest execution command of one process.
func (c *sudoLogConsumer) rememberExecution(key, command string) {
	if key == "" {
		return
	}
	if _, exists := c.executed[key]; !exists {
		if len(c.executedOrder) >= sudoMaxTrackedExecutions {
			delete(c.executed, c.executedOrder[0])
			c.executedOrder = c.executedOrder[1:]
		}
		c.executedOrder = append(c.executedOrder, key)
	}
	c.executed[key] = sha256.Sum256([]byte(command))
}

// corroboratesExit reports whether the same process already logged an
// execution of exactly this command. sudo logs an exit event after the
// command's accept notice, from the same process; an exit-shaped suffix on a
// notice without that accept may be command-line arguments instead.
func (c *sudoLogConsumer) corroboratesExit(key, command string) bool {
	sum, ok := c.executed[key]
	return ok && sum == sha256.Sum256([]byte(command))
}

// emitMalformed emits a source line the provider could not decode.
func (c *sudoLogConsumer) emitMalformed(item collection.UnifiedLogItem) error {
	c.stats.sudoMalformed++
	log.Debug().Str("source", "unified_log").Msg("tcc_sudo: a sudo log line is malformed, so the module emits a partial record")
	data := map[string]any{
		"evidence_kind":    "sudo_log_line",
		"evidence_partial": true,
		"parse_error":      item.ParseError(),
	}
	maps.Copy(data, sudoRawEvidence(item))
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", c.collectedAt, c.collectedAt,
		"collection_time (malformed unified log line)", "unified_log", c.snapshot.Hostname(), "",
		data)
	return c.emit(rec)
}

// emitNotice parses one complete notice (message is the reassembled text
// when p holds continuation parts), emits its record, and indexes it when it
// is a parsed execution. Rejection and error notices and corroborated exit
// events are emitted under their own evidence kinds and never join to
// grants.
func (c *sudoLogConsumer) emitNotice(line sudoLine, message string, p *sudoPendingNotice, completedBy string) error {
	usage, parseErr := parseSudoMessage(message)
	// The one-COMMAND rule holds only on a complete message: a notice cut at
	// the reassembly bound, held across a positional undecodable (malformed) line
	// or gap control, completed at a failed or cancelled source end, or forced out
	// by the pending bound may have lost the real COMMAND=, so it never
	// joins by path.
	if p != nil && (p.truncated || p.gapSuspected || completedBy == sudoCompletedPendingBound) {
		usage.ambiguous = true
	}
	// An unknown join changes the command only when it falls inside the
	// COMMAND segment, or when a relative command is resolved against PWD.
	if p != nil && p.unknownJoin {
		cmdAt := strings.Index(message, "COMMAND=")
		if cmdAt < 0 || p.unknownAt > cmdAt || !filepath.IsAbs(usage.commandPath) {
			usage.ambiguous = true
		}
	}
	usage.eventTime, usage.timeKnown = line.eventTime, line.timeKnown
	usage.imagePath, _ = line.fields["processImagePath"].(string)
	key := sudoProcessKey(line.fields)
	exitEvent := parseErr == "" && usage.trailer != nil && c.corroboratesExit(key, usage.trailer.command)
	if exitEvent {
		usage.applyExitTrailer()
	}

	// The complete decoded object and bounded raw evidence are retained so
	// no source field or over-limit provenance is lost.
	data := map[string]any{
		"evidence_kind": "sudo_command",
		"acting_user":   usage.actingUser,
		"tty":           usage.tty,
		"cwd":           usage.cwd,
		"target_user":   usage.targetUser,
		"command":       usage.command,
		"command_path":  usage.commandPath,
		"argv":          usage.argv,
		"sudo_fields":   sudoFieldsMap(usage.fields),
		"raw_message":   line.message(),
		"log_fields":    maps.Clone(line.fields),
	}
	maps.Copy(data, line.raw)
	if usage.imagePath != "" {
		data["process_image_path"] = usage.imagePath
	}
	unverified := usage.imagePath != sudoImagePath
	if unverified {
		data["process_image_unverified"] = true
	}
	if usage.commandPathDecoded != "" {
		data["command_path_decoded"] = usage.commandPathDecoded
	}
	if usage.commandPathResolved != "" {
		data["command_path_resolved"] = usage.commandPathResolved
	}
	if usage.cwdBoundaryUncertain {
		data["cwd_boundary_uncertain"] = true
	}
	if usage.reason != "" {
		data["notice_reason"] = usage.reason
	}
	if usage.trailer != nil && !exitEvent {
		// Kept as an execution with the untrimmed command: the suffix may
		// be arguments, and no accept notice from this process matches.
		usage.exitTrailerAmbiguous = true
		data["exit_trailer_ambiguous"] = true
	}
	if usage.ambiguous {
		data["parse_ambiguous"] = true
		if len(usage.duplicates) > 0 {
			data["sudo_fields_duplicates"] = slices.Clone(usage.duplicates)
		}
	}
	if p != nil {
		data["reassembly_completed_by"] = completedBy
		if p.fragments > 1 || p.truncated {
			data["command_reassembled"] = p.fragments > 1
			data["command_fragments"] = p.fragments
			data["command_fragment_joins"] = p.joins
			if p.joinsOmitted > 0 {
				data["command_fragment_joins_omitted"] = p.joinsOmitted
			}
			data["reassembled_message_length"] = p.length
			data["reassembled_message_sha256"] = hex.EncodeToString(p.digest.Sum(nil))
			data["reassembled_message_truncated"] = p.truncated
		}
		if p.fragments > 1 {
			c.stats.sudoReassembled++
		}
		// A suspected gap (a positional undecodable (malformed) line or gap
		// control, or a failed or cancelled source end) is named only on a
		// notice that was reassembled; a single-part notice is marked
		// ambiguous above. Either may have lost a part, as may a notice
		// completed early at the pending bound, so each is partial evidence.
		if p.gapSuspected && p.fragments > 1 {
			data["reassembly_gap_suspected"] = true
		}
		if p.truncated || p.gapSuspected || completedBy == sudoCompletedPendingBound {
			data["evidence_partial"] = true
		}
		log.Debug().Str("source", "unified_log").Int("fragments", p.fragments).Int("length", p.length).
			Bool("truncated", p.truncated).Str("completed_by", completedBy).Msg("tcc_sudo: a held sudo notice is complete")
	}

	eventDesc := "unified log entry timestamp (sudo command execution)"
	if parseErr != "" {
		// Present but unparseable: emit the partial record with the parse
		// error and the complete message; never drop it.
		log.Debug().Str("source", "unified_log").Str("parse_error", parseErr).Msg("tcc_sudo: the module cannot parse a sudo notice, so it emits a partial record")
		data["evidence_partial"] = true
		data["parse_error"] = parseErr
		if p != nil && p.fragments > 1 {
			data["reassembled_message"] = message
		}
	}
	switch {
	case parseErr != "" && usage.reason != "":
		// A rejection or error notice whose fields did not parse is still a
		// notice, never an execution.
		c.stats.sudoNotices++
		data["evidence_kind"] = "sudo_notice"
		eventDesc = "unified log entry timestamp (sudo rejection or error notice, not an execution)"
	case parseErr != "":
		c.stats.sudoUnparseable++
		c.stats.sudoEmitted++
		eventDesc = "unified log entry timestamp (unparsed sudo log entry)"
	case usage.reason != "":
		c.stats.sudoNotices++
		data["evidence_kind"] = "sudo_notice"
		eventDesc = "unified log entry timestamp (sudo rejection or error notice, not an execution)"
	case exitEvent:
		c.stats.sudoExits++
		// One sudo process logs one exit: retire its fingerprint so a
		// reused PID cannot corroborate a later exit-shaped command.
		delete(c.executed, key)
		c.executedOrder = slices.DeleteFunc(c.executedOrder, func(processKey string) bool { return processKey == key })
		data["evidence_kind"] = "sudo_command_exit"
		eventDesc = "unified log entry timestamp (sudo command exit, not a new execution)"
	default:
		c.stats.sudoEmitted++
		if unverified {
			// Kept as evidence, but its claims never join a grant.
			c.stats.sudoUnverified++
		} else {
			capped, tooLong := c.idx.record(usage)
			c.stats.sudoIndexSkipped += capped
			c.stats.sudoIndexTooLong += tooLong
		}
		c.rememberExecution(key, usage.command)
	}
	if !line.timeKnown {
		eventDesc = "collection_time (log timestamp unknown)"
	}
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", c.collectedAt, line.eventTime,
		eventDesc, "unified_log", c.snapshot.Hostname(), usage.actingUser, data)
	return c.emit(rec)
}

// emitOrphan emits a continuation part that cannot be attached.
func (c *sudoLogConsumer) emitOrphan(line sudoLine, actingUser, text, reason string) error {
	c.stats.sudoOrphans++
	log.Debug().Str("source", "unified_log").Str("reason", reason).Msg("tcc_sudo: a sudo continuation line is an orphan, so the module emits a partial record")
	return c.emitContinuation(line, actingUser, text, nil, reason)
}

// emitContinuation emits one continuation line as source evidence: linked to
// its held notice when p is set, otherwise as an orphan with the reason.
func (c *sudoLogConsumer) emitContinuation(line sudoLine, actingUser, text string, p *sudoPendingNotice, orphanReason string) error {
	data := map[string]any{
		"evidence_kind":     "sudo_command_continuation",
		"acting_user":       actingUser,
		"continuation_text": text,
		"raw_message":       line.message(),
		"log_fields":        maps.Clone(line.fields),
		"orphan":            p == nil,
	}
	maps.Copy(data, line.raw)
	imagePath, _ := line.fields["processImagePath"].(string)
	if imagePath != "" {
		data["process_image_path"] = imagePath
	}
	if imagePath != sudoImagePath {
		data["process_image_unverified"] = true
	}
	if p != nil {
		continues := map[string]any{
			"boot_uuid":           p.line.fields["bootUUID"],
			"process_id":          p.line.fields["processID"],
			"first_fragment_time": nil,
		}
		if p.line.timeKnown {
			continues["first_fragment_time"] = p.line.eventTime.Format(time.RFC3339Nano)
		}
		data["fragment_index"] = p.fragments
		data["continues"] = continues
	} else {
		data["evidence_partial"] = true
		data["orphan_reason"] = orphanReason
	}
	eventDesc := "unified log entry timestamp (sudo command-line continuation part)"
	if !line.timeKnown {
		eventDesc = "collection_time (log timestamp unknown)"
	}
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", c.collectedAt, line.eventTime,
		eventDesc, "unified_log", c.snapshot.Hostname(), actingUser, data)
	return c.emit(rec)
}

// emit bounds one sudo record and emits it. A raw line that keeps the
// record over the guard leaves it and follows it in evidence_chunk records
// (OUT-6), so every retained byte is kept: the parent keeps the line's
// length and SHA-1, mirroring connected_devices' malformed-entry chunks.
func (c *sudoLogConsumer) emit(rec types.Record) error {
	var raw []byte
	if b64, _ := rec.Data["raw_line_base64"].(string); len(b64) > sudoFieldPreviewBytes {
		if line, err := rec.JSONLine(); err == nil && len(line) > tccSudoMaxRecordEncodedBytes {
			raw, _ = base64.StdEncoding.DecodeString(b64) // the module encoded it
			delete(rec.Data, "raw_line_base64")
			delete(rec.Data, "raw_line")
			rec.Data["evidence_chunked"] = true
			rec.Data["evidence_id"] = sha1Hex([]byte(fmt.Sprintf("unified_log|%d|%v", c.stats.recordsEmitted, rec.Data["raw_line_sha1"])))
			rec.Data["raw_line_chunk_count"] = (len(raw) + sudoRawLineChunkBytes - 1) / sudoRawLineChunkBytes
		}
	}
	capRecordSize(&rec, "log_fields", "sudo_fields")
	if err := c.fn(rec); err != nil || raw == nil {
		return err
	}
	count, _ := rec.Data["raw_line_chunk_count"].(int)
	for index := range count {
		start := index * sudoRawLineChunkBytes
		chunk := map[string]any{
			"record_kind":          "evidence_chunk",
			"evidence_chunked":     true,
			"evidence_id":          rec.Data["evidence_id"],
			"raw_line_chunk_index": index,
			"raw_line_chunk_count": count,
			"raw_line_base64":      base64.StdEncoding.EncodeToString(raw[start:min(start+sudoRawLineChunkBytes, len(raw))]),
		}
		if err := c.fn(newRecord(tccSudoModuleName, tccSudoCategory, "kangal", c.collectedAt, rec.EventTime,
			rec.EventTimeDesc, rec.SourcePath, c.snapshot.Hostname(), rec.Username, chunk)); err != nil {
			return err
		}
	}
	return nil
}

// sudoFieldsMap converts parsed fields to the record representation.
func sudoFieldsMap(fields map[string]string) map[string]any {
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	return out
}

// sudoProcessKey identifies the emitting sudo process by boot UUID and
// process ID; it is empty when the entry carries no process ID.
func sudoProcessKey(fields map[string]any) string {
	pid, ok := fields["processID"]
	if !ok || pid == nil {
		return ""
	}
	boot, _ := fields["bootUUID"].(string)
	return boot + "/" + fmt.Sprint(pid)
}

// sudoFragmentBudget is the body length one syslog part may hold under the
// default syslog_maxlen. sudo subtracts its prefix with the unpadded user
// name: " : " for the initial part, " : (command continued) " afterwards.
func sudoFragmentBudget(actingUser string, continuation bool) int {
	prefix := len(" : ")
	if continuation {
		prefix += len(sudoContinuationMarker)
	}
	return sudoSyslogMaxLen - prefix - len(actingUser)
}

// putBoundedJoinValue stores one logged value in a sudo_join map. The join
// repeats on every matched grant, so the value is bounded to
// sudoFieldPreviewBytes; a cut value adds <key>_truncated, <key>_length, and
// <key>_sha256 over the value the module retained. The stored preview is a
// copy, so a retained join never pins the message it was cut from.
func putBoundedJoinValue(join map[string]any, key, value string) {
	preview, truncated := sudoPreview(value)
	join[key] = strings.Clone(preview)
	if truncated {
		sum := sha256.Sum256([]byte(value))
		join[key+"_truncated"] = true
		join[key+"_length"] = len(value)
		join[key+"_sha256"] = hex.EncodeToString(sum[:])
	}
}

// sudoPreview bounds one string to sudoFieldPreviewBytes on a rune boundary
// and reports whether it was cut.
func sudoPreview(s string) (string, bool) {
	if len(s) <= sudoFieldPreviewBytes {
		return s, false
	}
	n := sudoFieldPreviewBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

// tccEnvelopePath is the record envelope's source path: the database path's
// 4 KiB preview. Every record that uses it also carries the full path in
// data (path, or source_metadata.path on rows, which exist only for a path
// the module could open), so the envelope keeps only the preview.
func tccEnvelopePath(path string) string {
	preview, _ := sudoPreview(path)
	return preview
}

// capRecordSize keeps a record's encoded size at or below
// tccSudoMaxRecordEncodedBytes, under the 1 MiB streamed-record limit even
// after JSON escaping. Over the guard, the largest string and string-list
// values (top-level and in the named nested maps) are replaced by a bounded
// preview, largest first, until the record fits; each capped value's
// complete length and SHA-256 are recorded under size_capped_fields and the
// record is marked evidence_partial. When those entries do not fit, a named
// nested map keeps only a count (values_capped). The envelope Username and
// SourcePath are bounded first, at any record size, to their 4 KiB preview
// with the same length and digest under envelope_username /
// envelope_source_path.
func capRecordSize(rec *types.Record, nested ...string) {
	encodedSize := func() int {
		b, err := rec.JSONLine()
		if err != nil {
			// An unencodable record cannot be sized; the writer surfaces
			// the marshal error.
			return -1
		}
		return len(b)
	}
	// Envelope stage first: Username and SourcePath sit outside rec.Data, so
	// no data stage can shrink them, and a record whose envelope and data are
	// both oversized must end under the guard. Bounding them before the
	// data stages also lets those stages size against the final envelope.
	// Entries the record already has (the status record's source_errors)
	// are kept.
	capped, _ := rec.Data["size_capped_fields"].(map[string]any)
	if capped == nil {
		capped = map[string]any{}
	}
	for _, field := range []struct {
		key string
		ptr *string
	}{{"envelope_username", &rec.Username}, {"envelope_source_path", &rec.SourcePath}} {
		if preview, cut := sudoPreview(*field.ptr); cut {
			sum := sha256.Sum256([]byte(*field.ptr))
			capped[field.key] = map[string]any{"length": len(*field.ptr), "sha256": hex.EncodeToString(sum[:])}
			*field.ptr = preview
			if rec.Data == nil {
				rec.Data = map[string]any{}
			}
			rec.Data["size_capped_fields"] = capped
			rec.Data["evidence_partial"] = true
		}
	}
	n := encodedSize()
	if n <= tccSudoMaxRecordEncodedBytes {
		return
	}
	type slot struct {
		m    map[string]any
		key  string
		name string
		size int
	}
	var slots []slot
	collect := func(m map[string]any, prefix string) {
		for k, v := range m {
			switch value := v.(type) {
			case string:
				if len(value) > sudoFieldPreviewBytes {
					slots = append(slots, slot{m: m, key: k, name: prefix + k, size: len(value)})
				}
			case []string:
				if size := len(strings.Join(value, "\n")); size > sudoFieldPreviewBytes {
					slots = append(slots, slot{m: m, key: k, name: prefix + k, size: size})
				}
			case []map[string]any:
				if b, err := json.Marshal(value); err == nil && len(b) > sudoFieldPreviewBytes {
					slots = append(slots, slot{m: m, key: k, name: prefix + k, size: len(b)})
				}
			}
		}
	}
	collect(rec.Data, "")
	for _, key := range nested {
		if m, ok := rec.Data[key].(map[string]any); ok {
			collect(m, key+".")
		}
	}
	slices.SortFunc(slots, func(a, b slot) int {
		return cmp.Or(cmp.Compare(b.size, a.size), strings.Compare(a.name, b.name))
	})
	// A running estimate, as in the cell stage below: each cut subtracts the
	// bytes it saved, and the record is encoded again only once the estimate
	// is under the guard. json.Marshal escapes HTML and the record encoding
	// does not, so the estimate never exceeds the real size.
	encodedLen := func(v any) int {
		b, _ := json.Marshal(v)
		return len(b)
	}
	estimate := n
	for _, s := range slots {
		before := encodedLen(s.m[s.key])
		switch value := s.m[s.key].(type) {
		case string:
			sum := sha256.Sum256([]byte(value))
			s.m[s.key], _ = sudoPreview(value)
			capped[s.name] = map[string]any{"length": len(value), "sha256": hex.EncodeToString(sum[:])}
		case []string:
			// A list keeps its leading items within the preview budget; the
			// digest covers the complete newline-joined list.
			joined := strings.Join(value, "\n")
			sum := sha256.Sum256([]byte(joined))
			kept, used := []string{}, 0
			for _, item := range value {
				if used+len(item) > sudoFieldPreviewBytes {
					break
				}
				kept = append(kept, item)
				used += len(item)
			}
			s.m[s.key] = kept
			capped[s.name] = map[string]any{"length": len(joined), "items": len(value), "sha256": hex.EncodeToString(sum[:])}
		case []map[string]any:
			// A list of entries keeps its leading entries within the
			// preview budget; the digest covers the complete JSON list.
			encoded, _ := json.Marshal(value)
			sum := sha256.Sum256(encoded)
			kept, used := []map[string]any{}, 0
			for _, item := range value {
				b, _ := json.Marshal(item)
				if used+len(b) > sudoFieldPreviewBytes {
					break
				}
				kept = append(kept, item)
				used += len(b)
			}
			s.m[s.key] = kept
			capped[s.name] = map[string]any{"encoded_length": len(encoded), "items": len(value), "encoded_sha256": hex.EncodeToString(sum[:])}
		}
		rec.Data["size_capped_fields"] = capped
		rec.Data["evidence_partial"] = true
		if estimate -= before - encodedLen(s.m[s.key]); estimate <= tccSudoMaxRecordEncodedBytes {
			if n = encodedSize(); n <= tccSudoMaxRecordEncodedBytes {
				break
			}
			estimate = n
		}
	}
	// containerCap is the size_capped_fields entry of one named nested map;
	// each stage adds its own keys to it.
	containerCap := func(key string) map[string]any {
		entry, _ := capped[key].(map[string]any)
		if entry == nil {
			entry = map[string]any{}
			capped[key] = entry
		}
		return entry
	}
	// n is stale only when the estimate stayed over the guard, so the record
	// is over it too.
	if n > tccSudoMaxRecordEncodedBytes {
		// The per-key entries do not fit (hundreds of cut values under long
		// column names): each named nested map keeps only a count of its cut
		// values, as cells_omitted does.
		for _, key := range nested {
			count := 0
			for name := range capped {
				if strings.HasPrefix(name, key+".") {
					delete(capped, name)
					count++
				}
			}
			if count > 0 {
				containerCap(key)["values_capped"] = count
			}
		}
		n = encodedSize()
	}
	if n > tccSudoMaxRecordEncodedBytes {
		// Cells are bounded when read, so a record still over the guard
		// holds many cells: the largest cells of the named nested maps are
		// digested in place, largest first, so small identity columns
		// survive. Only the per-map count goes to size_capped_fields, never
		// the cell names.
		type cell struct {
			m       map[string]any
			mapKey  string
			key     string
			encoded []byte
		}
		var cells []cell
		for _, mapKey := range nested {
			if m, ok := rec.Data[mapKey].(map[string]any); ok {
				for key, value := range m {
					if b, err := json.Marshal(value); err == nil {
						cells = append(cells, cell{m: m, mapKey: mapKey, key: key, encoded: b})
					}
				}
			}
		}
		slices.SortFunc(cells, func(a, b cell) int {
			return cmp.Or(cmp.Compare(len(b.encoded), len(a.encoded)), strings.Compare(a.key, b.key))
		})
		omitted := map[string]int{}
		estimate := n
		for _, c := range cells {
			if len(c.encoded) <= maxTCCSudoDigestBytes {
				break
			}
			sum := sha256.Sum256(c.encoded)
			digest := map[string]any{"omitted_for_size": true, "encoded_length": len(c.encoded), "encoded_sha256": hex.EncodeToString(sum[:])}
			// length and sha256 keep their meaning everywhere in the
			// module: the complete original content, as the reader
			// recorded it for a bounded text or blob cell.
			switch value := c.m[c.key].(type) {
			case map[string]any:
				for _, field := range []string{"length", "sha256", "truncated"} {
					if v, ok := value[field]; ok {
						digest[field] = v
					}
				}
			case string:
				raw := sha256.Sum256([]byte(value))
				digest["length"], digest["sha256"] = len(value), hex.EncodeToString(raw[:])
			}
			c.m[c.key] = digest
			omitted[c.mapKey]++
			containerCap(c.mapKey)["cells_omitted"] = omitted[c.mapKey]
			rec.Data["size_capped_fields"] = capped
			rec.Data["evidence_partial"] = true
			if estimate -= len(c.encoded) - maxTCCSudoDigestBytes; estimate <= tccSudoMaxRecordEncodedBytes {
				if n = encodedSize(); n <= tccSudoMaxRecordEncodedBytes {
					break
				}
				estimate = n
			}
		}
		n = encodedSize()
	}
	if n > tccSudoMaxRecordEncodedBytes {
		// Only the key mass is left (hundreds of long column names): the
		// named nested maps, largest first, are replaced by a summary of
		// their keys, with the encoded length and digest recorded.
		type mapSlot struct {
			key     string
			encoded []byte
		}
		var mapSlots []mapSlot
		for _, key := range nested {
			if m, ok := rec.Data[key].(map[string]any); ok {
				if b, err := json.Marshal(m); err == nil {
					mapSlots = append(mapSlots, mapSlot{key: key, encoded: b})
				}
			}
		}
		slices.SortFunc(mapSlots, func(a, b mapSlot) int { return cmp.Compare(len(b.encoded), len(a.encoded)) })
		for _, ms := range mapSlots {
			m, _ := rec.Data[ms.key].(map[string]any)
			names := slices.Sorted(maps.Keys(m))
			kept, used := []string{}, 0
			for _, name := range names {
				if used+len(name) > sudoFieldPreviewBytes {
					break
				}
				kept = append(kept, name)
				used += len(name)
			}
			sum := sha256.Sum256(ms.encoded)
			rec.Data[ms.key] = map[string]any{"omitted_for_size": true, "key_count": len(m), "keys": kept}
			entry := containerCap(ms.key)
			entry["length"], entry["sha256"] = len(ms.encoded), hex.EncodeToString(sum[:])
			rec.Data["size_capped_fields"] = capped
			rec.Data["evidence_partial"] = true
			if n = encodedSize(); n <= tccSudoMaxRecordEncodedBytes {
				break
			}
		}
	}
	log.Debug().Int("encoded_bytes", n).Int("cap_bytes", tccSudoMaxRecordEncodedBytes).Int("capped_fields", len(capped)).
		Msg("tcc_sudo: a record exceeded the encoded-size guard, so the module capped large values")
}

// sudoRawEvidence keeps the provider's raw line per OUT-6 while the item is
// valid: the retained bytes (the complete line, or the provider's prefix when
// it cut the line), with the complete line's length and SHA-1.
func sudoRawEvidence(item collection.UnifiedLogItem) map[string]any {
	raw := item.Raw()
	data := map[string]any{"raw_line_base64": base64.StdEncoding.EncodeToString(raw)}
	if utf8.Valid(raw) {
		data["raw_line"] = string(raw)
	}
	if info := item.RawEvidence(); info.Truncated {
		data["raw_line_truncated"] = true
		data["raw_line_original_length"] = info.OriginalLength
		data["raw_line_sha1"] = info.OriginalSHA1
		return data
	}
	data["raw_line_original_length"] = len(raw)
	data["raw_line_sha1"] = sha1Hex(raw)
	return data
}

// parseSudoMessage parses one sudo-format notice:
//
//	user : [reason[ : errstr] ; ]KEY=value ; ... ; COMMAND=path args[ ; SIGNAL=s][ ; EXIT=n]
//
// Fields are captured generically, so optional and version-specific fields
// (HOST, CHROOT, GROUP, TSID, ENV) never corrupt their neighbors; sudo omits
// fields that do not apply. Older sudo versions end ENV with a space instead
// of " ; ". The format is ambiguous when a value itself contains " ; KEY=":
// the first boundary wins, the notice is marked ambiguous when a key repeats
// or the message holds more than one " COMMAND=", and callers always retain the
// raw message. A command ending like an exit event (" ; SIGNAL=s",
// " ; EXIT=n") is recorded as a trailer but left in the command; only the
// caller can corroborate it. Malformed messages return the parse error; the
// caller emits them as partial evidence.
func parseSudoMessage(msg string) (tccSudoUsage, string) {
	var u tccSudoUsage
	actingUser, body, ok := strings.Cut(msg, " : ")
	if !ok {
		return u, "the module cannot parse the sudo eventMessage because it has no user separator"
	}
	u.actingUser = strings.TrimSpace(actingUser)
	u.fields = map[string]string{}
	if !sudoFieldKeyRE.MatchString(body) {
		// Rejection and error notices put their reason before the fields.
		end := sudoFieldBoundary(body)
		if end < 0 {
			return u, "the module cannot parse the sudo eventMessage because it has no COMMAND segment"
		}
		u.reason = body[:end]
		body = body[end+len(" ; "):]
	}
	haveCommand := false
	for body != "" {
		// Every iteration starts at a KEY= prefix.
		key, value, _ := strings.Cut(body, "=")
		if key == "COMMAND" {
			u.command, haveCommand = value, true
			break
		}
		end := sudoFieldBoundary(value)
		next := end + len(" ; ")
		if key == "ENV" {
			// The space-ended form can only occur inside this field, so
			// the boundary search stays within it.
			scan := value
			if end >= 0 {
				scan = value[:end]
			}
			if i := strings.Index(scan, " COMMAND="); i >= 0 {
				end, next = i, i+len(" ")
			}
		}
		if end < 0 {
			end, next = len(value), len(value)
		}
		if _, ok := u.fields["PWD"]; ok {
			u.afterPWD = append(u.afterPWD, key)
		}
		if _, dup := u.fields[key]; dup {
			u.duplicates = append(u.duplicates, key)
			u.ambiguous = true
		} else {
			u.fields[key] = value[:end]
		}
		body = value[next:]
	}
	u.tty, u.cwd, u.targetUser = u.fields["TTY"], u.fields["PWD"], u.fields["USER"]
	if !haveCommand {
		return u, "the module cannot parse the sudo eventMessage because it has no COMMAND segment"
	}
	// sudo writes exactly one COMMAND field. A second " COMMAND=" anywhere
	// in the message means a value an attacker chose (a working directory,
	// ENV) forged a boundary, wherever it sits and whichever delimiter it
	// uses, so the executed command is unknown.
	if strings.Count(msg, " COMMAND=") > 1 {
		u.ambiguous = true
	}
	if loc := sudoExitTrailerRE.FindStringSubmatchIndex(u.command); loc != nil && loc[0] < loc[1] {
		t := &sudoExitTrailer{command: u.command[:loc[0]], fields: map[string]string{}}
		if loc[2] >= 0 {
			t.fields["SIGNAL"] = u.command[loc[2]:loc[3]]
		}
		if loc[4] >= 0 {
			t.fields["EXIT"] = u.command[loc[4]:loc[5]]
		}
		u.trailer = t
	}
	if parseErr := u.splitCommand(); parseErr != "" {
		return u, parseErr
	}
	return u, ""
}

// splitCommand derives the command path, argv, and join paths from command.
func (u *tccSudoUsage) splitCommand() string {
	path := sudoPathRE.FindString(u.command)
	if path == "" {
		return "the module cannot parse the sudo eventMessage because the COMMAND path is empty"
	}
	// sudo logs the path unquoted; a quote in it is part of the file name.
	u.commandPath = path
	u.argv = u.command[len(path):]
	u.commandPathDecoded, u.commandPathResolved, u.cwdBoundaryUncertain = "", "", false
	if decoded := decodeSudoEscapes(u.commandPath); decoded != u.commandPath {
		u.commandPathDecoded = decoded
	}
	// sudo logs a command typed with a relative path as typed; it ran
	// relative to the logged working directory. sudo logs that directory
	// from getcwd (no symlinks), but a ".." in the typed path can still
	// cross one, so such a path is not resolved (tccHasDotDot).
	// The logged PWD is escaped like the path, so it is decoded for
	// matching; u.cwd keeps the logged value as evidence.
	// "validate" and "list" are the operation names sudo -v and sudo -l
	// log as COMMAND; they are not paths.
	if p, cwd := u.joinPath(), decodeSudoEscapes(u.cwd); p != "validate" && p != "list" && !filepath.IsAbs(p) && filepath.IsAbs(cwd) && !tccHasDotDot(p) {
		if slices.ContainsFunc(u.afterPWD, func(k string) bool { return k != "USER" }) {
			u.cwdBoundaryUncertain = true
		} else {
			u.commandPathResolved = filepath.Join(cwd, p)
		}
	}
	return ""
}

// sudoFieldBoundary returns the index of the first " ; " in s that starts a
// new KEY= field, or -1.
func sudoFieldBoundary(s string) int {
	for off := 0; ; {
		i := strings.Index(s[off:], " ; ")
		if i < 0 {
			return -1
		}
		i += off
		if sudoFieldKeyRE.MatchString(s[i+len(" ; "):]) {
			return i
		}
		off = i + 1
	}
}

// decodeSudoEscapes reverses sudo's "#0" octal escaping of control and blank
// characters (sudo 1.9.13+ writes a space in the command path as "#040").
// The encoding is variable-length and therefore ambiguous ("#011" is a tab
// or \x01 followed by "1"); the longest valid escape wins. Callers keep the
// raw value next to the decoded one.
func decodeSudoEscapes(s string) string {
	if !strings.Contains(s, "#0") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '#' && i+2 < len(s) && s[i+1] == '0' {
			if ch, n := sudoEscapeAt(s[i+2:]); n > 0 {
				b.WriteByte(ch)
				i += 2 + n
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// sudoEscapeAt decodes the octal digits after "#0". sudo escapes only
// control and blank characters, writing values below 010 with one digit,
// below 0100 with two, and DEL with three.
func sudoEscapeAt(digits string) (byte, int) {
	octal := func(n int) (int, bool) {
		if len(digits) < n {
			return 0, false
		}
		v := 0
		for _, c := range digits[:n] {
			if c < '0' || c > '7' {
				return 0, false
			}
			v = v*8 + int(c-'0')
		}
		return v, true
	}
	if v, ok := octal(3); ok && v == 0o177 {
		return 0o177, 3
	}
	if v, ok := octal(2); ok && v >= 0o10 && v <= 0o40 {
		return byte(v), 2
	}
	if v, ok := octal(1); ok && v >= 1 {
		return byte(v), 1
	}
	return 0, 0
}

// sudoEventTime extracts a log entry's timestamp, falling back to the
// labeled collection time when absent or unparseable.
func sudoEventTime(fields map[string]any, at time.Time) (time.Time, bool) {
	ts, _ := fields["timestamp"].(string)
	for _, layout := range []string{"2006-01-02 15:04:05.000000-0700", "2006-01-02 15:04:05-0700", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.UTC(), true
		}
	}
	return at, false
}

// buildScopes enumerates the system TCC database and each user's per-user
// database with the shared user-home discovery. Account names resolve
// through directory services; unresolved accounts retain their UID and the
// resolution error instead of a fabricated name. The returned issues are the
// discovery issues plus the ones raised here (refused homes, relative
// homes, shared databases); classifyTCCDiscovery turns them into status
// evidence.
func (tccSudoModule) buildScopes(ctx context.Context) ([]tccSudoScope, []dsclDiscoveryIssue) {
	scopes := []tccSudoScope{{kind: "system", path: tccSystemPath, usernameKind: "system_scope"}}
	seen := map[string]int{homeKey(tccSystemPath): 0} // database path in its /private form -> scope index
	var discoveryIssues []dsclDiscoveryIssue
	add := func(scope tccSudoScope) {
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
		discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: tccHomeOf(key), Reason: "shared_home", ParseError: tccAccountLabel(dropped)})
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
		if reason, detail, _ := tccHomeRefusal(ctx, uh.Home); reason != "" {
			discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: uh.Home, UIDRaw: strconv.FormatUint(uh.UID, 10), Reason: reason, ParseError: detail, Account: uh.Username})
			continue
		}
		add(resolveTCCAccount(tccSudoScope{kind: "user", path: filepath.Join(uh.Home, userTCCPath), origin: "directory_services", uid: uh.UID, uidKnown: true}, uh.Username))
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
		scope := tccSudoScope{kind: "user", path: filepath.Join(issue.Home, userTCCPath), origin: issue.Reason, usernameKind: "unresolved"}
		reason, detail, fi := tccHomeRefusal(ctx, issue.Home)
		if reason != "" {
			discoveryIssues = append(discoveryIssues, dsclDiscoveryIssue{Home: issue.Home, UIDRaw: issue.UIDRaw, Reason: reason, ParseError: detail, Account: issue.Account})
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
func tccHomeWithoutAccountScope(ctx context.Context, home string) (tccSudoScope, *dsclDiscoveryIssue) {
	scope := tccSudoScope{kind: "user", path: filepath.Join(home, userTCCPath), origin: "unlisted_home", usernameKind: "unresolved"}
	fi, err := tccLstat(ctx, home)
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
// Otherwise the reason is "" and fi is the home, for the owner lookup.
func tccHomeRefusal(ctx context.Context, home string) (reason, detail string, fi os.FileInfo) {
	fi, err := tccLstat(ctx, filepath.Clean(home))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "nonexistent_home", err.Error(), nil
	case err != nil:
		return "home_unreadable", err.Error(), nil
	case fi.Mode()&os.ModeSymlink != 0:
		return "home_symlink", "", nil
	case !fi.IsDir():
		return "home_not_directory", "", nil
	}
	return "", "", fi
}

// resolveTCCAccount names a scope's account with its directory-service
// record's own name, the first RecordName value (ACQ-6). A UID lookup could
// name another record that shares the UID. A record with no name keeps its
// UID and stays unresolved instead of getting a fabricated name.
func resolveTCCAccount(scope tccSudoScope, name string) tccSudoScope {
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
func tccLowerAccountUID(scope, kept tccSudoScope) bool {
	isAccount := func(s tccSudoScope) bool {
		return s.uidKnown && s.origin == "directory_services"
	}
	return isAccount(scope) && (!isAccount(kept) || scope.uid < kept.uid)
}

// tccAccountLabel names the account behind a dropped user scope for a
// shared_home issue (the system scope is never dropped).
func tccAccountLabel(scope tccSudoScope) string {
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
	partial bool
}

// tccDiscovery is the status evidence of home discovery (ACQ-6): issues,
// failed sources, and the accounts that are not homes.
type tccDiscovery struct {
	issues          []tccSourceIssue
	failures        []tccSourceFailure
	accountsSkipped int
	homesSkipped    int
}

// classifyTCCDiscovery turns the discovery issues buildScopes returned into
// status evidence (ACQ-6, OUT-4, OUT-7). The classes are the ones
// summarizeHomeDiscovery gives; the status keys are tcc_sudo's own:
//   - a dscl failure, timeout or undecodable output is a failed dscl source,
//     and an unreadable users directory a failed users_directory source;
//   - an account with no home, a /var/empty home in either spelling, a
//     relative home, or a home that does not exist (home_absent from
//     discovery, nonexistent_home from the no-follow walk) is counted in
//     accounts_skipped;
//   - /Users/Shared (users_shared), and a users-directory entry that is
//     neither a directory nor a symlink (users_entry_not_directory), is
//     counted in homes_skipped;
//   - a home found only on the filesystem, still collected, is a
//     home_without_account issue that does not set partial;
//   - a shared database is one shared_home issue per home, listing every
//     account not collected as its owner, which does not set partial;
//   - any other home that was not collected (a symlinked home, the
//     /dev/null home, or a home that is not a directory or fails the
//     no-follow walk) is an issue of its own kind that sets partial, as is
//     any other discovery issue, current_user_unavailable included.
//
// An unusable-UID home that became a scope needs no issue.
func classifyTCCDiscovery(scopes []tccSudoScope, raw []dsclDiscoveryIssue) tccDiscovery {
	var d tccDiscovery
	scanned := map[string]bool{}
	for _, scope := range scopes {
		scanned[homeKey(scope.path)] = true
	}
	refused := map[string]bool{} // homes buildScopes reported as not scopes
	for _, issue := range raw {
		switch issue.Reason {
		case "unlisted_home_symlink", "home_symlink", "home_not_directory", "home_unreadable", "nonexistent_home":
			refused[homeKey(issue.Home)] = true
		}
	}
	var dsclErr string
	shared := map[string][]string{}
	var sharedHomes []string
	for _, issue := range raw {
		switch issue.Reason {
		case "dscl_exec_failed", "dscl_deadline_exceeded", "dscl_decode_failed":
			if dsclErr == "" {
				dsclErr = cmp.Or(issue.ParseError, issue.Reason)
			}
		case "users_dir_unreadable":
			d.failures = append(d.failures, tccSourceFailure{source: "users_directory", key: "users_directory",
				err: cmp.Or(issue.ParseError, "the users directory is unreadable"), path: issue.Home})
		case "missing_home", "var_empty_home", "relative_home", "home_absent", "nonexistent_home":
			d.accountsSkipped++
		case "users_shared", "users_entry_not_directory":
			d.homesSkipped++
		case "shared_home":
			home := homeKey(issue.Home)
			if _, ok := shared[home]; !ok {
				sharedHomes = append(sharedHomes, home)
			}
			shared[home] = append(shared[home], tccSharedAccount(issue))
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
				d.accountsSkipped++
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
		d.failures = append([]tccSourceFailure{{source: "dscl", key: "dscl", err: dsclErr, path: "/usr/bin/dscl"}}, d.failures...)
	}
	for _, home := range sharedHomes {
		d.issues = append(d.issues, tccSourceIssue{kind: "shared_home", path: home,
			err: "these accounts also use this home: " + strings.Join(shared[home], ", ")})
	}
	return d
}

// tccSharedAccount names an account dropped from a shared database: the
// label buildScopes recorded, or the directory-service record's name.
func tccSharedAccount(issue dsclDiscoveryIssue) string {
	switch {
	case issue.ParseError != "":
		return issue.ParseError
	case issue.Account != "":
		return issue.Account
	}
	return "uid " + issue.UIDRaw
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
func (s tccSudoScope) label() string {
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
func (m tccSudoModule) collectScope(
	ctx context.Context,
	collectedAt time.Time,
	snapshot collection.Snapshot,
	scope tccSudoScope,
	idx *tccSudoIndex,
	stats *tccSudoStats,
	fn func(types.Record) error,
) error {
	label := scope.label()
	// Diagnostic context uses scope identity, never the private per-user
	// database path.
	log.Debug().
		Str("scope", label).
		Str("user", scope.username).
		Msg("tcc_sudo: the TCC database scope check started")

	outcome := tccScopeOutcome{scope: scope}

	fi, statErr := tccLstat(ctx, scope.path)
	if statErr != nil {
		var link *collection.FileSymlinkError
		if errors.As(statErr, &link) {
			// A symlinked ancestor (for example a linked ~/Library) would
			// redirect the read to another file: the scope is refused
			// before anything beneath the link is examined (ACQ-2).
			outcome.state = tccSymlinkRefused
			components, _ := observeTCCComponents(ctx, scope.path)
			outcome.acquisition = &tccSudoAcquisition{
				ReadPath:         "refused",
				RefusalKind:      "symlink",
				RefusalPath:      link.Component,
				RefusalTarget:    link.Target,
				Components:       components,
				AncestorSymlinks: tccAncestorSymlinks(ctx, scope.path),
			}
			outcome.failSource("the module refused acquisition at " + link.Component + ": " + statErr.Error())
			log.Debug().Str("scope", scope.label()).Msg("tcc_sudo: the TCC database path has a symlinked ancestor, so the module refused acquisition")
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
			log.Debug().Err(tccStripPath(statErr)).Str("scope", scope.label()).Msg("tcc_sudo: the TCC database is not present, so the scope is absent")
		} else {
			outcome.state = tccScopeBlocked
			outcome.failSource("lstat: " + statErr.Error())
			log.Debug().Err(tccStripPath(statErr)).Str("scope", scope.label()).Msg("tcc_sudo: the module cannot access the TCC database, so the scope is blocked")
		}
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		// Surface the symlink as metadata and refuse acquisition; the
		// resolved target is never read under this contract.
		outcome.state = tccSymlinkRefused
		outcome.failSource("the module refused acquisition because the database path is a symlink and it does not follow symlinks")
		if target, rlErr := tccReadlink(ctx, scope.path); rlErr == nil {
			outcome.linkTarget = target
		} else {
			outcome.errors = append(outcome.errors, "readlink: "+rlErr.Error())
		}
		// The symlink target is durable record evidence, never a log
		// field: it can name an arbitrary private location.
		log.Debug().
			Str("scope", scope.label()).
			Msg("tcc_sudo: the TCC database path is a symlink, so the module refused acquisition")
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}
	if !fi.Mode().IsRegular() {
		outcome.state = tccNonregularRefused
		outcome.failSource("the module refused acquisition because the database path is not a regular file (mode " + fi.Mode().String() + ")")
		log.Debug().Str("scope", scope.label()).Str("mode", fi.Mode().String()).Msg("tcc_sudo: the TCC database path is not a regular file, so the module refused acquisition")
		return m.finishScope(collectedAt, snapshot, outcome, stats, fn)
	}

	// Rows are emitted as they are read, so memory holds one row, not the
	// database. The scope outcome still comes last.
	var sourceMetadata, acqMap, stagedFiles map[string]any
	var emitErr error
	emitRow := func(acq *tccSudoAcquisition, table string, row, columnNames, columnValues map[string]any) error {
		if ctx.Err() != nil {
			return errTCCRowsInterrupted
		}
		if acqMap == nil {
			sourceMetadata = buildFileMetadata(scope.path, fi).toMap()
			// The table inventory is per-scope evidence: it stays on the
			// scope outcome and is never multiplied onto row records.
			acqMap = acq.toMap()
			delete(acqMap, "tables")
			stagedFiles = maps.Clone(acq.StagedFiles)
		}
		if err := m.emitGrant(collectedAt, snapshot, scope, table, row, columnNames, columnValues, sourceMetadata, acqMap, stagedFiles, idx, &outcome, stats, fn); err != nil {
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
		if errors.Is(readErr, os.ErrPermission) {
			outcome.state = tccScopeBlocked
		} else {
			outcome.state = tccScopeMalformed
		}
		outcome.failSource(tccReadFailure(acq.FailurePhase, readErr))
		// Flattened copy errors and SQLite schema errors can embed
		// private paths or untrusted identifiers; the full error stays
		// in the durable outcome record only.
		log.Debug().
			Err(errors.New("the TCC read failed, so the scope outcome holds the details")).
			Str("scope", scope.label()).
			Str("phase", acq.FailurePhase).
			Msg("tcc_sudo: the TCC database is present but unreadable, so the scope outcome records the read failure")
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
func tallyTCCTables(outcome *tccScopeOutcome, results []tccTableResult, acq tccSudoAcquisition, scope tccSudoScope) (failed, recovered int) {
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
			if preview, cut := sudoPreview(name); cut {
				name = fmt.Sprintf("%q (%d bytes)", preview, len(name))
			}
			outcome.errors = append(outcome.errors, "table "+name+": "+result.err.Error())
			// The full error stays in the durable outcome record only:
			// schema-derived error text can embed untrusted identifiers.
			log.Debug().Err(errors.New("the table read failed, so the scope outcome holds the details")).Str("scope", scope.label()).Int("rows_recovered", result.emitted).Msg("tcc_sudo: the module could not read a TCC table in full, so it emitted the recovered rows and the error")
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
func (m tccSudoModule) finishScope(
	collectedAt time.Time,
	snapshot collection.Snapshot,
	outcome tccScopeOutcome,
	stats *tccSudoStats,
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
	if outcome.linkTarget != "" {
		data["symlink_target"] = outcome.linkTarget
	}
	if outcome.acquisition != nil {
		data["acquisition"] = outcome.acquisition.toMap()
		maps.Copy(data, outcome.acquisition.StagedFiles)
	}
	if len(outcome.errors) > 0 {
		data["errors"] = slices.Clone(outcome.errors)
	}

	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", collectedAt, collectedAt,
		"collection_time (scope outcome)", tccEnvelopePath(outcome.scope.path), snapshot.Hostname(), outcome.scope.username, data)
	capRecordSize(&rec, "acquisition")
	if err := fn(rec); err != nil {
		return err
	}
	log.Debug().
		Str("scope", outcome.scope.label()).
		Str("scope_state", outcome.state).
		Int("scope_grant_rows", outcome.grantRows).
		Int("scope_tables_read", outcome.tablesRead).
		Msg("tcc_sudo: the TCC database scope check finished")
	if outcome.sourceErr != "" {
		// A database that could not be read is a failed source (OUT-7).
		return m.emitCollectionError(collectedAt, snapshot, tccSourceFailure{
			source: "tcc_database", key: outcome.scope.path, err: outcome.sourceErr, path: outcome.scope.path,
		}, outcome.scope.username, stats, fn)
	}
	return nil
}

// tccSudoParentTrusted reports whether a staging parent with this mode and
// owner uid is a root-owned directory, not a symlink, with the sticky bit or
// without group or world write, so a non-root user cannot swap the staging
// directory. The sticky or write check is a deliberate addition to the
// createKeychainSnapshot checks.
func tccSudoParentTrusted(mode os.FileMode, uid uint32) bool {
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
func (tccSudoModule) queryTCCScope(ctx context.Context, scope tccSudoScope, emit func(acq *tccSudoAcquisition, table string, row, columnNames, columnValues map[string]any) error) ([]tccTableResult, tccSudoAcquisition, error) {
	components, ancestorRefusal := observeTCCComponents(ctx, scope.path)
	acq := tccSudoAcquisition{Components: components, AncestorSymlinks: tccAncestorSymlinks(ctx, scope.path)}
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
	// crosses the /tmp symlink. The parent must pass tccSudoParentTrusted.
	// The new directory must be a mode-0700 directory, not a symlink, owned
	// by the effective user.
	parent := tccSudoStagingParent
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
	if !tccSudoParentTrusted(parentInfo.Mode(), parentStat.Uid) {
		acq.CopyError = fmt.Sprintf("the module cannot use the staging parent %s (mode %s, owner uid %d): the parent must be a directory, not a symlink, with owner uid 0, and with the sticky bit or with no write permission for group and others", parent, parentInfo.Mode(), parentStat.Uid)
		acq.FailurePhase = "stage"
		return nil, acq, errors.New(acq.CopyError)
	}
	stagingDir, err := os.MkdirTemp(parent, "kangal_tcc_sudo")
	if err != nil {
		acq.CopyError = "the module cannot create the staging directory: " + err.Error()
		acq.FailurePhase = "stage"
		return nil, acq, fmt.Errorf("staging directory: %w", err)
	}
	defer func() {
		if removeErr := os.RemoveAll(stagingDir); removeErr != nil {
			log.Debug().Err(tccStripPath(removeErr)).Str("scope", scope.kind).Msg("tcc_sudo: the module cannot remove the staging directory")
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
			log.Debug().Err(closeErr).Str("scope", scope.kind).Msg("tcc_sudo: the module cannot close the read-only TCC database")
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
			log.Debug().Err(closeErr).Str("scope", scope.kind).Msg("tcc_sudo: the module cannot close the TCC database connection")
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
	log.Debug().Str("scope", scope.kind).Int("table_count", len(tableList)).Msg("tcc_sudo: the TCC database is open and its tables are known")

	// Grant tables are read first so the row limit never starves them; every
	// other table follows in name order.
	var order []string
	for _, table := range []string{tccSudoTableAccess, tccSudoTableMDMOverride} {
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
func stageTCCComponents(ctx context.Context, sourcePath, stagingDir string, acq *tccSudoAcquisition) error {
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
func (m tccSudoModule) emitGrant(
	collectedAt time.Time,
	snapshot collection.Snapshot,
	scope tccSudoScope,
	table string,
	row map[string]any,
	columnNames map[string]any,
	columnValues map[string]any,
	sourceMetadata map[string]any,
	acquisition map[string]any,
	stagedFiles map[string]any,
	idx *tccSudoIndex,
	outcome *tccScopeOutcome,
	stats *tccSudoStats,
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
		// Every other table is emitted verbatim: grant labels and sudo joins
		// apply only to grant rows.
		data["evidence_kind"] = "tcc_table_row"
		data["source_metadata"] = maps.Clone(sourceMetadata)
		data["acquisition"] = maps.Clone(acquisition)
		outcome.tableRows++
		rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", collectedAt, eventTime,
			eventDesc, tccEnvelopePath(scope.path), snapshot.Hostname(), scope.username, data)
		capRecordSize(&rec, tccRowNestedFields...)
		return fn(rec)
	}

	clientType := int64Value(columns["client_type"])
	client, _ := columns["client"].(string)
	usage, matchedBy := idx.join(clientType, client, scope.username)

	data["evidence_kind"] = "tcc_grant"
	data["auth_value_label"] = tccAuthLabel(columns["auth_value"])
	data["allowed_label"] = tccAllowedLabel(columns["allowed"])
	data["auth_reason_label"] = tccReasonLabel(columns["auth_reason"])
	data["client_type_label"] = tccClientLabel(columns["client_type"])
	if matchedBy != "" {
		// The join repeats on every matched grant, so the command line is a
		// bounded preview with its complete length and digest; the full
		// text stays on the sudo_command record.
		join := maps.Clone(usage.join)
		join["matched_by"] = matchedBy
		data["sudo_join"] = join
		switch matchedBy {
		case "command_path":
			stats.joinsByPath++
		case "resolved_command_path":
			stats.joinsByResolved++
		case "acting_user":
			stats.joinsByUser++
		}
	} else {
		data["sudo_join"] = nil
	}
	data["source_metadata"] = maps.Clone(sourceMetadata)
	data["acquisition"] = maps.Clone(acquisition)

	outcome.grantRows++
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", collectedAt, eventTime,
		eventDesc, tccEnvelopePath(scope.path), snapshot.Hostname(), scope.username, data)
	capRecordSize(&rec, tccRowNestedFields...)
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
var tccGrantTables = map[string]bool{tccSudoTableAccess: true, tccSudoTableMDMOverride: true}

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

// statusRecord emits the single terminal collection_status record (OUT-4):
// every counter, the Unified Log query and provider summary keys, the failed
// sources, the bounded source issue list, and partial.
func (m tccSudoModule) statusRecord(collectedAt time.Time, snapshot collection.Snapshot, stats *tccSudoStats) types.Record {
	data := map[string]any{
		"record_type":                      "collection_status",
		"scope_count":                      stats.scopesTotal,
		"scopes_read_count":                stats.scopeStateCount(tccScopeRead),
		"scopes_partial_count":             stats.scopeStateCount(tccScopePartial),
		"artifacts_skipped":                stats.scopeStateCount(tccScopeAbsent),
		"scopes_blocked_count":             stats.scopeStateCount(tccScopeBlocked),
		"scopes_malformed_count":           stats.scopeStateCount(tccScopeMalformed),
		"scopes_symlink_refused_count":     stats.scopeStateCount(tccSymlinkRefused),
		"scopes_non_regular_refused_count": stats.scopeStateCount(tccNonregularRefused),
		"scopes_integrity_refused_count":   stats.scopeStateCount(tccIntegrityRefused),
		"scopes_interrupted_count":         stats.scopeStateCount(tccScopeInterrupted),
		"grants_emitted":                   stats.grantTotal(),
		"table_rows_emitted":               stats.outcomeTotal(func(o tccScopeOutcome) int { return o.tableRows }),
		"rows_skipped":                     stats.outcomeTotal(func(o tccScopeOutcome) int { return o.rowsSkipped }),
		"sudo_routed_count":                stats.sudoRouted,
		"sudo_commands_emitted":            stats.sudoEmitted,
		"sudo_line_errors":                 stats.sudoMalformed,
		"sudo_parse_errors":                stats.sudoUnparseable,
		"sudo_gap_errors":                  stats.sudoGaps,
		"sudo_notices_emitted":             stats.sudoNotices,
		"sudo_exits_emitted":               stats.sudoExits,
		"sudo_attached_count":              stats.sudoContinuations,
		"sudo_orphaned_count":              stats.sudoOrphans,
		"sudo_reassembled_count":           stats.sudoReassembled,
		"sudo_pending_bound_count":         stats.sudoPendingBound,
		"joins_by_path_count":              stats.joinsByPath,
		"joins_by_resolved_count":          stats.joinsByResolved,
		"joins_by_user_count":              stats.joinsByUser,
		"sudo_index_entries_skipped":       stats.sudoIndexSkipped,
		"sudo_index_long_keys_skipped":     stats.sudoIndexTooLong,
		"sudo_unverified_image_skipped":    stats.sudoUnverified,
		"accounts_skipped":                 stats.accountsSkipped,
		"homes_skipped":                    stats.homesSkipped,
		"termination":                      stats.termination,
		"records_emitted":                  stats.recordsEmitted,
	}
	if stats.logQuerySet {
		// OUT-4 Unified Log query keys. A combined query serves several
		// interests; query_scope lists them in interest order, joined by ",".
		query := stats.logQuery
		scopes := make([]string, 0, len(query.Scopes))
		for _, interest := range query.Scopes {
			scopes = append(scopes, interest.String())
		}
		if len(scopes) == 0 && query.Scope != 0 {
			scopes = append(scopes, query.Scope.String())
		}
		data["query_scope"] = strings.Join(scopes, ",")
		data["query_end"] = query.End.UTC().Format(time.RFC3339Nano)
		data["invocation"] = query.Invocation
	}
	if stats.logSummarySet {
		// OUT-4 provider summary keys, only when Consume returned the
		// terminal summary. A failed phase is in source_errors (OUT-7).
		summary := stats.logSummary
		data["source_lines_read"] = summary.SourceLines
		data["source_entries"] = summary.SourceEntries
		data["source_malformed"] = summary.SourceMalformed
		data["source_trailers"] = summary.SourceTrailers
		data["routed_lines"] = summary.RoutedLines
		data["routed_entries"] = summary.RoutedEntries
		data["routed_malformed"] = summary.RoutedMalformed
		data["routed_trailers"] = summary.RoutedTrailers
		data["unroutable_malformed"] = summary.UnroutableMalformed
		data["queue_capacity"] = summary.QueueCapacity
		data["backpressure_events"] = summary.BackpressureEvents
		data["backpressure_duration_ms"] = summary.BackpressureDuration.Milliseconds()
		if summary.SourceCountSet {
			data["source_reported_count"] = summary.SourceReportedCount
		}
		if summary.Stderr != "" {
			data["stderr"] = summary.Stderr
		}
		if summary.StderrTruncated {
			data["stderr_truncated"] = true
		}
	}
	if stats.cancelReason != "" {
		data["cancelled"] = true
		data["cancellation_reason"] = stats.cancelReason
	}
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", collectedAt, collectedAt,
		"collection_time (status record)", systemTCCPath, snapshot.Hostname(), "", data)
	// The failed sources and then the issue list share the bytes left under
	// the record limit after the rest of the status record. Each is bounded
	// by count and by that budget, listed in order until an entry does not
	// fit, and flagged when cut, so it never reads as complete.
	budget := tccStatusIssuesBudget(&rec)
	if len(stats.sourceErrors) > 0 {
		// Source names come before database paths: a Unified Log failure is
		// recorded only here, while a failed database also has its
		// collection_error record and scope outcome. source_errors maps a
		// source to its text (OUT-4): a key and its text keep the 4 KiB
		// preview (a database is keyed by its bounded path), a cut text has
		// its length and digest under size_capped_fields, and the omitted
		// entries are counted there.
		isPath := func(source string) int {
			if strings.HasPrefix(source, "/") {
				return 1
			}
			return 0
		}
		sources := slices.SortedFunc(maps.Keys(stats.sourceErrors), func(a, b string) int {
			return cmp.Or(cmp.Compare(isPath(a), isPath(b)), strings.Compare(a, b))
		})
		listed := sources[:min(len(sources), tccMaxDiscoveryIssues)]
		omitted := len(sources) - len(listed)
		errs, capped := map[string]any{}, map[string]any{}
		for i, source := range listed {
			key, _ := sudoPreview(source)
			if _, taken := errs[key]; taken {
				// Two database paths share their preview: the later one is
				// listed only on its own records.
				omitted++
				continue
			}
			text := stats.sourceErrors[source]
			preview, cut := sudoPreview(text)
			entry := map[string]any{key: preview}
			if cut {
				sum := sha256.Sum256([]byte(text))
				entry["source_errors."+key] = map[string]any{"length": len(text), "sha256": hex.EncodeToString(sum[:])}
			}
			encoded, err := json.Marshal(entry)
			if err != nil || len(encoded)+1 > budget {
				omitted += len(listed) - i
				break
			}
			budget -= len(encoded) + 1
			errs[key] = preview
			if cut {
				capped["source_errors."+key] = entry["source_errors."+key]
			}
		}
		rec.Data["source_errors"] = errs
		if omitted > 0 {
			capped["source_errors"] = map[string]any{"entries_omitted": omitted}
		}
		if len(capped) > 0 {
			rec.Data["size_capped_fields"] = capped
		}
	}
	if len(stats.sourceIssues) > 0 {
		// A full list does not set partial; an omitted issue that lost
		// evidence still does, through partial().
		listed := stats.sourceIssues
		omitted := false
		if len(listed) > tccMaxDiscoveryIssues {
			listed = listed[:tccMaxDiscoveryIssues]
			omitted = true
		}
		issues := make([]map[string]any, 0, len(listed))
		for _, issue := range listed {
			// Directory-service and filesystem text is unbounded: each value
			// keeps the 4 KiB preview, with its length and digest when cut.
			entry := map[string]any{"kind": issue.kind}
			putBoundedJoinValue(entry, "path", issue.path)
			putBoundedJoinValue(entry, "error", issue.err)
			encoded, err := json.Marshal(entry)
			if err != nil || len(encoded)+1 > budget {
				omitted = true
				break
			}
			budget -= len(encoded) + 1
			issues = append(issues, entry)
		}
		rec.Data["source_issues"] = issues
		if omitted {
			rec.Data["source_issues_truncated"] = true
		}
	}
	rec.Data["partial"] = stats.partial()
	capRecordSize(&rec)
	if rec.Data["evidence_partial"] == true {
		// The guard capped a value, so the status record is incomplete
		// evidence too; partial is its one completeness key (FIELD).
		delete(rec.Data, "evidence_partial")
		rec.Data["partial"] = true
	}
	return rec
}

// tccStatusIssuesMargin is reserved for the status record's own
// source_errors and source_issues keys (the brackets, the key names,
// source_issues_truncated, the omitted source_errors count, and partial)
// when both are budgeted; it is 1 KiB, far above those ~170 bytes and well
// inside the gap between tccSudoMaxRecordEncodedBytes and the 1 MiB
// streamed-record limit.
const tccStatusIssuesMargin = 1 << 10

// tccStatusIssuesBudget returns the bytes the status record's failed sources
// and issue list may take together: the record limit minus the record's
// encoded size without them and minus tccStatusIssuesMargin. A record that
// cannot be sized gets no budget.
func tccStatusIssuesBudget(rec *types.Record) int {
	b, err := rec.JSONLine()
	if err != nil {
		return 0
	}
	return max(tccSudoMaxRecordEncodedBytes-len(b)-tccStatusIssuesMargin, 0)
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
		preview, _ := sudoPreview(table)
		return 0, 0, fmt.Errorf("the table name %q (%d bytes) is not a simple SQLite identifier", preview, len(table))
	}
	// SELECT * with rows.Columns() captures every column the live schema
	// returns, including generated columns that PRAGMA table_info hides.
	// Only rows within the budget are read; the rest are counted, never
	// decoded.
	rows, err := db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM %q LIMIT %d", table, max(limit, 0)))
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
	if err := db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM %q", table)).Scan(&total); err != nil {
		return emitted, skipped, fmt.Errorf("count rows past the limit: %w", err)
	}
	return emitted, max(total-emitted, 0), nil
}

// isSafeSQLiteIdentifier accepts only simple identifiers so a hostile schema
// cannot steer SQL construction.
func isSafeSQLiteIdentifier(s string) bool {
	if s == "" || len(s) > maxTCCSudoIdentifierBytes {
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
		if len(value) > tccSudoBlobCap {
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
	if len(data) > tccSudoBlobCap {
		retained = data[:tccSudoBlobCap]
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
		"value":     tccUTF8Prefix(text, tccSudoBlobCap),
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
	if len(name) <= tccSudoBlobCap && valid {
		return name
	}
	// A name that is not valid UTF-8 would encode to U+FFFD and collide
	// with a sibling, so it gets the digest form at any length.
	sum := sha256.Sum256([]byte(name))
	prefix := name
	if len(name) > tccSudoBlobCap {
		prefix = tccUTF8Prefix(name, tccSudoBlobCap-128)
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

func int64Value(v any) int64 {
	n, _ := v.(int64)
	return n
}
