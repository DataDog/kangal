// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	authModuleName      = "authorization_plugins"
	authPluginsCategory = "system"
)

// signing_status values. Signing facts are signals, not verdicts: the enum
// exists for filtering, and team_id is omitted entirely when codesign reports
// "not set" so an attacker-controlled string can never mimic an absent value.
const (
	signingApple      = "signed-apple"
	signingThirdParty = "signed-third-party"
	signingAdhoc      = "adhoc"
	signingUnsigned   = "unsigned"
	signingFailed     = "signing-check-failed"
	signingInvalid    = "signed-invalid"
)

const (
	authPluginKind = "plugin"
	authOrphanKind = "orphan_reference"
	authStatusKind = collection.StatusRecordKind
	// authPartialRowKind is one damaged or dangling auth.db mapping row. The
	// record keeps every readable value of the row.
	authPartialRowKind = "partial_mapping_row"
	// authUnreadableRowKind is one auth.db mapping row that the driver cannot
	// deliver at all.
	authUnreadableRowKind = "unreadable_mapping_row"
	// authUnreadableRightKind is one right or rule that the security CLI
	// cannot read. The record keeps the raw CLI output.
	authUnreadableRightKind = "unreadable_right"
	// authPluginLookupKind is one plugin label whose bundle lookup failed.
	authPluginLookupKind = "plugin_lookup"
)

// join_state values: whether an installed plugin is invoked by any
// authorization right or rule we could see.
const (
	joinReferenced = "referenced"
	joinDormant    = "dormant"
)

// coverage_mode values: which lens produced the mechanism correlation, so
// analysts know how much to trust a "dormant" state.
const (
	coverageFull        = "full"        // root: complete auth.db read, custom rights and rules included
	coveragePartial     = "partial"     // root: some auth.db mappings could not be decoded or resolved
	coverageStandard    = "standard"    // non-root, or root after auth.db failure: default rights and rules via security CLI
	coverageUnavailable = "unavailable" // both paths failed; no join_state emitted
)

// authPluginsDir is one SecurityAgentPlugins directory to enumerate.
// firstParty marks Apple's SIP-protected baseline so analysts can filter it.
type authPluginsDir struct {
	path       string
	firstParty bool
}

var authPluginsDirs = []authPluginsDir{
	{path: "/Library/Security/SecurityAgentPlugins", firstParty: false},
	{path: "/System/Library/CoreServices/SecurityAgentPlugins", firstParty: true},
}

// Test seams (package variables restored with t.Cleanup), never runtime knobs.
var (
	authDBPath      = "/var/db/auth.db"
	authDBDriver    = "sqlite" // database/sql driver that reads the auth.db snapshot
	authPolicyPath  = "/System/Library/Security/authorization.plist"
	authPluginsEUID = os.Geteuid
	authBundleLstat = os.Lstat // alias resolution seam; never a runtime path override
	securityCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/usr/bin/security", args...)
		// Like the shared security-tool runner, bound the wait past
		// cancellation so a grandchild holding the output pipes cannot hang
		// CombinedOutput despite the context deadline.
		cmd.WaitDelay = securityTimeout
		return cmd
	}
)

// securityTimeout bounds one security authorizationdb read so a stalled
// securityd IPC cannot hang collection. A var so tests can shrink it.
var securityTimeout = 5 * time.Second

// authDBTimeout bounds the auth.db snapshot query so a stalled SQLite read
// cannot hang collection. A var so tests can shrink it.
var authDBTimeout = 10 * time.Second

// nonBundleProviders are mechanism plugin labels that never have a
// SecurityAgentPlugins bundle, so they must not become orphan records.
// builtin mechanisms run inside authd. loginwindow is deliberately absent: its
// mechanisms are served by SecurityAgentPlugins/loginwindow.bundle, which must
// correlate (and orphan when deleted) like any other plugin.
var nonBundleProviders = map[string]struct{}{
	"builtin": {},
}

type authPluginsModule struct{}

func (authPluginsModule) Name() string { return authModuleName }

func (authPluginsModule) Description() string {
	return "Enumerate macOS authorization plugins (SecurityAgentPlugins) with code-signing status, team ID, and authorization-database mechanism correlation."
}

func (authPluginsModule) Category() string { return authPluginsCategory }

func (authPluginsModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceCodeSign}}
}

func init() { registry.Register(authPluginsModule{}) }

var _ registry.Module = authPluginsModule{}

// authMechanismRef is one mechanism registration: a plugin label invoked by an
// authorization right or rule. The auth.db form is pre-parsed; the security-CLI form
// is split from strings like "testAuthPlugin:login,privileged".
type authMechanismRef struct {
	right         string
	plugin        string
	mechanism     string
	privileged    bool
	ord           int     // auth.db evaluation order or zero-based CLI array position
	hasOrd        bool    // source ordinal is present even when zero or negative
	rightCreated  float64 // CFAbsoluteTime (seconds since 2001-01-01 UTC)
	rightModified float64
	raw           string // original CLI entry, including successfully decoded entries
	hasRaw        bool   // distinguishes an empty CLI string from no CLI source value
	note          string
}

type authPluginsStats struct {
	dirsScanned        int
	dirsAbsent         int
	plugins            int
	entries            int
	lookupErrors       int
	labelFailures      int // security-CLI right/rule reads that failed; their registrations are unknown
	symlinks           int
	signingFailed      int
	unreadable         int
	mechanisms         int
	orphans            int
	nonBundleProviders int
	skippedRows        int
	danglingRows       int
	partialRows        []map[string]any
	failures           []authFailure
}

// authFailure is one failed read. emitFailures writes it after the walk.
// A failure without item data is a whole source (a directory): emitFailures
// records it with st.SourceFailure. A failure with item data is one item:
// emitFailures emits its item record (with evidence_partial) and adds it to
// the status issues (R2).
type authFailure struct {
	kind  string         // issue kind
	stage string         // the stage of a whole-source failure
	path  string         // issue, source and record path
	err   string         // error text
	item  map[string]any // the item record data, such as raw_output; nil for a whole source
}

func (s *authPluginsStats) addDirError(dir, stage, errMsg string) {
	s.failures = append(s.failures, authFailure{kind: "directory", stage: stage, path: dir, err: errMsg})
}

type authPluginsWalk struct {
	collectedAt     time.Time
	stats           *authPluginsStats
	st              *collection.Status
	fn              func(types.Record) error
	codeSign        collection.CodeSignHandle
	coverage        string
	correlationNote string
	// dbErr and cliErr are the failed correlation sources. emitFailures
	// writes them to source_errors.
	dbErr         error
	cliErr        error
	rightsChecked []string
	refsByPlugin  map[string][]authMechanismRef // original plugin label -> mechanism refs
	resolvedRefs  map[string][]authMechanismRef // enumerated bundle path -> filesystem-resolved refs
	bundleNames   map[string]struct{}           // original labels resolved to enumerated real bundles
	mechanismRefs []authMechanismRef            // every ref, so orphan detection sees references to missing bundles
}

// Stream emits the plugin, orphan and failure records. The last record is
// the collection_status record.
func (m authPluginsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      authModuleName,
		Category:    authPluginsCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, fn)
	w := &authPluginsWalk{
		collectedAt:  collectedAt,
		stats:        &authPluginsStats{},
		st:           st,
		fn:           st.Emit,
		coverage:     coverageUnavailable,
		refsByPlugin: map[string][]authMechanismRef{},
		resolvedRefs: map[string][]authMechanismRef{},
		bundleNames:  map[string]struct{}{},
	}
	err := w.collect(ctx, run)
	w.addStatus()
	return st.Finish(ctx, err)
}

func (w *authPluginsWalk) collect(ctx context.Context, run *collection.Run) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	codeSignHandle, err := run.CodeSign(authModuleName)
	if err != nil {
		return fmt.Errorf("%s: acquire shared code-signing service: %w", authModuleName, err)
	}
	w.codeSign = codeSignHandle

	log.Debug().Int("dirs", len(authPluginsDirs)).Msg("authorization_plugins: starting collection")

	// Load mechanism references first so plugin records carry their join state.
	w.loadMechanismRefs(ctx)

	for _, dir := range authPluginsDirs {
		if err := w.scanDir(ctx, dir); err != nil {
			return err
		}
	}

	// Orphan conclusions require a complete enumeration of both plugin
	// directories: an unreadable directory or entry would otherwise turn
	// "presence unknown" into a false deletion signal. Skipped evaluation is
	// surfaced durably in the status note instead of being silent.
	if w.inspectionComplete() {
		if err := w.emitOrphans(ctx); err != nil {
			return err
		}
	} else {
		w.correlationNote = joinAuthNote(w.correlationNote, "orphan evaluation skipped: directory enumeration or bundle lookup was incomplete (see source_errors, source_issues, the collection_error, plugin_lookup and plugin read_error records)")
		log.Debug().
			Int("dirs_scanned", w.stats.dirsScanned).
			Int("dirs_absent", w.stats.dirsAbsent).
			Int("unreadable", w.stats.unreadable).
			Int("correlation_lookup_errors", w.stats.lookupErrors).
			Msg("authorization_plugins: orphan evaluation skipped; enumeration or lookup incomplete")
	}

	// A cancellation can cause the failures above. They are not failed
	// sources then.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.emitFailures(); err != nil {
		return err
	}

	log.Debug().
		Int("dirs_scanned", w.stats.dirsScanned).
		Int("plugins", w.stats.plugins).
		Int("mechanisms", w.stats.mechanisms).
		Int("orphans", w.stats.orphans).
		Int("rights_failed", w.stats.labelFailures).
		Str("coverage_mode", w.coverage).
		Msg("authorization_plugins: finished collection")
	return nil
}

// --- mechanism reference loading --------------------------------------------

// loadMechanismRefs fills the correlation state. Root runs read the complete
// authorization database (custom rights included); unprivileged runs read the
// default mechanism-bearing rights and rules through the security CLI.
// Failures degrade coverage explicitly instead of silently producing "dormant"
// states.
func (w *authPluginsWalk) loadMechanismRefs(ctx context.Context) {
	if authPluginsEUID() == 0 {
		read, err := refsFromDB(ctx)
		// Keep auth.db diagnostics even when correlation falls back to the CLI.
		w.stats.skippedRows = read.skippedRows
		w.stats.danglingRows = read.danglingRows
		w.stats.partialRows = append(w.stats.partialRows, read.partialRows...)
		for _, readErr := range read.readErrors {
			source, _ := readErr["source"].(string)
			text, _ := readErr["error"].(string)
			w.stats.failures = append(w.stats.failures, authFailure{
				kind: "row_scan",
				path: source,
				err:  text,
				item: map[string]any{"record_kind": authUnreadableRowKind, "source": source, "scan_error": text},
			})
		}
		// The note describes the copy step and stays durable even when the
		// subsequent query also fails.
		if read.note != "" {
			w.correlationNote = read.note
		}
		// The rows read before an iteration error stay. The later rows are
		// lost, so the error goes to source_errors and the status is partial.
		if read.iterErr != nil && !collection.CancelledFailure(ctx, read.iterErr) {
			w.st.SourceError(authDBPath, "iterate: "+read.iterErr.Error())
		}
		if err == nil {
			w.setRefs(read.refs, read.checked, read.coverage)
			return
		}
		log.Debug().Err(err).Str("db", authDBPath).Msg("authorization_plugins: auth.db read failed; trying security CLI fallback")
		w.dbErr = err
	}

	refs, checked, failures, err := refsFromCLI(ctx)
	// Per-label failure detail stays durable even when every label failed.
	for _, f := range failures {
		w.stats.failures = append(w.stats.failures, authFailure{
			kind: "right_read",
			path: f.label,
			err:  f.errMsg,
			item: map[string]any{"record_kind": authUnreadableRightKind, "right": f.label, "read_error": f.errMsg, "raw_output": f.rawOutput},
		})
	}
	w.stats.labelFailures = len(failures)
	if err == nil {
		// A policy plist with zero evaluate-mechanisms entries is itself
		// tampering-relevant evidence: report it as empty standard coverage
		// with a durable note, not as an opaque correlation failure.
		if len(checked) == 0 {
			w.correlationNote = joinAuthNote(w.correlationNote, "no evaluate-mechanisms rights or rules found in the static authorization policy plist")
		}
		// An unreadable label may hold the only reference to an installed
		// plugin, so a dormant verdict would be unsupported.
		if len(failures) > 0 {
			w.correlationNote = joinAuthNote(w.correlationNote, fmt.Sprintf("%d of %d default mechanism-bearing rights or rules could not be read through the security CLI (see the unreadable_right records); dormant join_state withheld, and mechanism_refs and orphan_reference records from those entries are unavailable", len(failures), len(failures)+len(checked)))
		}
		w.setRefs(refs, checked, coverageStandard)
		return
	}

	w.cliErr = err
	log.Debug().Err(err).Str("db", authDBPath).Str("policy", authPolicyPath).Msg("authorization_plugins: mechanism correlation unavailable")
}

func (w *authPluginsWalk) setRefs(refs []authMechanismRef, checked []string, coverage string) {
	w.coverage = coverage
	w.rightsChecked = checked
	w.stats.mechanisms = len(refs)
	log.Debug().Int("mechanisms", len(refs)).Str("coverage", coverage).Msg("authorization_plugins: mechanism references loaded")
	for _, ref := range refs {
		if ref.plugin != "" && !validAuthLabel(ref.plugin) {
			ref.note = joinAuthNote(ref.note, "plugin label is not a single safe bundle name; filesystem lookup not attempted")
		}
		// Keep every ref so orphan detection and referenced-plugin detail both
		// see the complete evidence.
		w.mechanismRefs = append(w.mechanismRefs, ref)
		if _, known := nonBundleProviders[ref.plugin]; known {
			w.stats.nonBundleProviders++
		}
		if ref.plugin != "" {
			w.refsByPlugin[ref.plugin] = append(w.refsByPlugin[ref.plugin], ref)
		}
	}
	for _, pluginRefs := range w.refsByPlugin {
		sortAuthRefs(pluginRefs)
	}
}

func sortAuthRefs(refs []authMechanismRef) {
	slices.SortStableFunc(refs, func(a, b authMechanismRef) int {
		if c := strings.Compare(a.right, b.right); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ord, b.ord); c != 0 {
			return c
		}
		return strings.Compare(a.plugin, b.plugin)
	})
}

// authDBRead is the outcome of one auth.db mechanism read: the rows read, the
// rights they belong to, durable degradation notes, the coverage mode that
// evidence supports, and how many corrupt rows were skipped.
type authDBRead struct {
	refs         []authMechanismRef
	checked      []string
	note         string
	coverage     string
	skippedRows  int
	danglingRows int
	readErrors   []map[string]any
	partialRows  []map[string]any
	// iterErr is the error that stopped the row iteration after some rows
	// were read. The rows read stay; the caller records the error.
	iterErr error
}

// refsFromDB reads the complete mechanism mapping from a temporary copy of
// the authorization database. When the snapshot copy fails, the read fails
// durably into the security-CLI fallback instead of opening the live database:
// even mode=ro can create WAL/SHM sidecars beside a live WAL-mode source, and
// immutable=1 could ignore uncheckpointed WAL evidence.
func refsFromDB(ctx context.Context) (authDBRead, error) {
	read := authDBRead{coverage: coverageFull}
	tmpPath, cleanup, copyErr := copyDBWithSidecars(authDBPath, "kangal_authdb")
	if copyErr != nil {
		log.Debug().Err(copyErr).Str("db", authDBPath).Msg("authorization_plugins: auth.db snapshot copy failed; live database not opened")
		read.note = fmt.Sprintf("auth.db snapshot unavailable (%v); live SQLite open not attempted", copyErr)
		return read, fmt.Errorf("copying auth.db snapshot: %w", copyErr)
	}
	defer cleanup()
	log.Debug().Str("db", authDBPath).Str("tmp_path", tmpPath).Msg("authorization_plugins: staged auth.db snapshot")

	db, err := sql.Open(authDBDriver, fmt.Sprintf("file:%s?mode=ro", tmpPath))
	if err != nil {
		return read, fmt.Errorf("opening auth.db: %w", err)
	}
	defer db.Close()

	callCtx, cancel := context.WithTimeout(ctx, authDBTimeout)
	defer cancel()
	// The valid-reference join below cannot see broken foreign keys. Count
	// those mappings independently so damaged registrations do not vanish.
	if err := db.QueryRowContext(callCtx, `
		SELECT COUNT(*) FROM mechanisms_map mm
		LEFT JOIN rules r ON r.id = mm.r_id
		LEFT JOIN mechanisms m ON m.id = mm.m_id
		WHERE r.id IS NULL OR m.id IS NULL`).Scan(&read.danglingRows); err != nil {
		return read, fmt.Errorf("checking auth.db dangling mechanism mappings: %w", err)
	}
	if read.danglingRows > 0 {
		read.coverage = coveragePartial
		read.note = joinAuthNote(read.note, fmt.Sprintf("auth.db contains %d dangling mechanism mapping(s) with a missing right or mechanism; every underlying row is preserved as partial evidence", read.danglingRows))
	}
	rows, err := db.QueryContext(callCtx, `
		SELECT mm.r_id, mm.m_id, r.name, r.created, r.modified, m.plugin, m.param, m.privileged, mm.ord
		FROM mechanisms_map mm
		LEFT JOIN rules r ON r.id = mm.r_id
		LEFT JOIN mechanisms m ON m.id = mm.m_id
		ORDER BY r.name, mm.ord`)
	if err != nil {
		if callCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			return read, fmt.Errorf("auth.db query timed out after %s: %w", authDBTimeout, err)
		}
		return read, fmt.Errorf("querying auth.db mechanisms: %w", err)
	}
	defer rows.Close()

	seen := map[string]struct{}{}
	for rows.Next() {
		values := make([]any, 9)
		ptrs := make([]any, len(values))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if scanErr := rows.Scan(ptrs...); scanErr != nil {
			// A row the driver cannot deliver at all is counted and surfaced,
			// never silently dropped.
			read.skippedRows++
			read.coverage = coveragePartial
			read.readErrors = append(read.readErrors, map[string]any{
				"source": authDBPath,
				"error":  scanErr.Error(),
			})
			log.Debug().Err(scanErr).Str("db", tmpPath).Str("src_path", authDBPath).Int("skipped_rows", read.skippedRows).Msg("authorization_plugins: auth.db row scan failed; skipping corrupt row")
			continue
		}
		ref, evidence, ok := decodeAuthMapping(authDBPath, values)
		if ok {
			if ref.plugin == "" {
				ref.note = "mechanism row had empty plugin label"
			}
			read.refs = append(read.refs, ref)
			if _, ok := seen[ref.right]; !ok {
				seen[ref.right] = struct{}{}
				read.checked = append(read.checked, ref.right)
			}
			continue
		}
		// A damaged or dangling registration keeps every readable selected
		// value as partial status evidence. It is never classified as a proven
		// orphan or referenced plugin: a missing join side is not a deletion
		// basis, and a failed decode is not a trusted registration.
		read.coverage = coveragePartial
		if fieldErrors, _ := evidence["field_errors"].([]string); len(fieldErrors) > 0 {
			read.skippedRows++
		}
		read.partialRows = append(read.partialRows, evidence)
		log.Debug().Int("partial_rows", len(read.partialRows)).Msg("authorization_plugins: auth.db mapping row preserved as partial evidence")
	}
	if iterErr := rows.Err(); iterErr != nil {
		if len(read.refs) == 0 {
			if callCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
				return read, fmt.Errorf("auth.db read timed out after %s: %w", authDBTimeout, iterErr)
			}
			if read.skippedRows > 0 {
				return read, fmt.Errorf("iterating auth.db mechanism rows: %w (after %d corrupt rows were skipped)", iterErr, read.skippedRows)
			}
			return read, fmt.Errorf("iterating auth.db mechanism rows: %w", iterErr)
		}
		// The iteration genuinely stopped before the end: the preserved rows
		// are only a prefix and must not advertise complete coverage.
		log.Debug().Err(iterErr).Str("db", tmpPath).Str("src_path", authDBPath).Int("preserved_rows", len(read.refs)).Msg("authorization_plugins: auth.db iteration failed; preserving rows read so far")
		read.note = joinAuthNote(read.note, fmt.Sprintf("auth.db iteration failed after %d rows (%v); later rows not read", len(read.refs), iterErr))
		read.coverage = coveragePartial
		read.iterErr = iterErr
	}
	if read.skippedRows > 0 {
		read.note = joinAuthNote(read.note, fmt.Sprintf("auth.db row scan skipped %d corrupt row(s); other rows preserved", read.skippedRows))
		if len(read.refs) == 0 {
			return read, fmt.Errorf("scanning auth.db mechanism rows: every row failed (%d skipped)", read.skippedRows)
		}
	}
	return read, nil
}

// joinAuthNote appends a durable note, preserving any earlier one.
func joinAuthNote(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// refsFromCLI reads the default mechanism-bearing rights and rules discovered
// from the static authorization.plist, one live security CLI read per label.
// Custom rights or rules added only to auth.db are invisible on this path; the
// resulting records carry coverage_mode=standard.
func refsFromCLI(ctx context.Context) ([]authMechanismRef, []string, []rightFailure, error) {
	labels, err := mechanismPolicyLabels()
	if err != nil {
		return nil, nil, nil, err
	}
	log.Debug().Str("policy", authPolicyPath).Int("labels", len(labels)).Msg("authorization_plugins: evaluate-mechanisms rights and rules discovered")
	if len(labels) == 0 {
		// Zero evaluate-mechanisms entries is a tampering-relevant state, not a
		// read failure: report empty standard coverage, not "unavailable".
		return nil, nil, nil, nil
	}

	var refs []authMechanismRef
	var checked []string
	var failures []rightFailure
	for _, label := range labels {
		if err := ctx.Err(); err != nil {
			return nil, nil, failures, err
		}
		callCtx, cancel := context.WithTimeout(ctx, securityTimeout)
		cmd := securityCommand(callCtx, "authorizationdb", "read", label)
		capture := &authCapture{}
		cmd.Stdout, cmd.Stderr = capture, capture
		err := cmd.Run()
		out, total := capture.snapshot()
		if total > len(out) {
			err = errors.Join(err, fmt.Errorf("security authorizationdb output exceeded capture limit: %d bytes observed, %d retained", total, len(out)))
		}
		if err != nil && callCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			err = fmt.Errorf("security authorizationdb read timed out after %s: %w", securityTimeout, err)
		}
		cancel()
		if err != nil {
			failures = append(failures, rightFailure{label: label, errMsg: err.Error(), rawOutput: authorizationFailureOutput(out, total)})
			log.Debug().Err(err).Str("right", label).Msg("authorization_plugins: right or rule read failed; skipping")
			continue
		}
		rightRefs, err := parseAuthorizationRead(out, label)
		if err != nil {
			failures = append(failures, rightFailure{label: label, errMsg: err.Error(), rawOutput: authorizationFailureOutput(out, total)})
			log.Debug().Err(err).Str("right", label).Msg("authorization_plugins: right or rule parse failed; skipping")
			continue
		}
		refs = append(refs, rightRefs...)
		checked = append(checked, label)
	}
	if len(checked) == 0 {
		return nil, nil, failures, fmt.Errorf("no rights or rules readable (%d of %d failed)", len(failures), len(labels))
	}
	return refs, checked, failures, nil
}

// rightFailure is one right or rule label whose security-CLI read or parse failed.
type rightFailure struct {
	label     string
	errMsg    string
	rawOutput map[string]any
}

// Bound retained failure evidence independently of the command capture cap.
const authOutputLimit = 64 * 1024

func authorizationFailureOutput(out []byte, total int) map[string]any {
	captured := min(len(out), authOutputLimit)
	return map[string]any{
		"base64":          base64.StdEncoding.EncodeToString(out[:captured]),
		"length":          total,
		"captured_length": captured,
		"truncated":       captured < total,
	}
}

// mechanismPolicyLabels returns the sorted, de-duplicated static right and
// rule labels whose class is evaluate-mechanisms — the only entries that can
// invoke plugins. Rules such as localauthentication-context are not rights,
// but rights delegate to them and auth.db stores both in its rules table, so
// the root read (refsFromDB) already covers them and this fallback must match.
// A label classed evaluate-mechanisms in either dictionary is read: one extra
// read is cheaper than a missed registration.
func mechanismPolicyLabels() ([]string, error) {
	data, err := os.ReadFile(authPolicyPath)
	if err != nil {
		return nil, fmt.Errorf("reading authorization policy plist: %w", err)
	}
	type policyEntry struct {
		Class string `plist:"class"`
	}
	var policy struct {
		Rights map[string]policyEntry `plist:"rights"`
		Rules  map[string]policyEntry `plist:"rules"`
	}
	if _, err := plist.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("parsing authorization policy plist %s: %w", authPolicyPath, err)
	}
	var labels []string
	for _, entries := range []map[string]policyEntry{policy.Rights, policy.Rules} {
		for label, entry := range entries {
			if entry.Class == "evaluate-mechanisms" {
				labels = append(labels, label)
			}
		}
	}
	slices.Sort(labels)
	// A label in both dictionaries names one auth.db row; read it once.
	return slices.Compact(labels), nil
}

// parseAuthorizationRead decodes one "security authorizationdb read" output.
// The CLI appends a "YES (0)" status line after the plist document.
func parseAuthorizationRead(out []byte, label string) ([]authMechanismRef, error) {
	start := bytes.Index(out, []byte("<plist"))
	end := bytes.LastIndex(out, []byte("</plist>"))
	// end < start means a malformed document whose terminator precedes its
	// opening tag; slicing on it would panic, so treat it as no document.
	if start == -1 || end == -1 || end < start {
		return nil, fmt.Errorf("no plist document in authorizationdb output")
	}
	var doc struct {
		Created    float64  `plist:"created"`
		Modified   float64  `plist:"modified"`
		Mechanisms []string `plist:"mechanisms"`
	}
	if _, err := plist.Unmarshal(out[start:end+len("</plist>")], &doc); err != nil {
		return nil, fmt.Errorf("parsing authorizationdb plist: %w", err)
	}

	refs := make([]authMechanismRef, 0, len(doc.Mechanisms))
	for ordinal, entry := range doc.Mechanisms {
		ref := authMechanismRef{
			right:         label,
			rightCreated:  doc.Created,
			rightModified: doc.Modified,
			ord:           ordinal,
			hasOrd:        true,
			// Keep the original entry even when decoding succeeds: unknown,
			// repeated, or reordered option tokens are evidence too.
			raw:    entry,
			hasRaw: true,
		}
		plugin, mechanism, privileged, ok := splitMechanismEntry(entry)
		if !ok {
			ref.note = "mechanism entry could not be parsed; raw value preserved"
		} else {
			ref.plugin = plugin
			ref.mechanism = mechanism
			ref.privileged = privileged
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// splitMechanismEntry splits "testAuthPlugin:login,privileged" into its
// plugin label, mechanism name, and privileged flag.
func splitMechanismEntry(entry string) (plugin, mechanism string, privileged, ok bool) {
	plugin, rest, found := strings.Cut(entry, ":")
	if !found || plugin == "" {
		return "", "", false, false
	}
	parts := strings.Split(rest, ",")
	mechanism = parts[0]
	for _, p := range parts[1:] {
		if strings.TrimSpace(p) == "privileged" {
			privileged = true
		}
	}
	return plugin, mechanism, privileged, true
}

// --- plugin enumeration ------------------------------------------------------

func (w *authPluginsWalk) scanDir(ctx context.Context, dir authPluginsDir) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	di, err := os.Lstat(dir.path)
	switch {
	case err != nil && errors.Is(err, os.ErrNotExist):
		w.stats.dirsAbsent++
		log.Debug().Str("dir", dir.path).Msg("authorization_plugins: directory not present; skipping")
		return nil
	case err != nil:
		w.stats.addDirError(dir.path, "stat", err.Error())
		log.Debug().Err(err).Str("dir", dir.path).Msg("authorization_plugins: directory unreadable; surfacing in status")
		return nil
	case di.Mode()&os.ModeSymlink != 0:
		target, readErr := os.Readlink(dir.path)
		if readErr != nil {
			w.stats.addDirError(dir.path, "check", fmt.Sprintf("directory is a symbolic link but could not be resolved: %v", readErr))
			log.Debug().Err(readErr).Str("dir", dir.path).Msg("authorization_plugins: directory symlink unreadable")
			return nil
		}
		w.stats.addDirError(dir.path, "check", fmt.Sprintf("directory is a symbolic link to %q; not followed", target))
		log.Debug().Str("dir", dir.path).Str("symlink_target", target).Msg("authorization_plugins: directory is a symlink; not followed")
		return nil
	case !di.IsDir():
		w.stats.addDirError(dir.path, "check", "configured path is not a directory")
		log.Debug().Str("dir", dir.path).Msg("authorization_plugins: configured path is not a directory; skipping")
		return nil
	}

	entries, err := os.ReadDir(dir.path)
	if err != nil {
		w.stats.addDirError(dir.path, "read directory", err.Error())
		log.Debug().Err(err).Str("dir", dir.path).Msg("authorization_plugins: directory unreadable; surfacing in status")
		return nil
	}
	w.stats.dirsScanned++
	log.Debug().Str("dir", dir.path).Int("entries", len(entries)).Msg("authorization_plugins: enumerated directory entries")

	observed := make([]authPluginEntry, 0, len(entries))
	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir.path, ent.Name())
		fi, readErr := os.Lstat(path)
		observed = append(observed, authPluginEntry{path: path, info: fi, err: readErr})
	}
	if err := w.resolveBundleRefs(ctx, dir, observed); err != nil {
		return err
	}
	for _, entry := range observed {
		if err := w.processEntry(ctx, dir, entry); err != nil {
			return err
		}
	}
	return nil
}

type authPluginEntry struct {
	path string
	info os.FileInfo
	err  error
}

func validAuthLabel(label string) bool {
	return label != "" && label != "." && label != ".." &&
		filepath.Base(label) == label && !strings.ContainsRune(label, '\x00')
}

// Resolve once per label and admitted directory using the filesystem's own
// lookup semantics. Identity matching, not case folding, also handles Unicode
// normalization and preserves case-sensitive volume behavior. Final symlinks
// are never followed; an unenumerated/replaced directory remains uncertainty.
func (w *authPluginsWalk) resolveBundleRefs(ctx context.Context, dir authPluginsDir, entries []authPluginEntry) error {
	labels := make([]string, 0, len(w.refsByPlugin))
	for label := range w.refsByPlugin {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	for _, label := range labels {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !validAuthLabel(label) {
			continue
		}
		if _, known := nonBundleProviders[label]; known {
			continue
		}
		candidate := filepath.Join(dir.path, label+".bundle")
		fi, err := authBundleLstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			w.recordLookupError(label, candidate, err)
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		matched := false
		for _, entry := range entries {
			if entry.err != nil || !entry.info.IsDir() || entry.info.Mode()&os.ModeSymlink != 0 || !strings.HasSuffix(filepath.Base(entry.path), ".bundle") {
				continue
			}
			if os.SameFile(fi, entry.info) {
				w.resolvedRefs[entry.path] = append(w.resolvedRefs[entry.path], w.refsByPlugin[label]...)
				w.bundleNames[label] = struct{}{}
				matched = true
				break
			}
		}
		if !matched {
			w.recordLookupError(label, candidate, fmt.Errorf("lookup resolved to a directory not in the enumerated bundle set"))
		}
	}
	for _, entry := range entries {
		sortAuthRefs(w.resolvedRefs[entry.path])
	}
	return nil
}

func (w *authPluginsWalk) recordLookupError(label, path string, err error) {
	w.stats.lookupErrors++
	w.stats.failures = append(w.stats.failures, authFailure{
		kind: "bundle_lookup",
		path: path,
		err:  err.Error(),
		item: map[string]any{"record_kind": authPluginLookupKind, "plugin": label, "path": path, "lookup_error": err.Error()},
	})
	log.Debug().Err(err).Str("plugin", label).Str("path", path).Msg("authorization_plugins: bundle lookup uncertain; negative correlation suppressed")
}

// processEntry emits exactly one plugin record for a directory entry. Every
// entry is evidence: bundles, stray files, and symlinks are all recorded and
// nothing is silently skipped.
func (w *authPluginsWalk) processEntry(ctx context.Context, dir authPluginsDir, entry authPluginEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	log.Debug().Str("path", entry.path).Msg("authorization_plugins: processing directory entry")

	path, fi := entry.path, entry.info
	if entry.err != nil {
		w.stats.unreadable++
		return w.emitUnreadableEntry(dir, path, entry.err)
	}

	meta := buildFileMetadata(path, fi)
	name := filepath.Base(path)

	data := map[string]any{
		"record_kind":   authPluginKind,
		"path":          path,
		"plugin_name":   name,
		"first_party":   dir.firstParty,
		"coverage_mode": w.coverage,
		"file":          meta.toMap(),
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return w.emitSymlinkEntry(path, meta, data)
	}

	eventTime, eventDesc := meta.eventTime()

	var isBundle bool
	switch {
	case fi.IsDir() && strings.HasSuffix(name, ".bundle"):
		data["entry_type"] = "bundle"
		isBundle = true
		// Only genuine non-symlink bundle directories count as installed.
		// Reference labels were resolved against these identities above.
	case fi.IsDir():
		data["entry_type"] = "directory"
	default:
		data["entry_type"] = "file"
	}

	if isBundle {
		signing := checkBundleSigning(ctx, w.codeSign, path)
		// Code signing is enrichment (R20): a failed check loses no plugin
		// evidence, so it does not set evidence_partial. signing_detail
		// keeps the error text.
		if signing.status == signingFailed {
			w.stats.signingFailed++
		}
		data["signing_status"] = signing.status
		// True only when the Apple anchor check ran and passed. When the
		// check ran with another result, apple_signature_status holds it.
		data["signing_verified"] = signing.verified
		if signing.appleStatus != "" {
			data["apple_signature_status"] = signing.appleStatus
		}
		if signing.appleDiagnostic != "" {
			data["apple_signature_diagnostic"] = signing.appleDiagnostic
		}
		if signing.source != "" {
			data["signing_source"] = signing.source
		}
		if len(signing.authorities) > 0 {
			data["signing_authorities"] = signing.authorities
		}
		if signing.identifier != "" {
			data["bundle_identifier"] = signing.identifier
		}
		if signing.teamID != "" {
			data["team_id"] = signing.teamID
		}
		if signing.detail != "" {
			data["signing_detail"] = signing.detail
		}
	} else {
		// Non-bundle entries are still evidence, but bundle signing inspection
		// does not apply to them: routing them through it would only produce
		// bogus signing-check-failed noise.
		data["signing_not_checked"] = "entry is not a bundle directory"
	}

	// Anomalous files/directories are evidence, not installed plugins. Use the
	// same resolved labels for positive joins and later orphan suppression.
	if isBundle {
		if refs := w.resolvedRefs[path]; len(refs) > 0 {
			data["referenced_by_rights"] = refRights(refs)
			data["mechanism_refs"] = mechanismRefDetails(refs)
			data["join_state"] = joinReferenced
		} else if w.coverage != coverageUnavailable && w.stats.lookupErrors == 0 && w.stats.labelFailures == 0 {
			data["join_state"] = joinDormant
		}
	}

	return w.emitPlugin(meta, eventTime, eventDesc, path, data)
}

// emitUnreadableEntry emits the partial record for an entry whose own
// metadata could not be read: the failure is durable evidence, never a skip.
func (w *authPluginsWalk) emitUnreadableEntry(dir authPluginsDir, path string, readErr error) error {
	w.stats.entries++
	log.Debug().Err(readErr).Str("path", path).Msg("authorization_plugins: entry unreadable; emitting partial record")
	data := map[string]any{
		"record_kind":      authPluginKind,
		"path":             path,
		"plugin_name":      filepath.Base(path),
		"first_party":      dir.firstParty,
		"coverage_mode":    w.coverage,
		"read_error":       readErr.Error(),
		"evidence_partial": true,
	}
	w.st.Issue(collection.Issue{Kind: "entry_read", Path: path, Error: readErr.Error()})
	return w.fn(w.record(cachedHostname(), "", w.collectedAt, "collection time (entry metadata unavailable)", path, data))
}

// emitSymlinkEntry emits the metadata-only record for a symlinked entry: the
// target is never resolved and codesign never runs through the link.
func (w *authPluginsWalk) emitSymlinkEntry(path string, meta fileMetadata, data map[string]any) error {
	// Metadata only: never resolve or run codesign through a symlink planted
	// in a root-scanned directory.
	w.stats.symlinks++
	data["entry_type"] = "symlink"
	data["integrity_issues"] = []string{"symbolic_link"}
	data["read_error"] = "entry is a symbolic link; signing not checked"
	log.Debug().Str("path", path).Str("symlink_target", meta.Symlink).Msg("authorization_plugins: entry is a symlink; emitting metadata-only record")
	eventTime, eventDesc := meta.eventTime()
	return w.emitPlugin(meta, eventTime, eventDesc, path, data)
}

// refRights returns the sorted, deduplicated right names from one plugin's
// mechanism refs, for quick filtering.
func refRights(refs []authMechanismRef) []string {
	rights := make([]string, 0, len(refs))
	for _, ref := range refs {
		if !slices.Contains(rights, ref.right) {
			rights = append(rights, ref.right)
		}
	}
	slices.Sort(rights)
	return rights
}

// mechanismRefDetails renders the complete correlation evidence for one
// installed plugin: which right invokes it, through which mechanism, in which
// evaluation order, privileged or not, and when that right changed. Nothing
// read from the source is dropped for the common installed-plugin case — it
// carries the same detail as the rarer orphan case.
func mechanismRefDetails(refs []authMechanismRef) []map[string]any {
	details := make([]map[string]any, 0, len(refs))
	for _, ref := range refs {
		detail := map[string]any{
			"right":      ref.right,
			"plugin":     ref.plugin,
			"mechanism":  ref.mechanism,
			"privileged": ref.privileged,
		}
		if ref.hasOrd || ref.ord >= 0 {
			detail["ord"] = ref.ord
		}
		if ref.rightCreated != 0 {
			detail["right_created"] = cfaTimeField(ref.rightCreated)
		}
		if ref.rightModified != 0 {
			detail["right_modified"] = cfaTimeField(ref.rightModified)
		}
		if ref.hasRaw || ref.raw != "" {
			detail["raw_entry"] = ref.raw
		}
		if ref.note != "" {
			detail["note"] = ref.note
		}
		details = append(details, detail)
	}
	return details
}

func (w *authPluginsWalk) emitPlugin(meta fileMetadata, eventTime time.Time, eventDesc, path string, data map[string]any) error {
	w.stats.entries++
	if data["entry_type"] == "bundle" {
		w.stats.plugins++
	}
	return w.fn(w.record(meta.Hostname, meta.OwnerUser, eventTime, eventDesc, path, data))
}

// --- orphan references --------------------------------------------------------

// emitOrphans emits one record per mechanism reference whose plugin bundle is
// not installed in either SecurityAgentPlugins directory. A dangling reference
// is a tampering signal: something registered a plugin and the bundle is gone.
func (w *authPluginsWalk) emitOrphans(ctx context.Context) error {
	for _, ref := range w.mechanismRefs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ref.plugin != "" {
			if _, installed := w.bundleNames[ref.plugin]; installed {
				continue
			}
			if _, known := nonBundleProviders[ref.plugin]; known {
				continue
			}
		}

		w.stats.orphans++
		data := map[string]any{
			"record_kind":   authOrphanKind,
			"plugin":        ref.plugin,
			"mechanism":     ref.mechanism,
			"privileged":    ref.privileged,
			"right":         ref.right,
			"coverage_mode": w.coverage,
			"basis":         "mechanism references a plugin with no bundle in either SecurityAgentPlugins directory and is not a known builtin provider",
		}
		if ref.hasOrd || ref.ord >= 0 {
			data["mechanism_ord"] = ref.ord
		}
		if ref.hasRaw || ref.raw != "" {
			data["raw_entry"] = ref.raw
		}
		if ref.note != "" {
			data["note"] = ref.note
		}
		if ref.rightCreated != 0 {
			data["right_created"] = cfaTimeField(ref.rightCreated)
		}
		if ref.rightModified != 0 {
			data["right_modified"] = cfaTimeField(ref.rightModified)
		}

		eventTime := w.collectedAt
		eventDesc := "orphan reference observed at collection time (right modification time unavailable)"
		if ref.rightModified != 0 {
			if modified, err := checkedCFATime(ref.rightModified); err == nil {
				eventTime = modified
				eventDesc = "authorization right last modification time (registration proxy)"
			} else {
				eventDesc = "orphan reference observed at collection time (right modification time invalid)"
			}
		}
		// Both full and partial auth.db reads have a database source path;
		// standard mode identifies the CLI source through data.right instead.
		sourcePath := ""
		if w.coverage == coverageFull || w.coverage == coveragePartial {
			sourcePath = authDBPath
		}
		if err := w.fn(w.record(cachedHostname(), "", eventTime, eventDesc, sourcePath, data)); err != nil {
			return err
		}
	}
	return nil
}

// cfaToTime converts CFAbsoluteTime (seconds since 2001-01-01 UTC) to
// time.Time without losing sub-millisecond precision: the whole seconds and
// the fraction are converted separately, because multiplying the full
// epoch-scale value as float64 would truncate the fractional part.
func cfaToTime(v float64) time.Time {
	secs := math.Floor(v)
	return time.Unix(int64(secs)+978307200, int64(math.Round((v-secs)*float64(time.Second)))).UTC()
}

// checkedCFATime validates before float-to-integer conversion. JSON time
// encoding accepts years 0000..9999; non-finite and out-of-range values must
// not prevent the enclosing mechanism record from being encoded.
func checkedCFATime(v float64) (time.Time, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return time.Time{}, fmt.Errorf("CFAbsoluteTime is non-finite: %s", strconv.FormatFloat(v, 'g', -1, 64))
	}
	minValue := float64(time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC).Unix() - 978307200)
	maxValue := float64(time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC).Unix() - 978307200)
	if v < minValue || v >= maxValue {
		return time.Time{}, fmt.Errorf("CFAbsoluteTime %g is outside JSON timestamp years 0000..9999", v)
	}
	tm := cfaToTime(v)
	if tm.Year() < 0 || tm.Year() > 9999 {
		return time.Time{}, fmt.Errorf("CFAbsoluteTime %g rounds outside JSON timestamp years 0000..9999", v)
	}
	return tm, nil
}

// cfaTimeField preserves finite raw values. Non-finite decoded floats require
// an explicitly labeled string representation because JSON has no such number.
func cfaTimeField(v float64) map[string]any {
	field := map[string]any{"value": v}
	tm, err := checkedCFATime(v)
	if err != nil {
		field["parse_error"] = err.Error()
		if math.IsNaN(v) || math.IsInf(v, 0) {
			field["value"] = strconv.FormatFloat(v, 'g', -1, 64)
			field["value_encoding"] = "non-finite-float"
		}
		return field
	}
	field["formatted"] = tm.Format(time.RFC3339Nano)
	return field
}

// --- shared record/status plumbing -------------------------------------------

func (w *authPluginsWalk) record(hostname, username string, eventTime time.Time, eventDesc, sourcePath string, data map[string]any) types.Record {
	return newRecord(authModuleName, authPluginsCategory, "kangal", w.collectedAt, eventTime.UTC(), eventDesc, sourcePath, hostname, username, data)
}

func (w *authPluginsWalk) inspectionComplete() bool {
	return w.stats.dirsScanned+w.stats.dirsAbsent == len(authPluginsDirs) && w.stats.unreadable == 0 && w.stats.lookupErrors == 0
}

// emitFailures records each failed whole source with st.SourceFailure. It
// emits the item record of each failed item read and of each damaged auth.db
// mapping row (partial_mapping_row). A failed item and a row with
// unreadable values also go to the status issues, so the status sample limit
// never drops evidence (A10). A dangling row keeps all of its values, so it
// is not an issue.
func (w *authPluginsWalk) emitFailures() error {
	if w.dbErr != nil {
		if err := w.st.SourceFailure(authDBPath, authDBPath, "read", w.dbErr); err != nil {
			return err
		}
	}
	if w.cliErr != nil {
		if err := w.st.SourceFailure("security", "", "read rights", w.cliErr); err != nil {
			return err
		}
	}
	for _, f := range w.stats.failures {
		if f.item == nil {
			if err := w.st.SourceFailure(f.path, f.path, f.stage, errors.New(f.err)); err != nil {
				return err
			}
			continue
		}
		data := maps.Clone(f.item)
		data["evidence_partial"] = true
		if err := w.fn(w.record(cachedHostname(), "", w.collectedAt, "collection time (failed read)", f.path, data)); err != nil {
			return err
		}
		w.st.Issue(collection.Issue{Kind: f.kind, Path: f.path, Error: f.err})
	}
	for _, row := range w.stats.partialRows {
		data := maps.Clone(row)
		data["record_kind"] = authPartialRowKind
		source, _ := row["source"].(string)
		fieldErrors, _ := row["field_errors"].([]string)
		if len(fieldErrors) > 0 {
			data["evidence_partial"] = true
		}
		if err := w.fn(w.record(cachedHostname(), "", w.collectedAt, "collection time (damaged auth.db mapping row)", source, data)); err != nil {
			return err
		}
		if len(fieldErrors) > 0 {
			w.st.Issue(collection.Issue{Kind: "partial_row", Path: source, Error: partialRowError(row)})
		}
	}
	return nil
}

// partialRowError is the issue text of one damaged mapping row.
func partialRowError(row map[string]any) string {
	var parts []string
	if missing, _ := row["missing"].([]string); len(missing) > 0 {
		parts = append(parts, "missing join side: "+strings.Join(missing, ", "))
	}
	if fieldErrors, _ := row["field_errors"].([]string); len(fieldErrors) > 0 {
		parts = append(parts, fieldErrors...)
	}
	if len(parts) == 0 {
		return "mechanism mapping row is damaged"
	}
	return strings.Join(parts, "; ")
}

// addStatus writes the module fields to the status, preserving confirmed
// absence separately from presence that could not be established.
func (w *authPluginsWalk) addStatus() {
	st := w.st
	dirs := make([]map[string]any, 0, len(authPluginsDirs))
	for _, d := range authPluginsDirs {
		dirs = append(dirs, map[string]any{"path": d.path, "first_party": d.firstParty})
	}
	st.Set("directories", dirs)
	st.Set("coverage_mode", w.coverage)
	st.Add("dirs_scanned_count", w.stats.dirsScanned)
	st.Add("dirs_excluded", w.stats.dirsAbsent)
	st.Add("plugins_count", w.stats.plugins)
	st.Add("entries_emitted", w.stats.entries)
	st.Add("symlinks_count", w.stats.symlinks)
	st.Add("signing_failed_count", w.stats.signingFailed)
	st.Add("entry_read_errors", w.stats.unreadable)
	st.Add("mechanisms_count", w.stats.mechanisms)
	st.Add("orphans_emitted", w.stats.orphans)
	st.Add("rows_skipped", w.stats.skippedRows)
	st.Add("dangling_rows_count", w.stats.danglingRows)
	st.Add("partial_rows_emitted", len(w.stats.partialRows))
	st.Add("non_bundle_provider_refs_count", w.stats.nonBundleProviders)
	st.Add("correlation_lookup_errors", w.stats.lookupErrors)
	st.Add("right_read_errors", w.stats.labelFailures)
	if w.stats.plugins == 0 && !w.inspectionComplete() {
		// Unreadable entries are counted as evidence, not proven bundles.
		// Incomplete inspection must not become a false absence assertion.
		st.Set("plugins_present", nil)
	} else {
		st.Set("plugins_present", w.stats.plugins > 0)
	}
	if !w.inspectionComplete() {
		var unresolved []authMechanismRef
		for _, ref := range w.mechanismRefs {
			if _, known := nonBundleProviders[ref.plugin]; known {
				continue
			}
			if _, installed := w.bundleNames[ref.plugin]; !installed {
				unresolved = append(unresolved, ref)
			}
		}
		st.Add("unresolved_mechanisms_count", len(unresolved))
		if len(unresolved) > 0 {
			st.Set("unresolved_mechanism_refs", mechanismRefDetails(unresolved))
		}
	}
	if len(w.rightsChecked) > 0 {
		st.Set("rights_checked", w.rightsChecked)
	}
	if w.correlationNote != "" {
		st.Set("note", w.correlationNote)
	}
}

// --- code signing --------------------------------------------------------------

// bundleSigning is the decoded result of one codesign check, rendered for
// investigators rather than mirrored from raw codesign output.
type bundleSigning struct {
	status      string
	authorities []string
	identifier  string
	teamID      string
	detail      string
	source      string
	// appleStatus and appleDiagnostic are the codesign --verify -R=anchor
	// apple result. They are empty when Kangal did not run the check.
	appleStatus     string
	appleDiagnostic string
	// verified is true when the Apple anchor check ran and passed.
	verified bool
}

// unsignedMarker is codesign's exact verdict string for a target
// with no signature at all.
const unsignedMarker = "code object is not signed at all"

// classifyUnsigned reports whether the codesign assessment itself concluded
// the target is unsigned. The marker is honored only when it cannot have been
// mimicked: a path named after the verdict, or a genuine unsigned result
// joined with a directory-integrity failure, stays signing-check-failed with
// the full composite detail instead of a clean "unsigned" verdict.
func classifyUnsigned(path string, err error) bool {
	if err == nil || strings.Contains(path, unsignedMarker) {
		return false
	}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		return false
	}
	var integrityErr *collection.FileIntegrityError
	if errors.As(err, &integrityErr) {
		return false
	}
	return strings.Contains(err.Error(), unsignedMarker)
}

// checkBundleSigning inspects the bundle's signature through the shared
// code-signing service (pinned /usr/bin/codesign, bounded timeout) and
// classifies the result into the signing_status enum. The raw authority chain
// is preserved on the record so the classification stays auditable.
func checkBundleSigning(ctx context.Context, handle collection.CodeSignHandle, path string) bundleSigning {
	result, err := handle.InspectBundle(ctx, path)

	s := bundleSigning{
		authorities: result.Authorities,
		identifier:  result.Identifier,
		teamID:      result.TeamID,
		source:      result.Source,
	}

	switch {
	case classifyUnsigned(path, err):
		s.status = signingUnsigned
		s.detail = err.Error()
	case err != nil:
		s.status = signingFailed
		s.detail = err.Error()
	case result.Adhoc:
		s.status = signingAdhoc
	case len(s.authorities) == 0:
		s.status = signingFailed
		s.detail = "codesign succeeded but reported no signing identity"
	case isPlatformSigner(s.authorities):
		verifyPlatformBundle(ctx, handle, path, &s)
	default:
		s.status = signingThirdParty
	}
	log.Debug().Err(err).Str("path", path).Str("signing_status", s.status).Str("signing_detail", s.detail).Msg("authorization_plugins: bundle signing metadata inspected")
	return s
}

// verifyPlatformBundle checks a platform leaf name with codesign --verify
// -R=anchor apple, because a self-signed certificate can have any name. A
// valid signature without the Apple anchor is third-party, a modified
// signature is signed-invalid, and no signature is unsigned. Only a check that
// failed is signing-check-failed. It is enrichment (R20), never gives
// signed-apple, and keeps the codesign output in the detail.
func verifyPlatformBundle(ctx context.Context, handle collection.CodeSignHandle, path string, s *bundleSigning) {
	verified, err := handle.VerifyAppleBundle(ctx, path)
	s.appleStatus, s.appleDiagnostic = verified.Status, verified.Diagnostic
	switch failure := serviceResultError(err, verified.Error); {
	case failure != nil:
		s.status, s.appleStatus = signingFailed, "unknown"
		s.detail = "Apple anchor verification: " + failure.Error()
		if verified.Diagnostic != "" {
			s.detail += "; codesign output: " + verified.Diagnostic
		}
	case isVerifiedApple(verified):
		s.status, s.verified = signingApple, true
	case verified.Status == "non_apple":
		s.status = signingThirdParty
	case verified.Status == "invalid":
		s.status = signingInvalid
	case verified.Status == "unsigned":
		s.status = signingUnsigned
	default:
		s.status = signingFailed
		s.detail = fmt.Sprintf("Apple anchor verification: status %s: %s", verified.Status, verified.Diagnostic)
	}
}

// isVerifiedApple reports a valid signature that satisfies the Apple anchor.
func isVerifiedApple(result collection.AppleSignatureResult) bool {
	return result.SignatureValid != nil && *result.SignatureValid && result.AppleAnchor != nil && *result.AppleAnchor
}

// platformSigningLeaves holds Apple's full platform leaf authority names
// exactly as codesign emits them.
var platformSigningLeaves = []string{"Apple Software Signing", "macOS Software Signing", "Software Signing"}

// isPlatformSigner reports whether the leaf authority is one of
// Apple's platform signing identities. Exact equality, never substring: an
// attacker-controlled leaf like "Evil Software Signing" must not satisfy the
// match (same pitfall as system_extensions.go isAppleSigned). Third-party
// Developer ID chains also root in Apple Root CA, so only the leaf
// distinguishes them.
func isPlatformSigner(authorities []string) bool {
	return len(authorities) > 0 && slices.Contains(platformSigningLeaves, authorities[0])
}
