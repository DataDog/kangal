// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	_ "modernc.org/sqlite"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"github.com/DataDog/kangal/internal/workpool"
)

const (
	kextModuleName = "kernel_extensions"
	kextCategory   = "system"
	kmutilTimeout  = 5 * time.Second

	// kmutilSource is the provenance string recorded in kextLoadEntry.toMap.
	// It must match the actual kmutilRunner invocation so forensic records
	// accurately identify the tool that produced the load-status data.
	kmutilSource = "kmutil showloaded"
	// kmutilPath is the kmutil binary that kmutilRunner starts.
	kmutilPath = "/usr/bin/kmutil"
)

type kextModule struct{}

func (kextModule) Name() string { return kextModuleName }
func (kextModule) Description() string {
	return "Enumerate kernel extension (kext) bundles with load status, plist metadata, and code signing."
}
func (kextModule) Category() string { return kextCategory }

func (kextModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
		collection.LazyServiceNotarization,
	}}
}

func init() { registry.Register(kextModule{}) }

// Compile-time interface verification.
var _ registry.Module = kextModule{}

// Stream implements the registry.Module streaming contract. It enumerates .kext bundles from
// the configured directories, queries kmutil showloaded for load status, and calls fn
// for each bundle. fn errors abort iteration and are propagated to the caller.
// kmutil showloaded provides load-status data but no per-kext timestamp.
// The last record is the collection_status record.
func (km kextModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	env := kextEnvelope{hostname: cachedHostname(), collectedAt: time.Now().UTC()}
	if run != nil {
		if h := run.Snapshot().Hostname(); h != "" {
			env.hostname = h
		}
	}
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      kextModuleName,
		Category:    kextCategory,
		Hostname:    env.hostname,
		CollectedAt: env.collectedAt,
	}, fn)
	counts := &kextCounts{}
	err := km.collect(ctx, run, env, st, counts)
	counts.addTo(st)
	return st.Finish(ctx, err)
}

// kextEnvelope holds the run-level envelope values of the loaded_kext
// records. The status record has the same hostname and collected time.
type kextEnvelope struct {
	hostname    string
	collectedAt time.Time
}

// kextCounts holds the status counters of one run.
type kextCounts struct {
	kextsEmitted    int
	policyAnomalies int
	statErrors      int
	// loadedWithoutBundle counts the loaded_kext records.
	loadedWithoutBundle int
}

// addTo writes the counters. collect writes the _excluded counters, so addTo
// adds 0 to them only to make sure that the keys are present.
func (c *kextCounts) addTo(st *collection.Status) {
	st.Add("kexts_emitted", c.kextsEmitted)
	st.Add("policy_anomalies_emitted", c.policyAnomalies)
	st.Add("loaded_without_bundle_emitted", c.loadedWithoutBundle)
	st.Add("duplicates_excluded", 0)
	st.Add("directories_excluded", 0)
	st.Add("policy_databases_excluded", 0)
	st.Add("stat_errors", c.statErrors)
}

// collect emits the kext records. It returns a sink error, a context error
// or an enrichment error. A failed source does not stop the run: collect
// records it with st.SourceFailure.
func (km kextModule) collect(ctx context.Context, run *collection.Run, env kextEnvelope, st *collection.Status, counts *kextCounts) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sha1Handle, codeSignHandle, notarizationHandle, err := acquireSHA1CodeSignNotarization(run, km.Name())
	if err != nil {
		return fmt.Errorf("kernel_extensions: acquire shared enrichment services: %w", err)
	}
	log.Debug().Msg("kernel_extensions: starting collection")

	dirs := kextScanDirs

	// Only invoke kmutil when there are directories to scan; avoids a
	// subprocess call when kextScanDirs is empty.
	var loaded map[string]kextLoadEntry
	var kmutilOut []byte
	var kmutilErr error
	// kmutilRanAt is the event time of the loaded_kext records: the time at
	// which kmutil reported the kexts as loaded.
	var kmutilRanAt time.Time
	if len(dirs) > 0 {
		kmutilRanAt = time.Now().UTC()
		loaded, kmutilOut, kmutilErr = buildKmutilMap(ctx)
	}
	if kmutilErr != nil {
		// A cancellation stops kmutil. It is not a failed source.
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := st.SourceFailureWith("kmutil", kmutilPath, "showloaded", kmutilErr, kmutilOutputFields(kmutilOut)); err != nil {
			return err
		}
	} else if len(dirs) > 0 {
		// R17: keep the full output of a successful run on the status.
		for key, value := range kmutilOutputFields(kmutilOut) {
			st.Set(key, value)
		}
	}
	userPolicy, mdmPolicy, policyFailures, policyAbsent := buildKextPolicy(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if policyAbsent {
		st.Add("policy_databases_excluded", 1)
	}
	for _, failure := range policyFailures {
		if err := st.SourceFailure(kextPolicyDBPath, kextPolicyDBPath, failure.stage, failure.err); err != nil {
			return err
		}
	}
	log.Debug().Int("dir_count", len(dirs)).Int("loaded_kexts", len(loaded)).Int("user_policy_entries", len(userPolicy)).Int("mdm_policy_entries", len(mdmPolicy)).Msg("kernel_extensions: resolved sources")

	seen := make(map[string]struct{})
	// matched holds the bundle IDs of loaded kexts that have a bundle record.
	matched := make(map[string]struct{})
	emit := func(rec types.Record) error {
		if rec.Data["load_status"] == "loaded" {
			if id, ok := rec.Data["bundle_id"].(string); ok {
				matched[id] = struct{}{}
			}
		}
		if _, statFailed := rec.Data["stat_error"]; statFailed {
			counts.statErrors++
			st.Issue(collection.Issue{Kind: "stat", Path: rec.SourcePath, Error: fmt.Sprint(rec.Data["stat_error"])})
		}
		return st.Emit(rec)
	}

	cc := kextCollectCtx{
		env:          env,
		loaded:       loaded,
		kmutilErr:    kmutilErr,
		userPolicy:   userPolicy,
		mdmPolicy:    mdmPolicy,
		sha1:         sha1Handle,
		codeSign:     codeSignHandle,
		notarization: notarizationHandle,
	}
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				log.Debug().Str("path", dir).Msg("kernel_extensions: kext directory is absent")
				st.Add("directories_excluded", 1)
				continue
			}
			log.Debug().Str("path", dir).Err(err).Msg("kernel_extensions: cannot read kext directory; all kexts in this directory are uncollected")
			if err := st.SourceFailure(dir, dir, "read directory", err); err != nil {
				return err
			}
			continue
		}
		var candidates []kextCandidate
		for _, ent := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			entType := ent.Type()
			isDir := entType.IsDir()
			isSymlink := entType&fs.ModeSymlink != 0
			if filepath.Ext(ent.Name()) != ".kext" {
				// Log unexpected directories so analysts can see what was skipped.
				// Regular files and symlinks without .kext extension are not logged.
				if isDir {
					log.Debug().Str("path", dir).Msg("kernel_extensions: skipping non-.kext directory")
				}
				continue
			}
			// Accept .kext directories and symlinks (symlinks may point to bundle dirs).
			// Skip regular files that happen to carry a .kext extension.
			if !isDir && !isSymlink {
				continue
			}
			kextPath := filepath.Join(dir, ent.Name())
			canon, canonicalErr := filepath.EvalSymlinks(kextPath)
			if canonicalErr != nil || canon == "" {
				canon = kextPath
			}
			var bundleResolutionErr error
			if canonicalErr != nil {
				bundleResolutionErr = fmt.Errorf("resolve canonical kext bundle path: %w", canonicalErr)
			}
			_, duplicate := seen[canon]
			seen[canon] = struct{}{}
			candidates = append(candidates, kextCandidate{path: kextPath, canon: canon, resolutionErr: bundleResolutionErr, duplicate: duplicate})
		}
		// The codesign and spctl runs of the kexts in one directory run
		// workpool.Workers at a time. The records keep the directory order.
		err = workpool.Ordered(ctx, workpool.Workers, candidates, func(ctx context.Context, c kextCandidate) (types.Record, error) {
			if c.duplicate {
				return types.Record{}, nil
			}
			log.Debug().Str("path", c.path).Msg("kernel_extensions: processing kext")
			var rec types.Record
			_, err := emitKextRecord(ctx, c.path, c.canon, c.resolutionErr, cc, func(r types.Record) error {
				rec = r
				return nil
			})
			return rec, err
		}, func(c kextCandidate, rec types.Record) error {
			if c.duplicate {
				log.Debug().Str("path", c.path).Msg("kernel_extensions: skipping duplicate (symlink to already-seen kext)")
				return st.Excluded("duplicates_excluded", c.path, "the path resolves to a kext bundle that is already collected: "+c.canon)
			}
			if err := emit(rec); err != nil {
				return err
			}
			counts.kextsEmitted++
			return nil
		})
		if err != nil {
			return err
		}
	}

	if err := emitLoadedWithoutBundle(st, env, kmutilRanAt, loaded, matched, counts); err != nil {
		return err
	}

	// Emit synthetic records for anomalous KextPolicy rows stored under sentinel
	// keys (e.g. "<scan_error>", "<empty_bundle_id>:TEAMID"). These rows can
	// indicate DB tampering or corruption and must not be silently dropped.
	for _, info := range []struct {
		policy map[string][]map[string]any
		source string
	}{
		{userPolicy, "user"},
		{mdmPolicy, "mdm"},
	} {
		for key, rows := range info.policy {
			if len(key) == 0 || key[0] != '<' {
				continue
			}
			for _, row := range rows {
				rec := types.Record{
					Module:        kextModuleName,
					Category:      kextCategory,
					Hostname:      env.hostname,
					Collected:     env.collectedAt,
					EventTime:     env.collectedAt,
					Tool:          "kangal",
					ToolVersion:   types.Version,
					EventTimeDesc: kextPolicyAnomalyEventTimeDesc,
					SourcePath:    kextPolicyDBPath,
					Data: map[string]any{
						"bundle_id":         "<kext-policy-anomaly>",
						"kext_policy_table": info.source,
						"sentinel_key":      key,
						"row":               row,
					},
				}
				if err := st.Emit(rec); err != nil {
					return err
				}
				counts.policyAnomalies++
			}
		}
	}

	log.Debug().Int("kexts_emitted", counts.kextsEmitted).Msg("kernel_extensions: finished collection")
	return nil
}

// loadedKextRecordKind is the record kind of a loaded kext that has no
// bundle in the scan directories.
const loadedKextRecordKind = "loaded_kext"

// kmutilRunEventTimeDesc is the event_time_desc of a loaded_kext record. Its
// event time is the time at which kmutil showloaded ran.
const kmutilRunEventTimeDesc = "kmutil_run_time (loaded kext without bundle)"

// kextPolicyAnomalyEventTimeDesc and kextStatPlaceholderEventTimeDesc label
// the event time of a KextPolicy anomaly record and of a stat placeholder
// record. Neither source has a time of its own, so the records use the run
// collection time, as the status record does (OUT-1).
const (
	kextPolicyAnomalyEventTimeDesc   = "collection_time (kext policy anomaly)"
	kextStatPlaceholderEventTimeDesc = "collection_time (kext bundle directory stat error)"
)

// emitLoadedWithoutBundle emits one loaded_kext record for each kext that
// kmutil reports as loaded and that has no bundle record. Such a kext is
// loaded, but no bundle record has its bundle ID. The bundle can be absent
// from the scan directories, or its Info.plist can fail to decode, so
// bundle_record_matched is false and does not say that no bundle exists.
// kmutil gives no bundle path, so Kangal cannot match by path. The records
// are in kmutil index order. Each record has the run hostname and collected
// time, and its event time is the kmutil run time.
func emitLoadedWithoutBundle(st *collection.Status, env kextEnvelope, kmutilRanAt time.Time, loaded map[string]kextLoadEntry, matched map[string]struct{}, counts *kextCounts) error {
	ids := make([]string, 0, len(loaded))
	for id := range loaded {
		if _, ok := matched[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := loaded[ids[i]], loaded[ids[j]]
		if a.Index != b.Index {
			return a.Index < b.Index
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		rec := types.Record{
			Module:        kextModuleName,
			Category:      kextCategory,
			Hostname:      env.hostname,
			Collected:     env.collectedAt,
			EventTime:     kmutilRanAt,
			Tool:          "kangal",
			ToolVersion:   types.Version,
			EventTimeDesc: kmutilRunEventTimeDesc,
			SourcePath:    kmutilPath,
			Data: map[string]any{
				"record_kind":           loadedKextRecordKind,
				"bundle_id":             id,
				"load_status":           "loaded",
				"bundle_record_matched": false,
				"kmutil":                loaded[id].toMap(),
			},
		}
		if err := st.Emit(rec); err != nil {
			return err
		}
		counts.loadedWithoutBundle++
	}
	return nil
}

// kextLoadEntry holds per-kext load info parsed from kmutil showloaded output.
// Address, Size, and Wired are preserved as raw hex strings (e.g. "0xffffff8000202000")
// for forensic fidelity; kmutil showloaded emits them as hex and converting to uint64
// would discard the original representation seen in the tool output.
type kextLoadEntry struct {
	Index         int
	Refs          int
	Address       string
	Size          string
	Wired         string // non-pageable kernel memory — distinct from Size
	Version       string
	UUID          string   // kext UUID from kmutil showloaded
	LinkedAgainst []string // resolved bundle IDs of kexts this one depends on
}

// kextLoadTimeNote is embedded in every kmutil record because macOS does not
// expose per-kext load timestamps; analysts should not infer unloaded status
// from the absence of a timestamp field.
const kextLoadTimeNote = "macOS exposes no per-kext load timestamp"

func (le kextLoadEntry) toMap() map[string]any {
	linked := le.LinkedAgainst
	if linked == nil {
		linked = []string{}
	}
	return map[string]any{
		"index":          le.Index,
		"refs":           le.Refs,
		"address":        le.Address,
		"size":           le.Size,
		"wired":          le.Wired,
		"version":        le.Version,
		"uuid":           le.UUID,
		"linked_against": linked,
		"source":         kmutilSource,
		"load_time_note": kextLoadTimeNote,
	}
}

// Test injection points. Tests can swap these to inject deterministic behavior.
// NOT safe for parallel tests: vars are mutated without a mutex.
// Safe for sequential tests: vars are set at test-setup time, before any
// goroutine reads them. Add a mutex if tests ever call t.Parallel().
var (
	kmutilRunner = func(ctx context.Context) ([]byte, error) {
		callCtx, cancel := context.WithTimeoutCause(ctx, kmutilTimeout,
			errors.New("kernel_extensions: kmutil showloaded timed out"))
		defer cancel()
		// CombinedOutput captures both stdout and stderr so diagnostics from
		// kmutil (e.g. "No variant specified" preamble) appear in error logs.
		return exec.CommandContext(callCtx, kmutilPath, "showloaded").CombinedOutput()
	}

	// kextPolicyDBPath is the path to the KextPolicy SQLite database that records
	// user Allow/Deny decisions for third-party kernel extensions. Swappable in
	// tests to inject a fixture database.
	kextPolicyDBPath = "/var/db/SystemPolicyConfiguration/KextPolicy"
)

// kextScanDirs is the list of directories Stream walks for .kext bundles.
// Swappable in tests to inject fixture directories without touching env vars.
var kextScanDirs = []string{
	"/Library/Extensions",
	// StagedExtensions holds kexts awaiting user approval after next reboot.
	"/Library/StagedExtensions",
	"/System/Library/Extensions",
}

// kextPolicyFailure is one failed step on the KextPolicy database. The stage
// is the step or the table name.
type kextPolicyFailure struct {
	stage string
	err   error
}

// buildKextPolicy opens the KextPolicy database (via a WAL-safe temp copy)
// and queries both the user-approval table (kext_policy) and the MDM-approval
// table (kext_policy_mdm), returning one map per table keyed by bundle_id. A
// bundle_id may map to multiple rows when different team IDs claim the same
// identifier. Either map may be nil if its table is absent or unreadable. Both
// maps are nil when the database itself is inaccessible (expected without root).
// failures holds each failed step. A cancellation is not a
// failure. absent is true when the database does not exist.
//
// Columns are discovered dynamically so future schema additions are captured
// automatically. For the modified_time column the raw integer is preserved as
// modified_time_raw; both a Unix-epoch (modified_time_unix) and a Mac Absolute
// Time (modified_time_cocoa) interpretation are added. Apple has not publicly
// documented which epoch is used — emitting both lets analysts verify.
func buildKextPolicy(ctx context.Context) (userPolicy, mdmPolicy map[string][]map[string]any, failures []kextPolicyFailure, absent bool) {
	if _, err := os.Stat(kextPolicyDBPath); err != nil {
		log.Debug().Str("db", kextPolicyDBPath).Err(err).Msg("kernel_extensions: KextPolicy DB not accessible; user_approval and mdm_approval will be absent")
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, true
		}
		return nil, nil, []kextPolicyFailure{{stage: "stat", err: err}}, false
	}

	// Copy the DB with WAL/SHM sidecars before opening so syspolicyd writes
	// during collection do not produce an inconsistent snapshot.
	dbPath := kextPolicyDBPath
	cleanup := func() {}
	if tmpPath, tmpCleanup, err := copyDBWithSidecars(kextPolicyDBPath, "kangal_kext_policy"); err != nil {
		log.Debug().Str("db", kextPolicyDBPath).Err(err).Msg("kernel_extensions: cannot copy KextPolicy to temp file; opening live DB directly — snapshot may be inconsistent if syspolicyd is writing")
	} else {
		dbPath = tmpPath
		cleanup = tmpCleanup
		log.Debug().Str("src_path", kextPolicyDBPath).Str("path", tmpPath).Msg("kernel_extensions: staged temp KextPolicy DB")
	}
	defer cleanup()

	dsn := fmt.Sprintf("file:%s?mode=ro", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Debug().Str("db", dbPath).Err(err).Msg("kernel_extensions: KextPolicy DB present but cannot be opened; user_approval and mdm_approval will be absent for all kexts")
		return nil, nil, []kextPolicyFailure{{stage: "open", err: err}}, false
	}
	defer db.Close()
	log.Debug().Str("db", dbPath).Msg("kernel_extensions: opened KextPolicy DB read-only")

	userPolicy, err = queryKextPolicy(ctx, db, "kext_policy")
	if ctx.Err() != nil {
		return userPolicy, nil, nil, false
	}
	if err != nil {
		failures = append(failures, kextPolicyFailure{stage: "kext_policy", err: err})
	}
	mdmPolicy, err = queryKextPolicy(ctx, db, "kext_policy_mdm")
	if err != nil && ctx.Err() == nil {
		failures = append(failures, kextPolicyFailure{stage: "kext_policy_mdm", err: err})
	}
	log.Debug().Int("user_policy_entries", len(userPolicy)).Int("mdm_policy_entries", len(mdmPolicy)).Str("db", dbPath).Msg("kernel_extensions: loaded KextPolicy tables")
	return userPolicy, mdmPolicy, failures, false
}

// queryKextPolicy queries one table from the KextPolicy database using
// SELECT * so all columns are captured, including any added in future macOS
// versions. Returns a map keyed by bundle_id; each bundle_id maps to a slice
// of rows to preserve all entries when multiple team_ids share the same
// bundle_id. It returns a nil map and the error when the query fails. When
// the row iteration stops early, it returns the rows read so far and the
// error.
func queryKextPolicy(ctx context.Context, db *sql.DB, table string) (map[string][]map[string]any, error) {
	// #nosec G202 — table is always a package-internal literal; this unexported
	// function's only callers pass compile-time string constants.
	rows, err := db.QueryContext(ctx, "SELECT * FROM "+table)
	if err != nil {
		log.Debug().Msg("kernel_extensions: cannot query KextPolicy table; policy data absent for all kexts")
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		log.Debug().Msg("kernel_extensions: cannot get KextPolicy column names; policy data absent for all kexts")
		return nil, fmt.Errorf("columns: %w", err)
	}

	result := make(map[string][]map[string]any)
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range ptrs {
		ptrs[i] = &vals[i]
	}

	for rows.Next() {
		// Zero vals before each scan so stale values from the previous row cannot
		// leak into error-placeholder records when Scan fails mid-row.
		for i := range vals {
			vals[i] = nil
		}
		if err := rows.Scan(ptrs...); err != nil {
			log.Debug().Msg("kernel_extensions: scanning KextPolicy row; emitting partial placeholder")
			// Preserve whatever column values scanned successfully before the error.
			partial := make(map[string]any, len(cols)+1)
			partial["scan_error"] = err.Error()
			for i, col := range cols {
				if vals[i] != nil {
					partial[col] = vals[i]
				}
			}
			result["<scan_error>"] = append(result["<scan_error>"], partial)
			continue
		}

		// +2 capacity: modified_time column is replaced by modified_time_raw,
		// modified_time_unix, and modified_time_cocoa — net growth of two entries.
		row := make(map[string]any, len(cols)+2)
		bundleID := ""
		teamID := ""
		for i, col := range cols {
			v := vals[i]
			switch col {
			case "bundle_id":
				if s, ok := v.(string); ok {
					bundleID = s
				} else if b, ok := v.([]byte); ok {
					bundleID = string(b)
					v = bundleID
				}
				row[col] = v
			case "team_id":
				if s, ok := v.(string); ok {
					teamID = s
				} else if b, ok := v.([]byte); ok {
					teamID = string(b)
					v = teamID
				}
				row[col] = v
			case "modified_time":
				// modified_time epoch is undocumented by Apple. Emit the raw value plus
				// both epoch interpretations so analysts can verify without guessing:
				//   modified_time_unix  — interpreted as Unix epoch (1970-01-01)
				//   modified_time_cocoa — interpreted as Mac Absolute Time (2001-01-01)
				// If modified_time_unix looks ~31 years too early, the actual epoch is
				// Mac Absolute Time; use modified_time_cocoa in that case.
				const cocoaOffset = 978307200 // seconds between 1970-01-01 and 2001-01-01
				if ts, ok := v.(int64); ok {
					row["modified_time_raw"] = ts
					row["modified_time_unix"] = time.Unix(ts, 0).UTC().Format(time.RFC3339Nano)
					row["modified_time_cocoa"] = time.Unix(ts+cocoaOffset, 0).UTC().Format(time.RFC3339Nano)
				} else {
					row["modified_time_raw"] = v // unexpected type — preserve raw for forensic fidelity
					row["modified_time_unix"] = nil
					row["modified_time_cocoa"] = nil
					if v != nil {
						log.Debug().Msg("kernel_extensions: modified_time has unexpected type; modified_time_unix and modified_time_cocoa will be null — schema may have changed")
					}
				}
			default:
				row[col] = v
			}
		}

		if bundleID == "" {
			log.Debug().Msg("kernel_extensions: KextPolicy row has empty bundle_id (anomalous — possible DB tampering); emitting under sentinel key")
			row["parse_error"] = "bundle_id is empty"
			key := "<empty_bundle_id>"
			if teamID != "" {
				key = "<empty_bundle_id>:" + teamID
			}
			result[key] = append(result[key], row)
			continue
		}
		result[bundleID] = append(result[bundleID], row)
	}
	if err := rows.Err(); err != nil {
		log.Debug().Msg("kernel_extensions: KextPolicy iteration terminated early; policy data may be incomplete")
		return result, fmt.Errorf("rows: %w", err)
	}
	return result, nil
}

// buildKmutilMap runs kmutil showloaded once and returns a bundle-id -> load
// entry map. It uses a two-pass approach: the first pass collects all entries
// and builds an index->bundle-id map; the second pass resolves the
// <Linked Against> index list for each entry into bundle IDs.
// When kmutil fails, it returns (nil, output, err): callers propagate
// load_status="unknown" and keep the combined output.
func buildKmutilMap(ctx context.Context) (map[string]kextLoadEntry, []byte, error) {
	out, err := kmutilRunner(ctx)
	if err != nil {
		log.Debug().Err(err).Msg("kernel_extensions: kmutil showloaded failed; load_status will be \"unknown\" for ALL kexts in this collection")
		return nil, out, err
	}

	type rawLine struct {
		bundleID      string
		entry         kextLoadEntry
		linkedIndices []int
	}

	// Pre-size using line count as an upper bound on valid entries.
	capacity := bytes.Count(out, []byte("\n"))
	rawLines := make([]rawLine, 0, capacity)
	idxToBundle := make(map[int]string, capacity)

	for line := range strings.SplitSeq(string(out), "\n") {
		bundleID, entry, linkedIndices, ok := parseKmutilLine(line)
		if !ok {
			continue
		}
		idxToBundle[entry.Index] = bundleID
		rawLines = append(rawLines, rawLine{bundleID, entry, linkedIndices})
	}

	// Second pass: resolve linked indices to bundle IDs. Unresolvable indices
	// are preserved as their raw numeric strings for forensic fidelity.
	result := make(map[string]kextLoadEntry, len(rawLines))
	for _, r := range rawLines {
		linked := make([]string, 0, len(r.linkedIndices))
		for _, idx := range r.linkedIndices {
			if bid, ok := idxToBundle[idx]; ok {
				linked = append(linked, bid)
			} else {
				linked = append(linked, strconv.Itoa(idx))
			}
		}
		r.entry.LinkedAgainst = linked
		result[r.bundleID] = r.entry
	}
	log.Debug().Int("loaded_kexts", len(result)).Msg("kernel_extensions: parsed kmutil showloaded output")
	return result, out, nil
}

// kmutilOutputFields keeps the full combined output of a kmutil run:
// kmutil_output when it is valid UTF-8, else kmutil_output_base64.
func kmutilOutputFields(out []byte) map[string]any {
	if utf8.Valid(out) {
		return map[string]any{"kmutil_output": string(out)}
	}
	return map[string]any{"kmutil_output_base64": base64.StdEncoding.EncodeToString(out)}
}

// parseKmutilLine parses one line from `kmutil showloaded`.
// Format: Index Refs Address Size Wired BundleID (Version) UUID <Linked Against>
// BundleID is the CFBundleIdentifier (a reverse-DNS string), not a short display name.
// UUID is the kext's unique identifier exposed by kmutil but not by kextstat.
// Returns the bundle ID, parsed entry, linked kext indices, and ok.
//
// Address, Size, and Wired are stored as raw strings. On Apple Silicon they
// are "0" (not hex) because the kernel does not expose those addresses; this
// is expected behaviour, not a parsing error.
func parseKmutilLine(line string) (string, kextLoadEntry, []int, bool) {
	fields := strings.Fields(line)
	// kmutil showloaded always emits at least:
	// Index Refs Address Size Wired BundleID (Version) UUID
	if len(fields) < 8 {
		return "", kextLoadEntry{}, nil, false
	}
	// Skip the header row and the "No variant specified" preamble.
	if fields[0] == "Index" {
		return "", kextLoadEntry{}, nil, false
	}
	idx, err := strconv.Atoi(fields[0])
	if err != nil {
		return "", kextLoadEntry{}, nil, false
	}
	// refs defaults to 0 on parse failure; unlike idx, a bad refs value does
	// not make the entry unusable for forensic purposes, so we keep the entry
	// rather than rejecting it.
	refs := 0
	if r, e := strconv.Atoi(fields[1]); e == nil {
		refs = r
	}
	address := fields[2]
	size := fields[3]
	wired := fields[4]
	bundleID := fields[5]

	// fields[6] is always (Version) in kmutil output.
	version := ""
	if v := fields[6]; len(v) >= 2 && v[0] == '(' && v[len(v)-1] == ')' {
		version = v[1 : len(v)-1]
	}

	// fields[7] is always the UUID in kmutil output.
	uuid := ""
	if isKextUUID(fields[7]) {
		uuid = fields[7]
	}

	// Parse <Linked Against> by scanning the raw line for the angle-bracket
	// section.
	var linkedIndices []int
	if openBracket := strings.IndexByte(line, '<'); openBracket >= 0 {
		inner := line[openBracket+1:]
		if closeBracket := strings.IndexByte(inner, '>'); closeBracket >= 0 {
			inner = inner[:closeBracket]
		}
		for part := range strings.FieldsSeq(inner) {
			if n, e := strconv.Atoi(part); e == nil {
				linkedIndices = append(linkedIndices, n)
			}
		}
	}

	return bundleID, kextLoadEntry{
		Index:   idx,
		Refs:    refs,
		Address: address,
		Size:    size,
		Wired:   wired,
		Version: version,
		UUID:    uuid,
	}, linkedIndices, true
}

// isKextUUID reports whether s is a UUID in the canonical 8-4-4-4-12
// hexadecimal format emitted by kmutil showloaded.
func isKextUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

// kextCandidate is one .kext entry of a scanned directory. A duplicate
// resolves to a kext bundle that an earlier entry already collects.
type kextCandidate struct {
	path, canon   string
	resolutionErr error
	duplicate     bool
}

// kextCollectCtx holds the shared read-only data built once per Stream call and
// passed unchanged to every emitKextRecord invocation.
type kextCollectCtx struct {
	env          kextEnvelope
	loaded       map[string]kextLoadEntry
	kmutilErr    error
	userPolicy   map[string][]map[string]any
	mdmPolicy    map[string][]map[string]any
	sha1         collection.SHA1Handle
	codeSign     collection.CodeSignHandle
	notarization collection.NotarizationHandle
}

// emitKextRecord builds one record for the .kext bundle at kextPath and passes
// it to fn. When os.Lstat fails (bundle disappeared after ReadDir), a placeholder
// record with stat_error set is emitted and (true, fnErr) is returned.
// Returns (true, fnErr) when fn is invoked, propagating fn's error.
// cc.userPolicy and cc.mdmPolicy are nil when KextPolicy was not readable (expected
// without root); the user_approval and mdm_approval fields are nil in that case.
func emitKextRecord(ctx context.Context, kextPath, canonicalBundlePath string, bundleResolutionErr error, cc kextCollectCtx, fn func(types.Record) error) (bool, error) {
	// os.Lstat captures the symlink's own metadata. All content reads below
	// (Info.plist and the inner executable) use canonicalBundlePath — the
	// symlink target resolved at enumeration time — so a symlink re-pointed
	// mid-collection cannot mix two bundle generations inside one record.
	// kextPath remains for the provenance path fields and the canonical
	// fallback when resolution failed (canonicalBundlePath then equals
	// kextPath).
	fi, err := os.Lstat(kextPath)
	if err != nil {
		// The bundle was present in the directory listing but is now unstat-able —
		// a forensically significant event (e.g. rootkit deleting its kext between
		// ReadDir and Lstat). Emit a placeholder record so the analyst has evidence
		// of the attempted collection, then return.
		log.Debug().Str("path", kextPath).Err(err).Msg("kernel_extensions: cannot stat kext bundle; emitting placeholder record")
		placeholder := types.Record{
			Module:        kextModuleName,
			Category:      kextCategory,
			Hostname:      cc.env.hostname,
			Collected:     cc.env.collectedAt,
			EventTime:     cc.env.collectedAt,
			SourcePath:    kextPath,
			Tool:          "kangal",
			ToolVersion:   types.Version,
			EventTimeDesc: kextStatPlaceholderEventTimeDesc,
			Data: map[string]any{
				"path":             kextPath,
				"stat_error":       err.Error(),
				"evidence_partial": true,
				"bundle_id":        "",
				"bundle_name":      "",
				"bundle_version":   "",
				"tag":              classifyKextTag(kextPath, ""),
				"load_status":      "unknown",
				"kmutil_error":     "stat failed, load status assessment skipped",
				"kmutil":           nil,
				"user_approval":    nil,
				"mdm_approval":     nil,
				"binary":           nil,
				"binary_file":      nil,
				"plist":            nil,
				"plist_sha1":       nil,
				"plist_error":      nil,
				"signing":          map[string]any{"error": "stat failed, signing assessment skipped"},
				"notarization":     map[string]any{"error": "stat failed, notarization assessment skipped"},
				"file":             collection.FileObjectNotObserved(kextPath),
			},
		}
		return true, fn(placeholder)
	}
	meta := buildFileMetadata(kextPath, fi)
	eventTime, _ := meta.eventTime()
	if eventTime.IsZero() {
		log.Debug().Str("path", kextPath).Msg("kernel_extensions: no filesystem timestamp available for kext bundle; event_time will be zero")
	}
	// Describe the timestamp precisely so analysts know it is the bundle
	// directory's filesystem time, not an internal kext metadata field.
	var eventDesc string
	if !meta.Birth.IsZero() {
		eventDesc = "kext bundle directory creation time"
	} else {
		eventDesc = "kext bundle directory modification time"
	}

	// Resolve Info.plist through the canonical bundle path — try the standard
	// bundle layout first, then the flat bundle layout (older format where
	// plist lives at the bundle root). This keeps the plist fields in the same
	// bundle generation as the bundle signing and notarization assessments.
	plistPath := filepath.Join(canonicalBundlePath, "Contents", "Info.plist")
	if _, err := os.Stat(plistPath); errors.Is(err, os.ErrNotExist) {
		flatPath := filepath.Join(canonicalBundlePath, "Info.plist")
		if _, err2 := os.Stat(flatPath); err2 == nil {
			plistPath = flatPath
			log.Debug().Str("path", kextPath).Msg("kernel_extensions: using flat bundle Info.plist layout")
		}
	} else if err != nil {
		log.Debug().Str("path", plistPath).Err(err).Msg("kernel_extensions: cannot stat standard Info.plist path")
	}
	// All plist fields preserved for forensic completeness.
	plistData, plistRaw, plistErr := decodePlist(plistPath)

	bundleID := kextStringField(plistData, "CFBundleIdentifier")
	bundleName := kextStringField(plistData, "CFBundleName")
	bundleVersion := kextStringField(plistData, "CFBundleVersion")
	executable := kextStringField(plistData, "CFBundleExecutable")
	// Reject path separators and traversal sequences in CFBundleExecutable before
	// joining into a filesystem path — a malicious kext could otherwise cause
	// Kangal to hash/codesign a system binary and falsely attribute it to the kext.
	if strings.ContainsAny(executable, "/\\") || executable == ".." {
		log.Debug().Str("path", kextPath).Msg("kernel_extensions: CFBundleExecutable contains path separator or traversal sequence; skipping binary analysis")
		executable = ""
	}

	tag := classifyKextTag(kextPath, bundleID)

	// Resolve the executable binary path. Try the standard bundle layout
	// (Contents/MacOS/<exec>) first, then the flat bundle layout (<exec> at
	// the bundle root). Fall back to the standard path so buildBinaryInfo
	// records a stat_error if the binary is absent from both locations.
	var binInfo binaryInfo
	if executable != "" {
		stdBin := filepath.Join(canonicalBundlePath, "Contents", "MacOS", executable)
		flatBin := filepath.Join(canonicalBundlePath, executable)
		binPath := stdBin
		if _, err := os.Stat(stdBin); err != nil {
			if _, err2 := os.Stat(flatBin); err2 == nil {
				binPath = flatBin
				log.Debug().Str("path", kextPath).Msg("kernel_extensions: using flat bundle executable layout")
			}
		}
		var buildErr error
		binInfo, buildErr = buildBinaryInfo(ctx, binPath, cc.sha1, cc.codeSign, cc.notarization, false)
		if buildErr != nil {
			return false, buildErr
		}
	}

	// Bundle-level signing and notarization use the bundle path. Kext
	// notarization uses the kext assessment (spctl --type install), not the
	// executable type. When the codesign result already gives the answer,
	// spctl does not run (kextNotarizationFromSigning).
	var bundleSigning signedInfo
	var bundleNotarization notarizationInfo
	if bundleResolutionErr != nil {
		bundleSigning.Error = bundleResolutionErr.Error()
		bundleNotarization.Error = bundleResolutionErr.Error()
	} else {
		signingResult, signingErr := cc.codeSign.InspectBundle(ctx, canonicalBundlePath)
		if err := ctx.Err(); err != nil {
			return false, err
		}
		bundleSigning = signedInfoFromResult(signingResult, signingErr)
		if info, known := kextNotarizationFromSigning(canonicalBundlePath, signingResult); known {
			bundleNotarization = info
		} else {
			notarizationResult, notarizationErr := cc.notarization.AssessBundle(
				ctx,
				canonicalBundlePath,
				collection.NotarizationAssessmentKext,
			)
			if err := ctx.Err(); err != nil {
				return false, err
			}
			bundleNotarization = notarizationInfoFromResult(notarizationResult, notarizationErr)
			if bundleNotarization.AssessmentStatus == "apple_platform" {
				if err := confirmKextAppleAnchor(ctx, cc.codeSign, canonicalBundlePath, &bundleNotarization); err != nil {
					return false, err
				}
			}
		}
	}

	loadEntry, isLoaded := cc.loaded[bundleID]

	// Three-state load_status:
	//   "loaded"     — kmutil ran successfully and reported this bundle as loaded
	//   "not_loaded" — kmutil ran successfully and did not report this bundle
	//   "unknown"    — kmutil failed, OR bundle_id is unavailable (no plist), so
	//                  absence of a record must not be read as "not loaded"
	var loadStatus string
	var kmutilErrStr any
	switch {
	case bundleID == "":
		loadStatus = "unknown"
		kmutilErrStr = "bundle_id unavailable (plist missing or unreadable); load status cannot be assessed"
	case cc.kmutilErr != nil:
		loadStatus = "unknown"
		kmutilErrStr = cc.kmutilErr.Error()
	case isLoaded:
		loadStatus = "loaded"
	default:
		loadStatus = "not_loaded"
	}

	data := map[string]any{
		"bundle_id":      bundleID,
		"bundle_name":    bundleName,
		"bundle_version": bundleVersion,
		"path":           kextPath,
		"tag":            tag,
		"load_status":    loadStatus,
		"kmutil_error":   kmutilErrStr,
		"file":           meta.toMap(),
		"signing":        bundleSigning.toMap(),
		"notarization":   bundleNotarization.toLegacyMap(),
	}

	// kmutil: entry when loaded, null otherwise — always present for schema stability.
	if isLoaded {
		data["kmutil"] = loadEntry.toMap()
	} else {
		data["kmutil"] = nil
	}

	// user_approval / mdm_approval schema:
	//   null  — KextPolicy DB was not readable (running without root)
	//   []    — DB readable, no entry for this bundle_id
	//   [{…}] — one or more approval rows (one per team_id)
	// This three-state distinction lets analysts query for each case independently.
	data["user_approval"] = kextPolicyEntries(cc.userPolicy, bundleID)
	data["mdm_approval"] = kextPolicyEntries(cc.mdmPolicy, bundleID)

	// binary: null when CFBundleExecutable is absent (kext has no inner binary).
	// When executable is listed in the plist but not found on disk, binary is
	// present with stat_error set — the attempted path is still forensically useful.
	// binary.notarization is omitted: spctl --type execute is incorrect for kext
	// bundles and reliably returns false for legitimately notarized kexts. Use
	// data.notarization (spctl --type install) for the bundle notarization status.
	if binInfo.Path != "" {
		bm := binInfo.toMap()
		delete(bm, "notarization")
		data["binary"] = bm
		data["binary_file"] = binInfo.fileObject()
	} else {
		data["binary"] = nil
		data["binary_file"] = nil
	}

	// plist, plist_sha1, plist_error: always present.
	// plist is null when decoding failed; plist_sha1 and plist_error are null
	// when there is nothing to report.
	// Explicit nil (not typed-nil map) so interface comparison works correctly.
	if plistData != nil {
		data["plist"] = plistData
	} else {
		data["plist"] = nil
	}
	if len(plistRaw) > 0 {
		data["plist_sha1"] = sha1Sum(plistRaw)
	} else {
		data["plist_sha1"] = nil
	}
	if plistErr != nil {
		data["plist_error"] = plistErr.Error()
	} else {
		data["plist_error"] = nil
	}

	// An Info.plist that does not exist on disk is an observed fact, not lost
	// evidence: the record keeps plist_error and bundle_incomplete, without
	// evidence_partial. Some built-in kexts, for example iPodDriver.kext, have
	// no Info.plist. A dangling Info.plist symlink exists, so it stays partial.
	if _, lstatErr := os.Lstat(plistPath); errors.Is(plistErr, fs.ErrNotExist) && errors.Is(lstatErr, fs.ErrNotExist) {
		data["bundle_incomplete"] = true
	} else {
		addPlistReadEvidence(data, "plist_raw", plistRaw, plistErr)
	}

	log.Debug().Str("path", kextPath).Msg("kernel_extensions: collected kext")

	rec := types.Record{
		Module:        kextModuleName,
		Category:      kextCategory,
		Hostname:      meta.Hostname,
		Username:      meta.OwnerUser,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    kextPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
	keepPlistBytesForUnencodableValue(&rec, plistRaw)
	return true, fn(rec)
}

// kextNotarizationFromSigning gives the unsigned status when the bundle
// codesign result found no signature: spctl then reports only "no usable
// signature". The source is the codesign source, so the record shows that
// spctl did not run. A signed kext always goes to spctl, and
// confirmKextAppleAnchor checks an spctl apple_platform verdict.
func kextNotarizationFromSigning(bundlePath string, signing collection.CodeSignResult) (notarizationInfo, bool) {
	if !signing.Unsigned {
		return notarizationInfo{}, false
	}
	return notarizationInfo{AssessmentTarget: bundlePath, Source: signing.Source, AssessmentStatus: "unsigned"}, true
}

// confirmKextAppleAnchor keeps an spctl apple_platform verdict only when
// codesign --verify -R=anchor apple confirms the Apple anchor. spctl gives
// that verdict from the origin name alone, and a self-signed certificate can
// have the name "macOS Software Signing". Otherwise the status is
// assessment_error, and error has the verification result. It returns an
// error only for a cancellation.
func confirmKextAppleAnchor(ctx context.Context, codeSign collection.CodeSignHandle, bundlePath string, info *notarizationInfo) error {
	verified, err := codeSign.VerifyAppleBundle(ctx, bundlePath)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err == nil && verified.Status == "apple" {
		return nil
	}
	message := fmt.Sprintf("spctl gave origin=macOS Software Signing, but the Apple anchor check (%s) gave status %s", verified.Source, verified.Status)
	if failure := serviceResultError(err, verified.Error); failure != nil {
		message += ": " + failure.Error()
	}
	if verified.Diagnostic != "" {
		message += "; codesign output: " + verified.Diagnostic
	}
	// Keep an earlier assessment error first, for example a bundle that
	// changed during the assessment.
	if info.Error != "" {
		message = info.Error + "; " + message
	}
	info.AssessmentStatus, info.Error = "assessment_error", message
	return nil
}

// classifyKextTag returns a classification tag analogous to launchd's classifyTag.
// Note: a malicious kext with a com.apple.-prefixed bundle ID in /Library/Extensions
// would be tagged apple_builtin; this is an intentional heuristic, not a security
// guarantee. Forensic analysts should treat any kext in /Library/Extensions as
// worthy of scrutiny regardless of its bundle ID prefix.
func classifyKextTag(kextPath, bundleID string) string {
	// Trailing slash prevents false-match against paths like /System/Library/ExtensionsFoo/.
	if strings.HasPrefix(kextPath, "/System/Library/Extensions/") {
		return "system_builtin"
	}
	if strings.HasPrefix(kextPath, "/Library/StagedExtensions/") {
		return "staged_custom"
	}
	if strings.HasPrefix(bundleID, "com.apple.") {
		return "apple_builtin"
	}
	return "custom"
}

// kextPolicyEntries returns the three-state approval value for bundleID:
//
//	nil    — policy map is nil (KextPolicy DB was not readable, e.g. no root)
//	[]     — DB was readable but contains no entry for this bundle_id
//	[{…}]  — one or more approval rows (one per team_id)
func kextPolicyEntries(policy map[string][]map[string]any, bundleID string) any {
	if policy == nil {
		return nil
	}
	if rows := policy[bundleID]; len(rows) > 0 {
		return rows
	}
	return []map[string]any{}
}

// kextStringField safely extracts a string value from a plist map.
func kextStringField(pl map[string]any, key string) string {
	if pl == nil {
		return ""
	}
	v, _ := pl[key].(string)
	return v
}
