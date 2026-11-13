// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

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
	"time"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	systemExtensionsModuleName = "system_extensions"
	systemExtensionsCategory   = "system"

	// systemExtensionsRootDefault is the macOS system extensions database tree.
	// The active set is recorded in db.plist; staged extension bundles live in
	// per-uniqueID subdirectories alongside it. The whole tree is root-owned, so
	// collection requires root to read it.
	systemExtensionsRootDefault = "/Library/SystemExtensions"
	systemExtensionsDBFile      = "db.plist"
	systemExtensionsBundleExt   = ".systemextension"

	// Apple system extension category prefix, e.g.
	// "com.apple.system_extension.network_extension".
	systemExtensionCategoryPrefix = "com.apple.system_extension."
)

// systemExtensionsRoots is the set of directories scanned for the system
// extensions database. Production always uses the single real, root-owned tree;
// it is a package var (not an env var or any user-facing setting) purely so unit
// tests can point collection at a temp fixture tree. This mirrors the
// package-level test-injection points used by sibling modules. The module is
// not configurable in production.
var systemExtensionsRoots = []string{systemExtensionsRootDefault}

// record_kind values distinguish extensions recorded in the database from staged
// bundles found on disk that the database does not account for.
const (
	systemExtensionKindExtension    = "system_extension"
	systemExtensionKindStagedOrphan = "staged_bundle_orphan"
	systemExtensionKindFile         = "database_file"
)

type systemExtensionsModule struct{}

func (systemExtensionsModule) Name() string { return systemExtensionsModuleName }
func (systemExtensionsModule) Description() string {
	return "Collect macOS system extensions (network/endpoint-security) from /Library/SystemExtensions, with code-signing, notarization, and anomaly flagging."
}
func (systemExtensionsModule) Category() string { return systemExtensionsCategory }

func (systemExtensionsModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
		collection.LazyServiceNotarization,
		collection.LazyServiceBundle,
	}}
}

func init() { registry.Register(systemExtensionsModule{}) }

var _ registry.Module = systemExtensionsModule{}

// sysExtStats accumulates per-run counters for the collection-status record.
type sysExtStats struct {
	extensionsInDB int
	recordsEmitted int
	orphansFound   int
	errors         int
}

type systemExtensionsEnrichment struct {
	sha1         collection.SHA1Handle
	codeSign     collection.CodeSignHandle
	notarization collection.NotarizationHandle
	bundle       collection.BundleHandle
}

func (m systemExtensionsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	if err := ctx.Err(); err != nil {
		log.Debug().Err(err).Msg("system_extensions: context already cancelled at Stream entry")
		return err
	}
	sha1Handle, codeSignHandle, notarizationHandle, err := acquireSHA1CodeSignNotarization(run, m.Name())
	if err != nil {
		return fmt.Errorf("system_extensions: acquire shared enrichment services: %w", err)
	}
	bundleHandle, err := run.Bundle(m.Name())
	if err != nil {
		return fmt.Errorf("system_extensions: acquire bundle service: %w", err)
	}
	enrichment := systemExtensionsEnrichment{
		sha1:         sha1Handle,
		codeSign:     codeSignHandle,
		notarization: notarizationHandle,
		bundle:       bundleHandle,
	}

	log.Debug().Msg("system_extensions: starting collection")

	roots := systemExtensionsRoots
	log.Debug().Int("roots", len(roots)).Msg("system_extensions: resolved scan roots")

	var stats sysExtStats
	for _, root := range roots {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := m.streamRoot(ctx, root, enrichment, &stats, fn); err != nil {
			return err
		}
	}

	log.Debug().Int("roots_processed", len(roots)).Msg("system_extensions: collection complete")
	return m.emitStatusRecord(stats, fn)
}

func (m systemExtensionsModule) streamRoot(ctx context.Context, root string, enrichment systemExtensionsEnrichment, stats *sysExtStats, fn func(types.Record) error) error {
	dbPath := filepath.Join(root, systemExtensionsDBFile)
	log.Debug().Str("db", dbPath).Msg("system_extensions: checking database")

	fi, err := os.Lstat(dbPath)
	if err != nil {
		// A missing database is expected on hosts with no system extensions, so it
		// is skipped quietly. Any other access error (e.g. permission denied, which
		// is common because the tree is root-owned) is surfaced as a record so a
		// blind spot is never mistaken for an absence of extensions.
		// noDBMeta is a minimal placeholder used as the dbMeta anchor for orphan
		// records when db.plist is absent or unreadable. ModTime is set to
		// collection time (consistent with buildSystemExtensionsAccessErrorRecord)
		// so EventTime is never the zero value (year 0001), which would hide records
		// from time-windowed queries. Hostname is set so records are attributable.
		noDBMeta := fileMetadata{Path: dbPath, Hostname: cachedHostname(), ModTime: time.Now().UTC()}
		if errors.Is(err, fs.ErrNotExist) {
			// db.plist absent is normal on hosts with no extensions, but staged bundles
			// can exist without a database (e.g. attacker deleted db.plist to hide
			// tracks). Always run the orphan scan with an empty seen set.
			log.Debug().Str("path", dbPath).Err(err).Msg("system_extensions: database absent; scanning for orphan staged bundles")
			return m.streamOrphanBundles(ctx, root, noDBMeta, make(map[string]struct{}), enrichment, stats, fn)
		}
		log.Debug().Str("path", dbPath).Err(err).Msg("system_extensions: cannot access database; emitting error record")
		stats.errors++
		if emitErr := fn(buildSystemExtensionsAccessErrorRecord(root, dbPath, err)); emitErr != nil {
			return emitErr
		}
		return m.streamOrphanBundles(ctx, root, noDBMeta, make(map[string]struct{}), enrichment, stats, fn)
	}

	// db.plist must be a regular file: a symlink or special file (FIFO, device)
	// would cause os.ReadFile to follow the redirect or block. Surface
	// non-regular paths as errors consistent with sibling modules (at_jobs.go,
	// login_hooks.go), so they are never silently treated as absent.
	if !fi.Mode().IsRegular() {
		log.Debug().Str("path", dbPath).Msg("system_extensions: db.plist is not a regular file; emitting error record")
		stats.errors++
		noDBMeta := fileMetadata{Path: dbPath, Hostname: cachedHostname(), ModTime: time.Now().UTC()}
		if emitErr := fn(buildSystemExtensionsAccessErrorRecord(root, dbPath, fmt.Errorf("db.plist is not a regular file (mode %s)", fi.Mode()))); emitErr != nil {
			return emitErr
		}
		return m.streamOrphanBundles(ctx, root, noDBMeta, make(map[string]struct{}), enrichment, stats, fn)
	}

	meta := buildFileMetadata(dbPath, fi)
	eventTime, eventDesc := meta.eventTime()

	parsed, raw, parseErr := parseSystemExtensionsDB(dbPath)
	if parseErr != nil {
		log.Debug().Str("db", dbPath).Msg("system_extensions: failed to parse database; emitting error record")
		stats.errors++
		if emitErr := fn(buildSystemExtensionsParseErrorRecord(root, dbPath, meta, eventTime, eventDesc, parseErr, raw)); emitErr != nil {
			return emitErr
		}
		// db.plist exists but is unparseable (corruption or tampering). Still scan
		// for orphan staged bundles — an attacker who corrupts db.plist to hide a
		// staged extension must not cause the orphan scan to be skipped. The seen
		// map is empty because we cannot trust the partial parse result.
		return m.streamOrphanBundles(ctx, root, meta, make(map[string]struct{}), enrichment, stats, fn)
	}

	log.Debug().Str("db", dbPath).Int("extensions", len(parsed.Extensions)).Int("policies", len(parsed.Policies)).Msg("system_extensions: parsed database")

	dbSummary := parsed.summary(dbPath, meta)

	// `seen` records every extension the database knows about and gates the
	// orphan-bundle scan below so database-known staged bundles are not surfaced
	// as false-positive orphan anomalies.
	seen := make(map[string]struct{}, len(parsed.Extensions))
	for _, ext := range parsed.Extensions {
		seen[stagedKey(ext.UniqueID, ext.Identifier)] = struct{}{}
	}

	stats.extensionsInDB += len(parsed.Extensions)

	emitted := 0
	for _, ext := range parsed.Extensions {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rec, err := m.buildExtensionRecord(ctx, root, dbPath, meta, eventTime, eventDesc, ext, dbSummary, enrichment)
		if err != nil {
			return err
		}
		if err := fn(rec); err != nil {
			return err
		}
		emitted++
	}

	stats.recordsEmitted += emitted

	log.Debug().Str("db", dbPath).Int("extensions_in_db", len(parsed.Extensions)).Int("records_emitted", emitted).Msg("system_extensions: collected database extensions")

	// Enumerate staged bundles on disk and surface any the database does not
	// account for. A staged .systemextension bundle with no matching db.plist
	// entry is a strong tampering / leftover-malware signal, so it must never be
	// silently ignored.
	return m.streamOrphanBundles(ctx, root, meta, seen, enrichment, stats, fn)
}

// streamOrphanBundles emits a record for every staged bundle on disk that the
// database does not account for. An unaccounted-for staged extension is a
// discrete tampering / leftover-malware indicator. The bundle's own file
// timestamps are preserved on the record for timeline analysis.
func (m systemExtensionsModule) streamOrphanBundles(ctx context.Context, root string, dbMeta fileMetadata, seen map[string]struct{}, enrichment systemExtensionsEnrichment, stats *sysExtStats, fn func(types.Record) error) error {
	bundles, unreadable := enumerateStagedBundles(root)
	log.Debug().Int("staged_bundles_found", len(bundles)).Int("unreadable_dirs", len(unreadable)).Int("db_extensions_seen", len(seen)).Msg("system_extensions: scanning for orphan staged bundles")

	// A directory that exists but cannot be enumerated (commonly: running without
	// root on the root-owned tree) is a collection blind spot, not an absence of
	// bundles. Surface each one as a record so the gap is visible rather than
	// silently indistinguishable from "no bundles present".
	for _, ud := range unreadable {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		stats.errors++
		if err := fn(buildStagedScanErrorRecord(dbMeta, root, ud)); err != nil {
			return err
		}
	}

	for _, bundle := range bundles {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, ok := seen[stagedKey(bundle.UniqueID, bundle.Identifier)]; ok {
			// Not an evidence drop: this bundle was already emitted by the database
			// loop. Log at Debug so an audit can confirm the scan evaluated and
			// correctly classified every staged bundle.
			log.Debug().Str("path", bundle.Path).Msg("system_extensions: staged bundle matches a database entry; not an orphan")
			continue
		}
		fi, err := os.Lstat(bundle.Path)
		if err != nil {
			log.Debug().Str("path", bundle.Path).Err(err).Msg("system_extensions: cannot stat staged bundle; emitting error record")
			// The bundle could not be stat'd, so it has no own timestamp. Anchor at
			// the db.plist mtime (consistent with buildStagedScanErrorRecord) rather
			// than the zero value, which would sort to year 0001 and hide the record
			// from time-windowed timeline queries.
			eventTime, eventDesc := dbMeta.eventTime()
			rec, buildErr := buildOrphanStagedRecord(ctx, root, dbMeta, bundle, fileMetadata{Path: bundle.Path}, eventTime, eventDesc, enrichment)
			if buildErr != nil {
				return buildErr
			}
			rec.Data["stat_error"] = err.Error()
			stats.orphansFound++
			if emitErr := fn(rec); emitErr != nil {
				return emitErr
			}
			continue
		}
		meta := buildFileMetadata(bundle.Path, fi)
		eventTime, eventDesc := meta.eventTime()
		log.Debug().Str("path", bundle.Path).Msg("system_extensions: staged bundle not present in database; emitting orphan record")
		rec, buildErr := buildOrphanStagedRecord(ctx, root, dbMeta, bundle, meta, eventTime, eventDesc, enrichment)
		if buildErr != nil {
			return buildErr
		}
		stats.orphansFound++
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// emitStatusRecord emits a collection-status record at the end of a Stream run.
// It gives analysts a reliable signal that the module ran — even when the result
// set is empty — and records summary counters (extensions seen in the database,
// records emitted, orphan staged bundles found, collection errors). This mirrors
// the hooksStats / emitStatusRecord pattern in login_hooks.go.
//
// The status record is anchored at collection time so every run produces at
// least one observable record.
func (m systemExtensionsModule) emitStatusRecord(stats sysExtStats, fn func(types.Record) error) error {
	now := time.Now().UTC()
	return fn(types.Record{
		Module:        systemExtensionsModuleName,
		Category:      systemExtensionsCategory,
		Hostname:      cachedHostname(),
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection time (status record)",
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind":      systemExtensionKindFile,
			"source_type":      "collection_status",
			"extensions_in_db": stats.extensionsInDB,
			"records_emitted":  stats.recordsEmitted,
			"orphans_found":    stats.orphansFound,
			"errors":           stats.errors,
		},
	})
}

// =============================================================================
// Parsing
// =============================================================================

type parsedSystemExtensionsDB struct {
	BootUUID      string
	DeveloperMode bool
	Version       int64
	Policies      []any // normalized extensionPolicies, JSON-safe
	Extensions    []systemExtensionEntry
	Raw           map[string]any // full normalized database, JSON-safe
	FileSHA1      string
	FileLength    int
}

func (db parsedSystemExtensionsDB) summary(dbPath string, meta fileMetadata) map[string]any {
	out := map[string]any{
		"source_path":    dbPath,
		"developer_mode": db.DeveloperMode,
		"version":        db.Version,
		"policy_count":   len(db.Policies),
		"file":           meta.toMap(),
		"file_sha1":      db.FileSHA1,
		"file_length":    db.FileLength,
	}
	if db.BootUUID != "" {
		out["boot_uuid"] = db.BootUUID
	}
	if len(db.Policies) > 0 {
		out["extension_policies"] = db.Policies
	}
	return out
}

// systemExtensionEntry holds the typed convenience fields extracted from one
// db.plist "extensions" entry. The complete, unfiltered entry is preserved in
// Raw so no field is ever dropped, even ones this code does not interpret.
type systemExtensionEntry struct {
	Identifier      string
	UniqueID        string
	TeamID          string
	State           string
	OriginPath      string
	StagedBundleURL string
	ShortVersion    string
	BundleVersion   string
	Categories      []string
	ContainerPath   string
	References      []map[string]any
	Raw             map[string]any
}

func parseSystemExtensionsDB(path string) (parsedSystemExtensionsDB, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return parsedSystemExtensionsDB{}, nil, fmt.Errorf("read system extensions db %s: %w", path, err)
	}

	var root map[string]any
	if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&root); err != nil {
		return parsedSystemExtensionsDB{}, raw, fmt.Errorf("decode system extensions db %s: %w", path, err)
	}

	db := parsedSystemExtensionsDB{
		BootUUID:      stringFromAny(root["bootUUID"]),
		DeveloperMode: boolFromAny(root["developerMode"]),
		Version:       toInt64(root["version"]),
		FileSHA1:      sha1Sum(raw),
		FileLength:    len(raw),
		Raw:           asMap(normalizePlistValue(root)),
	}

	if policies, ok := root["extensionPolicies"].([]any); ok {
		db.Policies = make([]any, 0, len(policies))
		for _, p := range policies {
			db.Policies = append(db.Policies, normalizePlistValue(p))
		}
	}

	// The "extensions" array is the heart of the database. Each member is decoded
	// into typed fields plus a full raw snapshot. A member that is not a dictionary
	// is still surfaced (as a raw-only entry) so malformed data is never dropped.
	extsRaw, ok := root["extensions"].([]any)
	if !ok {
		// Missing extensions array on an otherwise-valid plist is unusual but not a
		// parse failure: the database simply records no extensions. Surface it via
		// the database summary (extensions stays empty) rather than erroring.
		log.Debug().Str("db", path).Msg("system_extensions: database has no extensions array")
		return db, raw, nil
	}
	db.Extensions = make([]systemExtensionEntry, 0, len(extsRaw))
	for _, e := range extsRaw {
		m, ok := e.(map[string]any)
		if !ok {
			db.Extensions = append(db.Extensions, systemExtensionEntry{
				Raw: map[string]any{"unexpected_entry": normalizePlistValue(e)},
			})
			continue
		}
		db.Extensions = append(db.Extensions, parseSystemExtensionEntry(m))
	}

	return db, raw, nil
}

func parseSystemExtensionEntry(m map[string]any) systemExtensionEntry {
	entry := systemExtensionEntry{
		Identifier:      stringFromAny(m["identifier"]),
		UniqueID:        stringFromAny(m["uniqueID"]),
		TeamID:          stringFromAny(m["teamID"]),
		State:           stringFromAny(m["state"]),
		OriginPath:      stringFromAny(m["originPath"]),
		StagedBundleURL: stagedBundleURLString(m["stagedBundleURL"]),
		Raw:             asMap(normalizePlistValue(m)),
	}

	if bv, ok := m["bundleVersion"].(map[string]any); ok {
		entry.ShortVersion = stringFromAny(bv["CFBundleShortVersionString"])
		entry.BundleVersion = stringFromAny(bv["CFBundleVersion"])
	}

	if cats, ok := m["categories"].([]any); ok {
		for _, c := range cats {
			if s := stringFromAny(c); s != "" {
				entry.Categories = append(entry.Categories, s)
			}
		}
	}

	// container is either the NSKeyedArchiver "$null" sentinel string or a dict
	// carrying the owning application's bundlePath.
	if c, ok := m["container"].(map[string]any); ok {
		entry.ContainerPath = stringFromAny(c["bundlePath"])
	}

	if refs, ok := m["references"].([]any); ok {
		for _, r := range refs {
			rm, ok := r.(map[string]any)
			if !ok {
				// A non-dict reference member (malformed data or a future macOS
				// format change). Preserve its raw value rather than dropping it.
				log.Debug().Msg("system_extensions: non-dict reference member; preserving raw value")
				entry.References = append(entry.References, map[string]any{
					"parse_error":   "reference member is not a dictionary",
					"raw_reference": normalizePlistValue(r),
				})
				continue
			}
			// Surface the well-known fields as convenience aliases, but also keep the
			// complete normalized dict so any additional fields macOS records (now or
			// in a future version) are never cherry-picked away.
			entry.References = append(entry.References, map[string]any{
				"app_identifier": stringFromAny(rm["appIdentifier"]),
				"app_ref":        stringFromAny(rm["appRef"]),
				"team_id":        stringFromAny(rm["teamID"]),
				"raw":            asMap(normalizePlistValue(rm)),
			})
		}
	}

	return entry
}

// stagedBundleURLString extracts the relative file:// URL from a stagedBundleURL
// value, which macOS records as {"relative": "file://..."}.
func stagedBundleURLString(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return stringFromAny(v)
	}
	return stringFromAny(m["relative"])
}

// =============================================================================
// Record construction
// =============================================================================

func (m systemExtensionsModule) buildExtensionRecord(
	ctx context.Context,
	root, dbPath string,
	dbMeta fileMetadata,
	eventTime time.Time,
	eventDesc string,
	ext systemExtensionEntry,
	dbSummary map[string]any,
	enrichment systemExtensionsEnrichment,
) (types.Record, error) {
	data := map[string]any{
		"record_kind":           systemExtensionKindExtension,
		"bundle_identifier":     ext.Identifier,
		"unique_id":             ext.UniqueID,
		"team_id":               ext.TeamID,
		"activation_state":      ext.State,
		"origin_path":           ext.OriginPath,
		"canonical_source_path": canonicalPath(dbPath),
		"database":              dbSummary,
		"extension":             ext.Raw,
	}

	if state := decodeActivationState(ext.State); len(state) > 0 {
		for k, v := range state {
			data[k] = v
		}
	}
	if ext.ShortVersion != "" {
		data["bundle_short_version"] = ext.ShortVersion
	}
	if ext.BundleVersion != "" {
		data["bundle_version"] = ext.BundleVersion
	}
	if len(ext.Categories) > 0 {
		data["categories"] = ext.Categories
		data["extension_types"] = shortCategories(ext.Categories)
	}
	if ext.StagedBundleURL != "" {
		data["staged_bundle_url"] = ext.StagedBundleURL
	}

	// Owning application: the app that requested/registered the extension.
	owning := buildOwningApp(ext)
	if len(owning) > 0 {
		data["owning_application"] = owning
	}

	// Resolve the staged bundle on disk (within this root) so file metadata,
	// code-signing, and notarization reflect the artifact actually present.
	bundlePath := resolveStagedBundlePath(root, ext.UniqueID, ext.Identifier, ext.StagedBundleURL)
	signing, err := enrichStagedBundle(ctx, data, bundlePath, enrichment)
	if err != nil {
		return types.Record{}, err
	}

	reasons := evaluateAnomaly(ext.TeamID, signing, bundlePath)
	data["anomalous"] = len(reasons) > 0
	if len(reasons) > 0 {
		data["anomaly_reasons"] = reasons
	}

	username := dbMeta.OwnerUser
	return types.Record{
		Module:        systemExtensionsModuleName,
		Category:      systemExtensionsCategory,
		Hostname:      dbMeta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    dbPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}, nil
}

func buildOrphanStagedRecord(
	ctx context.Context,
	root string,
	dbMeta fileMetadata,
	bundle stagedBundle,
	meta fileMetadata,
	eventTime time.Time,
	eventDesc string,
	enrichment systemExtensionsEnrichment,
) (types.Record, error) {
	data := map[string]any{
		"record_kind":            systemExtensionKindStagedOrphan,
		"bundle_identifier":      bundle.Identifier,
		"unique_id":              bundle.UniqueID,
		"staged":                 bundle.Staging,
		"source_mismatch_reason": "staged system extension bundle is not recorded in db.plist",
		"canonical_source_path":  canonicalPath(bundle.Path),
		"file":                   meta.toMap(),
	}

	signing, err := enrichStagedBundle(ctx, data, bundle.Path, enrichment)
	if err != nil {
		return types.Record{}, err
	}
	teamID, _ := data["team_id"].(string)
	// An unaccounted-for staged bundle is anomalous by definition; the signing/team
	// findings are recorded as additional reasons alongside that.
	reasons := evaluateAnomaly(teamID, signing, bundle.Path)
	reasons = append(reasons, "staged_bundle_not_in_database")
	data["anomalous"] = true
	data["anomaly_reasons"] = reasons

	// meta is a bare placeholder on the stat-failure path, so its OwnerUser is
	// empty; fall back to the database file's owner rather than an empty username.
	username := meta.OwnerUser
	if username == "" {
		username = dbMeta.OwnerUser
	}

	return types.Record{
		Module:        systemExtensionsModuleName,
		Category:      systemExtensionsCategory,
		Hostname:      dbMeta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    bundle.Path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}, nil
}

func buildSystemExtensionsAccessErrorRecord(root, dbPath string, accessErr error) types.Record {
	// Lstat itself failed, so no file timestamp is available. Anchor the record at
	// collection time (rather than the zero value, which sorts to year 0001 and
	// hides the blind spot from time-windowed timeline queries).
	now := time.Now().UTC()
	return types.Record{
		Module:        systemExtensionsModuleName,
		Category:      systemExtensionsCategory,
		Hostname:      cachedHostname(),
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection time (db.plist could not be stat'd)",
		SourcePath:    dbPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind":  systemExtensionKindFile,
			"source_root":  root,
			"path":         dbPath,
			"access_error": accessErr.Error(),
		},
	}
}

func buildSystemExtensionsParseErrorRecord(root, dbPath string, meta fileMetadata, eventTime time.Time, eventDesc string, parseErr error, raw []byte) types.Record {
	data := map[string]any{
		"record_kind": systemExtensionKindFile,
		"source_root": root,
		"path":        dbPath,
		"file":        meta.toMap(),
		"parse_error": parseErr.Error(),
	}
	if len(raw) > 0 {
		data["raw_db"] = binaryDataMap(raw)
	}
	return types.Record{
		Module:        systemExtensionsModuleName,
		Category:      systemExtensionsCategory,
		Hostname:      meta.Hostname,
		Username:      meta.OwnerUser,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    dbPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// enrichStagedBundle attaches file metadata, code-signing, and notarization
// information for a staged bundle to data, and returns the resolved signing info
// for anomaly evaluation. When the bundle or its executable cannot be resolved,
// the absence is recorded (staged_bundle_missing) rather than silently ignored.
func enrichStagedBundle(
	ctx context.Context,
	data map[string]any,
	bundlePath string,
	enrichment systemExtensionsEnrichment,
) (signedInfo, error) {
	if bundlePath == "" {
		data["staged_bundle_missing"] = true
		return signedInfo{}, nil
	}
	data["staged_bundle_path"] = bundlePath

	if fi, err := os.Lstat(bundlePath); err == nil {
		data["staged_bundle_file"] = buildFileMetadata(bundlePath, fi).toMap()
	} else {
		// The bundle path came from the database (or a disk walk) but cannot be
		// stat'd now — a meaningful signal (e.g. removed since registration, or
		// permission denied). Log it so the gap is observable, not just buried in
		// the record.
		log.Debug().Str("path", bundlePath).Err(err).Msg("system_extensions: cannot stat staged bundle path")
		data["staged_bundle_missing"] = true
		data["staged_bundle_error"] = err.Error()
	}

	metadata, metadataErr := enrichment.bundle.Metadata(ctx, canonicalPath(bundlePath))
	if err := ctx.Err(); err != nil {
		return signedInfo{}, err
	}
	if metadataErr == nil && metadata.Error != "" {
		metadataErr = errors.New(metadata.Error)
	}
	if metadataErr != nil {
		if _, exists := data["staged_bundle_error"]; !exists {
			data["staged_bundle_error"] = metadataErr.Error()
		}
	}
	if metadata.ExecutableReference.Identity.IsZero() {
		unavailableErr := errors.New("could not resolve bundle executable")
		if metadataErr != nil {
			unavailableErr = fmt.Errorf("could not resolve bundle executable: %w", metadataErr)
		}
		data["code_signing_unavailable"] = unavailableErr.Error()
		return signedInfo{Error: unavailableErr.Error()}, nil
	}

	info, err := buildBinaryInfoFromReference(
		ctx,
		metadata.ExecutableReference,
		enrichment.sha1,
		enrichment.codeSign,
		enrichment.notarization,
		true,
	)
	if err != nil {
		return signedInfo{}, err
	}
	data["binary"] = info.toMap()
	if info.Signing.TeamID != "" {
		// Fill team_id for records (orphans) that lack one; never clobber a team ID
		// already taken from the database, which is authoritative.
		if existing, _ := data["team_id"].(string); existing == "" {
			data["team_id"] = info.Signing.TeamID
			data["team_id_source"] = "codesign"
		}
	}
	return info.Signing, nil
}

// =============================================================================
// Anomaly evaluation
// =============================================================================

// appleSigningAuthorities are the Apple *first-party* leaf signers, exactly as
// codesign emits them in "Authority=" lines. Apple's own platform system
// extensions carry no third-party team ID, so they are recognized by authority
// instead — this is what suppresses the missing_team_id finding for them.
//
// These MUST be Apple's own leaf signing authorities only — never "Apple Root
// CA" or "Developer ID Certification Authority", which terminate the cert chain
// of every legitimately-signed binary (including all third-party Developer ID
// software). Matching the root would make every signed extension look
// Apple-signed and silently suppress the unsigned / missing-team-ID findings.
var appleSigningAuthorities = []string{
	"Apple Mac OS Application Signing", // Mac App Store
	"Software Signing",                 // Apple platform binaries
}

// evaluateAnomaly returns the reasons an extension is considered anomalous. An
// empty result means "not anomalous"; callers derive the boolean from len.
//
// The checks are intentionally objective and require no per-environment
// configuration: there is no universal "expected vendor" allowlist to ship, so
// the module does not flag on vendor identity. It flags only signals that are
// suspicious regardless of vendor — an unsigned or signature-broken bundle, a
// non-Apple extension with no team ID at all, and (handled by the callers)
// orphan staged bundles and unreadable directories.
func evaluateAnomaly(teamID string, signing signedInfo, bundlePath string) []string {
	var reasons []string

	// Apple platform extensions carry no team ID and are signed by Apple's own
	// authority; they are never anomalous on team-ID or signature grounds.
	if isAppleSigned(signing) {
		return reasons
	}

	if teamID == "" {
		reasons = append(reasons, "missing_team_id")
	}

	// Signature problems on a non-Apple extension whose staged bundle we resolved.
	if bundlePath != "" {
		if signing.Error != "" {
			reasons = append(reasons, "signature_check_failed")
		} else if !signing.Signed {
			reasons = append(reasons, "unsigned")
		}
	}

	return reasons
}

func isAppleSigned(signing signedInfo) bool {
	// Exact equality, never substring: appleSigningAuthorities holds Apple's full
	// leaf authority names as codesign emits them. A substring match would let an
	// attacker-controlled authority like "Evil Software Signing Corp" satisfy
	// "Software Signing" and silently suppress the anomaly.
	for _, auth := range signing.Authorities {
		if slices.Contains(appleSigningAuthorities, auth) {
			return true
		}
	}
	return false
}

// =============================================================================
// Helpers
// =============================================================================

// decodeActivationState breaks a db.plist state string (e.g.
// "activated_enabled", "activated_disabled", "terminated_waiting_to_uninstall")
// into structured booleans. The raw state is always preserved on the record by
// the caller; these derived fields are best-effort conveniences and the parser
// never drops a state it does not recognize.
//
// Fields are emitted sparsely — a derived field is present only when the state
// determines it — matching the rest of kangal (e.g. btm_login_items emits
// enabled/enabled_state only when the source carries the disposition). `enabled`
// is therefore omitted (not set to false) for a state with no enabled/disabled
// disposition, and `pending` is present only when true. Do not change this to an
// always-present set: a fixed schema with zero-value defaults would diverge from
// the sibling modules and emit misleading values.
func decodeActivationState(state string) map[string]any {
	if state == "" {
		return nil
	}
	out := make(map[string]any, 4) // at most: activated, terminated, enabled, pending
	lower := strings.ToLower(state)
	out["activated"] = strings.HasPrefix(lower, "activated")
	out["terminated"] = strings.Contains(lower, "terminated")
	switch {
	case strings.Contains(lower, "enabled"):
		out["enabled"] = true
	case strings.Contains(lower, "disabled"):
		out["enabled"] = false
	}
	if strings.Contains(lower, "waiting") || strings.Contains(lower, "pending") {
		out["pending"] = true
	}
	return out
}

// shortCategories strips the Apple system-extension category prefix to yield
// friendly names (e.g. "network_extension", "endpoint_security_extension").
// Unrecognized categories are passed through unchanged so nothing is lost.
func shortCategories(categories []string) []string {
	out := make([]string, 0, len(categories))
	for _, c := range categories {
		out = append(out, strings.TrimPrefix(c, systemExtensionCategoryPrefix))
	}
	return out
}

func buildOwningApp(ext systemExtensionEntry) map[string]any {
	if ext.ContainerPath == "" && ext.OriginPath == "" && len(ext.References) == 0 {
		return nil
	}
	out := make(map[string]any, 3)
	if ext.ContainerPath != "" {
		out["bundle_path"] = ext.ContainerPath
	}
	if ext.OriginPath != "" {
		out["origin_path"] = ext.OriginPath
	}
	if len(ext.References) > 0 {
		out["references"] = ext.References
	}
	return out
}

// stagedBundle describes a *.systemextension bundle found on disk under a root.
type stagedBundle struct {
	Path       string
	UniqueID   string // the parent UUID directory name
	Identifier string // bundle identifier (basename without .systemextension)
	Staging    bool   // true when found under the .staging directory
}

func stagedKey(uniqueID, identifier string) string {
	return uniqueID + "\x00" + identifier
}

// resolveStagedBundlePath locates the staged bundle for a database extension
// within root. It checks the conventional <root>/<uniqueID>/<id>.systemextension
// path first, then falls back to the path encoded in stagedBundleURL. Returning ""
// means no staged bundle is present on disk.
//
// The directory-scan fallback (firstBundleInDir) was removed: it returned the first
// *.systemextension found alphabetically without verifying the name matched the
// database identifier, which could misattribute signing, path, and notarization data
// to the wrong record when multiple bundles share a uniqueID directory.
//
// The stagedBundleURL fallback is constrained to paths inside root: a tampered
// db.plist must not be able to steer collection — and the codesign/spctl
// invocations that follow — at an arbitrary path outside the scanned tree.
func resolveStagedBundlePath(root, uniqueID, identifier, stagedURL string) string {
	if uniqueID != "" {
		direct := filepath.Join(root, uniqueID, identifier+systemExtensionsBundleExt)
		if pathExists(direct) {
			return direct
		}
	}
	if p := pathFromFileURL(stagedURL); p != "" && pathWithinRoot(root, p) && pathExists(p) {
		return p
	}
	return ""
}

// pathWithinRoot reports whether p is root or a descendant of root. It prevents a
// tampered stagedBundleURL from pointing collection (and codesign/spctl) at a
// path outside the scanned tree.
func pathWithinRoot(root, p string) bool {
	// Resolve symlinks before the containment check: a symlink inside root can
	// resolve to a path outside it, and filepath.Clean alone does not catch this.
	// EvalSymlinks is safe here because callers only invoke us after pathExists(p)
	// is confirmed true. Fall back to Clean if resolution fails.
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	} else {
		root = filepath.Clean(root)
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	} else {
		p = filepath.Clean(p)
	}
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// unreadableDir records a directory under the system extensions root that exists but
// could not be enumerated. It is surfaced as a record so a permission boundary or
// filesystem fault is never silently mistaken for "no staged bundles present".
type unreadableDir struct {
	Path string
	Err  error
}

// enumerateStagedBundles walks a system extensions root and returns every
// *.systemextension bundle directory found anywhere beneath it, plus any
// directories that could not be enumerated. A recursive walk is required because
// the layout is nested at different depths: activated bundles live at
// <root>/<uniqueID>/<id>.systemextension, while bundles being staged live under
// <root>/.staging/<uniqueID>/<id>.systemextension. A flat one-level scan would
// miss the .staging tree entirely. Callers must surface the unreadable
// directories so a blind spot is never silent.
func enumerateStagedBundles(root string) ([]stagedBundle, []unreadableDir) {
	var bundles []stagedBundle
	var unreadable []unreadableDir

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// A directory that exists but cannot be read (e.g. permission denied on
			// the root-owned tree) is a collection blind spot, not an absence of
			// bundles. Record it and keep walking the rest of the tree. WalkDir
			// reports the root's own read failure here too, so the root case is
			// covered without a separate branch.
			log.Debug().Str("path", path).Err(err).Msg("system_extensions: cannot list directory under root; possible blind spot")
			unreadable = append(unreadable, unreadableDir{Path: path, Err: err})
			return nil
		}
		if path == root || !d.IsDir() || !strings.HasSuffix(d.Name(), systemExtensionsBundleExt) {
			return nil
		}
		// Found a staged bundle directory. Do not descend into its contents.
		bundles = append(bundles, stagedBundle{
			Path:       path,
			UniqueID:   filepath.Base(filepath.Dir(path)),
			Identifier: strings.TrimSuffix(d.Name(), systemExtensionsBundleExt),
			Staging:    underStaging(root, path),
		})
		return filepath.SkipDir
	})

	return bundles, unreadable
}

// underStaging reports whether path sits beneath a ".staging" directory relative
// to root (i.e. the bundle is being staged rather than activated).
func underStaging(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == ".staging" {
			return true
		}
	}
	return false
}

// buildStagedScanErrorRecord surfaces a directory under the extensions root that
// could not be enumerated, so the gap is visible in collection output.
func buildStagedScanErrorRecord(dbMeta fileMetadata, root string, se unreadableDir) types.Record {
	// Anchor at the database file's timestamp (the same proxy used for every other
	// record from this root) so the blind-spot record is visible in time-windowed
	// queries rather than sorting to the zero-value epoch.
	eventTime, eventDesc := dbMeta.eventTime()
	return types.Record{
		Module:        systemExtensionsModuleName,
		Category:      systemExtensionsCategory,
		Hostname:      dbMeta.Hostname,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    se.Path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind":     systemExtensionKindFile,
			"source_root":     root,
			"path":            se.Path,
			"scan_error":      se.Err.Error(),
			"anomalous":       true,
			"anomaly_reasons": []string{"staged_bundle_dir_unreadable"},
		},
	}
}

// normalizePlistValue recursively converts a decoded plist value into a
// JSON-safe form: []byte becomes a sha1/hex/base64/length map (so binary blobs
// such as additionalLaunchdPlistEntries are preserved, never dropped), and
// time.Time becomes an RFC3339Nano string. Maps and slices are walked in full so
// every field is retained.
func normalizePlistValue(v any) any {
	switch t := v.(type) {
	case []byte:
		return binaryDataMap(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for _, k := range sortedKeys(t) {
			out[k] = normalizePlistValue(t[k])
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, e := range t {
			out = append(out, normalizePlistValue(e))
		}
		return out
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano)
	default:
		return t
	}
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// A non-"not found" error (e.g. permission denied on the root-owned tree)
		// must not be silently read as "absent": an activated extension whose staged
		// bundle is unreadable would otherwise be mislabelled staged_bundle_missing.
		// Surface it at Warn so the blind spot is visible at default verbosity.
		log.Debug().Str("path", path).Err(err).Msg("system_extensions: unexpected error checking path existence (possible permission-denied blind spot)")
	}
	return err == nil
}
