// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	btmLoginItemsModuleName = "btm_login_items"
	btmLoginItemsCategory   = "system"
	btmLoginItemsRelPath    = "Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm"
	// btmSystemStoreGlobDefault is the modern, system-wide BTM store introduced
	// in macOS 13 (Ventura). It coexists with — and on current macOS supersedes —
	// the per-user backgrounditems.btm file. Multiple versioned files (v9, v13,
	// v16, ...) can be present; older ones are vestigial leftovers from prior OS
	// versions. The store is root-owned, so collection requires root to read it.
	btmSystemStoreGlobDefault = "/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm"
)

type btmLoginItemSourceType string

const (
	btmLoginItemSourceBTMUserFile    btmLoginItemSourceType = "btm_user_file"
	btmLoginItemSourceBTMSystemStore btmLoginItemSourceType = "btm_system_store"
	btmLoginItemSourceUnreconciled   btmLoginItemSourceType = "btm_unreconciled_object"
)

// BTM archive schemas. The legacy per-user file and the modern system store are
// both NSKeyedArchiver plists but use entirely different object graphs.
const (
	btmSchemaLegacy = "legacy_user_file"
	btmSchemaModern = "system_store"
)

const (
	btmLoginItemKindItem      = "item"
	btmLoginItemKindContainer = "container"
	btmLoginItemKindFile      = "file"
	// btmLoginItemKindReference is emitted for archive references that point at
	// an object we could not interpret as a login item, or for bucket members
	// that are not objects at all. These records preserve the raw reference so
	// no evidence is silently dropped.
	btmLoginItemKindReference = "unresolved_reference"
)

type btmLoginItemsModule struct{}

func (btmLoginItemsModule) Name() string { return btmLoginItemsModuleName }
func (btmLoginItemsModule) Description() string {
	return "Collect macOS Background Task Manager login items (BTM) from the system store and legacy per-user files."
}
func (btmLoginItemsModule) Category() string { return btmLoginItemsCategory }

func (btmLoginItemsModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
		collection.LazyServiceBundle,
	}}
}

func init() { registry.Register(btmLoginItemsModule{}) }

var _ registry.Module = btmLoginItemsModule{}

func (m btmLoginItemsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:   btmLoginItemsModuleName,
		Category: btmLoginItemsCategory,
		Hostname: cachedHostname(),
	}, fn)
	return st.Finish(ctx, m.collect(ctx, run, st))
}

// btmRecordCounters maps each data record_kind to its status counter.
var btmRecordCounters = map[string]string{
	btmLoginItemKindItem:      "items_emitted",
	btmLoginItemKindContainer: "containers_emitted",
	btmLoginItemKindFile:      "files_emitted",
	btmLoginItemKindReference: "unresolved_references_emitted",
}

// collect emits the records of every BTM store through st and writes the
// counters to st.
func (m btmLoginItemsModule) collect(ctx context.Context, run *collection.Run, st *collection.Status) error {
	for _, counter := range []string{"stores_count", "stores_excluded", "stores_unparsed_count", "symlinks_excluded",
		"items_emitted", "containers_emitted", "files_emitted", "unresolved_references_emitted",
		collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		st.Add(counter, 0)
	}
	if ctx.Err() != nil {
		log.Debug().Err(ctx.Err()).Msg("btm_login_items: context already cancelled at Stream entry")
		return ctx.Err()
	}
	sha1Handle, err := run.SHA1(m.Name())
	if err != nil {
		return fmt.Errorf("btm_login_items: acquire SHA-1 service: %w", err)
	}
	codeSignHandle, err := run.CodeSign(m.Name())
	if err != nil {
		return fmt.Errorf("btm_login_items: acquire code-signing service: %w", err)
	}
	bundleHandle, err := run.Bundle(m.Name())
	if err != nil {
		return fmt.Errorf("btm_login_items: acquire bundle service: %w", err)
	}

	log.Debug().Msg("btm_login_items: starting collection")

	targets, homeIssues := btmLoginItemTargetsResolver(ctx)
	addHomeDiscovery(st, homeIssues)
	if err := emitHomeDiscoveryFailures(ctx, st, homeIssues); err != nil {
		return err
	}
	st.Add("stores_count", len(targets))
	log.Debug().Int("candidate_targets", len(targets)).Msg("btm_login_items: built target list")

	emit := func(rec types.Record) error {
		if err := st.Emit(rec); err != nil {
			return err
		}
		if kind, _ := rec.Data["record_kind"].(string); btmRecordCounters[kind] != "" {
			st.Add(btmRecordCounters[kind], 1)
		}
		return nil
	}

	var systemUserNames map[string]string
	userNamesLoaded := false

	for _, target := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Debug().Str("path", target.BTMPath).Str("user", target.Username).Msg("btm_login_items: checking artifact")

		fi, err := btmLoginItemsLstat(target.BTMPath)
		if err != nil {
			// A missing artifact is expected (most user homes have no legacy
			// file): an excluded_entry record (R6). Any other access error
			// (e.g. permission denied) is a failed source (R2, OUT-7), so a
			// blind spot is never mistaken for an absence of login items.
			if errors.Is(err, fs.ErrNotExist) {
				log.Debug().Str("path", target.BTMPath).Err(err).Msg("btm_login_items: artifact absent; skipping")
				if err := st.Excluded("stores_excluded", target.BTMPath, "absent"); err != nil {
					return err
				}
				continue
			}
			log.Debug().Str("path", target.BTMPath).Err(err).Msg("btm_login_items: cannot access artifact; emitting error record")
			if err := failOrExcludeBTMStore(ctx, st, target, "lstat", err, nil); err != nil {
				return err
			}
			continue
		}

		meta, raw, readErr := btmLoginItemsReadStore(target.BTMPath, fi)
		eventTime, eventDesc := meta.eventTime()

		var notRead *btmStoreNotReadError
		if errors.As(readErr, &notRead) {
			// The store is not read by design (R18): the file record keeps
			// the Lstat metadata. Except for a symbolic link,
			// evidence_partial marks the missing content.
			log.Debug().Err(readErr).Str("path", target.BTMPath).Str("user", target.Username).Msg("btm_login_items: store content not read; emitting file record")
			if err := emit(buildBTMUnreadStoreRecord(target, meta, eventTime, eventDesc, notRead)); err != nil {
				return err
			}
			if notRead.isSymlink() {
				// The link counts in symlinks_excluded. It is not an issue
				// and does not set partial.
				st.Add("symlinks_excluded", 1)
			}
			continue
		}
		if readErr != nil {
			// The store could not be read: a failed source (R2, OUT-7).
			log.Debug().Err(readErr).Str("path", target.BTMPath).Str("user", target.Username).Msg("btm_login_items: cannot read artifact; emitting error record")
			if err := failOrExcludeBTMStore(ctx, st, target, "read", readErr, &meta); err != nil {
				return err
			}
			continue
		}
		parsed, parseErr := parseBTMBytes(target.BTMPath, raw)
		if parseErr != nil {
			// The file record keeps all bytes of the store, so no evidence is
			// lost (R4): a neutral count, not partial.
			log.Debug().Str("path", target.BTMPath).Str("user", target.Username).Msg("btm_login_items: failed to parse artifact; emitting error record")
			rec := buildBTMLoginItemsErrorRecord(target, meta, eventTime, eventDesc, parseErr, raw)
			if err := emit(rec); err != nil {
				return err
			}
			st.Add("stores_unparsed_count", 1)
			continue
		}

		var records []types.Record
		switch parsed.Schema {
		case btmSchemaModern:
			if !userNamesLoaded {
				userNamesLoaded = true
				var namesErr error
				systemUserNames, namesErr = btmUserNameResolver(ctx)
				if namesErr != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					// The records keep their GeneratedUID. A failed account-name
					// lookup is enrichment and does not set partial.
					st.Issue(collection.Issue{Kind: "enrichment", Error: btmGeneratedUIDSource + " " + btmGeneratedUIDStage + ": " + namesErr.Error()})
				}
			}
			records = buildModernBTMRecords(target, meta, eventTime, eventDesc, parsed.Modern, systemUserNames)
		case btmSchemaLegacy:
			archive := parsed.Legacy
			if len(archive.UnreconciledItems) > 0 || len(archive.UnreconciledContainers) > 0 {
				log.Debug().Str("path", target.BTMPath).Int("unreconciled_items", len(archive.UnreconciledItems)).Int("unreconciled_containers", len(archive.UnreconciledContainers)).Str("user", target.Username).Msg("btm_login_items: archive has unreconciled objects")
			}
			records = buildBTMLoginItemRecords(target, meta, eventTime, eventDesc, archive)
		default:
			// parseBTMBytes only ever returns the legacy or modern schema today;
			// this branch is defensive. If it is ever reached, emit an error
			// record rather than dropping the artifact silently.
			log.Debug().Str("path", target.BTMPath).Msg("btm_login_items: unknown archive schema; emitting error record")
			schemaErr := fmt.Errorf("unknown archive schema %q", parsed.Schema)
			st.Add("stores_unparsed_count", 1)
			records = []types.Record{buildBTMLoginItemsErrorRecord(target, meta, eventTime, eventDesc, schemaErr, raw)}
		}
		for i := range records {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := enrichBTMLoginItemSigning(ctx, &records[i], sha1Handle, codeSignHandle, bundleHandle); err != nil {
				return err
			}
			if err := emit(records[i]); err != nil {
				return err
			}
		}

		log.Debug().Int("records", len(records)).Str("user", target.Username).Msg("btm_login_items: collected records")
	}

	log.Debug().Int("targets_processed", len(targets)).Msg("btm_login_items: collection complete")
	return nil
}

// btmGeneratedUIDSource names the tool in the account-name lookup issue.
const btmGeneratedUIDSource = "dscl"

// btmGeneratedUIDStage names the lookup in the enrichment issue.
const btmGeneratedUIDStage = "list GeneratedUID"

type btmLoginItemTarget struct {
	Home         string
	BTMPath      string
	Username     string
	Kind         btmLoginItemSourceType
	StoreVersion string
}

// btmLoginItemTargetsResolver returns the legacy store in every discovered user
// home plus the modern system stores, and the home-discovery issues. It is a
// test injection point: tests swap it for fixture stores and restore it with
// t.Cleanup, so those tests must not call t.Parallel().
var btmLoginItemTargetsResolver = func(ctx context.Context) ([]btmLoginItemTarget, []dsclDiscoveryIssue) {
	var targets []btmLoginItemTarget
	seen := make(map[string]struct{})

	addLegacy := func(home string, username string) {
		home = strings.TrimSpace(home)
		if home == "" {
			return
		}
		home = filepath.Clean(home)
		btmPath := filepath.Join(home, btmLoginItemsRelPath)
		if _, ok := seen[btmPath]; ok {
			return
		}
		seen[btmPath] = struct{}{}
		targets = append(targets, btmLoginItemTarget{
			Home:     home,
			BTMPath:  btmPath,
			Username: username,
			Kind:     btmLoginItemSourceBTMUserFile,
		})
	}

	addSystem := func(glob string) {
		matches, err := filepath.Glob(glob)
		if err != nil {
			log.Debug().Err(err).Msg("btm_login_items: invalid system store glob")
			return
		}
		slices.Sort(matches)
		for _, path := range matches {
			path = filepath.Clean(path)
			if _, ok := seen[path]; ok {
				continue
			}
			seen[path] = struct{}{}
			targets = append(targets, btmLoginItemTarget{
				BTMPath:      path,
				Kind:         btmLoginItemSourceBTMSystemStore,
				StoreVersion: btmStoreVersionFromPath(path),
			})
		}
	}

	// The account name comes from the directory service only: "" for a
	// home with no account record (ACQ-6).
	homes, issues := userHomes(ctx)
	for _, uh := range homes {
		addLegacy(uh.Home, uh.Username)
	}
	addSystem(btmSystemStoreGlobDefault)

	return targets, issues
}

// Test seams of the macOS protected-path rule. btmLoginItemsLstat and
// btmLoginItemsReadStore are the lstat and the read of one store.
// btmLoginItemsEntryFlags and btmLoginItemsRootWithFullDiskAccess run only
// after an EPERM (collection.MacOSProtectionFor).
var (
	btmLoginItemsLstat                  = os.Lstat
	btmLoginItemsReadStore              = readBTMStoreWithMetadata
	btmLoginItemsEntryFlags             = collection.EntryFlags
	btmLoginItemsRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

var btmStoreVersionRe = regexp.MustCompile(`BackgroundItems-v(\d+)\.btm$`)

func btmStoreVersionFromPath(path string) string {
	if m := btmStoreVersionRe.FindStringSubmatch(filepath.Base(path)); len(m) == 2 {
		return m[1]
	}
	return ""
}

type parsedBTMLoginItem struct {
	Container       parsedBTMContainer
	Item            parsedBTMItem
	Archive         btmArchiveSummary
	MatchIssue      string
	SourceType      btmLoginItemSourceType
	RecordKind      string
	SeenInContainer bool
	SeenAsItem      bool
}

type parsedBTMArchive struct {
	Summary                btmArchiveSummary
	Items                  []parsedBTMLoginItem
	UnreconciledItems      []parsedBTMItem
	UnreconciledContainers []parsedBTMContainer
	UnresolvedRefs         []parsedBTMUnresolvedRef
}

// parsedBTMUnresolvedRef captures a container reference whose target object is
// not a parseable BackgroundItem (a different class, or out of range). It is
// emitted as its own record so the dangling reference is never silently lost.
type parsedBTMUnresolvedRef struct {
	Container parsedBTMContainer
	ItemUID   int
	Raw       any
}

type btmArchiveSummary struct {
	Archiver    string
	Version     int64
	ObjectCount int
	Top         map[string]any
	// StoreTop is the full $top view for the store record: only objects
	// that have their own record (BackgroundItems, containers) are uid
	// references, so root-only values stay in the output once.
	StoreTop   map[string]any
	FileSHA1   string
	FileLength int
}

// storeMap is toMap with the full $top view, for the one store record.
func (s btmArchiveSummary) storeMap() map[string]any {
	out := s.toMap()
	if len(s.StoreTop) > 0 {
		out["top"] = s.StoreTop
	}
	return out
}

func (s btmArchiveSummary) toMap() map[string]any {
	out := map[string]any{
		"object_count": s.ObjectCount,
		"file_sha1":    s.FileSHA1,
		"file_length":  s.FileLength,
	}
	if s.Archiver != "" {
		out["archiver"] = s.Archiver
	}
	if s.Version != 0 {
		out["version"] = s.Version
	}
	if len(s.Top) > 0 {
		out["top"] = s.Top
	}
	return out
}

type parsedBTMContainer struct {
	ObjectIndex                int
	Identifier                 string
	UserElection               int64
	EnabledState               string
	EnabledKnown               bool
	Enabled                    bool
	InternalItemUIDs           []int
	UnexpectedInternalItemRefs []map[string]any
	Raw                        map[string]any
}

type parsedBTMItem struct {
	ObjectIndex  int
	Identifier   string
	Type         int64
	Path         string
	Name         string
	Bookmark     bookmarkMeta
	ContainerUID int
	Raw          map[string]any
}

type archiveRef struct {
	Index int
	Value any
	Raw   any
}

// failOrExcludeBTMStore records a store whose stage failed with err. A
// store that macOS protects (macOSProtectionBelow) is an excluded_entry.
// meta is the file metadata of the store, or nil before its lstat; the
// excluded_entry keeps it as file when the denied path is the store. A read
// error that kept a prefix of the store stays a failure, so that the
// failure keeps the bytes. Any other error is a failed source, with
// uf_datavault_error when Kangal could not read the file flags.
func failOrExcludeBTMStore(ctx context.Context, st *collection.Status, target btmLoginItemTarget, stage string, err error, meta *fileMetadata) error {
	failure := btmStoreFailure(target, stage, err, meta)
	if failure.Fields["raw_btm_truncated"] == true {
		return st.Fail(failure)
	}
	protection, denied, ok := macOSProtectionBelow(ctx, err, target.BTMPath, target.Home, btmLoginItemsEntryFlags, btmLoginItemsRootWithFullDiskAccess)
	if !ok {
		maps.Copy(failure.Fields, protection.FailureFields())
		return st.Fail(failure)
	}
	read := collection.ProtectedRead{Path: denied, Username: target.Username, Stage: stage, Error: err.Error()}
	if meta != nil && denied == target.BTMPath {
		read.File = meta.toMap()
	}
	exclusion := protection.Exclusion(read)
	// The excluded_entry keeps the store keys that the failure would keep.
	for _, key := range []string{"source_type", "source_home", "btm_store_version"} {
		if value, ok := failure.Fields[key]; ok {
			exclusion.Fields[key] = value
		}
	}
	return st.Exclude(exclusion)
}

// btmStoreFailure returns the failure of a store that the run cannot access
// or read (R1, R2). The collection_error record keeps the account of the
// store, its source_type, source_home, btm_store_version and, when lstat
// worked, the file metadata (R10).
func btmStoreFailure(target btmLoginItemTarget, stage string, err error, meta *fileMetadata) collection.Failure {
	sourceType := target.Kind
	if sourceType == "" {
		sourceType = btmLoginItemSourceBTMUserFile
	}
	fields := map[string]any{"source_type": string(sourceType)}
	if target.Home != "" {
		fields["source_home"] = target.Home
	}
	if target.StoreVersion != "" {
		fields["btm_store_version"] = target.StoreVersion
	}
	if meta != nil {
		fields["file"] = meta.toMap()
	}
	var readErr *btmStoreReadError
	if errors.As(err, &readErr) && len(readErr.Prefix) > 0 {
		// Keep the bytes read before the error (R16).
		fields["raw_btm_truncated"] = true
		fields["raw_btm_prefix_sha1"] = sha1Sum(readErr.Prefix)
		fields["raw_btm_prefix_base64"] = base64.StdEncoding.EncodeToString(readErr.Prefix)
	}
	return collection.Failure{Source: target.BTMPath, Path: target.BTMPath, Stage: stage, Err: err, Username: target.Username, Fields: fields}
}

func buildBTMLoginItemsErrorRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, parseErr error, raw []byte) types.Record {
	fields := map[string]any{
		"parse_error":    parseErr.Error(),
		"raw_btm_sha1":   sha1Sum(raw),
		"raw_btm_base64": base64.StdEncoding.EncodeToString(raw),
	}
	return buildBTMFileRecord(target, meta, eventTime, eventDesc, fields)
}

// buildBTMUnreadStoreRecord returns the file record of a store that Kangal
// does not read by design (R18). The record has the Lstat metadata only.
// Kangal does not follow a symbolic link, by design: the metadata of the
// link is the evidence, so that record is complete, as in
// tal_apps_relaunch. For every other store evidence_partial is true.
func buildBTMUnreadStoreRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, notRead *btmStoreNotReadError) types.Record {
	fields := map[string]any{"read_error": notRead.Error()}
	if !notRead.isSymlink() {
		fields["evidence_partial"] = true
	}
	if notRead.Issue != "" {
		fields["integrity_issues"] = []string{notRead.Issue}
	}
	return buildBTMFileRecord(target, meta, eventTime, eventDesc, fields)
}

// buildBTMFileRecord returns a file record for the store of target with the
// target fields, the Lstat metadata and fields.
func buildBTMFileRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, fields map[string]any) types.Record {
	sourceType := target.Kind
	if sourceType == "" {
		sourceType = btmLoginItemSourceBTMUserFile
	}
	data := map[string]any{
		"path":        target.BTMPath,
		"source_type": string(sourceType),
		"record_kind": btmLoginItemKindFile,
		"file":        meta.toMap(),
	}
	if target.Home != "" {
		data["source_home"] = target.Home
	}
	if target.StoreVersion != "" {
		data["btm_store_version"] = target.StoreVersion
	}
	maps.Copy(data, fields)
	username := target.Username
	if username == "" && target.Home == "" { // a home with no account names no user (ACQ-6)
		username = meta.OwnerUser
	}
	return types.Record{
		Module:        btmLoginItemsModuleName,
		Category:      btmLoginItemsCategory,
		Hostname:      meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    target.BTMPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func buildBTMLoginItemRecords(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, archive parsedBTMArchive) []types.Record {
	records := make([]types.Record, 0, 1+len(archive.Items)+len(archive.UnreconciledItems)+len(archive.UnreconciledContainers)+len(archive.UnresolvedRefs))
	records = append(records, buildBTMFileRecord(target, meta, eventTime, eventDesc, map[string]any{"archive": archive.Summary.storeMap()}))
	for _, item := range archive.Items {
		records = append(records, buildBTMLoginItemRecord(target, meta, eventTime, eventDesc, item))
	}
	for _, item := range archive.UnreconciledItems {
		records = append(records, buildBTMLoginItemRecord(target, meta, eventTime, eventDesc, parsedBTMLoginItem{
			Item:            item,
			Archive:         archive.Summary,
			SourceType:      btmLoginItemSourceUnreconciled,
			RecordKind:      btmLoginItemKindItem,
			SeenAsItem:      true,
			SeenInContainer: false,
			MatchIssue:      "background item object was not referenced by any container",
		}))
	}
	for _, container := range archive.UnreconciledContainers {
		records = append(records, buildBTMLoginItemRecord(target, meta, eventTime, eventDesc, parsedBTMLoginItem{
			Container:       container,
			Archive:         archive.Summary,
			SourceType:      btmLoginItemSourceUnreconciled,
			RecordKind:      btmLoginItemKindContainer,
			SeenAsItem:      false,
			SeenInContainer: true,
			MatchIssue:      "container did not reference any background item objects",
		}))
	}
	for _, ref := range archive.UnresolvedRefs {
		records = append(records, buildBTMUnresolvedRefRecord(target, meta, eventTime, eventDesc, archive.Summary, ref))
	}
	return records
}

func buildBTMUnresolvedRefRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, summary btmArchiveSummary, ref parsedBTMUnresolvedRef) types.Record {
	data := map[string]any{
		"source_type":            string(btmLoginItemSourceUnreconciled),
		"record_kind":            btmLoginItemKindReference,
		"container_id":           ref.Container.Identifier,
		"referenced_item_uid":    ref.ItemUID,
		"source_mismatch_reason": "container referenced an object that is not a parseable BackgroundItem",
		"canonical_source_path":  canonicalPath(target.BTMPath),
		"file":                   meta.toMap(),
		"archive":                summary.toMap(),
		"container":              ref.Container.Raw,
		"seen_in_container":      true,
		"seen_as_item":           false,
	}
	if ref.Raw != nil {
		data["referenced_object"] = ref.Raw
	}
	if target.Home != "" {
		data["source_home"] = target.Home
	}
	username := target.Username
	if username == "" && target.Home == "" { // a home with no account names no user (ACQ-6)
		username = meta.OwnerUser
	}
	return types.Record{
		Module:        btmLoginItemsModuleName,
		Category:      btmLoginItemsCategory,
		Hostname:      meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    target.BTMPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func buildBTMLoginItemRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, item parsedBTMLoginItem) types.Record {
	if item.SourceType == "" {
		item.SourceType = btmLoginItemSourceBTMUserFile
	}
	if item.RecordKind == "" {
		item.RecordKind = btmLoginItemKindItem
	}
	matchFingerprint := btmLoginItemFingerprint(item.Container, item.Item)
	data := map[string]any{
		"source_type":           string(item.SourceType),
		"record_kind":           item.RecordKind,
		"canonical_source_path": canonicalPath(target.BTMPath),
		"file":                  meta.toMap(),
		"archive":               item.Archive.toMap(),
		"seen_in_container":     item.SeenInContainer,
		"seen_as_item":          item.SeenAsItem,
	}
	// Only emit container-derived fields when the record was actually seen in a
	// container. Otherwise the zero-value container would leak misleading state
	// onto unreconciled items: user_election 0 maps to "enabled" and
	// enabled_state "" is not one of the documented enabled/disabled/unknown values.
	if item.SeenInContainer {
		data["container_id"] = item.Container.Identifier
		data["user_election"] = item.Container.UserElection
		data["enabled_state"] = item.Container.EnabledState
		data["container"] = item.Container.Raw
	}
	// Likewise, only emit item-derived fields when a BackgroundItem object was
	// present, so unreconciled containers don't carry item_type 0 / empty path.
	if item.SeenAsItem {
		data["path"] = item.Item.Path
		data["name"] = item.Item.Name
		data["item_id"] = item.Item.Identifier
		data["item_type"] = item.Item.Type
		data["item"] = item.Item.Raw
	}
	if target.Home != "" {
		data["source_home"] = target.Home
	}
	if matchFingerprint != "" {
		data["match_fingerprint"] = matchFingerprint
	}
	if item.MatchIssue != "" {
		data["source_mismatch_reason"] = item.MatchIssue
	}
	if item.Container.EnabledKnown {
		data["enabled"] = item.Container.Enabled
		data["autorun"] = item.Container.Enabled
		data["enabled_source"] = "btm_user_election"
	}
	if item.Item.Bookmark.Length > 0 {
		data["bookmark"] = item.Item.Bookmark.toMap()
	}
	if len(item.Container.UnexpectedInternalItemRefs) > 0 {
		data["unexpected_internal_item_refs"] = item.Container.UnexpectedInternalItemRefs
	}

	username := target.Username
	if username == "" && target.Home == "" { // a home with no account names no user (ACQ-6)
		username = meta.OwnerUser
	}
	return types.Record{
		Module:        btmLoginItemsModuleName,
		Category:      btmLoginItemsCategory,
		Hostname:      meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    target.BTMPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// btmParseResult is a discriminated result distinguishing the two BTM schemas.
// Exactly one of Legacy / Modern is populated, indicated by Schema.
type btmParseResult struct {
	Schema string
	Legacy parsedBTMArchive
	Modern parsedModernStore
}

// btmStoreNotReadError reports a store that Kangal does not read by design
// (R18): a symbolic link, a file that is not regular, or a file that changed
// between Lstat and open. Issue is the integrity_issues value.
type btmStoreNotReadError struct {
	Issue  string
	Reason string
}

func (e *btmStoreNotReadError) Error() string { return e.Reason }

// isSymlink reports whether the store is a symbolic link.
func (e *btmStoreNotReadError) isSymlink() bool { return e.Issue == "symbolic_link" }

// readBTMStoreWithMetadata returns the metadata of the store at path and
// its content (see readBTMStore). lstat is the Lstat baseline of the
// caller. For a symbolic link, the metadata keeps the link target or the
// Readlink error. A link that is not the same link after the Readlink is
// opened_file_mismatch: the metadata of the baseline is then not the
// metadata of the path.
func readBTMStoreWithMetadata(path string, lstat os.FileInfo) (fileMetadata, []byte, error) {
	meta, changed := buildFileMetadataSame(path, lstat)
	if changed != nil {
		return meta, nil, &btmStoreNotReadError{Issue: "opened_file_mismatch", Reason: fmt.Sprintf("store %s changed after lstat; content not read: %v", path, changed)}
	}
	raw, err := readBTMStore(path, lstat)
	if err == nil {
		// readBTMStore read the whole file of the lstat baseline, so the
		// file object can carry its SHA-1 (as archive.file_sha1 does).
		meta.SHA1 = sha1Sum(raw)
	}
	return meta, raw, err
}

// readBTMStore reads the store at path. lstat is the Lstat baseline of the
// caller. A per-user store is user-writable and Kangal reads it as root, so
// the read applies R18 through safefile, as tal_apps_relaunch does: it does
// not follow a symbolic link, it does not open a FIFO or a device, and it
// reads the whole file. safefile.ReadRegularSame
// checks that the entry is the file of the caller's Lstat baseline before
// it reads a byte, so a prefix kept after a read error comes from that
// file. A store that Kangal does not read by design returns
// *btmStoreNotReadError. Other errors are read failures. A read failure after some bytes returns
// *btmStoreReadError, which keeps these bytes.
func readBTMStore(path string, lstat os.FileInfo) ([]byte, error) {
	switch {
	case lstat.Mode()&os.ModeSymlink != 0:
		return nil, &btmStoreNotReadError{Issue: "symbolic_link", Reason: fmt.Sprintf("store %s is a symbolic link; content not read", path)}
	case !lstat.Mode().IsRegular():
		return nil, &btmStoreNotReadError{Issue: "non_regular_file", Reason: fmt.Sprintf("store %s is not a regular file; content not read", path)}
	}
	raw, fi, err := safefile.ReadAllSame(path, lstat)
	return checkBTMStoreRead(path, lstat, raw, fi, err)
}

// btmStoreReadError reports a read that failed after the open. Prefix keeps
// the bytes that Kangal read before the error (R16).
type btmStoreReadError struct {
	Prefix []byte
	Err    error
}

func (e *btmStoreReadError) Error() string { return e.Err.Error() }
func (e *btmStoreReadError) Unwrap() error { return e.Err }

// checkBTMStoreRead maps the result of safefile.ReadRegularSame for the
// store at path to the result of readBTMStore. lstat is the Lstat baseline
// of the caller. The caller saw a regular file, so a symbolic link or
// another file here means that the path changed after that Lstat:
// opened_file_mismatch. A file info that is not the file of lstat is
// opened_file_mismatch too, also after a failed read, so no byte of another
// file is kept.
func checkBTMStoreRead(path string, lstat os.FileInfo, raw []byte, fi os.FileInfo, err error) ([]byte, error) {
	var notRegular *safefile.NotRegularError
	switch {
	case errors.As(err, &notRegular) && notRegular.IsSymlink(), errors.Is(err, unix.ELOOP):
		return nil, &btmStoreNotReadError{Issue: "opened_file_mismatch", Reason: fmt.Sprintf("store %s became a symbolic link after lstat; content not read", path)}
	case errors.Is(err, safefile.ErrFileChanged), errors.Is(err, safefile.ErrLinkChanged),
		fi != nil && !safefile.SameFile(lstat, fi), err == nil && fi == nil:
		return nil, &btmStoreNotReadError{Issue: "opened_file_mismatch", Reason: fmt.Sprintf("store %s changed between lstat and open; content not read", path)}
	case errors.As(err, &notRegular):
		return nil, &btmStoreNotReadError{Issue: "non_regular_file", Reason: fmt.Sprintf("store %s is not a regular file after lstat; content not read", path)}
	case err != nil && len(raw) > 0:
		return nil, &btmStoreReadError{Prefix: raw, Err: err}
	case err != nil:
		return nil, err
	}
	return raw, nil
}

// parseBTMBytes decodes the raw bytes of the store at path.
func parseBTMBytes(path string, raw []byte) (btmParseResult, error) {
	var archive map[string]any
	if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&archive); err != nil {
		return btmParseResult{}, fmt.Errorf("decode btm plist %s: %w", path, err)
	}

	objectsRaw, ok := archive["$objects"].([]any)
	if !ok {
		return btmParseResult{}, fmt.Errorf("parse btm plist %s: missing $objects array", path)
	}
	top, ok := archive["$top"].(map[string]any)
	if !ok {
		return btmParseResult{}, fmt.Errorf("parse btm plist %s: missing $top dictionary", path)
	}
	// The legacy per-user file roots at $top.root; the modern system store roots
	// at $top.store (and carries the BTM schema version in $top.version).
	// If $top.store is present but nil (malformed plist), treat the archive as
	// unreadable rather than silently producing an empty modern parse.
	rootRef, modernRoot := top["store"]
	if modernRoot && rootRef == nil {
		return btmParseResult{}, fmt.Errorf("parse btm plist %s: $top.store is nil", path)
	}
	if !modernRoot {
		rootRef, ok = top["root"]
		if !ok {
			return btmParseResult{}, fmt.Errorf("parse btm plist %s: missing $top.root and $top.store", path)
		}
	}

	summary := btmArchiveSummary{
		Archiver:    stringFromAny(archive["$archiver"]),
		Version:     toInt64(archive["$version"]),
		ObjectCount: len(objectsRaw),
		Top:         normalizeArchiveMap(top, objectsRaw, allArchiveObjects(objectsRaw)),
		FileSHA1:    sha1Sum(raw),
		FileLength:  len(raw),
	}

	rootObj := objectMap(resolveObj(rootRef, objectsRaw))

	// Modern system store (macOS 13+): a Storage object keyed by user UUID,
	// rooted at $top.store with itemsByUserIdentifier on the Storage object.
	if _, hasItems := rootObj["itemsByUserIdentifier"]; modernRoot || hasItems {
		return btmParseResult{
			Schema: btmSchemaModern,
			Modern: parseBTMModernStore(rootObj, top, objectsRaw, summary, toInt64(top["version"])),
		}, nil
	}

	// Legacy per-user store: backgroundItems -> allContainers -> BackgroundItem.
	backgroundItemsObj, ok := keyedArchiveDictValue(rootObj, objectsRaw, "backgroundItems")
	if !ok {
		return btmParseResult{}, fmt.Errorf("parse btm plist %s: missing backgroundItems key", path)
	}
	backgroundItems := objectMap(resolveObj(backgroundItemsObj, objectsRaw))

	result := parsedBTMArchive{Summary: summary}
	containerRefs := collectionMemberRefs(backgroundItems["allContainers"], objectsRaw)
	// Each BackgroundItem and each container has its own record, so another
	// view shows it as a uid reference only.
	owned := backgroundItemIndexes(objectsRaw)
	for _, containerRef := range containerRefs {
		if containerRef.Index >= 0 {
			owned[containerRef.Index] = true
		}
	}
	result.Summary.StoreTop = normalizeArchiveMap(top, objectsRaw, maps.Clone(owned))
	allItems := collectBTMItems(objectsRaw, owned)
	seenItems := map[int]struct{}{}
	for _, containerRef := range containerRefs {
		if containerRef.Index < 0 {
			result.UnreconciledContainers = append(result.UnreconciledContainers, parsedBTMContainer{
				ObjectIndex: -1,
				Raw: map[string]any{
					"unexpected_container_ref": normalizeArchiveValue(containerRef.Raw, objectsRaw, maps.Clone(owned)),
				},
			})
			continue
		}
		container := parseBTMContainer(containerRef.Index, objectMap(containerRef.Value), objectsRaw, owned)
		matched := 0
		for _, itemUID := range container.InternalItemUIDs {
			item, ok := allItems[itemUID]
			if !ok {
				// The container references an object that is not a parseable
				// BackgroundItem. Surface the dangling reference (with the raw
				// object it points at) rather than dropping it.
				var raw any
				if itemUID >= 0 && itemUID < len(objectsRaw) {
					visited := maps.Clone(owned)
					visited[itemUID] = true
					raw = normalizeArchiveValue(objectsRaw[itemUID], objectsRaw, visited)
				}
				result.UnresolvedRefs = append(result.UnresolvedRefs, parsedBTMUnresolvedRef{
					Container: container,
					ItemUID:   itemUID,
					Raw:       raw,
				})
				continue
			}
			item.ContainerUID = container.ObjectIndex
			result.Items = append(result.Items, parsedBTMLoginItem{
				Container:       container,
				Item:            item,
				Archive:         result.Summary,
				SourceType:      btmLoginItemSourceBTMUserFile,
				RecordKind:      btmLoginItemKindItem,
				SeenInContainer: true,
				SeenAsItem:      true,
			})
			seenItems[itemUID] = struct{}{}
			matched++
		}
		if matched == 0 && len(container.InternalItemUIDs) == 0 {
			result.UnreconciledContainers = append(result.UnreconciledContainers, container)
		}
	}
	for _, idx := range sortedIntKeys(allItems) {
		if _, ok := seenItems[idx]; ok {
			continue
		}
		result.UnreconciledItems = append(result.UnreconciledItems, allItems[idx])
	}

	return btmParseResult{Schema: btmSchemaLegacy, Legacy: result}, nil
}

// =============================================================================
// Modern system store (macOS 13+): Storage -> itemsByUserIdentifier -> ItemRecord
// =============================================================================

type parsedModernStore struct {
	Summary       btmArchiveSummary
	SchemaVersion int64
	Items         []parsedModernItem
	Anomalies     []parsedModernAnomaly
}

// parsedModernAnomaly captures something in the modern store that is not a
// well-formed item: a bucket member that is not an object, or a structural
// inconsistency such as a key/value count mismatch. Each one is emitted as a
// record so nothing is silently dropped.
type parsedModernAnomaly struct {
	UserUUID string
	Index    int
	Reason   string
	Raw      any
}

type parsedModernItem struct {
	UserUUID string
	Index    int
	Record   modernItemRecord
}

type modernItemRecord struct {
	ObjectIndex         int
	Class               string
	UUID                string
	Identifier          string
	Name                string
	DeveloperName       string
	TeamID              string
	BundleID            string
	Container           string
	URL                 string
	Path                string
	ExecutablePath      string
	Type                int64
	Disposition         int64
	Flags               int64
	Generation          int64
	Items               []string
	AssociatedBundleIDs []string
	ProgramArguments    []string
	Bookmark            bookmarkMeta
	Raw                 map[string]any
}

func parseBTMModernStore(rootObj, top map[string]any, objects []any, summary btmArchiveSummary, schemaVersion int64) parsedModernStore {
	store := parsedModernStore{Summary: summary, SchemaVersion: schemaVersion}

	dict := objectMap(resolveObj(rootObj["itemsByUserIdentifier"], objects))
	keyRefs := collectionMemberRefs(dict["NS.keys"], objects)
	valRefs := collectionMemberRefs(dict["NS.objects"], objects)
	// A key/value count mismatch is a structural inconsistency. Record it rather
	// than silently iterating only the shorter of the two.
	if len(keyRefs) != len(valRefs) {
		store.Anomalies = append(store.Anomalies, parsedModernAnomaly{
			Reason: fmt.Sprintf("itemsByUserIdentifier key/value count mismatch: %d keys, %d value buckets", len(keyRefs), len(valRefs)),
		})
	}
	n := min(len(keyRefs), len(valRefs))
	// Each item record has its own record, so another view shows it as a
	// uid reference only.
	owned := map[int]bool{}
	for i := range n {
		for _, itemRef := range collectionMemberRefs(valRefs[i].Value, objects) {
			if itemRef.Index >= 0 {
				owned[itemRef.Index] = true
			}
		}
	}
	store.Summary.StoreTop = normalizeArchiveMap(top, objects, maps.Clone(owned))
	for i := range n {
		userUUID := archiveString(keyRefs[i].Value)
		itemRefs := collectionMemberRefs(valRefs[i].Value, objects)
		for j, itemRef := range itemRefs {
			// Every member of a per-user bucket is an item record. We do not
			// filter on class name ("ItemRecord") or item type: a future macOS
			// may rename the class or add types, and dropping unrecognized
			// objects would silently lose evidence. The decoded class name is
			// preserved in the raw snapshot for analyst review.
			itemObj := objectMap(itemRef.Value)
			if len(itemObj) == 0 {
				// archiveString returns "" for nil and for the NSKeyedArchiver
				// "$null" sentinel. A nil/$null entry is benign padding; any
				// other non-object value is an anomaly we surface as a record.
				if archiveString(itemRef.Value) != "" {
					store.Anomalies = append(store.Anomalies, parsedModernAnomaly{
						UserUUID: userUUID,
						Index:    j,
						Reason:   "user bucket member is not an object",
						Raw:      normalizeArchiveValue(itemRef.Value, objects, maps.Clone(owned)),
					})
				}
				continue
			}
			store.Items = append(store.Items, parsedModernItem{
				UserUUID: userUUID,
				Index:    j,
				Record:   parseModernItemRecord(itemRef.Index, itemObj, objects, owned),
			})
		}
	}
	return store
}

func parseModernItemRecord(idx int, m map[string]any, objects []any, owned map[int]bool) modernItemRecord {
	rec := modernItemRecord{
		ObjectIndex:         idx,
		Class:               classNameForObject(m, objects),
		UUID:                decodeNSUUID(resolveObj(m["uuid"], objects)),
		Identifier:          archiveString(resolveObj(m["identifier"], objects)),
		Name:                archiveString(resolveObj(m["name"], objects)),
		DeveloperName:       archiveString(resolveObj(m["developerName"], objects)),
		TeamID:              archiveString(resolveObj(m["teamIdentifier"], objects)),
		BundleID:            archiveString(resolveObj(m["bundleIdentifier"], objects)),
		Container:           archiveString(resolveObj(m["container"], objects)),
		ExecutablePath:      archiveString(resolveObj(m["executablePath"], objects)),
		Type:                toInt64(m["type"]),
		Disposition:         toInt64(m["disposition"]),
		Flags:               toInt64(m["flags"]),
		Generation:          toInt64(m["generation"]),
		URL:                 decodeNSURL(resolveObj(m["url"], objects), objects),
		Items:               decodeArchiveStringArray(m["items"], objects),
		AssociatedBundleIDs: decodeArchiveStringArray(m["associatedBundleIdentifiers"], objects),
		ProgramArguments:    decodeArchiveStringArray(m["programArguments"], objects),
		Bookmark:            decodeBookmark(resolveObj(m["bookmark"], objects), objects),
		Raw:                 archiveObjectFields(idx, m, objects, owned),
	}
	// data.path must be a real filesystem path: it is handed to codesign and is
	// read by analysts as a path. The item's url/executablePath/bookmark are
	// path-bearing, but `items` holds child bundle identifiers (e.g.
	// "com.example.helper"), which must not leak into path. Each candidate is
	// validated as an absolute path; bundle IDs stay in data.items only.
	rec.Path = pathFromFileURL(rec.URL)
	if rec.Path == "" {
		if p := pathFromFileURL(rec.ExecutablePath); p != "" {
			rec.Path = p
		} else if p := firstFilesystemPath(rec.Items); p != "" {
			rec.Path = p
		} else if p := pathFromFileURL(rec.Bookmark.Path); p != "" {
			rec.Path = p
		}
	}
	if rec.Name == "" {
		rec.Name = itemNameFromPath(rec.Path)
	}
	return rec
}

func buildModernBTMRecords(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, store parsedModernStore, userNames map[string]string) []types.Record {
	records := make([]types.Record, 0, 1+len(store.Items)+len(store.Anomalies))
	records = append(records, buildBTMFileRecord(target, meta, eventTime, eventDesc, map[string]any{"archive": store.Summary.storeMap()}))
	for _, item := range store.Items {
		records = append(records, buildModernBTMRecord(target, meta, eventTime, eventDesc, store, item, userNames))
	}
	for _, anomaly := range store.Anomalies {
		records = append(records, buildModernBTMAnomalyRecord(target, meta, eventTime, eventDesc, store, anomaly, userNames))
	}
	return records
}

func buildModernBTMAnomalyRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, store parsedModernStore, anomaly parsedModernAnomaly, userNames map[string]string) types.Record {
	username := userNames[strings.ToUpper(anomaly.UserUUID)]
	scope := btmUserScope(anomaly.UserUUID, username)
	data := map[string]any{
		"source_type":            string(btmLoginItemSourceUnreconciled),
		"record_kind":            btmLoginItemKindReference,
		"source_mismatch_reason": anomaly.Reason,
		"canonical_source_path":  canonicalPath(target.BTMPath),
		"btm_store_version":      target.StoreVersion,
		"file":                   meta.toMap(),
		"archive":                store.Summary.toMap(),
		"seen_in_container":      false,
		"seen_as_item":           false,
	}
	if store.SchemaVersion != 0 {
		data["btm_schema_version"] = store.SchemaVersion
	}
	if anomaly.UserUUID != "" {
		data["btm_user_uuid"] = anomaly.UserUUID
		data["btm_user_scope"] = scope
		data["bucket_position"] = anomaly.Index
	}
	if anomaly.Raw != nil {
		data["referenced_object"] = anomaly.Raw
	}
	if username == "" {
		username = scope
	}
	return types.Record{
		Module:        btmLoginItemsModuleName,
		Category:      btmLoginItemsCategory,
		Hostname:      meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    target.BTMPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func buildModernBTMRecord(target btmLoginItemTarget, meta fileMetadata, eventTime time.Time, eventDesc string, store parsedModernStore, item parsedModernItem, userNames map[string]string) types.Record {
	rec := item.Record
	enabled := rec.Disposition&btmDispositionEnabled != 0
	enabledState := enabledStateFromBool(enabled)

	username := userNames[strings.ToUpper(item.UserUUID)]
	scope := btmUserScope(item.UserUUID, username)

	data := map[string]any{
		"source_type":           string(btmLoginItemSourceBTMSystemStore),
		"record_kind":           btmLoginItemKindItem,
		"path":                  rec.Path,
		"name":                  rec.Name,
		"item_id":               rec.UUID,
		"item_type":             rec.Type,
		"type_flags":            nilToEmptySlice(decodeBTMTypeFlags(rec.Type)),
		"disposition":           rec.Disposition,
		"disposition_flags":     nilToEmptySlice(decodeBTMDispositionFlags(rec.Disposition)),
		"enabled":               enabled,
		"enabled_state":         enabledState,
		"autorun":               enabled,
		"enabled_source":        "btm_disposition",
		"canonical_source_path": canonicalPath(target.BTMPath),
		"btm_store_version":     target.StoreVersion,
		"btm_user_uuid":         item.UserUUID,
		"btm_user_scope":        scope,
		"container":             rec.Container,
		"file":                  meta.toMap(),
		"archive":               store.Summary.toMap(),
		"item":                  rec.Raw,
		"seen_in_container":     false,
		"seen_as_item":          true,
	}
	if target.Home != "" {
		data["source_home"] = target.Home
	}
	if rec.Generation != 0 {
		data["generation"] = rec.Generation
	}
	if store.SchemaVersion != 0 {
		data["btm_schema_version"] = store.SchemaVersion
	}
	// Surface the decoded class name. We no longer require it to equal
	// "ItemRecord", so recording it lets analysts spot a future class rename.
	if rec.Class != "" {
		data["btm_item_class"] = rec.Class
	}
	if rec.DeveloperName != "" {
		data["developer_name"] = rec.DeveloperName
	}
	if rec.TeamID != "" {
		data["team_id"] = rec.TeamID
		data["team_id_source"] = "btm_record"
	}
	if rec.BundleID != "" {
		data["bundle_identifier"] = rec.BundleID
	}
	if rec.Identifier != "" {
		data["btm_identifier"] = rec.Identifier
	}
	if rec.URL != "" {
		data["url"] = rec.URL
	}
	if rec.ExecutablePath != "" {
		data["executable_path"] = rec.ExecutablePath
	}
	if len(rec.Items) > 0 {
		data["items"] = rec.Items
	}
	if len(rec.AssociatedBundleIDs) > 0 {
		data["associated_bundle_identifiers"] = rec.AssociatedBundleIDs
	}
	if len(rec.ProgramArguments) > 0 {
		data["program_arguments"] = rec.ProgramArguments
	}
	if rec.Bookmark.Length > 0 {
		data["bookmark"] = rec.Bookmark.toMap()
	}
	if fp := modernBTMFingerprint(rec); fp != "" {
		data["match_fingerprint"] = fp
	}

	if username == "" {
		username = scope
	}
	return types.Record{
		Module:        btmLoginItemsModuleName,
		Category:      btmLoginItemsCategory,
		Hostname:      meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    target.BTMPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func modernBTMFingerprint(rec modernItemRecord) string {
	switch {
	case rec.UUID != "":
		return "item=" + rec.UUID
	case rec.Identifier != "":
		return "identifier=" + rec.Identifier
	case rec.ObjectIndex > 0:
		// ObjectIndex 0 is NSKeyedArchiver's $null slot, so it is never a real
		// item; only a positive index identifies an object.
		return fmt.Sprintf("item_uid=%d", rec.ObjectIndex)
	}
	return ""
}

type btmFlag struct {
	bit  int64
	name string
}

// decodeBitFlags decodes a BTM bitfield into flag names. Known bits use their
// documented name; any remaining set bit is reported as "unknown_0x..." so a
// future macOS that adds flags surfaces them rather than silently dropping
// information. The raw integer value is always preserved on the record too.
func decodeBitFlags(v int64, flags []btmFlag) []string {
	if v == 0 {
		// Zero means no flags are set; return nil so the caller can distinguish
		// "no flags" from "some flags", and nilToEmptySlice handles JSON [].
		return nil
	}
	var out []string
	remaining := v
	for _, f := range flags {
		if v&f.bit != 0 {
			out = append(out, f.name)
			remaining &^= f.bit
		}
	}
	for remaining != 0 {
		// Isolate the lowest set bit using the two's-complement identity x & -x.
		// Cast to uint64 before formatting so that high-bit values (which appear
		// negative as int64) print as positive hex (e.g. unknown_0x8000000000000000).
		bit := remaining & (-remaining)
		out = append(out, fmt.Sprintf("unknown_%#x", uint64(bit)))
		remaining &^= bit
	}
	return out
}

// nilToEmptySlice converts a nil string slice to an empty slice so that
// JSON-serialised flag fields emit [] rather than null when no flags are set.
func nilToEmptySlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func enabledStateFromBool(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

// btmDispositionEnabled is the disposition bitfield value for an enabled item.
// It is defined here so buildModernBTMRecord and decodeBTMDispositionFlags share
// a single source of truth for the enabled bit.
const btmDispositionEnabled int64 = 0x1

// BTM disposition is a bitfield; enabled state is bit 0x1. Flag names match
// sfltool / mac_apt conventions.
var btmDispositionFlagNames = []btmFlag{
	{btmDispositionEnabled, "enabled"},
	{0x2, "allowed"},
	{0x4, "hidden"},
	{0x8, "notified"},
}

func decodeBTMDispositionFlags(disp int64) []string {
	return decodeBitFlags(disp, btmDispositionFlagNames)
}

// BTM type is a bitfield combining one or more roles (e.g. legacy|agent).
var btmTypeFlagNames = []btmFlag{
	{0x1, "user_item"},
	{0x2, "app"},
	{0x4, "login_item"},
	{0x8, "agent"},
	{0x10, "daemon"},
	{0x20, "developer"},
	{0x40, "spotlight"},
	{0x800, "quicklook"},
	{0x10000, "legacy"},
	{0x80000, "curated"},
}

func decodeBTMTypeFlags(t int64) []string {
	return decodeBitFlags(t, btmTypeFlagNames)
}

func decodeNSURL(v any, objects []any) string {
	m := objectMap(v)
	if len(m) == 0 {
		return ""
	}
	rel := archiveString(resolveObj(m["NS.relative"], objects))
	base := archiveString(resolveObj(m["NS.base"], objects))
	// Resolve a genuinely relative NS.relative against NS.base. Parse rel to
	// decide absoluteness rather than substring-matching "://", which a path
	// component could contain.
	if base != "" {
		if u, err := url.Parse(rel); err == nil && !u.IsAbs() {
			return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(rel, "/")
		}
	}
	return rel
}

// pathFromFileURL returns an absolute filesystem path for a file:// URL or a
// bare absolute path, and "" for anything else (relative paths, bundle
// identifiers, malformed URLs). This keeps non-path values out of data.path.
func pathFromFileURL(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "file://") {
		if u, err := url.Parse(raw); err == nil && filepath.IsAbs(u.Path) {
			return filepath.Clean(u.Path)
		}
		return ""
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw)
	}
	return ""
}

// firstFilesystemPath returns the first value that is a real absolute path,
// skipping non-path entries such as bundle identifiers.
func firstFilesystemPath(values []string) string {
	for _, value := range values {
		if p := pathFromFileURL(value); p != "" {
			return p
		}
	}
	return ""
}

func decodeArchiveStringArray(ref any, objects []any) []string {
	refs := collectionMemberRefs(ref, objects)
	var out []string
	for _, r := range refs {
		if s := archiveString(r.Value); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// archiveString returns a string value from a resolved archive object, treating
// the NSKeyedArchiver "$null" sentinel as the empty string.
func archiveString(v any) string {
	s, ok := v.(string)
	if !ok || s == "$null" {
		return ""
	}
	return s
}

const btmSyntheticUUIDPrefix = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA"

// btmUserScope classifies a BTM user-identifier bucket. Real users have a
// GeneratedUID that resolves to a username. Synthetic identifiers of the form
// FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid-hex> encode a UID for system-wide scopes.
func btmUserScope(uuid, username string) string {
	up := strings.ToUpper(uuid)
	if strings.HasPrefix(up, btmSyntheticUUIDPrefix) {
		switch up[len(btmSyntheticUUIDPrefix):] {
		case "00000000":
			return "system"
		case "FFFFFFFF":
			return "all_users"
		case "FFFFFFFE":
			return "nobody"
		default:
			return "synthetic"
		}
	}
	if username != "" {
		return "user"
	}
	return "unknown"
}

// btmUserNameResolver maps GeneratedUID (uppercased) to username. It is a
// package var so tests can stub out the dscl invocation.
var btmUserNameResolver = loadBTMGeneratedUIDMap

// loadBTMGeneratedUIDMap returns the GeneratedUID map from dscl. It returns
// an error when dscl fails.
func loadBTMGeneratedUIDMap(ctx context.Context) (map[string]string, error) {
	callCtx, cancel := context.WithTimeout(ctx, dsclTimeout)
	defer cancel()

	cmd := exec.CommandContext(callCtx, "/usr/bin/dscl", ".", "-list", "/Users", "GeneratedUID")
	cmd.WaitDelay = commandWaitDelay
	// A buffer keeps all of stderr, as in the home discovery dscl call.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		log.Debug().Err(err).Msg("btm_login_items: dscl GeneratedUID enumeration failed")
		if stderr.Len() > 0 {
			return nil, fmt.Errorf("dscl . -list /Users GeneratedUID: %w; %s", err, dsclStderrDetail(stderr.Bytes()))
		}
		return nil, fmt.Errorf("dscl . -list /Users GeneratedUID: %w", err)
	}

	names := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		username := fields[0]
		guid := strings.ToUpper(fields[len(fields)-1])
		names[guid] = username
	}
	return names, nil
}

func collectBTMItems(objects []any, owned map[int]bool) map[int]parsedBTMItem {
	items := make(map[int]parsedBTMItem)
	for idx := range backgroundItemIndexes(objects) {
		items[idx] = parseBTMItem(idx, objectMap(objects[idx]), objects, owned)
	}
	return items
}

// backgroundItemIndexes returns the indexes of the BackgroundItem objects.
func backgroundItemIndexes(objects []any) map[int]bool {
	out := map[int]bool{}
	for idx, obj := range objects {
		if m := objectMap(obj); len(m) > 0 && classNameForObject(m, objects) == "BackgroundItem" {
			out[idx] = true
		}
	}
	return out
}

// allArchiveObjects returns every object index, so that a view of it holds
// uid references only.
func allArchiveObjects(objects []any) map[int]bool {
	out := make(map[int]bool, len(objects))
	for idx := range objects {
		out[idx] = true
	}
	return out
}

func parseBTMContainer(idx int, container map[string]any, objects []any, owned map[int]bool) parsedBTMContainer {
	userElection := toInt64(container["userElection"])
	enabled, enabledKnown, enabledState := mapUserElection(userElection)
	refs := collectionMemberRefs(container["internalItems"], objects)
	internalItemUIDs := make([]int, 0, len(refs))
	var unexpectedRefs []map[string]any
	for _, ref := range refs {
		if ref.Index >= 0 {
			internalItemUIDs = append(internalItemUIDs, ref.Index)
			continue
		}
		unexpectedRefs = append(unexpectedRefs, map[string]any{
			"value": normalizeArchiveValue(ref.Raw, objects, maps.Clone(owned)),
		})
	}
	raw := archiveObjectFields(idx, container, objects, owned)
	if len(unexpectedRefs) > 0 {
		raw["unexpected_internal_item_refs"] = unexpectedRefs
	}
	return parsedBTMContainer{
		ObjectIndex:                idx,
		Identifier:                 decodeNSUUID(resolveObj(container["identifier"], objects)),
		UserElection:               userElection,
		Enabled:                    enabled,
		EnabledKnown:               enabledKnown,
		EnabledState:               enabledState,
		InternalItemUIDs:           internalItemUIDs,
		UnexpectedInternalItemRefs: unexpectedRefs,
		Raw:                        raw,
	}
}

func parseBTMItem(idx int, item map[string]any, objects []any, owned map[int]bool) parsedBTMItem {
	bookmarkRef := resolveObj(item["bookmark"], objects)
	bookmark := decodeBookmark(bookmarkRef, objects)
	itemID := decodeNSUUID(resolveObj(item["identifier"], objects))
	if itemID == "" {
		bookmarkObj := objectMap(bookmarkRef)
		itemID = decodeNSUUID(resolveObj(bookmarkObj["identifier"], objects))
	}
	return parsedBTMItem{
		ObjectIndex: idx,
		Identifier:  itemID,
		Type:        toInt64(item["type"]),
		Path:        bookmark.Path,
		Name:        itemNameFromPath(bookmark.Path),
		Bookmark:    bookmark,
		Raw:         archiveObjectFields(idx, item, objects, owned),
	}
}

func btmLoginItemFingerprint(container parsedBTMContainer, item parsedBTMItem) string {
	// ObjectIndex 0 is NSKeyedArchiver's $null slot, so a zero value here means
	// no object was matched and there is nothing to fingerprint from the index.
	var parts []string
	if container.Identifier != "" {
		parts = append(parts, "container="+container.Identifier)
	} else if container.ObjectIndex > 0 {
		parts = append(parts, fmt.Sprintf("container_uid=%d", container.ObjectIndex))
	}
	if item.Identifier != "" {
		parts = append(parts, "item="+item.Identifier)
	} else if item.ObjectIndex > 0 {
		parts = append(parts, fmt.Sprintf("item_uid=%d", item.ObjectIndex))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "|")
}

func sortedIntKeys[V any](m map[int]V) []int {
	return slices.Sorted(maps.Keys(m))
}

func mapUserElection(v int64) (enabled bool, known bool, state string) {
	// Empirical BTM mapping: 0=enabled and 1=disabled in observed Ventura/Sonoma
	// archives. Unknown values are preserved as raw user_election.
	switch v {
	case 0:
		return true, true, "enabled"
	case 1:
		return false, true, "disabled"
	default:
		return false, false, "unknown"
	}
}

func decodeNSUUID(v any) string {
	m := objectMap(v)
	b, ok := m["NS.uuidbytes"].([]byte)
	if !ok || len(b) != 16 {
		return ""
	}
	id, err := uuid.FromBytes(b)
	if err != nil {
		return ""
	}
	return id.String()
}

type bookmarkMeta struct {
	Path   string
	Paths  []string
	SHA1   string
	Length int
	Base64 string
}

func (b bookmarkMeta) toMap() map[string]any {
	out := map[string]any{
		"length": b.Length,
		"sha1":   b.SHA1,
		"base64": b.Base64,
	}
	if b.Path != "" {
		out["path"] = b.Path
	}
	if len(b.Paths) > 0 {
		out["paths"] = b.Paths
	}
	return out
}

func decodeBookmark(v any, objects []any) bookmarkMeta {
	obj := objectMap(v)
	rawObj := resolveObj(obj["data"], objects)
	raw, _ := rawObj.([]byte)
	if len(raw) == 0 {
		return bookmarkMeta{}
	}
	paths := extractBookmarkPaths(raw)
	return bookmarkMeta{
		Path:   choosePrimaryBookmarkPath(paths),
		Paths:  paths,
		SHA1:   sha1Sum(raw),
		Length: len(raw),
		Base64: base64.StdEncoding.EncodeToString(raw),
	}
}

// bookmarkPathRe matches POSIX paths embedded in binary bookmark blobs.
// The stop characters are NUL (field delimiter in bookmark structures) and
// semicolon (used as a separator in the synthetic test fixture). Neither
// character can appear in a macOS file path, making them safe delimiters.
var bookmarkPathRe = regexp.MustCompile(`(?i)/(?:applications|users|private|library|system|opt|usr)[^;\x00]+`)

func extractBookmarkPaths(raw []byte) []string {
	matches := bookmarkPathRe.FindAll(raw, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, m := range matches {
		candidate := filepath.Clean(strings.TrimSpace(string(m)))
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		out = append(out, candidate)
	}
	return out
}

func choosePrimaryBookmarkPath(paths []string) string {
	// BTM bookmarks commonly include both the containing app and the helper app.
	// Prefer the deepest .app bundle path so login item records point at the
	// helper. "Deepest" is the longest .app path, which is invariant to the
	// order paths were extracted from the raw bookmark bytes. If no .app path is
	// present, fall back to the first candidate.
	var appChoice, fallback string
	for _, candidate := range paths {
		if strings.HasSuffix(strings.ToLower(candidate), ".app") {
			if len(candidate) > len(appChoice) {
				appChoice = candidate
			}
		} else if fallback == "" {
			fallback = candidate
		}
	}
	if appChoice != "" {
		return appChoice
	}
	return fallback
}

func itemNameFromPath(path string) string {
	if path == "" {
		return ""
	}
	base := filepath.Base(path)
	base = strings.TrimSuffix(base, ".app")
	return base
}

func objectMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// archiveObjectFields returns the decoded view of the object idx. owned
// holds the objects that have their own record: the view shows them as uid
// references only, so each record holds its own object and not the whole
// archive.
func archiveObjectFields(idx int, obj map[string]any, objects []any, owned map[int]bool) map[string]any {
	out := map[string]any{
		"object_uid": idx,
	}
	if className := classNameForObject(obj, objects); className != "" {
		out["class_name"] = className
	}
	visited := maps.Clone(owned)
	if visited == nil {
		visited = map[int]bool{}
	}
	visited[idx] = true
	for _, key := range sortedKeys(obj) {
		out[key] = normalizeArchiveValue(obj[key], objects, visited)
	}
	return out
}

func classNameForObject(obj map[string]any, objects []any) string {
	classObj := objectMap(resolveObj(obj["$class"], objects))
	name, _ := classObj["$classname"].(string)
	return name
}

func normalizeArchiveMap(in map[string]any, objects []any, visited map[int]bool) map[string]any {
	out := make(map[string]any, len(in))
	for _, key := range sortedKeys(in) {
		out[key] = normalizeArchiveValue(in[key], objects, visited)
	}
	return out
}

// normalizeArchiveValue returns the decoded view of an archive value. A UID
// reference keeps its uid and class_name, and its resolved object in value
// the first time the object is reached. visited holds the objects already
// resolved in this view, so a cycle or a shared object ends at a uid
// without value (loop guard, BOUNDS). Leaves pass through encodePayloadValue,
// so a NaN or infinite real still encodes.
func normalizeArchiveValue(v any, objects []any, visited map[int]bool) any {
	if idx, ok := uidIndex(v); ok {
		out := map[string]any{"uid": idx}
		if idx >= 0 && idx < len(objects) {
			if className := classNameForObject(objectMap(objects[idx]), objects); className != "" {
				out["class_name"] = className
			}
			if !visited[idx] {
				visited[idx] = true
				out["value"] = normalizeArchiveValue(objects[idx], objects, visited)
			}
		}
		return out
	}

	switch t := v.(type) {
	case []byte:
		return binaryDataMap(t)
	case []any:
		out := make([]any, 0, len(t))
		for _, item := range t {
			out = append(out, normalizeArchiveValue(item, objects, visited))
		}
		return out
	case map[string]any:
		return normalizeArchiveMap(t, objects, visited)
	default:
		return encodePayloadValue(t)
	}
}

func binaryDataMap(b []byte) map[string]any {
	return map[string]any{
		"length": len(b),
		"sha1":   sha1Sum(b),
		"hex":    hex.EncodeToString(b),
		"base64": base64.StdEncoding.EncodeToString(b),
	}
}

func stringFromAny(v any) string {
	s, _ := v.(string)
	return s
}

func keyedArchiveDictValue(dict map[string]any, objects []any, key string) (any, bool) {
	keys := collectionMembers(dict["NS.keys"], objects)
	values := collectionMembers(dict["NS.objects"], objects)
	n := min(len(values), len(keys))
	for i := range n {
		ks, ok := keys[i].(string)
		if !ok {
			continue
		}
		if ks == key {
			return values[i], true
		}
	}
	return nil, false
}

func collectionMembers(ref any, objects []any) []any {
	refs := collectionMemberRefs(ref, objects)
	out := make([]any, 0, len(refs))
	for _, ref := range refs {
		out = append(out, ref.Value)
	}
	return out
}

func collectionMemberRefs(ref any, objects []any) []archiveRef {
	obj := resolveObj(ref, objects)
	if obj == nil {
		return nil
	}
	if arr, ok := obj.([]any); ok {
		return archiveRefsFromSlice(arr, objects)
	}
	m, ok := obj.(map[string]any)
	if !ok {
		return nil
	}
	raw := resolveObj(m["NS.objects"], objects)
	arr, ok := raw.([]any)
	if !ok {
		if raw != nil {
			log.Debug().Msg("btm_login_items: unexpected NS.objects type in collection")
		}
		return nil
	}
	return archiveRefsFromSlice(arr, objects)
}

func archiveRefsFromSlice(arr []any, objects []any) []archiveRef {
	out := make([]archiveRef, 0, len(arr))
	for _, item := range arr {
		idx, ok := uidIndex(item)
		if !ok {
			out = append(out, archiveRef{Index: -1, Value: item, Raw: item})
			continue
		}
		out = append(out, archiveRef{Index: idx, Value: resolveObj(item, objects), Raw: item})
	}
	return out
}

func resolveObj(v any, objects []any) any {
	idx, ok := uidIndex(v)
	if !ok {
		return v
	}
	if idx < 0 || idx >= len(objects) {
		return nil
	}
	return objects[idx]
}

// uidIndex reports whether v is an NSKeyedArchiver object reference and, if so,
// its index into $objects. Only genuine reference forms count: a plist.UID
// (binary archives) or a {"CF$UID": n} wrapper (XML/text archives). A bare
// integer is treated as a reference *only* as the inner value of a CF$UID
// wrapper — never on its own, so a literal scalar (e.g. an item's type or
// userElection field) is never mistaken for an object offset.
func uidIndex(v any) (int, bool) {
	switch t := v.(type) {
	case plist.UID:
		return int(t), true
	case map[string]any:
		if inner, ok := t["CF$UID"]; ok {
			return cfUIDInner(inner)
		}
	}
	return 0, false
}

// cfUIDInner extracts the integer index from the value inside a CF$UID wrapper,
// which may be a plist.UID or a plain integer depending on the decoder.
func cfUIDInner(v any) (int, bool) {
	switch t := v.(type) {
	case plist.UID:
		return int(t), true
	case int:
		return t, true
	case int64:
		return int(t), true
	case uint64:
		return int(t), true
	}
	return 0, false
}

func toInt64(v any) int64 {
	switch t := v.(type) {
	case int:
		return int64(t)
	case int64:
		return t
	case uint64:
		return int64(t)
	case uint32:
		return int64(t)
	case uint:
		return int64(t)
	default:
		return 0
	}
}

func enrichBTMLoginItemSigning(
	ctx context.Context,
	rec *types.Record,
	sha1Handle collection.SHA1Handle,
	codeSignHandle collection.CodeSignHandle,
	bundleHandle collection.BundleHandle,
) error {
	if rec == nil || rec.Data == nil {
		return nil
	}
	path, isExecutable := btmLoginItemSigningTarget(rec.Data)
	if path == "" {
		return nil
	}

	discoveredPath := filepath.Clean(path)
	path = canonicalPath(discoveredPath)
	isAppBundle := !isExecutable &&
		(strings.HasSuffix(strings.ToLower(discoveredPath), ".app") ||
			strings.HasSuffix(strings.ToLower(path), ".app"))
	var result collection.CodeSignResult
	var inspectErr error
	var bundleErr error
	if isAppBundle {
		metadata, err := bundleHandle.Metadata(ctx, path)
		bundleErr = serviceResultError(err, metadata.Error)
		if err := ctx.Err(); err != nil {
			return err
		}
		if !metadata.ExecutableReference.Identity.IsZero() {
			result, inspectErr = codeSignHandle.Inspect(ctx, metadata.ExecutableReference)
		} else {
			result, inspectErr = codeSignHandle.InspectBundle(ctx, path)
		}
	} else {
		reference, err := sha1Handle.Observe(ctx, path)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			result.Error = err.Error()
		} else {
			result, inspectErr = codeSignHandle.Inspect(ctx, reference)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	info := signedInfoFromResult(result, inspectErr)
	if bundleErr != nil {
		rec.Data["bundle_metadata_error"] = bundleErr.Error()
	}
	teamID := info.TeamID
	signing := info.toMap()
	// The modern BTM record carries its own team_id; don't clobber it with an
	// empty codesign result. Only fill team_id when not already known.
	if teamID != "" {
		if existing, _ := rec.Data["team_id"].(string); existing == "" {
			rec.Data["team_id"] = teamID
			rec.Data["team_id_source"] = "codesign"
		}
	}
	if len(signing) > 0 {
		rec.Data["code_signing"] = signing
	}
	return nil
}

// btmLoginItemSigningTarget returns the code-signing target of a record. The
// store file record names the .btm plist, not a login item, so it has no target.
func btmLoginItemSigningTarget(data map[string]any) (string, bool) {
	if kind, _ := data["record_kind"].(string); kind == btmLoginItemKindFile {
		return "", false
	}
	if executablePath, _ := data["executable_path"].(string); filepath.IsAbs(executablePath) &&
		executablePath == filepath.Clean(executablePath) {
		return executablePath, true
	}
	path, _ := data["path"].(string)
	return path, false
}
