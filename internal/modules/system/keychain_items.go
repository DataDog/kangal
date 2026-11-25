// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	keychainItemsModuleName = "keychain_items"
	keychainItemsCategory   = "system"

	keychainRecordItem       = "keychain_item"
	keychainRecordPartial    = "collection_partial"
	keychainRecordClassQuery = "class_query"
	keychainRecordDiscovery  = "discovery_issue"
	keychainRecordStatus     = "collection_status"

	errSecItemNotFound       = -25300
	keychainDiscoveryTimeout = 5 * time.Second
	searchListArg            = "__kangal_internal_keychain_search_list_v1"
	maxListUsers             = 256
	keychainSnapshotParent   = "/private/tmp"
)

type keychainItemClass struct {
	Name     string
	NativeID int
}

var keychainItemClasses = []keychainItemClass{
	{Name: "generic_password", NativeID: 1},
	{Name: "internet_password", NativeID: 2},
	{Name: "certificate", NativeID: 3},
	{Name: "key", NativeID: 4},
	{Name: "identity", NativeID: 5},
}

// keychainQueryPolicy is passed into the native bridge, which rejects the
// request before SecItemCopyMatching if any invariant differs. Keeping the
// policy explicit also gives tests a stable seam for proving that collection
// cannot accidentally request secret data or references.
type keychainQueryPolicy struct {
	ReturnAttributes     bool
	ReturnData           bool
	ReturnRef            bool
	ReturnPersistentRef  bool
	AuthenticationUIFail bool
	MatchLimitAll        bool
	ExplicitSearchList   bool
}

func safeQueryPolicy() keychainQueryPolicy {
	return keychainQueryPolicy{
		ReturnAttributes:     true,
		ReturnData:           false,
		ReturnRef:            false,
		ReturnPersistentRef:  false,
		AuthenticationUIFail: true,
		MatchLimitAll:        true,
		ExplicitSearchList:   true,
	}
}

type keychainQueryResult struct {
	Items  []map[string]any
	Status int32
}

type keychainStore struct {
	Path         string
	ResolvedPath string
	Username     string
	UID          uint64
	// File is the file metadata object of Path (its lstat). ResolvedFile
	// is the object of ResolvedPath when Path is or passes through a
	// symbolic link, otherwise nil.
	File         map[string]any
	ResolvedFile map[string]any
	WasSymlink   bool
	ExpectedFile keychainFileIdentity
	Provenance   []string
	Aliases      []map[string]any
}

type keychainDiscoveryIssue struct {
	Kind     string
	Stage    string
	Path     string
	Username string
	UID      uint64
	Message  string
	// File is the file metadata object of Path, when Kangal has its stat.
	File map[string]any
	// Source is the source_errors key of a whole source that failed (a
	// directory or a command). It is empty for a single item that failed.
	Source string
	// OutputKept is true when the failed command printed output that the
	// module parsed. The source then has no collection_error record.
	OutputKept bool
	// Excluded is the excluded_entry of a path that macOS protects
	// (keychainReadIssue). The issue is then not a failure.
	Excluded *collection.Exclusion
	// FailureFields are more keys of the collection_error of a failed
	// source: uf_datavault_error after an EPERM.
	FailureFields map[string]any
}

// Test seams of the macOS protected-path rule: the lstat and the listing of
// a discovery path. keychainItemsEntryFlags and
// keychainItemsRootWithFullDiskAccess run only after an EPERM
// (collection.MacOSProtectionFor).
var (
	keychainItemsLstat                  = os.Lstat
	keychainItemsReadDir                = os.ReadDir
	keychainItemsEntryFlags             = collection.EntryFlags
	keychainItemsRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// keychainReadIssue returns issue, the discovery issue of a read of
// issue.Path that failed at stage with err, below home ("" for none). For a
// path that macOS protects (macOSProtectionBelow), it sets Excluded. For
// another EPERM whose file flags Kangal could not read, it sets
// FailureFields.
func keychainReadIssue(ctx context.Context, issue keychainDiscoveryIssue, stage, home string, err error) keychainDiscoveryIssue {
	protection, denied, ok := macOSProtectionBelow(ctx, err, issue.Path, home, keychainItemsEntryFlags, keychainItemsRootWithFullDiskAccess)
	if !ok {
		issue.FailureFields = protection.FailureFields()
		return issue
	}
	exclusion := protection.Exclusion(collection.ProtectedRead{Path: denied, Username: issue.Username, Stage: stage, Error: err.Error()})
	issue.Excluded = &exclusion
	return issue
}

type keychainDiscoveryCoverage struct {
	UserDiscoveryComplete bool
	SearchListsAttempted  int
	SearchListsSucceeded  int
	SearchListsFailed     int
}

type keychainItemsModule struct {
	discover func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage)
	query    func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error)
	prepare  func(keychainStore) (string, func() error, []string, error)
}

type keychainFileIdentity struct {
	Base      atFileStatSnapshot
	MTimeSec  int64
	MTimeNsec int64
	CTimeSec  int64
	CTimeNsec int64
}

func (keychainItemsModule) Name() string { return keychainItemsModuleName }
func (keychainItemsModule) Description() string {
	return "Inventory safe metadata for modern macOS password, certificate, key, and identity keychain items without requesting secret values or references."
}
func (keychainItemsModule) Category() string { return keychainItemsCategory }
func (keychainItemsModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}

var _ registry.Module = keychainItemsModule{}

func init() { registry.Register(keychainItemsModule{}) }

func (m keychainItemsModule) Stream(
	ctx context.Context,
	_ *collection.Run,
	emit func(types.Record) error,
) error {
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      keychainItemsModuleName,
		Category:    keychainItemsCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, emit)
	stats := &keychainCollectionStats{}
	// The Status sends every record. After a callback error, it does not
	// call the callback again.
	err := m.collectRecords(ctx, st, collectedAt, stats)
	addKeychainStatus(st, stats)
	return st.Finish(ctx, err)
}

type keychainCollectionStats struct {
	UserDiscoveryComplete bool
	SearchListsAttempted  int
	SearchListsSucceeded  int
	SearchListsFailed     int
	DiscoveryErrors       int
	StoresDiscovered      int
	StoresQueried         int
	StoresFailed          int
	SymlinksDiscovered    int
	UnsupportedStores     int
	ClassQueriesAttempted int
	ClassQueriesSucceeded int
	ClassQueriesEmpty     int
	ClassQueriesFailed    int
	ItemsEmitted          int
	ConversionIssues      int
	ContextError          string
	ClassOutcomes         []map[string]any
}

func (s *keychainCollectionStats) countEmitted(record types.Record) {
	switch record.Data["record_kind"] {
	case keychainRecordItem:
		s.ItemsEmitted++
	}
}

// collectRecords sends the keychain records through st and fills stats.
// It does not write the status record: Stream does that with Finish.
func (m keychainItemsModule) collectRecords(ctx context.Context, st *collection.Status, collectedAt time.Time, stats *keychainCollectionStats) error {
	emitRecord := func(record types.Record) error {
		if err := st.Emit(record); err != nil {
			return err
		}
		stats.countEmitted(record)
		return nil
	}
	stopIfCancelled := func() error {
		err := ctx.Err()
		if err == nil {
			return nil
		}
		stats.ContextError = err.Error()
		return err
	}
	discover := m.discover
	if discover == nil {
		discover = discoverFileKeychains
	}
	query := m.query
	if query == nil {
		query = queryKeychainItems
	}
	prepare := m.prepare
	if prepare == nil {
		prepare = openKeychainStore
	}

	if err := stopIfCancelled(); err != nil {
		return err
	}

	log.Debug().Msg("keychain_items: starting collection")
	stores, issues, coverage := discover(ctx)
	stats.UserDiscoveryComplete = coverage.UserDiscoveryComplete
	stats.SearchListsAttempted = coverage.SearchListsAttempted
	stats.SearchListsSucceeded = coverage.SearchListsSucceeded
	stats.SearchListsFailed = coverage.SearchListsFailed
	stats.StoresDiscovered = len(stores)
	log.Debug().Int("stores", len(stores)).Int("issues", len(issues)).Msg("keychain_items: discovery complete")

	if err := stopIfCancelled(); err != nil {
		return err
	}

	for _, issue := range issues {
		if err := stopIfCancelled(); err != nil {
			return err
		}
		if err := m.emitDiscoveryIssue(st, issue, collectedAt, stats); err != nil {
			return err
		}
	}

	for storeIndex, store := range stores {
		if ctxErr := ctx.Err(); ctxErr != nil {
			stats.ContextError = ctxErr.Error()
			for _, unprocessedStore := range stores[storeIndex:] {
				for _, class := range keychainItemClasses {
					stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(unprocessedStore, class, 0, 0, "not_attempted_context_canceled", stats.ContextError))
				}
			}
			return ctxErr
		}

		queryPath, cleanup, integrityIssues, prepareErr := prepare(store)
		if ctxErr := ctx.Err(); ctxErr != nil && prepareErr != nil {
			stats.ContextError = ctxErr.Error()
			for _, unprocessedStore := range stores[storeIndex:] {
				for _, class := range keychainItemClasses {
					stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(unprocessedStore, class, 0, 0, "not_attempted_context_canceled", stats.ContextError))
				}
			}
			return errors.Join(ctxErr, prepareErr)
		}
		if prepareErr != nil {
			stats.StoresFailed++
			for _, class := range keychainItemClasses {
				stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, class, 0, 0, "not_attempted_source_open_failed", prepareErr.Error()))
			}
			log.Debug().Err(prepareErr).Str("path", store.Path).Strs("integrity_issues", integrityIssues).Msg("keychain_items: verified source open failed")
			for _, integrityIssue := range integrityIssues {
				st.Issue(collection.Issue{Kind: "source_integrity", Path: store.Path, Error: integrityIssue, Account: store.Username})
			}
			fields := keychainStoreFields(store)
			fields["integrity_issues"] = integrityIssues
			if err := st.Fail(collection.Failure{Source: store.Path, Path: store.Path, Stage: "source_open", Err: prepareErr, Username: store.Username, Fields: fields}); err != nil {
				return err
			}
			continue
		}

		stats.StoresQueried++
		failedBefore := stats.StoresFailed
		storeErr := func() (retErr error) {
			var storeRecords []types.Record
			defer func() {
				cleanupErr := cleanup()
				integrityVerified := cleanupErr == nil
				joinContextError := func() bool {
					ctxErr := ctx.Err()
					if ctxErr == nil {
						return false
					}
					stats.ContextError = ctxErr.Error()
					if !errors.Is(retErr, ctxErr) {
						retErr = errors.Join(retErr, ctxErr)
					}
					return true
				}

				for _, record := range storeRecords {
					if joinContextError() {
						break
					}
					record.Data["source_integrity_verified"] = integrityVerified
					if emitErr := emitRecord(record); emitErr != nil {
						retErr = errors.Join(retErr, emitErr)
						break
					}
					if joinContextError() {
						break
					}
				}
				if cleanupErr != nil {
					log.Debug().Err(cleanupErr).Str("path", store.Path).Str("username", store.Username).Msg("keychain_items: source finalization failed")
					if stats.StoresFailed == failedBefore {
						stats.StoresFailed++
					}
					// The collection_error record keeps the cleanup failure. Only a
					// sink error or the context error stops the later stores.
					if !joinContextError() {
						fields := keychainStoreFields(store)
						fields["source_integrity_verified"] = false
						retErr = errors.Join(retErr, st.Fail(collection.Failure{Source: store.Path, Path: store.Path, Stage: "source_integrity_finalize", Err: cleanupErr, Username: store.Username, Fields: fields}))
					}
				}
			}()
			return m.collectStore(ctx, st, func(record types.Record) error {
				storeRecords = append(storeRecords, record)
				return nil
			}, query, queryPath, store, collectedAt, stats)
		}()
		if storeErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				stats.ContextError = ctxErr.Error()
				if !errors.Is(storeErr, ctxErr) {
					storeErr = errors.Join(storeErr, ctxErr)
				}
			}
			for _, unprocessedStore := range stores[storeIndex+1:] {
				for _, class := range keychainItemClasses {
					stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(unprocessedStore, class, 0, 0, "not_attempted_collection_stopped", storeErr.Error()))
				}
			}
			return storeErr
		}
	}

	log.Debug().Int("stores_queried", stats.StoresQueried).Int("items_emitted", stats.ItemsEmitted).Int("class_query_failures", stats.ClassQueriesFailed).Msg("keychain_items: collection complete")
	return stopIfCancelled()
}

func (m keychainItemsModule) collectStore(
	ctx context.Context,
	st *collection.Status,
	emit func(types.Record) error,
	query func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error),
	queryPath string,
	store keychainStore,
	collectedAt time.Time,
	stats *keychainCollectionStats,
) error {
	log.Debug().Str("path", store.Path).Str("username", store.Username).Uint64("uid", store.UID).Msg("keychain_items: processing verified metadata-preserving snapshot")
	if store.WasSymlink {
		stats.SymlinksDiscovered++
	}
	recordCanceledClasses := func(classIndex int, currentOutcome string, status int32, itemCount int, ctxErr error) {
		stats.ContextError = ctxErr.Error()
		if currentOutcome != "" {
			stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, keychainItemClasses[classIndex], status, itemCount, currentOutcome, ctxErr.Error()))
			classIndex++
		}
		for _, unprocessedClass := range keychainItemClasses[classIndex:] {
			stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, unprocessedClass, 0, 0, "not_attempted_context_canceled", ctxErr.Error()))
		}
	}
	storeFailed := false
	defer func() {
		if storeFailed {
			stats.StoresFailed++
		}
	}()
	for classIndex, class := range keychainItemClasses {
		if err := ctx.Err(); err != nil {
			recordCanceledClasses(classIndex, "", 0, 0, err)
			return err
		}

		stats.ClassQueriesAttempted++
		result, err := query(ctx, queryPath, class, safeQueryPolicy())
		if ctxErr := ctx.Err(); ctxErr != nil {
			recordCanceledClasses(classIndex, "not_processed_context_canceled", result.Status, 0, ctxErr)
			return errors.Join(ctxErr, err)
		}
		if err != nil {
			storeFailed = true
			stats.ClassQueriesFailed++
			stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, class, result.Status, 0, "error", err.Error()))
			log.Debug().Err(err).Str("path", store.Path).Str("username", store.Username).Str("item_class", class.Name).Int32("os_status", result.Status).Msg("keychain_items: class query failed")
			st.Issue(collection.Issue{Kind: "class_query", Path: store.Path, Error: class.Name + ": " + err.Error(), Account: store.Username})
			if emitErr := emit(m.queryErrorRecord(store, class, result.Status, err, collectedAt)); emitErr != nil {
				return emitErr
			}
			continue
		}
		if result.Status != 0 {
			if result.Status == errSecItemNotFound {
				stats.ClassQueriesSucceeded++
				stats.ClassQueriesEmpty++
				stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, class, result.Status, 0, "success_empty", ""))
				log.Debug().Str("path", store.Path).Str("username", store.Username).Str("item_class", class.Name).Int("items", 0).Msg("keychain_items: class query succeeded")
				continue
			}
			storeFailed = true
			stats.ClassQueriesFailed++
			statusErr := fmt.Errorf("Security.framework status %d", result.Status)
			stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, class, result.Status, 0, "error", statusErr.Error()))
			st.Issue(collection.Issue{Kind: "class_query", Path: store.Path, Error: class.Name + ": " + statusErr.Error(), Account: store.Username})
			if emitErr := emit(m.queryErrorRecord(store, class, result.Status, statusErr, collectedAt)); emitErr != nil {
				return emitErr
			}
			continue
		}
		if len(result.Items) == 0 {
			stats.ClassQueriesSucceeded++
			stats.ClassQueriesEmpty++
			stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, class, result.Status, 0, "success_empty", ""))
			log.Debug().Str("path", store.Path).Str("username", store.Username).Str("item_class", class.Name).Int("items", 0).Msg("keychain_items: class query succeeded")
			continue
		}

		processedItems := 0
		for itemIndex, attributes := range result.Items {
			if ctxErr := ctx.Err(); ctxErr != nil {
				recordCanceledClasses(classIndex, "partially_processed_context_canceled", result.Status, processedItems, ctxErr)
				return ctxErr
			}
			record, conversionIssues := m.itemRecord(store, class, itemIndex, attributes, collectedAt)
			if ctxErr := ctx.Err(); ctxErr != nil {
				recordCanceledClasses(classIndex, "partially_processed_context_canceled", result.Status, processedItems, ctxErr)
				return ctxErr
			}
			stats.ConversionIssues += len(conversionIssues)
			for _, conversionIssue := range conversionIssues {
				st.Issue(collection.Issue{Kind: "attribute_conversion", Path: store.Path, Error: conversionIssue.AttributePath + ": " + conversionIssue.Message, Account: store.Username})
			}
			if err := emit(record); err != nil {
				return err
			}
			processedItems++
			for _, conversionIssue := range conversionIssues {
				if ctxErr := ctx.Err(); ctxErr != nil {
					recordCanceledClasses(classIndex, "partially_processed_context_canceled", result.Status, processedItems, ctxErr)
					return ctxErr
				}
				if err := emit(m.conversionIssueRecord(store, class, itemIndex, conversionIssue, collectedAt)); err != nil {
					return err
				}
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			recordCanceledClasses(classIndex, "partially_processed_context_canceled", result.Status, processedItems, ctxErr)
			return ctxErr
		}
		stats.ClassQueriesSucceeded++
		stats.ClassOutcomes = append(stats.ClassOutcomes, classOutcome(store, class, result.Status, len(result.Items), "success", ""))
		log.Debug().Str("path", store.Path).Str("username", store.Username).Str("item_class", class.Name).Int("items", len(result.Items)).Msg("keychain_items: class query succeeded")
	}
	return nil
}

type keychainUser struct {
	Home     string
	UID      uint64
	Username string
}

func addKeychainCandidate(stores *[]keychainStore, seen map[string]int, candidate, source string, owner keychainUser) *keychainDiscoveryIssue {
	issue := func(path, message string, file map[string]any) *keychainDiscoveryIssue {
		return &keychainDiscoveryIssue{Kind: "error", Stage: "store_validation", Path: path, Username: owner.Username, UID: owner.UID, Message: message, File: file}
	}
	if !filepath.IsAbs(candidate) {
		return issue(candidate, "configured keychain path is not absolute", nil)
	}
	path := filepath.Clean(candidate)
	info, err := os.Lstat(path)
	if err != nil {
		return issue(path, err.Error(), nil)
	}
	meta := buildFileMetadata(path, info)
	wasSymlink := info.Mode()&os.ModeSymlink != 0
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		if wasSymlink {
			return issue(path, "cannot resolve keychain symlink: "+err.Error(), meta.toMap())
		}
		return issue(path, err.Error(), meta.toMap())
	}
	wasSymlink = wasSymlink || resolved != path
	resolvedInfo, err := os.Stat(resolved)
	if err != nil {
		return issue(path, err.Error(), meta.toMap())
	}
	if !resolvedInfo.Mode().IsRegular() {
		return issue(path, "resolved keychain target is not a regular file", meta.toMap())
	}
	expected, ok := keychainFileIdentityFrom(resolvedInfo)
	if !ok {
		return issue(path, "keychain target has no Darwin stat identity", meta.toMap())
	}
	if expected.Base.UID != owner.UID {
		return issue(path, fmt.Sprintf("keychain target owner uid %d does not match source user uid %d", expected.Base.UID, owner.UID), meta.toMap())
	}
	file := meta.toMap()
	var resolvedFile map[string]any
	if wasSymlink {
		resolvedFile = buildFileMetadata(resolved, resolvedInfo).withSource(collection.FileSourceStat).toMap()
	}
	alias := keychainStoreAlias(path, resolved, source, wasSymlink, file, resolvedFile)
	if index, exists := seen[resolved]; exists {
		(*stores)[index].Provenance = appendUniqueString((*stores)[index].Provenance, source)
		(*stores)[index].Aliases = appendUniqueAlias((*stores)[index].Aliases, alias)
		(*stores)[index].WasSymlink = (*stores)[index].WasSymlink || wasSymlink
		return nil
	}
	seen[resolved] = len(*stores)
	*stores = append(*stores, keychainStore{
		Path: path, ResolvedPath: resolved, Username: owner.Username, UID: owner.UID,
		File: file, ResolvedFile: resolvedFile, WasSymlink: wasSymlink, ExpectedFile: expected,
		Provenance: []string{source}, Aliases: []map[string]any{alias},
	})
	return nil
}

func inspectKeychainEntry(ctx context.Context, root string, entry os.DirEntry, owner keychainUser) (string, []keychainDiscoveryIssue) {
	path := filepath.Join(root, entry.Name())
	issue := func(kind, message string, file map[string]any) []keychainDiscoveryIssue {
		return []keychainDiscoveryIssue{{Kind: kind, Stage: "filesystem_discovery", Path: path, Username: owner.Username, UID: owner.UID, Message: message, File: file}}
	}
	if entry.Type()&os.ModeSymlink != 0 && !isFileKeychainName(entry.Name()) {
		info, err := os.Lstat(path)
		if err != nil {
			return "", issue("error", err.Error(), nil)
		}
		return "", issue("unsupported", "symlinked keychain directory entry was not traversed; a nested data-protection store may be inaccessible", buildFileMetadata(path, info).toMap())
	}
	if entry.IsDir() {
		// UUID-named data-protection stores use keychain-2.db and are not
		// addressable through the proven file-based SecKeychainOpen path.
		dataPath := filepath.Join(path, "keychain-2.db")
		info, err := keychainItemsLstat(dataPath)
		if err == nil {
			return "", []keychainDiscoveryIssue{{
				Kind: "unsupported", Stage: "filesystem_discovery", Path: dataPath, Username: owner.Username, UID: owner.UID,
				Message: "data-protection/iCloud keychain store is outside the proven file-based collection path",
				File:    buildFileMetadata(dataPath, info).toMap(),
			}}
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", []keychainDiscoveryIssue{keychainReadIssue(ctx, keychainDiscoveryIssue{
				Kind: "error", Stage: "filesystem_discovery", Path: dataPath, Username: owner.Username, UID: owner.UID,
				Message: "inspect possible data-protection keychain store: " + err.Error(),
			}, "lstat", owner.Home, err)}
		}
		return "", nil
	}
	if isFileKeychainName(entry.Name()) {
		return path, nil
	}
	return "", nil
}

func discoverFileKeychains(ctx context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
	var stores []keychainStore
	users, issues, userDiscoveryComplete := discoverKeychainUsers(ctx)
	coverage := keychainDiscoveryCoverage{UserDiscoveryComplete: userDiscoveryComplete}
	seen := map[string]int{}

	for userIndex, owner := range users {
		if ctx.Err() != nil {
			break
		}
		if userIndex >= maxListUsers {
			coverage.SearchListsFailed++
			issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "configured_search_list", Path: owner.Home, Username: owner.Username, UID: owner.UID, Message: fmt.Sprintf("configured search list not queried because the bounded helper limit of %d users was reached", maxListUsers)})
		} else {
			coverage.SearchListsAttempted++
			configured, err := configuredSearchList(ctx, owner)
			if err != nil {
				coverage.SearchListsFailed++
				issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "configured_search_list", Path: "Security.framework", Username: owner.Username, UID: owner.UID, Message: err.Error(), Source: "Security.framework"})
			} else {
				coverage.SearchListsSucceeded++
				for _, helperIssue := range configured.Issues {
					issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "configured_search_list", Path: "Security.framework", Username: owner.Username, UID: owner.UID, Message: helperIssue})
				}
				for _, path := range configured.Paths {
					if issue := addKeychainCandidate(&stores, seen, path, "configured_search_list", owner); issue != nil {
						issues = append(issues, *issue)
					}
				}
			}
		}

		root := filepath.Join(owner.Home, "Library", "Keychains")
		entries, err := keychainItemsReadDir(root)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				issues = append(issues, keychainReadIssue(ctx, keychainDiscoveryIssue{Kind: "error", Stage: "filesystem_discovery", Path: root, Username: owner.Username, UID: owner.UID, Message: err.Error(), Source: root}, "list", owner.Home, err))
			}
			continue
		}

		for _, entry := range entries {
			candidate, entryIssues := inspectKeychainEntry(ctx, root, entry, owner)
			issues = append(issues, entryIssues...)
			if candidate == "" {
				continue
			}
			if issue := addKeychainCandidate(&stores, seen, candidate, "filesystem_scan", owner); issue != nil {
				issues = append(issues, *issue)
			}
		}
	}

	sort.Slice(stores, func(i, j int) bool { return stores[i].Path < stores[j].Path })
	sort.Slice(issues, func(i, j int) bool { return issues[i].Path < issues[j].Path })
	return stores, issues, coverage
}

func isFileKeychainName(name string) bool {
	return strings.HasSuffix(name, ".keychain-db") || strings.HasSuffix(name, ".keychain")
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func keychainStoreAlias(path, resolved, provenance string, symlink bool, file, resolvedFile map[string]any) map[string]any {
	alias := map[string]any{
		"path": path, "resolved_path": resolved, "provenance": provenance,
		"is_symlink": symlink, "file": file,
	}
	if resolvedFile != nil {
		alias["link_target_file"] = resolvedFile
	}
	return alias
}

func appendUniqueAlias(aliases []map[string]any, alias map[string]any) []map[string]any {
	for _, existing := range aliases {
		if existing["path"] == alias["path"] && existing["provenance"] == alias["provenance"] {
			return aliases
		}
	}
	return append(aliases, alias)
}

func discoverKeychainUsers(ctx context.Context) ([]keychainUser, []keychainDiscoveryIssue, bool) {
	callCtx, cancel := context.WithTimeout(ctx, keychainDiscoveryTimeout)
	defer cancel()
	out, err := exec.CommandContext(callCtx, "/usr/bin/dscl", "-plist", ".", "-readall", "/Users", "UniqueID", "NFSHomeDirectory").Output()
	complete := err == nil
	var issues []keychainDiscoveryIssue
	if err != nil {
		issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl", Message: err.Error(), Source: "dscl", OutputKept: len(out) > 0})
	}
	users := map[string]keychainUser{}
	if len(out) > 0 {
		dsclUsers, parseIssues, parsedCompletely := parseDSCLKeychainUsers(out)
		issues = append(issues, parseIssues...)
		complete = complete && parsedCompletely
		for _, discovered := range dsclUsers {
			users[discovered.Home] = discovered
		}
	}

	entries, readErr := os.ReadDir("/Users")
	if readErr != nil {
		complete = false
		issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: "/Users", Message: readErr.Error(), Source: "/Users"})
	} else {
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".") || entry.Name() == "Shared" {
				continue
			}
			home := filepath.Join("/Users", entry.Name())
			info, statErr := keychainItemsLstat(home)
			if statErr != nil {
				issue := keychainReadIssue(ctx, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: home, Message: statErr.Error()}, "lstat", "", statErr)
				complete = complete && issue.Excluded != nil
				issues = append(issues, issue)
				continue
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				complete = false
				issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: home, Message: "user home entry is not a non-symlink directory", File: buildFileMetadata(home, info).toMap()})
				continue
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				complete = false
				issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: home, Message: "home directory has no Darwin stat identity"})
				continue
			}
			uid := uint64(stat.Uid)
			if uid != 0 && uid < 500 {
				continue
			}
			if _, exists := users[home]; !exists {
				users[home] = keychainUser{Home: home, UID: uid, Username: entry.Name()}
			}
		}
	}
	if info, statErr := keychainItemsLstat("/var/root"); statErr == nil {
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			users["/var/root"] = keychainUser{Home: "/var/root", UID: 0, Username: "root"}
		} else {
			complete = false
			issues = append(issues, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: "/var/root", Message: "root home is not a non-symlink directory", File: buildFileMetadata("/var/root", info).toMap()})
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		issue := keychainReadIssue(ctx, keychainDiscoveryIssue{Kind: "error", Stage: "user_discovery", Path: "/var/root", Message: statErr.Error()}, "lstat", "", statErr)
		complete = complete && issue.Excluded != nil
		issues = append(issues, issue)
	}

	result := make([]keychainUser, 0, len(users))
	for _, discovered := range users {
		result = append(result, discovered)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Home < result[j].Home })
	return result, issues, complete
}

const (
	dsclRecordNameKey = "dsAttrTypeStandard:RecordName"
	dsclUniqueIDKey   = "dsAttrTypeStandard:UniqueID"
	dsclHomeKey       = "dsAttrTypeStandard:NFSHomeDirectory"
)

func parseDSCLKeychainUsers(data []byte) ([]keychainUser, []keychainDiscoveryIssue, bool) {
	var rows []map[string][]string
	if err := plist.NewDecoder(bytes.NewReader(data)).Decode(&rows); err != nil {
		return nil, []keychainDiscoveryIssue{{
			Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl",
			Message: "decode structured dscl user output: " + err.Error(), Source: "dscl",
		}}, false
	}
	users := make([]keychainUser, 0, len(rows))
	var issues []keychainDiscoveryIssue
	complete := true
	for rowIndex, row := range rows {
		names := row[dsclRecordNameKey]
		uids := row[dsclUniqueIDKey]
		homes := row[dsclHomeKey]
		if len(names) == 0 || len(uids) == 0 || names[0] == "" {
			complete = false
			issues = append(issues, keychainDiscoveryIssue{
				Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl",
				Message: fmt.Sprintf("malformed structured dscl user record %d", rowIndex+1),
			})
			continue
		}
		signedUID, err := strconv.ParseInt(uids[0], 10, 64)
		if err != nil {
			complete = false
			issues = append(issues, keychainDiscoveryIssue{
				Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl", Username: names[0],
				Message: fmt.Sprintf("invalid uid in structured dscl user record %d: %v", rowIndex+1, err),
			})
			continue
		}
		if signedUID != 0 && signedUID < 500 {
			continue
		}
		if len(homes) == 0 || homes[0] == "" {
			complete = false
			issues = append(issues, keychainDiscoveryIssue{
				Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl", Username: names[0],
				Message: fmt.Sprintf("structured dscl user record %d has no home directory", rowIndex+1),
			})
			continue
		}
		uid := uint64(signedUID)
		home := filepath.Clean(homes[0])
		users = append(users, keychainUser{Home: home, UID: uid, Username: names[0]})
	}
	return users, issues, complete
}

type configuredSearchListResult struct {
	Paths  []string
	Issues []string
}

// RunKeychainHelper handles the structured, noninteractive child mode
// used to read the current effective user's Security.framework search list.
// It is called by cmd/kangal before normal CLI dispatch.
func RunKeychainHelper(args []string, output io.Writer) (bool, error) {
	if len(args) != 1 || args[0] != searchListArg {
		return false, nil
	}
	return true, writeSearchList(output)
}

// searchListCommand builds the search-list helper command for owner. For
// another user it uses sudo -H, which sets HOME to that user's home. For
// the user Kangal runs as, it sets HOME to owner's home: macOS sudo keeps
// the caller's HOME, and Security.framework reads the search list from
// HOME, so root would otherwise report the caller's keychains.
func searchListCommand(ctx context.Context, executable string, euid uint64, owner keychainUser) *exec.Cmd {
	if euid != owner.UID {
		return exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "-H", "-u", fmt.Sprintf("#%d", owner.UID), "--", executable, searchListArg)
	}
	cmd := exec.CommandContext(ctx, executable, searchListArg)
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "HOME=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, "HOME="+owner.Home)
	return cmd
}

func configuredSearchList(ctx context.Context, owner keychainUser) (configuredSearchListResult, error) {
	callCtx, cancel := context.WithTimeout(ctx, keychainDiscoveryTimeout)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		return configuredSearchListResult{}, fmt.Errorf("resolve kangal executable: %w", err)
	}
	cmd := searchListCommand(callCtx, executable, uint64(os.Geteuid()), owner)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err != nil {
		return configuredSearchListResult{}, fmt.Errorf("structured Security.framework search-list helper for uid %d: %w; stderr: %s", owner.UID, err, strings.TrimSpace(stderr.String()))
	}
	return decodeSearchList(stdout.Bytes(), owner.UID)
}

func decodeSearchList(data []byte, expectedUID uint64) (configuredSearchListResult, error) {
	var root map[string]any
	if err := plist.NewDecoder(bytes.NewReader(data)).Decode(&root); err != nil {
		return configuredSearchListResult{}, fmt.Errorf("decode configured search-list plist: %w", err)
	}
	effectiveUID, ok := keychainUint64(root["effective_uid"])
	if !ok || effectiveUID != expectedUID {
		return configuredSearchListResult{}, fmt.Errorf("search-list helper effective uid = %v, want %d", root["effective_uid"], expectedUID)
	}
	rawEntries, ok := root["entries"].([]any)
	if !ok {
		return configuredSearchListResult{}, fmt.Errorf("configured search-list entries have type %T, want array", root["entries"])
	}
	result := configuredSearchListResult{}
	for index, rawEntry := range rawEntries {
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			result.Issues = append(result.Issues, fmt.Sprintf("search-list entry %d has type %T, want dictionary", index, rawEntry))
			continue
		}
		status, statusOK := keychainInt64(entry["status"])
		if !statusOK || status != 0 {
			result.Issues = append(result.Issues, fmt.Sprintf("search-list entry %d path conversion status = %v", index, entry["status"]))
			continue
		}
		path, pathOK := entry["path"].(string)
		if !pathOK || path == "" {
			result.Issues = append(result.Issues, fmt.Sprintf("search-list entry %d has no path", index))
			continue
		}
		result.Paths = append(result.Paths, path)
	}
	return result, nil
}

func keychainUint64(value any) (uint64, bool) {
	switch typed := value.(type) {
	case uint64:
		return typed, true
	case int64:
		return uint64(typed), typed >= 0
	case int:
		return uint64(typed), typed >= 0
	}
	return 0, false

}

func keychainInt64(value any) (int64, bool) {
	switch typed := value.(type) {
	case uint64:
		if typed <= uint64(^uint64(0)>>1) {
			return int64(typed), true
		}
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	}
	return 0, false
}

func keychainFileIdentityFrom(info os.FileInfo) (keychainFileIdentity, bool) {
	base, ok := atFileStatSnapshotFrom(info)
	if !ok {
		return keychainFileIdentity{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return keychainFileIdentity{}, false
	}
	return keychainFileIdentity{
		Base:     base,
		MTimeSec: stat.Mtimespec.Sec, MTimeNsec: stat.Mtimespec.Nsec,
		CTimeSec: stat.Ctimespec.Sec, CTimeNsec: stat.Ctimespec.Nsec,
	}, true
}

func keychainIdentityIssues(expected, actual keychainFileIdentity) []string {
	issues := atOpenedFileIntegrityIssues(expected.Base, actual.Base)
	if expected.MTimeSec != actual.MTimeSec || expected.MTimeNsec != actual.MTimeNsec {
		issues = append(issues, "opened_file_mtime_mismatch")
	}
	if expected.CTimeSec != actual.CTimeSec || expected.CTimeNsec != actual.CTimeNsec {
		issues = append(issues, "opened_file_ctime_mismatch")
	}
	return issues
}

func hashKeychainFile(file *os.File, expectedSize int64, stage string) ([]byte, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind keychain for %s: %w", stage, err)
	}
	digest := sha1.New()
	count, err := io.Copy(digest, file)
	if err != nil {
		return nil, fmt.Errorf("hash keychain for %s: %w", stage, err)
	}
	if count != expectedSize {
		return nil, fmt.Errorf("keychain size changed during %s", stage)
	}
	return digest.Sum(nil), nil
}

func verifyKeychainSource(source *os.File, opened keychainFileIdentity, expectedDigest []byte, stage string) error {
	digest, err := hashKeychainFile(source, opened.Base.Size, stage+" verification")
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedDigest, digest) {
		return fmt.Errorf("keychain content changed during %s", stage)
	}
	info, err := source.Stat()
	if err != nil {
		return fmt.Errorf("fstat keychain for %s verification: %w", stage, err)
	}
	identity, ok := keychainFileIdentityFrom(info)
	if !ok {
		return fmt.Errorf("keychain has no Darwin stat identity during %s verification", stage)
	}
	if issues := keychainIdentityIssues(opened, identity); len(issues) > 0 {
		return fmt.Errorf("keychain identity changed during %s: %s", stage, strings.Join(issues, ","))
	}
	return nil
}

func removeKeychainSnapshot(snapshotPath, runDir string) error {
	var cleanup []error
	if snapshotPath != "" {
		if err := os.Remove(snapshotPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanup = append(cleanup, fmt.Errorf("remove verified keychain snapshot: %w", err))
		}
	}
	if runDir != "" {
		if err := os.Remove(runDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanup = append(cleanup, fmt.Errorf("remove keychain snapshot directory: %w", err))
		}
	}
	return errors.Join(cleanup...)
}

func createKeychainSnapshot(source *os.File, opened keychainFileIdentity, expectedDigest []byte) (snapshotPath, runDir string, retErr error) {
	parentInfo, err := os.Lstat(keychainSnapshotParent)
	if err != nil {
		return "", "", fmt.Errorf("lstat trusted snapshot parent: %w", err)
	}
	parentStat, parentOK := parentInfo.Sys().(*syscall.Stat_t)
	if !parentOK || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentStat.Uid != 0 {
		return "", "", errors.New("trusted snapshot parent is not a root-owned non-symlink directory")
	}
	runDir, err = os.MkdirTemp(keychainSnapshotParent, "kangal-keychain-items-")
	if err != nil {
		return "", "", fmt.Errorf("create owner-only keychain snapshot directory: %w", err)
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, removeKeychainSnapshot(snapshotPath, runDir))
		}
	}()
	if err := os.Chmod(runDir, 0700); err != nil {
		return "", runDir, fmt.Errorf("chmod keychain snapshot directory: %w", err)
	}
	runDirInfo, err := os.Lstat(runDir)
	if err != nil {
		return "", runDir, fmt.Errorf("lstat keychain snapshot directory: %w", err)
	}
	runDirStat, runDirOK := runDirInfo.Sys().(*syscall.Stat_t)
	if !runDirOK || !runDirInfo.IsDir() || runDirInfo.Mode()&os.ModeSymlink != 0 || runDirStat.Uid != uint32(os.Geteuid()) || runDirInfo.Mode().Perm() != 0700 {
		return "", runDir, errors.New("keychain snapshot directory failed owner/mode/type verification")
	}
	snapshotPath = filepath.Join(runDir, "store.keychain-db")
	snapshotFD, err := sysretry.Open(context.Background(), snapshotPath, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return snapshotPath, runDir, fmt.Errorf("create keychain snapshot with O_EXCL|O_NOFOLLOW: %w", err)
	}
	snapshot := os.NewFile(uintptr(snapshotFD), snapshotPath)
	closed := false
	defer func() {
		if !closed {
			retErr = errors.Join(retErr, snapshot.Close())
		}
	}()
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return snapshotPath, runDir, fmt.Errorf("rewind verified keychain descriptor before snapshot: %w", err)
	}
	if err := copyKeychainSnapshot(source.Fd(), snapshot.Fd()); err != nil {
		return snapshotPath, runDir, err
	}
	if err := snapshot.Chmod(0600); err != nil {
		return snapshotPath, runDir, fmt.Errorf("chmod keychain snapshot: %w", err)
	}
	snapshotDigest, err := hashKeychainFile(snapshot, opened.Base.Size, "snapshot verification")
	if err != nil {
		return snapshotPath, runDir, err
	}
	if !bytes.Equal(expectedDigest, snapshotDigest) {
		return snapshotPath, runDir, errors.New("keychain snapshot content does not match verified source")
	}
	if err := snapshot.Close(); err != nil {
		return snapshotPath, runDir, fmt.Errorf("close verified keychain snapshot: %w", err)
	}
	closed = true
	return snapshotPath, runDir, nil
}

// openKeychainStore pins the discovered source to an O_NOFOLLOW descriptor and
// creates a private metadata-preserving snapshot. Pre/post hashes and identities
// prove that the source stayed stable without modifying its inode.
func openKeychainStore(store keychainStore) (queryPath string, finalize func() error, integrityIssues []string, retErr error) {
	finalize = func() error { return nil }
	fd, err := sysretry.Open(context.Background(), store.ResolvedPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", finalize, nil, fmt.Errorf("open keychain with O_NOFOLLOW: %w", err)
	}
	source := os.NewFile(uintptr(fd), store.ResolvedPath)
	succeeded := false
	var snapshotPath, runDir string
	defer func() {
		if succeeded {
			return
		}
		retErr = errors.Join(retErr, source.Close(), removeKeychainSnapshot(snapshotPath, runDir))
	}()

	openedInfo, err := source.Stat()
	if err != nil {
		return "", finalize, nil, fmt.Errorf("fstat keychain: %w", err)
	}
	if !openedInfo.Mode().IsRegular() {
		return "", finalize, nil, errors.New("opened keychain is not a regular file")
	}
	opened, ok := keychainFileIdentityFrom(openedInfo)
	if !ok {
		return "", finalize, nil, errors.New("opened keychain has no Darwin stat identity")
	}
	integrityIssues = keychainIdentityIssues(store.ExpectedFile, opened)
	if len(integrityIssues) > 0 {
		return "", finalize, integrityIssues, errors.New("keychain identity changed between discovery and open")
	}
	preDigest, err := hashKeychainFile(source, opened.Base.Size, "pre-query verification")
	if err != nil {
		return "", finalize, nil, err
	}
	snapshotPath, runDir, err = createKeychainSnapshot(source, opened, preDigest)
	if err != nil {
		return "", finalize, nil, err
	}
	if err := verifyKeychainSource(source, opened, preDigest, "snapshot creation"); err != nil {
		return "", finalize, nil, err
	}

	finalize = func() error {
		var finalErrors []error
		if err := verifyKeychainSource(source, opened, preDigest, "Security.framework query"); err != nil {
			finalErrors = append(finalErrors, err)
		}
		if err := source.Close(); err != nil {
			finalErrors = append(finalErrors, fmt.Errorf("close verified keychain descriptor: %w", err))
		}
		if err := removeKeychainSnapshot(snapshotPath, runDir); err != nil {
			finalErrors = append(finalErrors, err)
		}
		return errors.Join(finalErrors...)
	}
	succeeded = true
	return snapshotPath, finalize, nil, nil
}

func classOutcome(store keychainStore, class keychainItemClass, status int32, itemCount int, outcome, message string) map[string]any {
	result := map[string]any{
		"source_path":     store.Path,
		"source_user_uid": store.UID,
		"username":        store.Username,
		"item_class":      class.Name,
		"os_status":       status,
		"item_count":      itemCount,
		"outcome":         outcome,
	}
	if message != "" {
		result["message"] = message
	}
	return result
}

type keychainConversionIssue struct {
	AttributePath string
	SourceType    string
	Message       string
}

func (m keychainItemsModule) itemRecord(store keychainStore, class keychainItemClass, index int, raw map[string]any, collectedAt time.Time) (types.Record, []keychainConversionIssue) {
	attributes, issues := sanitizeKeychainAttributes(raw, "")

	eventTime, eventTimeDesc := keychainItemEventTime(raw, collectedAt)
	data := map[string]any{
		"record_kind":                    keychainRecordItem,
		"item_class":                     class.Name,
		"item_index":                     index,
		"attributes":                     attributes,
		"secret_value_requested":         false,
		"reference_requested":            false,
		"persistent_reference_requested": false,
		"source_user_uid":                store.UID,
		"file":                           store.File,
		"source_store_aliases":           store.Aliases,
		"source_was_symlink":             store.WasSymlink,
		"source_discovery_provenance":    store.Provenance,
	}
	addKeychainResolvedFile(data, store)
	if endpoint := internetPasswordEndpoint(class.Name, raw); endpoint != nil {
		data["endpoint"] = endpoint
	}
	if len(issues) > 0 {
		// A conversion issue means that the record keeps only a structural
		// form of one or more values. A collection_partial record names
		// each value.
		data["evidence_partial"] = true
	}

	return newRecord(keychainItemsModuleName, keychainItemsCategory, "kangal", collectedAt, eventTime, eventTimeDesc, store.Path, cachedHostname(), store.Username, data), issues
}

func sanitizeKeychainAttributes(raw map[string]any, prefix string) (map[string]any, []keychainConversionIssue) {
	if _, marker := raw["__kangal_item_sanitization_error"]; marker {
		path := prefix
		if path == "" {
			path = "<item>"
		}
		message := "returned item could not be converted to an individually valid property-list representation"
		if detail, ok := raw["decode_error"].(string); ok && detail != "" {
			message += ": " + detail
		}
		return map[string]any{"__kangal_item_sanitization_error": true, "decode_error": raw["decode_error"]}, []keychainConversionIssue{{
			AttributePath: path, SourceType: "CoreFoundation", Message: message,
		}}
	}
	out := make(map[string]any, len(raw))
	var issues []keychainConversionIssue
	for key, value := range raw {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		clean, _, nestedIssues := sanitizeKeychainValue(value, path)
		out[key] = clean
		issues = append(issues, nestedIssues...)
	}
	return out, issues
}

func sanitizeKeychainValue(value any, path string) (any, string, []keychainConversionIssue) {
	switch typed := value.(type) {
	case nil:
		return nil, "null", nil
	case string:
		return typed, "string", nil
	case bool:
		return typed, "boolean", nil
	case time.Time:
		return map[string]any{"value": typed, "formatted": typed.UTC().Format(time.RFC3339Nano)}, "date", nil
	case []byte:
		digest := sha1.Sum(typed)
		return map[string]any{
			"type": "data", "length": len(typed), "sha1": hex.EncodeToString(digest[:]), "raw_value_emitted": false,
		}, "data", nil
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return typed, "number", nil
	case map[string]any:
		if _, marker := typed["__kangal_item_sanitization_error"]; marker {
			return map[string]any{"source_type": "core_foundation", "value_emitted": false}, "unsupported", []keychainConversionIssue{{
				AttributePath: path, SourceType: "CoreFoundation", Message: "returned value could not be converted to an individually valid property-list representation",
			}}
		}
		if typeID, marker := typed["__kangal_unsupported_cf_type_id"]; marker {
			return map[string]any{"source_type": "unsupported_cf_type", "cf_type_id": typeID, "value_emitted": false}, "unsupported", []keychainConversionIssue{{
				AttributePath: path, SourceType: fmt.Sprintf("CFTypeID(%v)", typeID), Message: "unsupported CoreFoundation value type was represented structurally",
			}}
		}
		if typeID, marker := typed["__kangal_non_string_key_cf_type_id"]; marker {
			cleanKey, _, keyIssues := sanitizeKeychainValue(typed["key"], path+".key")
			cleanValue, _, nestedIssues := sanitizeKeychainValue(typed["value"], path+".value")
			issues := []keychainConversionIssue{{
				AttributePath: path, SourceType: fmt.Sprintf("CFTypeID(%v)", typeID), Message: "non-string CoreFoundation dictionary key was represented structurally",
			}}
			issues = append(issues, keyIssues...)
			issues = append(issues, nestedIssues...)
			return map[string]any{"key_cf_type_id": typeID, "key": cleanKey, "value": cleanValue}, "unsupported_dictionary_key", issues
		}
		if _, marker := typed["__kangal_escaped_source_key"]; marker {
			cleanKey, _, keyIssues := sanitizeKeychainValue(typed["key"], path+".key")
			cleanValue, _, nestedIssues := sanitizeKeychainValue(typed["value"], path+".value")
			issues := []keychainConversionIssue{{AttributePath: path, SourceType: "string", Message: "source key used Kangal's reserved wire prefix and was escaped structurally"}}
			issues = append(issues, keyIssues...)
			issues = append(issues, nestedIssues...)
			return map[string]any{"key": cleanKey, "value": cleanValue}, "escaped_source_dictionary_key", issues
		}
		clean, issues := sanitizeKeychainAttributes(typed, path)
		return clean, "dictionary", issues
	case []any:
		values := make([]any, 0, len(typed))
		var issues []keychainConversionIssue
		for i, element := range typed {
			clean, _, nestedIssues := sanitizeKeychainValue(element, fmt.Sprintf("%s[%d]", path, i))
			values = append(values, clean)
			issues = append(issues, nestedIssues...)
		}
		return values, "array", issues
	default:
		sourceType := reflect.TypeOf(value).String()
		return map[string]any{"source_type": sourceType, "value_emitted": false}, "unsupported", []keychainConversionIssue{{
			AttributePath: path, SourceType: sourceType, Message: "unsupported returned attribute type was represented structurally",
		}}
	}
}

func keychainItemEventTime(attributes map[string]any, collectedAt time.Time) (time.Time, string) {
	if modified, ok := attributes["mdat"].(time.Time); ok && !modified.IsZero() {
		return modified.UTC(), "keychain item modification date"
	}
	if created, ok := attributes["cdat"].(time.Time); ok && !created.IsZero() {
		return created.UTC(), "keychain item creation date"
	}
	return collectedAt, "collection time (keychain item dates unavailable)"
}

func internetPasswordEndpoint(class string, attributes map[string]any) map[string]any {
	if class != "internet_password" {
		return nil
	}
	server, _ := attributes["srvr"].(string)
	if server == "" {
		return nil
	}
	endpoint := map[string]any{"server": server}
	protocol, _ := attributes["ptcl"].(string)
	path, _ := attributes["path"].(string)
	if protocol != "" {
		endpoint["protocol"] = protocol
	}
	if path != "" {
		endpoint["path"] = path
	}
	port := keychainPort(attributes["port"])
	if port > 0 {
		endpoint["port"] = port
	}
	scheme := keychainScheme(protocol)
	if scheme != "" {
		u := url.URL{Scheme: scheme, Host: server, Path: path}
		if port > 0 {
			u.Host = net.JoinHostPort(server, strconv.FormatUint(port, 10))
		}
		endpoint["url"] = u.String()
	}
	return endpoint
}

func keychainScheme(protocol string) string {
	switch protocol {
	case "htps":
		return "https"
	case "http", "ftps", "imap", "smtp", "smtps":
		return protocol
	case "ftp ":
		return "ftp"
	case "imps":
		return "imaps"
	case "ssh ":
		return "ssh"
	default:
		return ""
	}
}

func keychainPort(value any) uint64 {
	switch typed := value.(type) {
	case uint64:
		return typed
	case uint32:
		return uint64(typed)
	case int64:
		if typed > 0 {
			return uint64(typed)
		}
	case int:
		if typed > 0 {
			return uint64(typed)
		}
	}
	return 0
}

// keychainStoreFields returns the store values that the collection_error
// record of a failed store keeps (R10): the account UID, the store metadata,
// the aliases and the discovery provenance.
func keychainStoreFields(store keychainStore) map[string]any {
	fields := map[string]any{
		"source_user_uid":             store.UID,
		"file":                        store.File,
		"source_store_aliases":        store.Aliases,
		"source_discovery_provenance": store.Provenance,
	}
	addKeychainResolvedFile(fields, store)
	return fields
}

// addKeychainResolvedFile adds link_target_file, the file object of the
// resolved store, when the configured path is or passes through a link.
func addKeychainResolvedFile(data map[string]any, store keychainStore) {
	if store.ResolvedFile != nil {
		data["link_target_file"] = store.ResolvedFile
	}
}

func baseKeychainRecord(kind string, store keychainStore, class keychainItemClass, collectedAt time.Time) types.Record {
	data := map[string]any{"record_kind": kind, "item_class": class.Name, "source_user_uid": store.UID, "file": store.File, "source_store_aliases": store.Aliases}
	addKeychainResolvedFile(data, store)
	return newRecord(keychainItemsModuleName, keychainItemsCategory, "kangal", collectedAt, collectedAt, "collection time", store.Path, cachedHostname(), store.Username, data)
}

// queryErrorRecord is the record for one class query that failed. The store
// can still give items of the other classes, so the record is an item record
// with evidence_partial: true (R2).
func (m keychainItemsModule) queryErrorRecord(store keychainStore, class keychainItemClass, status int32, queryErr error, collectedAt time.Time) types.Record {
	record := baseKeychainRecord(keychainRecordClassQuery, store, class, collectedAt)
	record.Data["os_status"] = status
	record.Data["query_error"] = queryErr.Error()
	record.Data["authentication_ui"] = "fail"
	record.Data["evidence_partial"] = true
	return record
}

func (m keychainItemsModule) conversionIssueRecord(store keychainStore, class keychainItemClass, index int, issue keychainConversionIssue, collectedAt time.Time) types.Record {
	record := baseKeychainRecord(keychainRecordPartial, store, class, collectedAt)
	record.Data["stage"] = "attribute_conversion"
	record.Data["item_index"] = index
	record.Data["attribute_path"] = issue.AttributePath
	record.Data["source_type"] = issue.SourceType
	record.Data["message"] = issue.Message
	return record
}

// emitDiscoveryIssue sends one discovery issue. An unsupported store is
// excluded by design (R6); its excluded_entry record has the account as its
// username and keeps the stage, the account UID and the store metadata. A whole source that failed gets a
// collection_error record (R1) with the account and its UID (R10). A command that failed but printed usable
// output gets only a source_errors entry. A single item that failed gets a
// discovery_issue record with evidence_partial: true and a status issue
// (R2).
func (m keychainItemsModule) emitDiscoveryIssue(st *collection.Status, issue keychainDiscoveryIssue, collectedAt time.Time, stats *keychainCollectionStats) error {
	if issue.Excluded != nil {
		return st.Exclude(*issue.Excluded)
	}
	stage := issue.Stage
	if stage == "" {
		stage = "store_discovery"
	}
	if issue.Kind == "unsupported" {
		stats.UnsupportedStores++
		return st.Exclude(collection.Exclusion{
			Counter: "unsupported_stores_excluded", Path: issue.Path, Reason: issue.Message, Username: issue.Username,
			Fields: map[string]any{
				"discovery_stage": stage,
				"source_user_uid": issue.UID,
				"file":            issue.File,
			},
		})
	}
	stats.DiscoveryErrors++
	if issue.Source != "" {
		if issue.Username != "" {
			stage += " for user " + issue.Username
		}
		if issue.OutputKept {
			st.SourceError(issue.Source, stage+": "+issue.Message)
			return nil
		}
		path := ""
		if filepath.IsAbs(issue.Path) {
			path = issue.Path
		}
		var fields map[string]any
		if issue.Username != "" {
			fields = map[string]any{"source_user_uid": issue.UID}
		}
		if issue.File != nil {
			if fields == nil {
				fields = map[string]any{}
			}
			fields["file"] = issue.File
		}
		if issue.FailureFields != nil {
			if fields == nil {
				fields = map[string]any{}
			}
			maps.Copy(fields, issue.FailureFields)
		}
		return st.Fail(collection.Failure{Source: issue.Source, Path: path, Stage: stage, Err: errors.New(issue.Message), Username: issue.Username, Fields: fields})
	}
	st.Issue(collection.Issue{Kind: stage, Path: issue.Path, Error: issue.Message, Account: issue.Username})
	return st.Emit(m.discoveryIssueRecord(issue, stage, collectedAt))
}

func (m keychainItemsModule) discoveryIssueRecord(issue keychainDiscoveryIssue, stage string, collectedAt time.Time) types.Record {
	data := map[string]any{
		"record_kind":      keychainRecordDiscovery,
		"stage":            stage,
		"discovery_error":  issue.Message,
		"source_user_uid":  issue.UID,
		"file":             issue.File,
		"evidence_partial": true,
	}
	return newRecord(keychainItemsModuleName, keychainItemsCategory, "kangal", collectedAt, collectedAt, "collection time", issue.Path, cachedHostname(), issue.Username, data)
}

// addKeychainStatus writes the keychain fields and counters to the module
// status. A failed store, class query, search list or discovery step and a
// conversion issue each set partial through their _errors counter. An
// unsupported store is excluded by design and does not set partial.
func addKeychainStatus(st *collection.Status, stats *keychainCollectionStats) {
	classNames := make([]string, 0, len(keychainItemClasses))
	for _, class := range keychainItemClasses {
		classNames = append(classNames, class.Name)
	}
	classOutcomes := stats.ClassOutcomes
	if classOutcomes == nil {
		classOutcomes = []map[string]any{}
	}
	for key, value := range map[string]any{
		"strategy":                            "Security.framework SecItemCopyMatching",
		"classes_requested":                   classNames,
		"user_discovery_complete":             stats.UserDiscoveryComplete,
		"class_outcomes":                      classOutcomes,
		"secret_values_requested":             false,
		"references_requested":                false,
		"persistent_references_requested":     false,
		"authentication_ui":                   "fail",
		"match_limit":                         "all",
		"search_list":                         "one explicit file-based keychain per query",
		"data_protection_keychains_supported": false,
		"data_protection_keychains_reason":    "keychain-2.db stores are outside the proven file-based SecKeychainOpen collection path",
		"acl_metadata_supported":              false,
		"acl_metadata_reason":                 "excluded because the safe ACL proof-of-concept triggered interactive authorization",
	} {
		st.Set(key, value)
	}
	for counter, n := range map[string]int{
		"search_lists_attempted_count":     stats.SearchListsAttempted,
		"search_lists_succeeded_count":     stats.SearchListsSucceeded,
		"search_list_errors":               stats.SearchListsFailed,
		"discovery_errors":                 stats.DiscoveryErrors,
		"stores_discovered_count":          stats.StoresDiscovered,
		"stores_queried_count":             stats.StoresQueried,
		"store_errors":                     stats.StoresFailed,
		"symlinks_discovered_count":        stats.SymlinksDiscovered,
		"class_queries_attempted_count":    stats.ClassQueriesAttempted,
		"class_queries_succeeded_count":    stats.ClassQueriesSucceeded,
		"class_queries_empty_count":        stats.ClassQueriesEmpty,
		"class_query_errors":               stats.ClassQueriesFailed,
		"items_emitted":                    stats.ItemsEmitted,
		"conversion_errors":                stats.ConversionIssues,
		collection.DataVaultCounter:        0, // Exclude counts each one
		collection.ProtectedByMacOSCounter: 0,
	} {
		st.Add(counter, n)
	}
}
