// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
	"howett.net/plist"
)

func keychainTestModule(t *testing.T, stores []keychainStore, issues []keychainDiscoveryIssue, query func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error)) keychainItemsModule {
	t.Helper()
	return keychainItemsModule{
		discover: func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
			return stores, issues, keychainDiscoveryCoverage{UserDiscoveryComplete: true, SearchListsAttempted: 1, SearchListsSucceeded: 1}
		},
		query: query,
		prepare: func(store keychainStore) (string, func() error, []string, error) {
			return store.ResolvedPath, func() error { return nil }, nil, nil
		},
	}
}

func streamKeychainRecords(ctx context.Context, module keychainItemsModule) ([]types.Record, error) {
	var records []types.Record
	err := module.Stream(ctx, newTestCollectionRun(module), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}

func TestKeychainItemsVerticalSliceAllModernClasses(t *testing.T) {
	modified := time.Date(2026, 8, 11, 11, 33, 52, 0, time.UTC)
	stores := []keychainStore{{
		Path: "/Users/analyst/Library/Keychains/locked.keychain-db", ResolvedPath: "/Users/analyst/Library/Keychains/locked.keychain-db",
		Username: "analyst", UID: 502, File: map[string]any{"mode": uint32(0o100644)},
	}}
	items := map[string]map[string]any{
		"generic_password":  {"class": "genp", "acct": "account", "svce": "service", "mdat": modified, "dynamic": "preserved", "dynamic_dict": map[string]any{"nested": uint64(7)}},
		"internet_password": {"class": "inet", "acct": "account", "srvr": "locked-keychain-test.invalid", "ptcl": "htps", "port": uint64(443), "path": "/login", "mdat": modified},
		"certificate":       {"class": "cert", "labl": "certificate", "subj": []byte("public certificate subject")},
		"key":               {"class": "keys", "labl": "key", "bsiz": uint64(2048), "sign": true},
		"identity":          {"class": "idnt", "labl": "identity", "pkhh": []byte{0xde, 0xad, 0xbe, 0xef}},
	}
	seenPolicy := 0
	module := keychainTestModule(t, stores, nil, func(_ context.Context, _ string, class keychainItemClass, policy keychainQueryPolicy) (keychainQueryResult, error) {
		seenPolicy++
		if policy != safeQueryPolicy() {
			t.Fatalf("unsafe query policy: %#v", policy)
		}
		return keychainQueryResult{Status: 0, Items: []map[string]any{items[class.Name]}}, nil
	})

	records, err := streamKeychainRecords(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if seenPolicy != len(keychainItemClasses) {
		t.Fatalf("query count = %d, want %d", seenPolicy, len(keychainItemClasses))
	}
	itemRecords := recordsOfKind(records, keychainRecordItem)
	if len(itemRecords) != 5 {
		t.Fatalf("item records = %d, want 5", len(itemRecords))
	}
	statusRecords := recordsOfKind(records, keychainRecordStatus)
	if len(statusRecords) != 1 {
		t.Fatalf("status records = %d, want 1", len(statusRecords))
	}
	status := statusRecords[0]
	if got := status.Data["items_emitted"]; got != 5 {
		t.Errorf("items_emitted = %#v, want 5", got)
	}
	if got := status.Data["class_queries_succeeded_count"]; got != 5 {
		t.Errorf("class_queries_succeeded = %#v, want 5", got)
	}
	for _, record := range itemRecords {
		if record.Data["secret_value_requested"] != false || record.Data["reference_requested"] != false || record.Data["persistent_reference_requested"] != false {
			t.Errorf("unsafe return request evidence in %#v", record.Data)
		}
		if _, exists := record.Data["attribute_types"]; exists {
			t.Error("item record contains redundant attribute_types")
		}
		if _, exists := record.Data["known_attribute_coverage"]; exists {
			t.Error("item record contains derived known_attribute_coverage")
		}
		if _, exists := record.Data["returned_attribute_keys"]; exists {
			t.Error("item record contains derived returned_attribute_keys")
		}
	}

	generic := itemRecordForClass(t, itemRecords, "generic_password")
	attributes := generic.Data["attributes"].(map[string]any)
	if attributes["dynamic"] != "preserved" {
		t.Errorf("dynamic attribute = %#v, want preserved", attributes["dynamic"])
	}
	nested, ok := attributes["dynamic_dict"].(map[string]any)
	if !ok || nested["nested"] != uint64(7) {
		t.Errorf("nested dynamic attribute = %#v, want direct preserved dictionary", attributes["dynamic_dict"])
	}
	if generic.EventTime != modified || generic.EventTimeDesc != "keychain item modification date" {
		t.Errorf("event time = %v (%s), want modification date", generic.EventTime, generic.EventTimeDesc)
	}
	modifiedAttribute := attributes["mdat"].(map[string]any)
	if modifiedAttribute["formatted"] != modified.Format(time.RFC3339Nano) || modifiedAttribute["value"] != modified {
		t.Errorf("date attribute = %#v, want source value and formatted UTC", modifiedAttribute)
	}

	internet := itemRecordForClass(t, itemRecords, "internet_password")
	endpoint := internet.Data["endpoint"].(map[string]any)
	if endpoint["url"] != "https://locked-keychain-test.invalid:443/login" {
		t.Errorf("endpoint URL = %#v", endpoint["url"])
	}

	certificate := itemRecordForClass(t, itemRecords, "certificate")
	binary := certificate.Data["attributes"].(map[string]any)["subj"].(map[string]any)
	if binary["raw_value_emitted"] != false || binary["length"] != len("public certificate subject") || binary["sha1"] == "" {
		t.Errorf("binary summary = %#v", binary)
	}
}

func TestKeychainItemsRegisteredInSystemAndTriage(t *testing.T) {
	module, ok := registry.Get(keychainItemsModuleName)
	if !ok {
		t.Fatal("keychain_items module is not registered")
	}
	if module.Category() != keychainItemsCategory {
		t.Fatalf("category = %q, want %q", module.Category(), keychainItemsCategory)
	}
	if got := module.Plan(); got.Filesystem != nil || got.UnifiedLog != nil || got.Lazy != nil {
		t.Fatalf("Plan() = %#v, want zero plan", got)
	}
	members, ok := registry.GroupMembers("triage")
	if !ok || !slices.Contains(members, keychainItemsModuleName) {
		t.Fatalf("triage members = %v, want keychain_items", members)
	}
}

func TestKeychainItemsEmptyDeniedAndUnsupportedAreDurable(t *testing.T) {
	stores := []keychainStore{{Path: "/denied.keychain-db", ResolvedPath: "/denied.keychain-db", Username: "analyst", UID: 502}}
	issues := []keychainDiscoveryIssue{{Kind: "unsupported", Path: "/Users/analyst/Library/Keychains/UUID/keychain-2.db", Username: "analyst", UID: 502, Message: "unsupported"}}
	module := keychainTestModule(t, stores, issues, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		if class.Name == "generic_password" {
			return keychainQueryResult{Status: errSecItemNotFound}, nil
		}
		return keychainQueryResult{Status: -25293}, errors.New("interaction not allowed")
	})
	records, err := streamKeychainRecords(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if got := len(recordsOfKind(records, collection.ExcludedRecordKind)); got != 1 {
		t.Errorf("excluded_entry records = %d, want 1", got)
	}
	queryErrors := recordsOfKind(records, keychainRecordClassQuery)
	if len(queryErrors) != 4 {
		t.Errorf("class_query records = %d, want 4", len(queryErrors))
	}
	for _, record := range queryErrors {
		if record.Data["evidence_partial"] != true || record.Data["query_error"] != "interaction not allowed" {
			t.Errorf("class_query record = %#v, want evidence_partial and query_error", record.Data)
		}
	}
	if got := len(recordsOfKind(records, collection.ErrorRecordKind)); got != 0 {
		t.Errorf("collection_error records = %d, want 0: a class query is one item of the store", got)
	}
	status := keychainStatus(t, records)
	if err := statustest.Validate(records); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if status.Data["class_queries_empty_count"] != 1 || status.Data["class_query_errors"] != 4 || status.Data["unsupported_stores_excluded"] != 1 {
		t.Errorf("status counters = %#v", status.Data)
	}
	if status.Data["partial"] != true {
		t.Errorf("partial must be true when queries fail")
	}
	if status.Data["acl_metadata_supported"] != false || !strings.Contains(status.Data["acl_metadata_reason"].(string), "interactive") {
		t.Errorf("ACL limitation is not explicit: %#v", status.Data)
	}
}

func TestKeychainItemsPreCancellationSkipsDiscoveryAndEmitsOnlyStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	module := keychainTestModule(t, nil, nil, func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
		t.Fatal("query called after cancellation")
		return keychainQueryResult{}, nil
	})
	module.discover = func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
		t.Fatal("discovery called after cancellation")
		return nil, nil, keychainDiscoveryCoverage{}
	}
	records, err := streamKeychainRecords(ctx, module)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want exactly one status", records)
	}
	status := keychainStatus(t, records)
	if status.Data["partial"] != true {
		t.Fatalf("canceled status is not partial: %#v", status.Data)
	}
}

func TestKeychainItemsCancellationDuringCleanupSuppressesStagedRecords(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	store := keychainStore{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}
	module := keychainTestModule(t, []keychainStore{store}, nil, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		if class.Name == "generic_password" {
			return keychainQueryResult{Items: []map[string]any{{"class": "genp", "acct": "analyst"}}}, nil
		}
		return keychainQueryResult{Status: errSecItemNotFound}, nil
	})
	module.prepare = func(keychainStore) (string, func() error, []string, error) {
		return "/dev/fd/123", func() error {
			cancel()
			return nil
		}, nil, nil
	}

	records, err := streamKeychainRecords(ctx, module)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want exactly one status", records)
	}
	status := records[0]
	if status.Data["items_emitted"] != 0 || status.Data["termination"] != collection.TerminationCancelled || status.Data["partial"] != true {
		t.Fatalf("canceled status = %#v", status.Data)
	}
}

func TestKeychainItemsCancellationDuringPrepareSuppressesSourceError(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	prepareErr := errors.New("source preparation interrupted")
	store := keychainStore{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}
	module := keychainTestModule(t, []keychainStore{store}, nil, func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
		t.Fatal("query called after cancellation")
		return keychainQueryResult{}, nil
	})
	module.prepare = func(keychainStore) (string, func() error, []string, error) {
		cancel()
		return "", nil, nil, prepareErr
	}

	records, err := streamKeychainRecords(ctx, module)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want exactly one status", records)
	}
	status := records[0]
	if _, ok := status.Data["source_errors"]; ok || status.Data["termination"] != collection.TerminationCancelled || status.Data["partial"] != true {
		t.Fatalf("canceled status = %#v", status.Data)
	}
}

func TestKeychainItemsCancellationDuringOutputStopsOrdinaryRecords(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	store := keychainStore{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}
	module := keychainTestModule(t, []keychainStore{store}, nil, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		if class.Name == "generic_password" {
			return keychainQueryResult{Items: []map[string]any{
				{"class": "genp", "acct": "first"},
				{"class": "genp", "acct": "second"},
			}}, nil
		}
		return keychainQueryResult{Status: errSecItemNotFound}, nil
	})

	var records []types.Record
	err := module.Stream(ctx, newTestCollectionRun(module), func(record types.Record) error {
		records = append(records, record)
		if record.Data["record_kind"] != keychainRecordStatus {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != keychainRecordItem || records[1].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want one item followed by status", records)
	}
	if records[1].Data["items_emitted"] != 1 || records[1].Data["partial"] != true {
		t.Fatalf("canceled status = %#v", records[1].Data)
	}
}

func TestKeychainItemsCancellationAfterQuerySkipsConversion(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	store := keychainStore{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}
	module := keychainTestModule(t, []keychainStore{store}, nil, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		if class.Name != "generic_password" {
			t.Fatal("query continued after cancellation")
		}
		cancel()
		return keychainQueryResult{Items: []map[string]any{{
			"class":  "genp",
			"future": map[string]any{"__kangal_unsupported_cf_type_id": uint64(999)},
		}}}, nil
	})

	records, err := streamKeychainRecords(ctx, module)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want exactly one status", records)
	}
	status := records[0]
	if status.Data["conversion_errors"] != 0 || status.Data["items_emitted"] != 0 || status.Data["class_queries_attempted_count"] != 1 {
		t.Fatalf("canceled status = %#v", status.Data)
	}
}

func TestKeychainItemsCancellationPreservesEarlierStoreFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	store := keychainStore{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}
	module := keychainTestModule(t, []keychainStore{store}, nil, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		switch class.Name {
		case "generic_password":
			return keychainQueryResult{Status: -25293}, errors.New("interaction not allowed")
		case "internet_password":
			cancel()
			return keychainQueryResult{Status: errSecItemNotFound}, nil
		default:
			t.Fatal("query continued after cancellation")
			return keychainQueryResult{}, nil
		}
	})

	records, err := streamKeychainRecords(ctx, module)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want exactly one status", records)
	}
	status := records[0]
	if status.Data["store_errors"] != 1 || status.Data["class_query_errors"] != 1 || status.Data["source_issue_count"] != 1 {
		t.Fatalf("canceled status = %#v", status.Data)
	}
}

func TestKeychainItemsStreamStopsAfterCallbackError(t *testing.T) {
	stores := []keychainStore{{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}}
	module := keychainTestModule(t, stores, nil, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		if class.Name != "generic_password" {
			return keychainQueryResult{Status: errSecItemNotFound}, nil
		}
		return keychainQueryResult{Items: []map[string]any{{"class": "genp", "acct": "analyst"}}}, nil
	})

	sentinel := errors.New("stop")
	callbackCalls := 0
	err := module.Stream(t.Context(), newTestCollectionRun(module), func(types.Record) error {
		callbackCalls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Stream error = %v, want sentinel", err)
	}
	if callbackCalls != 1 {
		t.Fatalf("callback calls = %d, want 1", callbackCalls)
	}
}

func TestSafeKeychainQueryPolicyForbidsSecretsAndReferences(t *testing.T) {
	policy := safeQueryPolicy()
	if !policy.ReturnAttributes || !policy.AuthenticationUIFail || !policy.MatchLimitAll || !policy.ExplicitSearchList {
		t.Fatalf("required safe query controls missing: %#v", policy)
	}
	if policy.ReturnData || policy.ReturnRef || policy.ReturnPersistentRef {
		t.Fatalf("forbidden query return enabled: %#v", policy)
	}
}

func TestNativeKeychainQueryRejectsUnsafePolicyBeforeOpeningPath(t *testing.T) {
	policy := safeQueryPolicy()
	policy.ReturnData = true
	result, err := queryKeychainItems(t.Context(), "/path/that/must/not/be/opened.keychain-db", keychainItemClasses[0], policy)
	if err == nil {
		t.Fatal("native query accepted unsafe return-data policy")
	}
	if result.Status != -67600 {
		t.Fatalf("native unsafe-policy status = %d, want -67600", result.Status)
	}
}

func TestNativeForbiddenResultGuardTraversesNestedDictionaries(t *testing.T) {
	if !testNativeGuard() {
		t.Fatal("native forbidden-result guard did not reject nested kSecValueData")
	}
}

func TestDecodeNativeQueryItemsPreservesSiblingsAfterItemFailure(t *testing.T) {
	var validItem bytes.Buffer
	if err := plist.NewBinaryEncoder(&validItem).Encode(map[string]any{"class": "genp", "acct": "preserved"}); err != nil {
		t.Fatalf("encode valid item: %v", err)
	}
	outer := []any{
		map[string]any{"status": int64(0), "data": []byte("not a plist")},
		map[string]any{"status": int64(0), "data": validItem.Bytes()},
	}
	var encoded bytes.Buffer
	if err := plist.NewBinaryEncoder(&encoded).Encode(outer); err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	items, err := decodeQueryItems(encoded.Bytes())
	if err != nil {
		t.Fatalf("decode envelopes: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2", len(items))
	}
	if items[0]["__kangal_item_sanitization_error"] != true {
		t.Fatalf("failed item placeholder = %#v", items[0])
	}
	if items[1]["acct"] != "preserved" {
		t.Fatalf("valid sibling = %#v", items[1])
	}
}

func TestKeychainUnsupportedCFTypeMarkerEmitsPartial(t *testing.T) {
	stores := []keychainStore{{Path: "/locked.keychain-db", ResolvedPath: "/locked.keychain-db", Username: "analyst", UID: 502}}
	module := keychainTestModule(t, stores, nil, func(_ context.Context, _ string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
		if class.Name != "generic_password" {
			return keychainQueryResult{Status: errSecItemNotFound}, nil
		}
		return keychainQueryResult{Items: []map[string]any{{"class": "genp", "future": map[string]any{"__kangal_unsupported_cf_type_id": uint64(999)}}}}, nil
	})
	records, err := streamKeychainRecords(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if got := len(recordsOfKind(records, keychainRecordPartial)); got != 1 {
		t.Fatalf("partial records = %d, want 1", got)
	}
	items := recordsOfKind(records, keychainRecordItem)
	if len(items) != 1 || items[0].Data["evidence_partial"] != true {
		t.Fatalf("item records = %#v, want one item with evidence_partial true", items)
	}
	status := keychainStatus(t, records)
	if err := statustest.Validate(records); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if status.Data["conversion_errors"] != 1 || status.Data["partial"] != true || status.Data["evidence_partial_emitted"] != 1 {
		t.Fatalf("status did not preserve conversion incompleteness: %#v", status.Data)
	}
}

func TestKeychainItemsStatusIsFinalStreamedRecord(t *testing.T) {
	module := keychainTestModule(t, nil, []keychainDiscoveryIssue{{Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl", Message: "failed"}}, func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
		t.Fatal("query unexpectedly called")
		return keychainQueryResult{}, nil
	})
	records, err := streamKeychainRecords(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(records) != 2 || records[1].Data["record_kind"] != keychainRecordStatus {
		t.Fatalf("records = %#v, want discovery error followed by status", records)
	}
	if records[0].Data["record_kind"] != keychainRecordDiscovery || records[0].Data["evidence_partial"] != true {
		t.Fatalf("discovery record = %#v, want a discovery_issue with evidence_partial true", records[0].Data)
	}
	if err := statustest.Validate(records); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestParseDSCLKeychainUsersUsesStructuredPlist(t *testing.T) {
	rows := []map[string][]string{
		{
			dsclRecordNameKey: {"analyst"},
			dsclUniqueIDKey:   {"502"},
			dsclHomeKey:       {"/Users/analyst"},
		},
		{
			dsclRecordNameKey: {"system-service"},
			dsclUniqueIDKey:   {"250"},
			dsclHomeKey:       {"/var/empty"},
		},
		{
			dsclRecordNameKey: {"nobody"},
			dsclUniqueIDKey:   {"-2"},
			dsclHomeKey:       {"/var/empty"},
		},
		{
			dsclRecordNameKey: {"root", `BUILTIN\Local System`},
			dsclUniqueIDKey:   {"0"},
			dsclHomeKey:       {"/var/root", "/private/var/root"},
		},
	}
	var encoded bytes.Buffer
	if err := plist.NewEncoder(&encoded).Encode(rows); err != nil {
		t.Fatalf("encode structured dscl fixture: %v", err)
	}

	users, issues, complete := parseDSCLKeychainUsers(encoded.Bytes())
	if !complete || len(issues) != 0 {
		t.Fatalf("structured dscl parse complete=%v issues=%#v", complete, issues)
	}
	wantUsers := []keychainUser{
		{Home: "/Users/analyst", UID: 502, Username: "analyst"},
		{Home: "/var/root", UID: 0, Username: "root"},
	}
	if !slices.Equal(users, wantUsers) {
		t.Fatalf("users = %#v", users)
	}
}

func TestParseDSCLKeychainUsersSurfacesMalformedRecords(t *testing.T) {
	rows := []map[string][]string{{
		dsclRecordNameKey: {"analyst"},
		dsclUniqueIDKey:   {"not-a-uid"},
		dsclHomeKey:       {"/Users/analyst"},
	}}
	var encoded bytes.Buffer
	if err := plist.NewEncoder(&encoded).Encode(rows); err != nil {
		t.Fatalf("encode structured dscl fixture: %v", err)
	}

	users, issues, complete := parseDSCLKeychainUsers(encoded.Bytes())
	if complete || len(users) != 0 || len(issues) != 1 {
		t.Fatalf("structured dscl malformed parse complete=%v users=%#v issues=%#v", complete, users, issues)
	}
	if issues[0].Stage != "user_discovery" || !strings.Contains(issues[0].Message, "invalid uid") {
		t.Fatalf("issue = %#v", issues[0])
	}
}

func TestKeychainSourceFinalizeFailureIsDurableAndIncomplete(t *testing.T) {
	cleanupErr := errors.New("synthetic cleanup failure")
	store := keychainStore{Path: "/synthetic.keychain-db", ResolvedPath: "/synthetic.keychain-db", Username: "analyst", UID: 502}
	module := keychainItemsModule{
		discover: func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
			return []keychainStore{store}, nil, keychainDiscoveryCoverage{UserDiscoveryComplete: true, SearchListsAttempted: 1, SearchListsSucceeded: 1}
		},
		prepare: func(keychainStore) (string, func() error, []string, error) {
			return "/dev/fd/123", func() error { return cleanupErr }, nil, nil
		},
		query: func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
			return keychainQueryResult{Status: errSecItemNotFound}, nil
		},
	}
	records, err := streamKeychainRecords(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream error = %v, want nil: the collection_error record keeps the cleanup failure", err)
	}
	status := keychainStatus(t, records)
	if status.Data["partial"] != true || status.Data["store_errors"] != 1 || status.Data["termination"] != collection.TerminationCompleted {
		t.Fatalf("cleanup failure status = %#v", status.Data)
	}
	errorsFound := recordsOfKind(records, collection.ErrorRecordKind)
	if len(errorsFound) != 1 || errorsFound[0].Data["source"] != store.Path ||
		errorsFound[0].Data["error"] != "source_integrity_finalize: synthetic cleanup failure" {
		t.Fatalf("cleanup error records = %#v", errorsFound)
	}
	if err := statustest.Validate(records); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestKeychainSourceFinalizeFailureDoesNotStopLaterStores(t *testing.T) {
	cleanupErr := errors.New("synthetic cleanup failure")
	first := keychainStore{Path: "/first.keychain-db", ResolvedPath: "/first.keychain-db", Username: "analyst", UID: 502}
	second := keychainStore{Path: "/second.keychain-db", ResolvedPath: "/second.keychain-db", Username: "analyst", UID: 502}
	queried := map[string]int{}
	module := keychainItemsModule{
		discover: func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
			return []keychainStore{first, second}, nil, keychainDiscoveryCoverage{UserDiscoveryComplete: true, SearchListsAttempted: 1, SearchListsSucceeded: 1}
		},
		prepare: func(store keychainStore) (string, func() error, []string, error) {
			if store.Path == first.Path {
				return first.Path, func() error { return cleanupErr }, nil, nil
			}
			return store.Path, func() error { return nil }, nil, nil
		},
		query: func(_ context.Context, queryPath string, class keychainItemClass, _ keychainQueryPolicy) (keychainQueryResult, error) {
			queried[queryPath]++
			if queryPath == second.Path && class.Name == "generic_password" {
				return keychainQueryResult{Items: []map[string]any{{"class": "genp", "acct": "analyst"}}}, nil
			}
			return keychainQueryResult{Status: errSecItemNotFound}, nil
		},
	}
	records, err := streamKeychainRecords(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream error = %v, want nil", err)
	}
	if queried[second.Path] == 0 {
		t.Fatalf("second store was not queried after the first store cleanup failure: %v", queried)
	}
	items := recordsOfKind(records, keychainRecordItem)
	if len(items) != 1 || items[0].Data["source_integrity_verified"] != true {
		t.Fatalf("second store items = %#v", items)
	}
	status := keychainStatus(t, records)
	if status.Data["partial"] != true || status.Data["store_errors"] != 1 || status.Data["termination"] != collection.TerminationCompleted {
		t.Fatalf("status = %#v", status.Data)
	}
	if err := statustest.Validate(records); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestOpenVerifiedKeychainStoreUsesPrivateSnapshotWithoutModifyingSource(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "synthetic.keychain-db")
	content := []byte("synthetic keychain bytes")
	if err := os.WriteFile(sourcePath, content, 0600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	const xattrName = "com.kangal.synthetic"
	xattrValue := []byte("metadata-preservation-proof")
	if err := unix.Setxattr(sourcePath, xattrName, xattrValue, 0); err != nil {
		t.Fatalf("set source xattr: %v", err)
	}
	info, err := os.Lstat(sourcePath)
	if err != nil {
		t.Fatalf("lstat source: %v", err)
	}
	expected, ok := keychainFileIdentityFrom(info)
	if !ok {
		t.Fatal("source has no Darwin stat identity")
	}
	beforeStat := info.Sys().(*syscall.Stat_t)
	queryPath, cleanup, issues, err := openKeychainStore(keychainStore{ResolvedPath: sourcePath, ExpectedFile: expected})
	if err != nil {
		t.Fatalf("open verified source: %v (issues=%v)", err, issues)
	}
	cleaned := false
	t.Cleanup(func() {
		if !cleaned {
			_ = cleanup()
		}
	})
	if filepath.Dir(queryPath) == filepath.Dir(sourcePath) {
		t.Fatalf("snapshot %q was created beside source", queryPath)
	}
	runDirInfo, err := os.Stat(filepath.Dir(queryPath))
	if err != nil {
		t.Fatalf("stat snapshot directory: %v", err)
	}
	if runDirInfo.Mode().Perm() != 0700 {
		t.Fatalf("snapshot directory mode = %#o, want 0700", runDirInfo.Mode().Perm())
	}
	snapshotInfo, err := os.Stat(queryPath)
	if err != nil {
		t.Fatalf("stat snapshot: %v", err)
	}
	if snapshotInfo.Mode().Perm() != 0600 {
		t.Fatalf("snapshot mode = %#o, want 0600", snapshotInfo.Mode().Perm())
	}
	got, err := os.ReadFile(queryPath)
	if err != nil {
		t.Fatalf("read descriptor: %v", err)
	}
	if string(got) != string(content) {
		t.Errorf("snapshot content = %q, want %q", got, content)
	}
	xattrBuffer := make([]byte, len(xattrValue))
	xattrBytes, err := unix.Getxattr(queryPath, xattrName, xattrBuffer)
	if err != nil || !bytes.Equal(xattrBuffer[:xattrBytes], xattrValue) {
		t.Fatalf("snapshot xattr bytes=%d value=%q err=%v", xattrBytes, xattrBuffer[:xattrBytes], err)
	}
	if err := cleanup(); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	cleaned = true
	if _, err := os.Stat(queryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("snapshot still exists after cleanup: %v", err)
	}
	afterInfo, err := os.Lstat(sourcePath)
	if err != nil {
		t.Fatalf("lstat source after cleanup: %v", err)
	}
	afterIdentity, ok := keychainFileIdentityFrom(afterInfo)
	if !ok || len(keychainIdentityIssues(expected, afterIdentity)) != 0 {
		t.Fatalf("source identity changed: before=%#v after=%#v", expected, afterIdentity)
	}
	afterStat := afterInfo.Sys().(*syscall.Stat_t)
	if beforeStat.Nlink != afterStat.Nlink {
		t.Fatalf("source link count changed: before=%d after=%d", beforeStat.Nlink, afterStat.Nlink)
	}
}

func TestOpenVerifiedKeychainStoreRejectsSameSizeMetadataChange(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "synthetic.keychain-db")
	if err := os.WriteFile(sourcePath, []byte("original"), 0600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	info, err := os.Lstat(sourcePath)
	if err != nil {
		t.Fatalf("lstat source: %v", err)
	}
	expected, ok := keychainFileIdentityFrom(info)
	if !ok {
		t.Fatal("source has no Darwin stat identity")
	}
	if err := os.WriteFile(sourcePath, []byte("mutated!"), 0600); err != nil {
		t.Fatalf("rewrite source: %v", err)
	}
	changedTime := time.Unix(expected.MTimeSec+2, expected.MTimeNsec)
	if err := os.Chtimes(sourcePath, changedTime, changedTime); err != nil {
		t.Fatalf("chtimes source: %v", err)
	}
	_, _, issues, err := openKeychainStore(keychainStore{ResolvedPath: sourcePath, ExpectedFile: expected})
	if err == nil {
		t.Fatal("verified open accepted same-size modified source")
	}
	if len(issues) == 0 {
		t.Fatalf("verified open error did not include integrity issues: %v", err)
	}
}

func TestKeychainSourceCleanupRunsOnPanic(t *testing.T) {
	cleaned := false
	module := keychainItemsModule{
		discover: func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
			return []keychainStore{{Path: "/synthetic.keychain-db", ResolvedPath: "/synthetic.keychain-db"}}, nil, keychainDiscoveryCoverage{UserDiscoveryComplete: true}
		},
		prepare: func(keychainStore) (string, func() error, []string, error) {
			return "/dev/fd/123", func() error { cleaned = true; return nil }, nil, nil
		},
		query: func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
			panic("synthetic query panic")
		},
	}
	defer func() {
		if recovered := recover(); recovered == nil {
			t.Fatal("expected query panic")
		}
		if !cleaned {
			t.Fatal("source cleanup did not run during panic unwinding")
		}
	}()
	_ = module.Stream(t.Context(), newTestCollectionRun(module), func(types.Record) error { return nil })
}

func TestDecodeSearchListIncludesUnexpectedNames(t *testing.T) {
	root := map[string]any{
		"effective_uid": uint64(502),
		"entries": []any{
			map[string]any{"index": uint64(0), "status": int64(0), "path": "/Users/analyst/Library/Keychains/login.keychain-db"},
			map[string]any{"index": uint64(1), "status": int64(0), "path": "/Users/analyst/custom credential store"},
			map[string]any{"index": uint64(2), "status": int64(-50)},
		},
	}
	var encoded bytes.Buffer
	if err := plist.NewBinaryEncoder(&encoded).Encode(root); err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	result, err := decodeSearchList(encoded.Bytes(), 502)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(result.Paths) != 2 || result.Paths[1] != "/Users/analyst/custom credential store" {
		t.Fatalf("paths = %#v", result.Paths)
	}
	if len(result.Issues) != 1 {
		t.Fatalf("issues = %#v, want one path conversion issue", result.Issues)
	}
}

func TestAddKeychainCandidatePreservesSymlinkAliases(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "login.keychain-db")
	if err := os.WriteFile(target, []byte("synthetic"), 0600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	alias := filepath.Join(root, "alias.keychain-db")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatalf("symlink target: %v", err)
	}
	owner := keychainUser{Username: "analyst", UID: uint64(os.Getuid())}
	var stores []keychainStore
	seen := map[string]int{}
	if issue := addKeychainCandidate(&stores, seen, target, "configured_search_list", owner); issue != nil {
		t.Fatalf("regular candidate issue: %#v", issue)
	}
	if issue := addKeychainCandidate(&stores, seen, alias, "filesystem_scan", owner); issue != nil {
		t.Fatalf("symlink candidate issue: %#v", issue)
	}
	if len(stores) != 1 || !stores[0].WasSymlink || len(stores[0].Aliases) != 2 {
		t.Fatalf("deduplicated stores = %#v", stores)
	}
	if stores[0].Aliases[1]["is_symlink"] != true {
		t.Fatalf("symlink alias metadata = %#v", stores[0].Aliases[1])
	}
	aliasFile, _ := stores[0].Aliases[1]["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "aliases[1].file", aliasFile, "symlink_target")
	if aliasFile["path"] != alias || aliasFile["object_type"] != "symlink" || aliasFile["symlink_target"] != target {
		t.Errorf("aliases[1].file = %#v, want the lstat object of the symlink %s", aliasFile, alias)
	}
	if _, ok := stores[0].Aliases[1]["resolved_file"]; ok {
		t.Errorf("aliases[1] has the old key resolved_file, want link_target_file")
	}
	resolvedFile, _ := stores[0].Aliases[1]["link_target_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "aliases[1].link_target_file", resolvedFile)
	if resolvedFile["path"] != canonicalPath(target) || resolvedFile["object_type"] != "regular" || resolvedFile["source"] != "stat" {
		t.Errorf("aliases[1].link_target_file = %#v, want the stat object of the resolved target", resolvedFile)
	}
	if _, ok := stores[0].Aliases[1]["metadata"]; ok {
		t.Errorf("aliases[1].metadata = %#v, want the object only in file", stores[0].Aliases[1]["metadata"])
	}
	regularFile, _ := stores[0].Aliases[0]["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "aliases[0].file", regularFile)
	if regularFile["path"] != target || regularFile["object_type"] != "regular" {
		t.Errorf("aliases[0].file = %#v, want the lstat object of %s", regularFile, target)
	}
}

func TestAddKeychainCandidateRejectsUnsafeTargets(t *testing.T) {
	root := t.TempDir()
	owner := keychainUser{Username: "analyst", UID: uint64(os.Getuid())}
	directory := filepath.Join(root, "directory")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	directoryLink := filepath.Join(root, "directory.keychain-db")
	if err := os.Symlink(directory, directoryLink); err != nil {
		t.Fatalf("symlink directory: %v", err)
	}
	dangling := filepath.Join(root, "dangling.keychain-db")
	if err := os.Symlink(filepath.Join(root, "missing"), dangling); err != nil {
		t.Fatalf("symlink missing target: %v", err)
	}
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "relative path", path: "relative.keychain-db", want: "not absolute"},
		{name: "dangling symlink", path: dangling, want: "cannot resolve"},
		{name: "non-regular target", path: directoryLink, want: "not a regular file"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stores []keychainStore
			issue := addKeychainCandidate(&stores, map[string]int{}, test.path, "filesystem_scan", owner)
			if issue == nil || !strings.Contains(issue.Message, test.want) || len(stores) != 0 {
				t.Fatalf("issue=%#v stores=%#v", issue, stores)
			}
		})
	}
}

func TestAddKeychainCandidateSurfacesAncestorSymlink(t *testing.T) {
	realRoot := t.TempDir()
	target := filepath.Join(realRoot, "store.keychain-db")
	if err := os.WriteFile(target, []byte("synthetic"), 0600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	aliasRoot := filepath.Join(t.TempDir(), "keychains")
	if err := os.Symlink(realRoot, aliasRoot); err != nil {
		t.Fatalf("symlink ancestor: %v", err)
	}
	candidate := filepath.Join(aliasRoot, "store.keychain-db")
	var stores []keychainStore
	issue := addKeychainCandidate(&stores, map[string]int{}, candidate, "configured_search_list", keychainUser{Username: "analyst", UID: uint64(os.Getuid())})
	if issue != nil || len(stores) != 1 {
		t.Fatalf("issue=%#v stores=%#v", issue, stores)
	}
	if !stores[0].WasSymlink || stores[0].ResolvedPath == candidate || stores[0].ResolvedFile == nil {
		t.Fatalf("ancestor symlink metadata = %#v", stores[0])
	}
	assertSystemFileObjectKeys(t, "store file", stores[0].File)
	assertSystemFileObjectKeys(t, "store resolved file", stores[0].ResolvedFile)
	if stores[0].ResolvedFile["path"] != stores[0].ResolvedPath {
		t.Errorf("resolved file path = %v, want %s", stores[0].ResolvedFile["path"], stores[0].ResolvedPath)
	}
	for _, key := range []string{"resolved_path", "resolved_target"} {
		if value, ok := stores[0].File[key]; ok {
			t.Errorf("file[%q] = %#v, want no extra key inside the file object", key, value)
		}
	}
}

func TestInspectKeychainEntrySurfacesDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "UUID")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(root, "UUID")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink directory: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("read entries: %v (%d)", err, len(entries))
	}
	candidate, issues := inspectKeychainEntry(t.Context(), root, entries[0], keychainUser{Username: "analyst", UID: uint64(os.Getuid())})
	if candidate != "" || len(issues) != 1 || issues[0].Kind != "unsupported" {
		t.Fatalf("candidate=%q issues=%#v", candidate, issues)
	}
	if issues[0].File["symlink_target"] != target {
		t.Fatalf("symlink metadata = %#v", issues[0].File)
	}
	assertSystemFileObjectKeys(t, "issue file", issues[0].File, "symlink_target")
}

func keychainStatus(t *testing.T, records []types.Record) types.Record {
	t.Helper()
	statuses := recordsOfKind(records, keychainRecordStatus)
	if len(statuses) != 1 {
		t.Fatalf("status records = %d, want exactly one", len(statuses))
	}
	return statuses[0]
}

func itemRecordForClass(t *testing.T, records []types.Record, class string) types.Record {
	t.Helper()
	for _, record := range records {
		if record.Data["item_class"] == class {
			return record
		}
	}
	t.Fatalf("no item record for class %q", class)
	return types.Record{}
}

// emptyKeychainModule finds no keychain store and queries nothing.
func emptyKeychainModule(t *testing.T) keychainItemsModule {
	t.Helper()
	return keychainTestModule(t, nil, nil, func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
		t.Fatal("query called without a store")
		return keychainQueryResult{}, nil
	})
}

func TestKeychainItemsStatusContract(t *testing.T) {
	m := emptyKeychainModule(t)
	statustest.Completed(t, "keychain_items", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}

// TestKeychainItemsSourceFailuresUseTheStandardShapes checks R1, R2 and R6:
// a whole source that failed has a collection_error record, a command with
// usable output has only a source_errors entry, a failed store open has a
// collection_error record and its integrity issues, and an unsupported store
// is an excluded_entry record.
func TestKeychainItemsSourceFailuresUseTheStandardShapes(t *testing.T) {
	store := keychainStore{Path: "/Users/analyst/Library/Keychains/login.keychain-db", ResolvedPath: "/Users/analyst/Library/Keychains/login.keychain-db", Username: "analyst", UID: 502}
	issues := []keychainDiscoveryIssue{
		{Kind: "error", Stage: "user_discovery", Path: "/usr/bin/dscl", Message: "exit status 1", Source: "dscl"},
		{Kind: "error", Stage: "user_discovery", Path: "/Users", Message: "operation not permitted", Source: "/Users", OutputKept: true},
		{Kind: "unsupported", Stage: "filesystem_discovery", Path: "/Users/analyst/Library/Keychains/UUID/keychain-2.db", Username: "analyst", UID: 502, Message: "outside the collection path"},
	}
	m := emptyKeychainModule(t)
	m.discover = func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
		return []keychainStore{store}, issues, keychainDiscoveryCoverage{UserDiscoveryComplete: false}
	}
	m.prepare = func(keychainStore) (string, func() error, []string, error) {
		return "", nil, []string{"size changed"}, errors.New("source changed during snapshot")
	}
	var records []types.Record
	if err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	status := records[len(records)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	want := map[string]string{
		"dscl":     "user_discovery: exit status 1",
		"/Users":   "user_discovery: operation not permitted",
		store.Path: "source_open: source changed during snapshot",
	}
	if !maps.Equal(sourceErrors, want) {
		t.Errorf("source_errors = %#v, want %#v", sourceErrors, want)
	}
	if got := len(recordsOfKind(records, collection.ErrorRecordKind)); got != 2 {
		t.Errorf("collection_error records = %d, want 2 (dscl and the store; /Users kept its output)", got)
	}
	if got := len(recordsOfKind(records, collection.ExcludedRecordKind)); got != 1 {
		t.Errorf("excluded_entry records = %d, want 1", got)
	}
	if status.Data["unsupported_stores_excluded"] != 1 || status.Data["store_errors"] != 1 || status.Data["source_issue_count"] != 1 {
		t.Errorf("status counters = %#v", status.Data)
	}
}

// keychainRecordsAt returns the records of kind whose source path is path.
func keychainRecordsAt(records []types.Record, kind, path string) []types.Record {
	var out []types.Record
	for _, record := range recordsOfKind(records, kind) {
		if record.SourcePath == path {
			out = append(out, record)
		}
	}
	return out
}

// TestKeychainItemsFailureRecordsKeepTheStoreValues checks R10 and R14: the
// collection_error records of a failed store open, a failed cleanup and a
// failed discovery source, and the excluded_entry record of an unsupported
// store keep the account and the store values that Kangal collected.
func TestKeychainItemsFailureRecordsKeepTheStoreValues(t *testing.T) {
	metadata := map[string]any{"inode": uint64(42)}
	aliases := []map[string]any{{"path": "/Users/analyst/Library/Keychains/alias.keychain-db"}}
	openStore := keychainStore{
		Path: "/Users/analyst/Library/Keychains/login.keychain-db", ResolvedPath: "/Users/analyst/Library/Keychains/login.keychain-db",
		Username: "analyst", UID: 502, File: metadata, Aliases: aliases, Provenance: []string{"configured_search_list"},
	}
	cleanStore := keychainStore{
		Path: "/Users/analyst/Library/Keychains/other.keychain-db", ResolvedPath: "/Users/analyst/Library/Keychains/other.keychain-db",
		Username: "analyst", UID: 502, File: metadata, Aliases: aliases, Provenance: []string{"filesystem_discovery"},
	}
	unsupportedPath := "/Users/analyst/Library/Keychains/UUID/keychain-2.db"
	fsRoot := "/Users/analyst/Library/Keychains"
	issues := []keychainDiscoveryIssue{
		{Kind: "unsupported", Stage: "filesystem_discovery", Path: unsupportedPath, Username: "analyst", UID: 502, Message: "outside the collection path", File: metadata},
		{Kind: "error", Stage: "filesystem_discovery", Path: fsRoot, Username: "analyst", UID: 502, Message: "operation not permitted", Source: fsRoot},
	}
	m := keychainTestModule(t, []keychainStore{openStore, cleanStore}, issues, func(context.Context, string, keychainItemClass, keychainQueryPolicy) (keychainQueryResult, error) {
		return keychainQueryResult{Status: errSecItemNotFound}, nil
	})
	m.prepare = func(store keychainStore) (string, func() error, []string, error) {
		if store.Path == openStore.Path {
			return "", nil, []string{"size changed"}, errors.New("source changed during snapshot")
		}
		return store.ResolvedPath, func() error { return errors.New("source changed after query") }, nil, nil
	}
	records, err := streamKeychainRecords(t.Context(), m)
	if err != nil {
		t.Fatalf("Stream: %v, want nil: the collection_error records keep the failures", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	wantStore := func(t *testing.T, record types.Record, store keychainStore) {
		t.Helper()
		if record.Username != "analyst" {
			t.Errorf("username = %q, want analyst", record.Username)
		}
		if record.Data["source_user_uid"] != uint64(502) {
			t.Errorf("source_user_uid = %#v, want 502", record.Data["source_user_uid"])
		}
		if !reflect.DeepEqual(record.Data["file"], metadata) {
			t.Errorf("file = %#v", record.Data["file"])
		}
		if value, ok := record.Data["source_store_metadata"]; ok {
			t.Errorf("source_store_metadata = %#v, want the object only in file", value)
		}
		if !reflect.DeepEqual(record.Data["source_store_aliases"], aliases) {
			t.Errorf("source_store_aliases = %#v", record.Data["source_store_aliases"])
		}
		if !reflect.DeepEqual(record.Data["source_discovery_provenance"], store.Provenance) {
			t.Errorf("source_discovery_provenance = %#v", record.Data["source_discovery_provenance"])
		}
	}

	t.Run("source open", func(t *testing.T) {
		got := keychainRecordsAt(records, collection.ErrorRecordKind, openStore.Path)
		if len(got) != 1 {
			t.Fatalf("collection_error records = %d, want 1", len(got))
		}
		wantStore(t, got[0], openStore)
		if !reflect.DeepEqual(got[0].Data["integrity_issues"], []string{"size changed"}) {
			t.Errorf("integrity_issues = %#v", got[0].Data["integrity_issues"])
		}
	})
	t.Run("cleanup with no items", func(t *testing.T) {
		got := keychainRecordsAt(records, collection.ErrorRecordKind, cleanStore.Path)
		if len(got) != 1 {
			t.Fatalf("collection_error records = %d, want 1", len(got))
		}
		wantStore(t, got[0], cleanStore)
		if got[0].Data["source_integrity_verified"] != false {
			t.Errorf("source_integrity_verified = %#v, want false", got[0].Data["source_integrity_verified"])
		}
	})
	t.Run("unsupported store", func(t *testing.T) {
		got := keychainRecordsAt(records, collection.ExcludedRecordKind, unsupportedPath)
		if len(got) != 1 {
			t.Fatalf("excluded_entry records = %d, want 1", len(got))
		}
		data := got[0].Data
		if got[0].Username != "analyst" {
			t.Errorf("excluded_entry Username = %q, want analyst", got[0].Username)
		}
		if _, ok := data["source_username"]; ok || data["source_user_uid"] != uint64(502) || data["discovery_stage"] != "filesystem_discovery" {
			t.Errorf("excluded_entry data = %#v, want source_user_uid and discovery_stage and no source_username", data)
		}
		if !reflect.DeepEqual(data["file"], metadata) {
			t.Errorf("file = %#v", data["file"])
		}
	})
	t.Run("discovery source", func(t *testing.T) {
		got := keychainRecordsAt(records, collection.ErrorRecordKind, fsRoot)
		if len(got) != 1 {
			t.Fatalf("collection_error records = %d, want 1", len(got))
		}
		if got[0].Username != "analyst" || got[0].Data["source_user_uid"] != uint64(502) {
			t.Errorf("username = %q, source_user_uid = %#v", got[0].Username, got[0].Data["source_user_uid"])
		}
	})
}

func TestSearchListCommandSetsOwnerHomeForSameUser(t *testing.T) {
	t.Setenv("HOME", "/Users/someone-else")
	owner := keychainUser{Username: "root", UID: 0, Home: "/var/root"}
	cmd := searchListCommand(t.Context(), "/usr/local/bin/kangal", 0, owner)
	if len(cmd.Args) != 2 || cmd.Args[1] != searchListArg {
		t.Fatalf("args = %q, want the executable and %q", cmd.Args, searchListArg)
	}
	var homes []string
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, "HOME=") {
			homes = append(homes, kv)
		}
	}
	if len(homes) != 1 || homes[0] != "HOME=/var/root" {
		t.Fatalf("HOME entries = %q, want exactly HOME=/var/root (sudo keeps the caller's HOME)", homes)
	}
}

func TestSearchListCommandUsesSudoForOtherUser(t *testing.T) {
	owner := keychainUser{Username: "alice", UID: 501, Home: "/Users/alice"}
	cmd := searchListCommand(t.Context(), "/usr/local/bin/kangal", 0, owner)
	want := []string{"/usr/bin/sudo", "-n", "-H", "-u", "#501", "--", "/usr/local/bin/kangal", searchListArg}
	if !slices.Equal(cmd.Args, want) {
		t.Fatalf("args = %q, want %q", cmd.Args, want)
	}
}
