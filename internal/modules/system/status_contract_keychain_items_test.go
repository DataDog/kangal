// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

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
		Username: "analyst", UID: 502, Metadata: metadata, Aliases: aliases, Provenance: []string{"configured_search_list"},
	}
	cleanStore := keychainStore{
		Path: "/Users/analyst/Library/Keychains/other.keychain-db", ResolvedPath: "/Users/analyst/Library/Keychains/other.keychain-db",
		Username: "analyst", UID: 502, Metadata: metadata, Aliases: aliases, Provenance: []string{"filesystem_discovery"},
	}
	unsupportedPath := "/Users/analyst/Library/Keychains/UUID/keychain-2.db"
	fsRoot := "/Users/analyst/Library/Keychains"
	issues := []keychainDiscoveryIssue{
		{Kind: "unsupported", Stage: "filesystem_discovery", Path: unsupportedPath, Username: "analyst", UID: 502, Message: "outside the collection path", Metadata: metadata},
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
		if !reflect.DeepEqual(record.Data["source_store_metadata"], metadata) {
			t.Errorf("source_store_metadata = %#v", record.Data["source_store_metadata"])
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
		if !reflect.DeepEqual(data["source_store_metadata"], metadata) {
			t.Errorf("source_store_metadata = %#v", data["source_store_metadata"])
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
