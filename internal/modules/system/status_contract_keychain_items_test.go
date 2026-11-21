// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"maps"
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
