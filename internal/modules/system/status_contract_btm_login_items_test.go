// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// An empty home gives one completed status record. A sink failure on the
// status record stops the run with that error.
func TestStatusContractBTMLoginItems(t *testing.T) {
	setBTMLegacyHomeFixture(t, t.TempDir())
	statustest.Completed(t, "btm_login_items", btmLoginItemsModule{}, newSystemTestRun(btmLoginItemsModule{}, nil))
	statustest.SinkFailure(t, btmLoginItemsModule{}, newSystemTestRun(btmLoginItemsModule{}, nil), 1)
}

// collectBTM runs the module, checks its status record and returns the
// records before the status record.
func collectBTM(t *testing.T, ctx context.Context) ([]types.Record, error) {
	t.Helper()
	recs, _, err := collectBTMWithStatus(t, ctx)
	return recs, err
}

// collectBTMWithStatus runs the module, checks its status record and
// returns the records before the status record and the status record.
func collectBTMWithStatus(t *testing.T, ctx context.Context) ([]types.Record, types.Record, error) {
	t.Helper()
	recs, err := collectSystemTestModule(ctx, btmLoginItemsModule{}, nil)
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	return recs[:len(recs)-1], recs[len(recs)-1], err
}

// The status record counts the stores and the records. An absent store is
// excluded. A store that does not parse counts in parse_errors and adds an
// issue. A failed GeneratedUID listing is a failed source (OUT-7).
func TestBTMLoginItemsStatusCounters(t *testing.T) {
	absent, corrupt := t.TempDir(), t.TempDir()
	corruptPath := btmFixturePath(corrupt)
	if err := os.MkdirAll(filepath.Dir(corruptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, []byte("not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	if err := writeFixtureModernBTM(store, "00000000-0000-4000-8000-000000000105", 3, 2); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(store, "BackgroundItems-v*.btm"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("system store fixture = %v, %v", matches, err)
	}
	setBTMLoginItemTargets(t,
		btmLoginItemTarget{Home: absent, BTMPath: btmFixturePath(absent), Kind: btmLoginItemSourceBTMUserFile},
		btmLoginItemTarget{Home: corrupt, BTMPath: corruptPath, Kind: btmLoginItemSourceBTMUserFile},
		btmLoginItemTarget{BTMPath: matches[0], Kind: btmLoginItemSourceBTMSystemStore, StoreVersion: btmStoreVersionFromPath(matches[0])},
	)
	original := btmUserNameResolver
	t.Cleanup(func() { btmUserNameResolver = original })
	btmUserNameResolver = func(context.Context) (map[string]string, error) {
		return nil, errors.New("exit status 1")
	}

	recs, status, err := collectBTMWithStatus(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	want := map[string]any{
		"stores_count": 3, "stores_excluded": 1, "access_errors": 0, "parse_errors": 1,
		"items_emitted": 1, "files_emitted": 1, "containers_emitted": 0, "unresolved_references_emitted": 0,
		"partial": true, "termination": "completed",
	}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}
	if want := map[string]string{btmGeneratedUIDSource: "exit status 1"}; !reflect.DeepEqual(status.Data["source_errors"], want) {
		t.Errorf("status source_errors = %v, want %v", status.Data["source_errors"], want)
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "parse" || issues[0]["path"] != corruptPath {
		t.Errorf("source_issues = %v, want one parse issue for %s", issues, corruptPath)
	}
	var errorRecords int
	for _, rec := range recs {
		if rec.Data["record_kind"] == "collection_error" {
			errorRecords++
			if rec.Data["source"] != btmGeneratedUIDSource || rec.Data["error"] != "exit status 1" {
				t.Errorf("collection_error = %v, want the GeneratedUID failure", rec.Data)
			}
		}
	}
	if errorRecords != 1 {
		t.Errorf("collection_error records = %d, want 1", errorRecords)
	}
}
