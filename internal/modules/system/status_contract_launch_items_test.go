// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// setLaunchdFixture points launch_items at the given agent and daemon
// directories and homes, with no overrides directory. Tests that call it
// must not call t.Parallel().
func setLaunchdFixture(t *testing.T, agentDirs, daemonDirs []string, homes []userHome, issues []dsclDiscoveryIssue) {
	t.Helper()
	oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides := launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir
	t.Cleanup(func() {
		launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir = oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides
	})
	activeGUIUserUID = func() uint64 { return 0 }
	launchdAgentDirs = func() []string { return agentDirs }
	launchdDaemonDirs = func() []string { return daemonDirs }
	launchdUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return homes, issues }
	launchdOverridesDir = t.TempDir()
}

// Empty directories give one completed status record. A sink failure on the
// status record stops the run with that error.
func TestStatusContractLaunchItems(t *testing.T) {
	setLaunchdFixture(t, []string{t.TempDir()}, []string{t.TempDir()}, nil, nil)
	statustest.Completed(t, "launch_items", launchdModule{}, newSystemTestRun(launchdModule{}, nil))
	statustest.SinkFailure(t, launchdModule{}, newSystemTestRun(launchdModule{}, nil), 1)
}

// collectLaunchd runs the module, checks its status record and returns the
// records before the status record and the status record.
func collectLaunchd(t *testing.T, ctx context.Context) ([]types.Record, types.Record, error) {
	t.Helper()
	recs, err := collectSystemTestModule(ctx, launchdModule{}, nil)
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	return recs[:len(recs)-1], recs[len(recs)-1], err
}

// The status record counts the directories and the items. An absent
// directory is excluded. A plist that does not decode counts in
// plist_errors and adds an issue. An override file that does not decode is
// a failed source (OUT-7): a source_errors entry and a collection_error
// record.
func TestLaunchItemsStatusCounters(t *testing.T) {
	agents := t.TempDir()
	good := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>com.example.good</string></dict></plist>`
	if err := os.WriteFile(filepath.Join(agents, "com.example.good.plist"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(agents, "com.example.bad.plist")
	if err := os.WriteFile(badPath, []byte("not a plist"), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "absent")
	setLaunchdFixture(t, []string{agents}, []string{absent}, nil, nil)
	overridePath := filepath.Join(launchdOverridesDir, "com.apple.launchd", "overrides.plist")
	if err := os.MkdirAll(filepath.Dir(overridePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overridePath, []byte("not a plist"), 0o600); err != nil {
		t.Fatal(err)
	}

	recs, status, err := collectLaunchd(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	want := map[string]any{
		"directories_count": 2, "directories_excluded": 1, "items_emitted": 2, "plist_errors": 1,
		"partial": true, "termination": "completed",
	}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if len(sourceErrors) != 1 || !strings.HasPrefix(sourceErrors[overridePath], "decode "+overridePath) {
		t.Errorf("status source_errors = %v, want the decode error of %s", sourceErrors, overridePath)
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "plist" || issues[0]["path"] != badPath {
		t.Errorf("source_issues = %v, want one plist issue for %s", issues, badPath)
	}
	if len(recs) != 3 || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["source"] != overridePath {
		t.Errorf("records = %v, want the override collection_error first, then two items", recs)
	}
}

// A plist that the directory listed but that lstat cannot read is a failed
// source (OUT-7): emitLaunchdRecord emits a collection_error record for it.
func TestEmitLaunchdRecordLstatFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gone.plist")
	var got []types.Record
	err := emitLaunchdRecord(t.Context(), path, launchdTarget{Kind: launchdAgent, Username: "alice"}, launchdOverrides{}, nil, nil, nil,
		resolveStatusWithLaunchctl, func(rec types.Record) error { got = append(got, rec); return nil })
	if err != nil {
		t.Fatalf("emitLaunchdRecord: %v", err)
	}
	if len(got) != 1 || got[0].Data["record_kind"] != "collection_error" || got[0].Data["source"] != path || got[0].Username != "alice" {
		t.Fatalf("records = %+v, want one collection_error for %s", got, path)
	}
}
