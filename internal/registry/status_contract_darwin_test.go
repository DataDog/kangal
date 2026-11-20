// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package registry_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// statusContractPending lists the modules that do not pass the status
// contract yet, with a short reason. A module leaves this list when it
// passes Cancelled and RejectAfterCancel and has a statustest.Completed
// test. The test fails when a listed module passes, so the list stays
// current.
var statusContractPending = map[string]string{
	"at_jobs":                   "no status record under cancel; returns ctx.Err, not the cause",
	"authorization_plugins":     "returns the acquire error under cancel; no status record",
	"btm_login_items":           "no status record under cancel; returns ctx.Err, not the cause",
	"chrome_cookies":            "no status record under cancel; returns ctx.Err, not the cause",
	"chrome_downloads":          "no status record under cancel; returns ctx.Err, not the cause",
	"chrome_extensions":         "no status record under cancel; returns ctx.Err, not the cause",
	"chrome_history":            "no status record under cancel; returns ctx.Err, not the cause",
	"chrome_notifications":      "old status keys; event_time differs from collected; returns ctx.Err",
	"claude_transcripts":        "old status keys and event_time_desc; returns ctx.Err",
	"configuration_profiles":    "returns nil under cancel; cancel becomes a collection_error; old event_time_desc",
	"connected_devices":         "returns the acquire error under cancel; old event_time_desc and device_log_ keys",
	"cron_jobs":                 "no source_issue_count; no Completed test",
	"cursor_extensions":         "no status record under cancel; returns ctx.Err, not the cause",
	"directory_service_plugins": "returns the acquire error under cancel; old status keys",
	"dyld_environment":          "no status record under cancel; returns ctx.Err, not the cause",
	"emond":                     "no status record under cancel; returns ctx.Err, not the cause",
	"filesystem_timeline":       "no status record under cancel",
	"fsevents":                  "no status record under cancel; returns ctx.Err, not the cause",
	"git_hooks":                 "no status record under cancel",
	"ide_automation":            "returns the acquire error under cancel; old status keys",
	"kernel_extensions":         "returns the acquire error under cancel; no status record",
	"keychain_items":            "old status keys and event_time_desc; returns ctx.Err",
	"launch_items":              "returns the acquire error under cancel; no status record",
	"login_hooks":               "no status record under cancel",
	"neighbor_cache":            "no status record under cancel; returns a wrapped ctx.Err",
	"network_connections":       "no status record under cancel; returns a wrapped ctx.Err",
	"npm_packages":              "no status record under cancel",
	"preference_panes":          "old status keys; event_time differs from collected; returns ctx.Err",
	"process":                   "old status keys; event_time differs from collected; returns ctx.Err",
	"quicklook_plugins":         "returns the acquire error under cancel; old status keys",
	"safari_downloads":          "no status record under cancel; returns ctx.Err, not the cause",
	"safari_extensions":         "no status record under cancel; returns ctx.Err, not the cause",
	"safari_history":            "no status record under cancel; returns ctx.Err, not the cause",
	"safari_notifications":      "no status record under cancel; returns ctx.Err, not the cause",
	"shell_history":             "old record_kind status; returns ctx.Err",
	"shell_startup_files":       "no status record under cancel",
	"spotlight_importers":       "returns the acquire error under cancel; old status keys",
	"system_extensions":         "no status record under cancel; returns ctx.Err, not the cause",
	"tal_apps_relaunch":         "no status record under cancel; returns ctx.Err, not the cause",
	"tcc_sudo":                  "old record_type status record",
	"unifiedlogs":               "returns the acquire error under cancel; old status keys",
	"utmpx":                     "no source_issue_count; no Completed test",
	"vscode_extensions":         "no status record under cancel; returns ctx.Err, not the cause",
	"wireless_devices":          "old status keys and event_time_desc; returns a wrapped ctx.Err",
}

// statusContractTimeout stops the wait for one module check. A module that
// is cancelled before it starts must return quickly.
const statusContractTimeout = time.Minute

func statusContractRun() *collection.Run {
	return collection.NewRun(collection.NewSnapshot("status-contract", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "status-contract-host"))
}

// statusContractFailures runs the cancellation checks for one module with
// no shared-resource handles. It returns every failure.
func statusContractFailures(t *testing.T, module registry.Module) []string {
	t.Helper()
	done := make(chan []string, 1)
	go func() {
		done <- statustest.Failures(t, func(tb testing.TB) {
			statustest.Cancelled(tb, module, statusContractRun())
			statustest.RejectAfterCancel(tb, module, statusContractRun())
		})
	}()
	select {
	case failures := <-done:
		return failures
	case <-time.After(statusContractTimeout):
		return []string{"the module did not return within " + statusContractTimeout.String() + " under a cancelled context"}
	}
}

// cancelledDataRecords returns the record kinds, other than the status
// record, that a module emits under a cancelled context. A data record can
// show that the module read the host after cancellation.
func cancelledDataRecords(module registry.Module) []string {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var kinds []string
	_ = module.Stream(ctx, statusContractRun(), func(rec types.Record) error {
		if rec.Data["record_kind"] != collection.StatusRecordKind {
			kinds = append(kinds, fmt.Sprintf("%v (source %q)", rec.Data["record_kind"], rec.SourcePath))
		}
		return nil
	})
	return kinds
}

var completedCallPattern = regexp.MustCompile(`statustest\.Completed\(t, "([^"]+)"`)

// completedCoverage returns the module names with a statustest.Completed
// call in a module test file.
func completedCoverage(t *testing.T) map[string]bool {
	t.Helper()
	covered := map[string]bool{}
	root := filepath.Join("..", "modules")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, match := range completedCallPattern.FindAllSubmatch(content, -1) {
			covered[string(match[1])] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read module tests: %v", err)
	}
	return covered
}

func TestStatusContractPendingNamesRegisteredModules(t *testing.T) {
	for name, reason := range statusContractPending {
		if _, ok := registry.Get(name); !ok {
			t.Errorf("statusContractPending lists %q, which is not a registered module", name)
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("statusContractPending[%q] has no reason", name)
		}
	}
}

// TestStatusContractCancelled runs every registered module with a cancelled
// context and no shared-resource handles. Each module must end with a valid
// status record, return context.Cause(ctx), and not call the callback after
// the sink rejects a record.
func TestStatusContractCancelled(t *testing.T) {
	covered := completedCoverage(t)
	for _, module := range registry.All() {
		name := module.Name()
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			failures := statusContractFailures(t, module)
			t.Logf("%s: checks took %v; records other than the status under a cancelled context: %v", name, time.Since(start), cancelledDataRecords(module))
			reason, pending := statusContractPending[name]
			switch {
			case pending && len(failures) == 0 && covered[name]:
				t.Errorf("%s passes the status contract and has a Completed test; remove it from statusContractPending (%s)", name, reason)
			case pending:
				t.Logf("%s is pending (%s): %d failures", name, reason, len(failures))
			default:
				for _, failure := range failures {
					t.Error(failure)
				}
			}
		})
	}
}

// TestStatusContractCoverage requires one statustest.Completed call for every
// registered module, in the module's own tests.
func TestStatusContractCoverage(t *testing.T) {
	covered := completedCoverage(t)
	for _, module := range registry.All() {
		name := module.Name()
		if covered[name] {
			continue
		}
		if _, pending := statusContractPending[name]; pending {
			continue
		}
		t.Errorf(`%s has no statustest.Completed(t, %q, ...) call in its tests`, name, name)
	}
}
