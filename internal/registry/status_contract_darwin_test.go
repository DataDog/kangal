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

// statusContractTimeout stops the wait for one module check. A module that
// is cancelled before it starts must return quickly.
const statusContractTimeout = time.Minute

func statusContractRun() *collection.Run {
	return collection.NewRun(collection.NewSnapshot("status-contract", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "status-contract-host"))
}

// checkStatusContract runs the cancellation checks for one module with no
// shared-resource handles. The checks report failures with t.Errorf only,
// so they can run in a separate goroutine. A module that does not return
// within statusContractTimeout fails the test.
func checkStatusContract(t *testing.T, module registry.Module) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		statustest.Cancelled(t, module, statusContractRun())
		statustest.RejectAfterCancel(t, module, statusContractRun())
	}()
	select {
	case <-done:
	case <-time.After(statusContractTimeout):
		t.Fatalf("%s did not return within %v under a cancelled context", module.Name(), statusContractTimeout)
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

// TestStatusContractCancelled runs every registered module with a cancelled
// context and no shared-resource handles. Each module must end with a valid
// status record, return context.Cause(ctx), and not call the callback after
// the sink rejects a record.
func TestStatusContractCancelled(t *testing.T) {
	for _, module := range registry.All() {
		name := module.Name()
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			checkStatusContract(t, module)
			t.Logf("%s: checks took %v; records other than the status under a cancelled context: %v", name, time.Since(start), cancelledDataRecords(module))
		})
	}
}

// TestStatusContractCoverage requires one statustest.Completed call for every
// registered module, in the module's own tests.
func TestStatusContractCoverage(t *testing.T) {
	covered := completedCoverage(t)
	for _, module := range registry.All() {
		name := module.Name()
		if !covered[name] {
			t.Errorf(`%s has no statustest.Completed(t, %q, ...) call in its tests`, name, name)
		}
	}
}
