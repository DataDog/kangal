// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// useEmptyChromeHomes points home discovery at one empty home for the test.
func useEmptyChromeHomes(t *testing.T) {
	t.Helper()
	useChromeHomes(t, t.TempDir())
}

// useChromeHomes points home discovery at homes for the test.
func useChromeHomes(t *testing.T, homes string) {
	t.Helper()
	old := chromeHomesOverride
	chromeHomesOverride = homes
	t.Cleanup(func() { chromeHomesOverride = old })
}

// writeFile writes data to path and creates the parent directories.
func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// errorRecords returns the collection_error records of module.
func errorRecords(t *testing.T, module registry.Module) []types.Record {
	t.Helper()
	records, err := collectDataRecords(t, t.Context(), module)
	if err != nil {
		t.Fatalf("%s: Stream = %v", module.Name(), err)
	}
	var out []types.Record
	for _, rec := range records {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			out = append(out, rec)
		}
	}
	return out
}

// sourceErrorFor returns the source_errors text for path.
func sourceErrorFor(status map[string]any, path string) string {
	errs, _ := status["source_errors"].(map[string]string)
	return errs[path]
}
