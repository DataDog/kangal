// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func newExtensionTestRun() *collection.Run {
	return collection.NewRun(collection.NewSnapshot("test-collection", time.Unix(0, 0), "snapshot-host"))
}

// withExtensionHomes points home discovery at homes for the test.
func withExtensionHomes(t testing.TB, homes ...string) {
	t.Helper()
	old := extensionHomes
	extensionHomes = func() ([]string, error) { return homes, nil }
	t.Cleanup(func() { extensionHomes = old })
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func collectExtensions(t *testing.T) ([]types.Record, map[string]any) {
	t.Helper()
	var recs []types.Record
	err := vscodeModule{}.Stream(context.Background(), newExtensionTestRun(), func(rec types.Record) error {
		recs = append(recs, rec)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream() = %v, want nil", err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	return recs[:len(recs)-1], recs[len(recs)-1].Data
}

func TestVSCodeExtensionsEmitsExtensionWithIndex(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	writeTestFile(t, filepath.Join(root, "acme.tool-1.0.0", "package.json"), `{"name":"tool","publisher":"acme","version":"1.0.0"}`)
	writeTestFile(t, filepath.Join(root, "extensions.json"), `[{"identifier":{"id":"acme.tool"},"version":"1.0.0","metadata":{"installedTimestamp":1732791667161}}]`)
	withExtensionHomes(t, home)

	recs, status := collectExtensions(t)
	if len(recs) != 1 || recs[0].Data["extension_id"] != "acme.tool" || recs[0].Data["version_index"] != "1.0.0" {
		t.Fatalf("records = %v, want one acme.tool record with index data", recs)
	}
	if status["extensions_emitted"] != 1 || status["artifacts_excluded"] != 0 || status["partial"] != false {
		t.Errorf("status = %v, want extensions_emitted 1, artifacts_excluded 0, partial false", status)
	}
}

// TestVSCodeExtensionsFailedSources checks that an invalid extensions.json
// and an invalid package.json are failed sources: each gives a
// collection_error record and a source_errors entry. The other extension is
// still emitted.
func TestVSCodeExtensionsFailedSources(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	writeTestFile(t, filepath.Join(root, "acme.good-1.0.0", "package.json"), `{"name":"good","publisher":"acme"}`)
	badManifest := filepath.Join(root, "acme.bad-1.0.0", "package.json")
	writeTestFile(t, badManifest, `{not json`)
	index := filepath.Join(root, "extensions.json")
	writeTestFile(t, index, `{not json`)
	withExtensionHomes(t, home)

	recs, status := collectExtensions(t)
	var failed []string
	extensions := 0
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			failed = append(failed, rec.Data["source"].(string))
			continue
		}
		extensions++
	}
	if extensions != 1 || len(failed) != 2 {
		t.Fatalf("got %d extension records and collection_error sources %v, want 1 and 2", extensions, failed)
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors[index] == "" || sourceErrors[badManifest] == "" {
		t.Errorf("source_errors = %v, want entries for %s and %s", sourceErrors, index, badManifest)
	}
	if status["partial"] != true || status["termination"] != collection.TerminationCompleted {
		t.Errorf("partial = %v, termination = %v, want true and completed", status["partial"], status["termination"])
	}
}

func TestVSCodeExtensionsHomeDiscoveryFailure(t *testing.T) {
	old := extensionHomes
	extensionHomes = func() ([]string, error) { return nil, errors.New("no home") }
	t.Cleanup(func() { extensionHomes = old })

	recs, status := collectExtensions(t)
	if len(recs) != 1 || recs[0].Data["source"] != "home_discovery" {
		t.Fatalf("records = %v, want one home_discovery collection_error", recs)
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["home_discovery"] != "discover: no home" {
		t.Errorf("source_errors = %v, want home_discovery entry", sourceErrors)
	}
}
