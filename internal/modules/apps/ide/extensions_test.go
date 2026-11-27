// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	extDir := filepath.Join(root, "acme.tool-1.0.0")
	file := requireFileObject(t, recs[0].Data, "file", extDir, collection.FileSourceStat)
	fi, err := os.Stat(extDir)
	if err != nil {
		t.Fatal(err)
	}
	wantModified := fi.ModTime().UTC().Format(time.RFC3339Nano)
	if file["object_type"] != "directory" || file["modified_time"] != wantModified || file["birth_time"] == nil {
		t.Errorf("file = %#v, want a directory object with modified_time %s and a birth_time", file, wantModified)
	}
	forbidStatKeys(t, recs[0].Data, "dir_created", "dir_modified")
}

// A package.json top-level "file" key does not lose its value to the file
// object: the record keeps it in manifest_file_key.
func TestVSCodeExtensionsManifestFileKeyKept(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	writeTestFile(t, filepath.Join(root, "acme.tool-1.0.0", "package.json"), `{"name":"tool","publisher":"acme","version":"1.0.0","file":"payload.js"}`)
	withExtensionHomes(t, home)

	recs, _ := collectExtensions(t)
	if len(recs) != 1 {
		t.Fatalf("records = %v, want one extension record", recs)
	}
	requireFileObject(t, recs[0].Data, "file", filepath.Join(root, "acme.tool-1.0.0"), collection.FileSourceStat)
	if recs[0].Data["manifest_file_key"] != "payload.js" {
		t.Errorf("manifest_file_key = %#v, want the package.json file value payload.js", recs[0].Data["manifest_file_key"])
	}
}

func TestVSCodeExtensionsNoManifestFileKeyWithoutCollision(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	writeTestFile(t, filepath.Join(root, "acme.tool-1.0.0", "package.json"), `{"name":"tool","publisher":"acme","version":"1.0.0"}`)
	withExtensionHomes(t, home)

	recs, _ := collectExtensions(t)
	if _, ok := recs[0].Data["manifest_file_key"]; ok {
		t.Errorf("manifest_file_key = %#v, want it only when package.json has a file key", recs[0].Data["manifest_file_key"])
	}
}

// TestVSCodeExtensionsFailedSources checks that an invalid extensions.json
// is a failed source (R1): a collection_error record and a source_errors
// entry with the text "parse: <err>". An invalid package.json is an item
// failure with the raw bytes kept (R2, R4): the extension record has
// manifest_error and manifest_raw, and manifest_unparsed_count is 1.
func TestVSCodeExtensionsFailedSources(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	writeTestFile(t, filepath.Join(root, "acme.good-1.0.0", "package.json"), `{"name":"good","publisher":"acme"}`)
	badDir := filepath.Join(root, "acme.bad-1.0.0")
	writeTestFile(t, filepath.Join(badDir, "package.json"), `{not json`)
	index := filepath.Join(root, "extensions.json")
	writeTestFile(t, index, `{not json`)
	withExtensionHomes(t, home)

	recs, status := collectExtensions(t)
	var failed []types.Record
	byPath := map[string]types.Record{}
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			failed = append(failed, rec)
			continue
		}
		byPath[rec.SourcePath] = rec
	}
	if len(byPath) != 2 || len(failed) != 1 {
		t.Fatalf("got %d extension records and %d collection_error records, want 2 and 1: %v", len(byPath), len(failed), recs)
	}
	errText, _ := failed[0].Data["error"].(string)
	if failed[0].Data["source"] != index || failed[0].Data["path"] != index || !strings.HasPrefix(errText, "parse: ") {
		t.Errorf("collection_error = %v, want source and path %s and an error that starts with \"parse: \"", failed[0].Data, index)
	}
	if failed[0].EventTimeDesc != collection.ErrorEventTimeDesc {
		t.Errorf("collection_error event_time_desc = %q, want %q", failed[0].EventTimeDesc, collection.ErrorEventTimeDesc)
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if len(sourceErrors) != 1 || sourceErrors[index] != errText {
		t.Errorf("source_errors = %v, want only %q for %s", sourceErrors, errText, index)
	}

	bad := byPath[badDir].Data
	manifestErr, _ := bad["manifest_error"].(string)
	if bad["manifest_raw"] != "{not json" || !strings.HasPrefix(manifestErr, "parse: ") || bad["extension_id"] != "acme.bad" {
		t.Errorf("bad extension record = %v, want manifest_raw, a parse manifest_error and extension_id acme.bad", bad)
	}
	if _, ok := bad["evidence_partial"]; ok {
		t.Errorf("bad extension record has evidence_partial, want none when the raw bytes are kept: %v", bad)
	}
	if status["extensions_emitted"] != 2 || status["manifest_unparsed_count"] != 1 || status["manifest_errors"] != 0 {
		t.Errorf("status = %v, want extensions_emitted 2, manifest_unparsed_count 1, manifest_errors 0", status)
	}
	if status["partial"] != true || status["termination"] != collection.TerminationCompleted {
		t.Errorf("partial = %v, termination = %v, want true and completed", status["partial"], status["termination"])
	}
}

// TestVSCodeExtensionsUnreadableManifest checks that a package.json that
// the module cannot read is an item failure (R2): the extension record has
// manifest_error and evidence_partial, manifest_errors is 1, the status has
// a manifest issue and no collection_error record.
func TestVSCodeExtensionsUnreadableManifest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a file with mode 0")
	}
	home := t.TempDir()
	extDir := filepath.Join(home, ".vscode", "extensions", "acme.locked-1.0.0")
	manifest := filepath.Join(extDir, "package.json")
	writeTestFile(t, manifest, `{"name":"locked","publisher":"acme"}`)
	if err := os.Chmod(manifest, 0); err != nil {
		t.Fatal(err)
	}
	withExtensionHomes(t, home)

	recs, status := collectExtensions(t)
	if len(recs) != 1 || recs[0].SourcePath != extDir {
		t.Fatalf("records = %v, want one extension record for %s", recs, extDir)
	}
	data := recs[0].Data
	text, _ := data["manifest_error"].(string)
	if data["evidence_partial"] != true || !strings.HasPrefix(text, "read: ") {
		t.Errorf("extension record = %v, want evidence_partial and a read manifest_error", data)
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "manifest" || issues[0]["path"] != manifest {
		t.Errorf("source_issues = %v, want one manifest issue for %s", status["source_issues"], manifest)
	}
	if status["manifest_errors"] != 1 || status[collection.EvidencePartialCounter] != 1 || status["partial"] != true {
		t.Errorf("status = %v, want manifest_errors 1, evidence_partial_emitted 1, partial true", status)
	}
	if _, ok := status["source_errors"]; ok {
		t.Errorf("source_errors = %v, want none for an item failure", status["source_errors"])
	}
}

func TestVSCodeExtensionsHomeDiscoveryFailure(t *testing.T) {
	old := extensionHomes
	extensionHomes = func() ([]string, error) { return nil, errors.New("no home") }
	t.Cleanup(func() { extensionHomes = old })

	recs, status := collectExtensions(t)
	if len(recs) != 1 || recs[0].Data["source"] != "home_discovery" || recs[0].Data["error"] != "discover: no home" {
		t.Fatalf("records = %v, want one home_discovery collection_error", recs)
	}
	if _, ok := recs[0].Data["path"]; ok || recs[0].SourcePath != "" {
		t.Errorf("collection_error = %v (source path %q), want no path", recs[0].Data, recs[0].SourcePath)
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["home_discovery"] != "discover: no home" {
		t.Errorf("source_errors = %v, want home_discovery entry", sourceErrors)
	}
}

// TestStatusContractCursorExtensions runs cursor_extensions on a home without
// an extensions root. The module must end with one valid completed status
// record and must stop after a sink failure.
func TestStatusContractCursorExtensions(t *testing.T) {
	withExtensionHomes(t, t.TempDir())
	mod := cursorModule{}
	rec := statustest.Completed(t, "cursor_extensions", mod, newExtensionTestRun())
	if rec.Data["partial"] != false || rec.Data["artifacts_excluded"] != 1 {
		t.Errorf("partial = %v, artifacts_excluded = %v, want false and 1 (status %#v)", rec.Data["partial"], rec.Data["artifacts_excluded"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newExtensionTestRun(), 1)
}

// TestStatusContractVSCodeExtensions runs vscode_extensions on a home without
// an extensions root. The module must end with one valid completed status
// record and must stop after a sink failure.
func TestStatusContractVSCodeExtensions(t *testing.T) {
	withExtensionHomes(t, t.TempDir())
	mod := vscodeModule{}
	rec := statustest.Completed(t, "vscode_extensions", mod, newExtensionTestRun())
	if rec.Data["partial"] != false || rec.Data["artifacts_excluded"] != 1 {
		t.Errorf("partial = %v, artifacts_excluded = %v, want false and 1 (status %#v)", rec.Data["partial"], rec.Data["artifacts_excluded"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newExtensionTestRun(), 1)
}

func TestEditorExtensionsDanglingDirectoryTimestamp(t *testing.T) {
	for _, editor := range []extensionEditor{
		{module: "vscode_extensions", dir: ".vscode", prefix: "vscode"},
		{module: "cursor_extensions", dir: ".cursor", prefix: "cursor"},
	} {
		t.Run(editor.module, func(t *testing.T) {
			home := t.TempDir()
			root := filepath.Join(home, editor.dir, "extensions")
			if err := os.MkdirAll(root, 0o700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(root, "acme.stale-1.0.0")
			if err := os.Symlink(filepath.Join(home, "missing"), link); err != nil {
				t.Fatal(err)
			}
			withExtensionHomes(t, home)
			var recs []types.Record
			if err := streamEditorExtensions(t.Context(), newExtensionTestRun(), editor, func(rec types.Record) error {
				recs = append(recs, rec)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := statustest.Validate(recs); err != nil {
				t.Fatal(err)
			}
			if len(recs) != 2 {
				t.Fatalf("records = %d, want extension and status", len(recs))
			}
			rec := recs[0]
			if rec.EventTime.IsZero() || !rec.EventTime.Equal(rec.Collected) || rec.EventTimeDesc != "collection_time (directory timestamps unavailable)" {
				t.Errorf("event time = %v (%q), collected = %v", rec.EventTime, rec.EventTimeDesc, rec.Collected)
			}
			forbidStatKeys(t, rec.Data, "dir_created", "dir_modified")
			if file := requireFileObject(t, rec.Data, "file", link, collection.FileSourceNotObserved); file["modified_time"] != nil {
				t.Errorf("file = %#v, want a not_observed object for a dangling link", file)
			}
			if rec.SourcePath != link || rec.Data["manifest_error"] == nil || rec.Data["evidence_partial"] != true || recs[1].Data["partial"] != true {
				t.Errorf("failure evidence or partial status missing: %v", recs)
			}
		})
	}
}

// TestManifestFailureRecordKeepsBytesOfPartialRead checks that a
// package.json read that stops after some bytes keeps those bytes with
// evidence_partial (R16).
func TestManifestFailureRecordKeepsBytesOfPartialRead(t *testing.T) {
	st := collection.NewStatus(collection.StatusEnvelope{Module: "vscode_extensions", Category: "apps"}, func(types.Record) error { return nil })
	r := &extensionRun{editor: extensionEditor{module: "vscode_extensions", dir: ".vscode", prefix: "vscode"}, st: st}
	rec := r.manifestFailureRecord(t.TempDir(), []byte(`{"name":`), nil, errors.New("read: I/O error"))
	if rec.Data["manifest_raw"] != `{"name":` || rec.Data["evidence_partial"] != true {
		t.Errorf("record = %v, want manifest_raw with the bytes read and evidence_partial", rec.Data)
	}
}
