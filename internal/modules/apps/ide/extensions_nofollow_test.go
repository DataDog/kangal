// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// splitExtensionRecords returns the extension records by source path and
// the collection_error records by source.
func splitExtensionRecords(recs []types.Record) (map[string]types.Record, map[string]types.Record) {
	exts := map[string]types.Record{}
	failed := map[string]types.Record{}
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			source, _ := rec.Data["source"].(string)
			failed[source] = rec
			continue
		}
		exts[rec.SourcePath] = rec
	}
	return exts, failed
}

// TestVSCodeExtensionsDoesNotFollowSymlinks checks that a package.json or an
// extensions.json that is a symbolic link is not read (R18). The bytes of
// the link target are in no record. The extension record keeps the link
// metadata and has evidence_partial. The index is a failed source.
func TestVSCodeExtensionsDoesNotFollowSymlinks(t *testing.T) {
	const marker = "ROOT-ONLY-SECRET-MARKER"
	secretDir := t.TempDir()
	secret := filepath.Join(secretDir, "secret.json")
	writeTestFile(t, secret, `{"name":"`+marker+`","publisher":"`+marker+`"}`)
	secretIndex := filepath.Join(secretDir, "index.json")
	writeTestFile(t, secretIndex, `[{"identifier":{"id":"acme.linked"},"version":"`+marker+`"}]`)

	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	extDir := filepath.Join(root, "acme.linked-1.0.0")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(extDir, "package.json")
	if err := os.Symlink(secret, manifest); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(root, "extensions.json")
	if err := os.Symlink(secretIndex, index); err != nil {
		t.Fatal(err)
	}
	withExtensionHomes(t, home)

	recs, status := collectExtensions(t)
	all, err := json.Marshal(append(recs, types.Record{Data: status}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(all), marker) || strings.Contains(string(all), base64.StdEncoding.EncodeToString([]byte(`{"name":"`+marker))) {
		t.Fatalf("records contain bytes of the link target: %s", all)
	}

	exts, failed := splitExtensionRecords(recs)
	data := exts[extDir].Data
	text, _ := data["manifest_error"].(string)
	if data == nil || data["evidence_partial"] != true || !strings.HasPrefix(text, "read: ") || !strings.Contains(text, "symbolic link") {
		t.Errorf("extension record = %v, want evidence_partial and a read manifest_error", data)
	}
	forbidStatKeys(t, data, "manifest_file_mode", "manifest_link_target")
	if file := requireFileObject(t, data, "manifest_file", manifest, collection.FileSourceLstat); file["object_type"] != "symlink" || file["symlink_target"] != secret {
		t.Errorf("manifest_file = %#v, want the Lstat object of a symbolic link to %s", file, secret)
	}
	idx := failed[index].Data
	if idx == nil || !strings.Contains(idx["error"].(string), "symbolic link") {
		t.Errorf("index collection_error = %v, want a symbolic link error", idx)
	}
	forbidStatKeys(t, idx, "file_mode", "link_target")
	if file := requireFileObject(t, idx, "file", index, collection.FileSourceLstat); file["object_type"] != "symlink" || file["symlink_target"] != secretIndex {
		t.Errorf("index file = %#v, want the Lstat object of a symbolic link to %s", file, secretIndex)
	}
	if status["manifest_not_regular_skipped"] != 1 || status["manifest_errors"] != 0 || status["partial"] != true {
		t.Errorf("status = %v, want manifest_not_regular_skipped 1, manifest_errors 0, partial true", status)
	}
}

// TestVSCodeExtensionsDoesNotBlockOnFIFO checks that a package.json or an
// extensions.json that is a FIFO is not opened and does not stop the run.
func TestVSCodeExtensionsDoesNotBlockOnFIFO(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	extDir := filepath.Join(root, "acme.fifo-1.0.0")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(extDir, "package.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(root, "extensions.json")
	if err := unix.Mkfifo(index, 0o600); err != nil {
		t.Fatal(err)
	}
	withExtensionHomes(t, home)

	type result struct {
		recs []types.Record
		err  error
	}
	done := make(chan result, 1)
	go func() {
		var recs []types.Record
		err := vscodeModule{}.Stream(context.Background(), newExtensionTestRun(), func(rec types.Record) error {
			recs = append(recs, rec)
			return nil
		})
		done <- result{recs, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the module blocked on a FIFO")
	}
	if res.err != nil {
		t.Fatalf("Stream() = %v, want nil", res.err)
	}
	if err := statustest.Validate(res.recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	status := res.recs[len(res.recs)-1].Data
	res.recs = res.recs[:len(res.recs)-1]

	exts, failed := splitExtensionRecords(res.recs)
	data := exts[extDir].Data
	if data["evidence_partial"] != true {
		t.Errorf("extension record = %v, want evidence_partial", data)
	}
	forbidStatKeys(t, data, "manifest_file_mode", "manifest_link_target")
	manifestFile := requireFileObject(t, data, "manifest_file", filepath.Join(extDir, "package.json"), collection.FileSourceLstat)
	if _, ok := manifestFile["symlink_target"]; manifestFile["object_type"] != "fifo" || ok {
		t.Errorf("manifest_file = %#v, want a FIFO object with no symlink_target", manifestFile)
	}
	idx := failed[index].Data
	if idx == nil || !strings.Contains(idx["error"].(string), "not a regular file") {
		t.Errorf("index collection_error = %v, want a not a regular file error", idx)
	}
	forbidStatKeys(t, idx, "file_mode")
	if file := requireFileObject(t, idx, "file", index, collection.FileSourceLstat); file["object_type"] != "fifo" {
		t.Errorf("index file = %#v, want a FIFO object", file)
	}
	if status["manifest_not_regular_skipped"] != 1 || status["partial"] != true {
		t.Errorf("status = %v, want manifest_not_regular_skipped 1, partial true", status)
	}
}

// TestVSCodeExtensionsKeepsPrefixOfLargeFiles checks the read limit
// (BOUNDS): a package.json or an extensions.json above the limit keeps its
// first bytes (R11, R16).
func TestVSCodeExtensionsKeepsPrefixOfLargeFiles(t *testing.T) {
	old := maxExtensionJSONBytes
	maxExtensionJSONBytes = 8
	t.Cleanup(func() { maxExtensionJSONBytes = old })

	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	extDir := filepath.Join(root, "acme.big-1.0.0")
	writeTestFile(t, filepath.Join(extDir, "package.json"), `{"name":"big","publisher":"acme"}`)
	index := filepath.Join(root, "extensions.json")
	writeTestFile(t, index, `[{"identifier":{"id":"acme.big"}}]`)
	withExtensionHomes(t, home)

	recs, status := collectExtensions(t)
	exts, failed := splitExtensionRecords(recs)
	data := exts[extDir].Data
	wantPrefix := base64.StdEncoding.EncodeToString([]byte(`{"name":`))
	if data["manifest_base64"] != wantPrefix || data["manifest_truncated"] != true || data["manifest_file_size"] != int64(33) ||
		data["evidence_partial"] != true || data["skip_reason"] == nil {
		t.Errorf("extension record = %v, want the first 8 bytes, manifest_truncated, manifest_file_size 33 and evidence_partial", data)
	}
	if file := requireFileObject(t, data, "manifest_file", filepath.Join(extDir, "package.json"), collection.FileSourceFstat); file["object_type"] != "regular" || file["logical_size"] != int64(33) {
		t.Errorf("manifest_file = %#v, want the fstat object of the regular file of 33 bytes", file)
	}
	idx := failed[index].Data
	if idx == nil || idx["content_base64"] != base64.StdEncoding.EncodeToString([]byte(`[{"ident`)) || idx["content_truncated"] != true {
		t.Errorf("index collection_error = %v, want the first 8 bytes and content_truncated", idx)
	}
	if file := requireFileObject(t, idx, "file", index, collection.FileSourceFstat); file["object_type"] != "regular" {
		t.Errorf("index file = %#v, want the fstat object of a regular file", file)
	}
	if status["manifest_truncated_skipped"] != 1 || status["partial"] != true {
		t.Errorf("status = %v, want manifest_truncated_skipped 1, partial true", status)
	}
}

// TestVSCodeExtensionsKeepsInvalidIndexBytes checks that an extensions.json
// that does not parse keeps its bytes on the collection_error record (R16).
func TestVSCodeExtensionsKeepsInvalidIndexBytes(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	index := filepath.Join(root, "extensions.json")
	writeTestFile(t, index, `{not json`)
	withExtensionHomes(t, home)

	recs, _ := collectExtensions(t)
	_, failed := splitExtensionRecords(recs)
	idx := failed[index].Data
	if idx == nil || idx["content_base64"] != base64.StdEncoding.EncodeToString([]byte(`{not json`)) || idx["content_original_length"] != 9 {
		t.Errorf("index collection_error = %v, want the raw bytes", idx)
	}
}
