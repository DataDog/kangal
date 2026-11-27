// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

type pluginTestSHA struct {
	mu       sync.Mutex
	observed []string
}

func (h *pluginTestSHA) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	h.mu.Lock()
	h.observed = append(h.observed, path)
	h.mu.Unlock()
	f, e := openPluginPath(ctx, path, false)
	if e != nil {
		var link *collection.FileSymlinkError
		if errors.As(e, &link) {
			return collection.FileReference{OriginalPath: path, SymlinkTarget: link.Target, Identity: link.Identity, IntegrityIssues: []string{"symlink refused"}}, e
		}
		return collection.FileReference{OriginalPath: path}, e
	}
	defer func() { _ = f.Close() }()
	id, e := pluginDescriptorIdentity(f)
	return collection.FileReference{Path: path, OriginalPath: path, Identity: id}, e
}
func (*pluginTestSHA) Digest(ctx context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	if err := verifyPluginPath(ctx, reference.Path, reference.Identity, false); err != nil {
		return collection.SHA1Result{}, err
	}
	raw, err := os.ReadFile(reference.Path)
	if err != nil {
		return collection.SHA1Result{}, err
	}
	return collection.SHA1Result{Digest: sha1Sum(raw), Reference: reference}, nil
}

// The parent owns signing fixture behavior and interface updates.
type pluginTestSign = prefTestSign

func pluginTestRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}
func pluginTestBundle(t *testing.T, root, name string, values map[string]any, format int) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Join(path, "Contents", "MacOS"), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(values, format)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "Contents", "Info.plist"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "Contents", "MacOS", "fixture"), []byte("safe executable fixture, never executed"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func pluginTestValues() map[string]any {
	return map[string]any{"CFBundleExecutable": "fixture", "CFBundleIdentifier": "example.fixture", "CFBundlePackageType": "dspi", "CFBundleVersion": "1.0", "UnknownFutureKey": map[string]any{"nested": []any{"preserved", true}}, "record_type": "source-native value", "record_kind": "cannot replace envelope"}
}
func pluginTestRun(t *testing.T, m directoryPluginsModule, sha *pluginTestSHA, sign *pluginTestSign) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	shaOption, err := collection.WithSHA1Handle(sha)
	if err != nil {
		t.Fatal(err)
	}
	signOption, err := collection.WithCodeSignHandle(sign)
	if err != nil {
		t.Fatal(err)
	}
	return collection.NewRun(collection.NewSnapshot("fixture", time.Unix(0, 0), "fixture-host"), plans, shaOption, signOption)
}
func pluginTestRecords(t *testing.T, m directoryPluginsModule, sign *pluginTestSign) ([]types.Record, *pluginTestSHA, error) {
	t.Helper()
	sha := &pluginTestSHA{}
	run := pluginTestRun(t, m, sha, sign)
	var records []types.Record
	err := m.Stream(t.Context(), run, func(record types.Record) error { records = append(records, record); return nil })
	return records, sha, err
}
func pluginTestData(records []types.Record) []types.Record {
	var data []types.Record
	for _, r := range records {
		if r.Data["record_kind"] == "bundle" {
			data = append(data, r)
		}
	}
	return data
}
func pluginTestStatus(t *testing.T, records []types.Record) map[string]any {
	t.Helper()
	var status map[string]any
	count := 0
	for _, r := range records {
		if r.Data["record_kind"] == "collection_status" {
			count++
			status = r.Data
		}
	}
	if count != 1 {
		t.Fatalf("status records=%d", count)
	}
	return status
}
func pluginFixtureModule(root string) directoryPluginsModule {
	return directoryPluginsModule{roots: []directoryPluginRoot{{Path: root, Scope: "legacy"}}, report: func(context.Context) map[string]any {
		return map[string]any{"evidence_partial": false, "fixture": true}
	}}
}
func TestDirectoryPluginsPlan(t *testing.T) {
	want := collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign}}
	if got := (directoryPluginsModule{}).Plan(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Plan=%#v", got)
	}
}
func TestDirectoryPluginsPreservePlistAndMetadata(t *testing.T) {
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		t.Run(plistFormatName(format), func(t *testing.T) {
			root := pluginTestRoot(t)
			path := pluginTestBundle(t, root, "odd-name-no-extension", pluginTestValues(), format)
			sign := &pluginTestSign{}
			records, sha, err := pluginTestRecords(t, pluginFixtureModule(root), sign)
			if err != nil {
				t.Fatal(err)
			}
			data := pluginTestData(records)
			if len(data) != 1 {
				t.Fatalf("records=%v", records)
			}
			d := data[0].Data
			if data[0].CollectionID != "fixture" {
				t.Fatal("collection ID missing")
			}
			if d["evidence_partial"] != false {
				t.Fatalf("partial=%v", d)
			}
			values := d["info_plist"].(map[string]any)
			if !reflect.DeepEqual(values["UnknownFutureKey"], pluginTestValues()["UnknownFutureKey"]) {
				t.Fatalf("unknown key lost: %#v", values)
			}
			if d["record_kind"] != "bundle" {
				t.Fatal("source replaced envelope")
			}
			raw, err := os.ReadFile(filepath.Join(path, "Contents", "Info.plist"))
			if err != nil {
				t.Fatal(err)
			}
			if d["info_plist_sha1"] != sha1Sum(raw) {
				t.Fatal("plist digest differs")
			}
			metadata := d["source_entry"].(map[string]any)["file"].(map[string]any)
			assertSystemFileObjectKeys(t, "source_entry.file", metadata)
			if metadata["path"] != path || metadata["source"] != "fstatat" || metadata["object_type"] != "directory" {
				t.Fatalf("source_entry.file = %v, want an fstatat directory object of %q", metadata, path)
			}
			if _, ok := metadata["write_generation"]; !ok || metadata["write_generation"] != nil {
				t.Fatal("unavailable value lost")
			}
			if metadata["uid"] == nil || metadata["inode"] == nil {
				t.Fatal("source identity missing")
			}
			if len(sha.observed) != 1 || len(sign.calls) != 1 {
				t.Fatalf("enrichment calls sha=%v sign=%v", sha.observed, sign.calls)
			}
			if !strings.Contains(data[0].EventTimeDesc, "not installation") {
				t.Fatal("timestamp semantics missing")
			}
			if pluginTestStatus(t, records)["bundles_emitted"] != 1 {
				t.Fatal("counter mismatch")
			}
		})
	}
}
func plistFormatName(format int) string {
	if format == plist.XMLFormat {
		return "xml"
	}
	return "binary"
}
func TestDirectoryPluginsUnsafeSourcesRemainEvidence(t *testing.T) {
	root := pluginTestRoot(t)
	outside := pluginTestRoot(t)
	pluginTestBundle(t, outside, "outside", pluginTestValues(), plist.XMLFormat)
	if err := os.Symlink(filepath.Join(outside, "outside"), filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "regular"), []byte("unexpected"), 0600); err != nil {
		t.Fatal(err)
	}
	sign := &pluginTestSign{}
	records, sha, err := pluginTestRecords(t, pluginFixtureModule(root), sign)
	if err != nil {
		t.Fatal(err)
	}
	if len(pluginTestData(records)) != 2 {
		t.Fatalf("records=%v", records)
	}
	for _, r := range pluginTestData(records) {
		// A bundle symlink is excluded by design: its record tells the
		// analyst that the bundle is a symlink, without evidence_partial.
		if filepath.Base(r.SourcePath) == "linked" {
			source, _ := r.Data["source_entry"].(map[string]any)
			file, _ := source["file"].(map[string]any)
			if r.Data["evidence_partial"] != false || file["object_type"] != "symlink" || file["symlink_target"] != filepath.Join(outside, "outside") {
				t.Errorf("linked record = %v, want no evidence_partial and a symlink source_entry", r.Data)
			}
			continue
		}
		if r.Data["evidence_partial"] != true {
			t.Fatal("unsafe source not partial")
		}
	}
	if len(sign.calls) > 0 || len(sha.observed) > 0 {
		t.Fatal("unsafe target enriched")
	}
	status := pluginTestStatus(t, records)
	if status["evidence_partial_emitted"] != 1 || status["symlinks_excluded"] != 1 {
		t.Fatalf("evidence_partial_emitted/symlinks_excluded = %v/%v, want 1/1", status["evidence_partial_emitted"], status["symlinks_excluded"])
	}
}
func TestDirectoryPluginsFailures(t *testing.T) {
	cases := []string{"malformed", "non_dictionary", "unsafe_executable", "missing_executable", "plist_symlink", "contents_symlink", "signing_error", "changed_plist", "changed_bundle"}
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			root := pluginTestRoot(t)
			values := pluginTestValues()
			if kind == "unsafe_executable" {
				values["CFBundleExecutable"] = "../../outside"
			}
			path := pluginTestBundle(t, root, "fixture", values, plist.XMLFormat)
			plistPath := filepath.Join(path, "Contents", "Info.plist")
			switch kind {
			case "malformed":
				if err := os.WriteFile(plistPath, []byte("broken plist"), 0600); err != nil {
					t.Fatal(err)
				}
			case "non_dictionary":
				raw, err := plist.Marshal([]any{"preserve", true}, plist.XMLFormat)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(plistPath, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "missing_executable":
				if err := os.Remove(filepath.Join(path, "Contents", "MacOS", "fixture")); err != nil {
					t.Fatal(err)
				}
			case "plist_symlink":
				if err := os.Remove(plistPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/not/read", plistPath); err != nil {
					t.Fatal(err)
				}
			case "contents_symlink":
				if err := os.Rename(filepath.Join(path, "Contents"), filepath.Join(path, "Saved")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("Saved", filepath.Join(path, "Contents")); err != nil {
					t.Fatal(err)
				}
			}
			sign := &pluginTestSign{}
			if kind == "signing_error" {
				sign.inspect = func(string) (collection.CodeSignResult, error) {
					return collection.CodeSignResult{Error: "fixture failure"}, errors.New("fixture failure")
				}
			}
			if kind == "changed_plist" {
				sign.inspect = func(string) (collection.CodeSignResult, error) {
					err := os.WriteFile(plistPath, []byte("changed generation"), 0600)
					return collection.CodeSignResult{}, err
				}
			}
			if kind == "changed_bundle" {
				sign.inspect = func(string) (collection.CodeSignResult, error) {
					err := os.Rename(path, path+".removed")
					if err == nil {
						err = os.Mkdir(path, 0700)
					}
					return collection.CodeSignResult{}, err
				}
			}
			records, _, err := pluginTestRecords(t, pluginFixtureModule(root), sign)
			if err != nil {
				t.Fatal(err)
			}
			data := pluginTestData(records)
			// A failed signing check is enrichment (R20), and a missing
			// executable is an observed fact (bundle_incomplete): no
			// evidence_partial.
			wantPartial := kind != "signing_error" && kind != "missing_executable"
			if len(data) != 1 || data[0].Data["evidence_partial"] != wantPartial || (data[0].Data["bundle_incomplete"] == true) != (kind == "missing_executable") {
				t.Fatalf("records=%v", records)
			}
			if len(data[0].Data["errors"].([]string)) == 0 {
				t.Fatal("no error evidence")
			}
			status := pluginTestStatus(t, records)
			if kind == "signing_error" && (status["enrichment_failed_count"] != 1 || status["partial"] != false) {
				t.Errorf("status enrichment_failed_count/partial = %v/%v, want 1/false", status["enrichment_failed_count"], status["partial"])
			}
		})
	}
}
func TestDirectoryPluginsEmptyMissingAndRootSymlink(t *testing.T) {
	for _, kind := range []string{"empty", "missing", "linked"} {
		t.Run(kind, func(t *testing.T) {
			root := pluginTestRoot(t)
			if kind == "missing" {
				root = filepath.Join(root, "missing")
			}
			if kind == "linked" {
				link := filepath.Join(root, "link")
				if err := os.Symlink(root, link); err != nil {
					t.Fatal(err)
				}
				root = link
			}
			records, sha, err := pluginTestRecords(t, pluginFixtureModule(root), &pluginTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			if len(pluginTestData(records)) != 0 || len(sha.observed) != 0 {
				t.Fatal("source unexpectedly parsed")
			}
			status := pluginTestStatus(t, records)
			if kind == "empty" && (status["termination"] != "completed" || status["partial"] != false) {
				t.Fatal(status)
			}
			if kind == "linked" {
				if records[0].Data["source_entry"].(map[string]any)["file"].(map[string]any)["object_type"] != "symlink" {
					t.Fatal("root link evidence lost")
				}
			}
			if kind == "linked" && (status["source_read_errors"] != 1 || status["partial"] != true || len(status["source_errors"].(map[string]string)) != 1) {
				t.Fatal(status)
			}
		})
	}
}
func TestDirectoryPluginsCallbackCancellationAndMissingResource(t *testing.T) {
	root := pluginTestRoot(t)
	pluginTestBundle(t, root, "fixture", pluginTestValues(), plist.XMLFormat)
	m := pluginFixtureModule(root)
	run := pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{})
	sentinel := errors.New("callback")
	calls := 0
	err := m.Stream(t.Context(), run, func(types.Record) error { calls++; return sentinel })
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var records []types.Record
	err = m.Stream(ctx, run, func(r types.Record) error { records = append(records, r); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
	pluginTestStatus(t, records)
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	records = nil
	err = m.Stream(t.Context(), collection.NewRun(collection.NewSnapshot("fixture", time.Now(), "fixture"), plans), func(r types.Record) error { records = append(records, r); return nil })
	if err == nil {
		t.Fatal("missing service succeeded")
	}
	if len(records) != 1 {
		t.Fatalf("unexpected discovery: %v", records)
	}
	pluginTestStatus(t, records)
}

func TestDirectoryPluginsAncestorLinkEvidence(t *testing.T) {
	root := pluginTestRoot(t)
	parent := pluginTestRoot(t)
	link := filepath.Join(parent, "ancestor")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	m := pluginFixtureModule(filepath.Join(link, "subdirectory"))
	records, _, err := pluginTestRecords(t, m, &pluginTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	source := records[0].Data["source_entry"].(map[string]any)
	refused := source["refused_component_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "source_entry.refused_component_file", refused, "symlink_target")
	if refused["path"] != link || refused["symlink_target"] != root || refused["inode"] == nil || refused["source"] != "fstatat" {
		t.Fatal("ancestor link evidence missing")
	}
	pluginTestStatus(t, records)
}

func TestDirectoryPluginsThreeScopesAndLoadedReport(t *testing.T) {
	roots := []directoryPluginRoot{}
	for _, scope := range []string{"builtin_modern", "system_modern", "legacy"} {
		root := pluginTestRoot(t)
		pluginTestBundle(t, root, "no-extension-needed", pluginTestValues(), plist.BinaryFormat)
		roots = append(roots, directoryPluginRoot{root, scope})
	}
	reportCalls := 0
	m := directoryPluginsModule{roots: roots, report: func(context.Context) map[string]any {
		reportCalls++
		return map[string]any{"evidence_partial": true, "errors": []string{"fixture diagnostic failure"}}
	}}
	records, _, err := pluginTestRecords(t, m, &pluginTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	bundles := pluginTestData(records)
	if len(bundles) != 3 || reportCalls != 1 {
		t.Fatalf("bundles=%d report=%d", len(bundles), reportCalls)
	}
	for i, record := range bundles {
		if record.Data["scope"] != roots[i].Scope || record.CollectionID != "fixture" || record.Hostname != "fixture-host" || record.Username == "" {
			t.Fatalf("scope/envelope=%v", record)
		}
	}
	reports := 0
	for _, record := range records {
		if record.Data["record_kind"] == "loaded_modules_report" {
			reports++
			if record.Data["scope"] != "loaded_snapshot" || record.Username != "" || record.SourcePath != "/usr/bin/odutil" {
				t.Fatal("report envelope")
			}
		}
	}
	status := pluginTestStatus(t, records)
	if reports != 1 || status["roots_count"] != 3 || status["roots_scanned_count"] != 3 || status["command_errors"] != 1 || status["loaded_reports_emitted"] != 1 || status["partial"] != true || status["source_errors"].(map[string]string)["odutil"] != "run: fixture diagnostic failure" {
		t.Fatalf("status=%v", status)
	}
	// The report has no output, so the whole source failed.
	failures := 0
	for _, record := range records {
		if record.Data["record_kind"] == collection.ErrorRecordKind && record.Data["source"] == "odutil" {
			failures++
		}
	}
	if failures != 1 {
		t.Fatalf("odutil collection_error records = %d, want 1", failures)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// A failed odutil run that kept output is a source error only. The report
// record keeps the output and there is no collection_error record.
func TestDirectoryPluginsReportWithOutputIsSourceErrorOnly(t *testing.T) {
	root := pluginTestRoot(t)
	m := directoryPluginsModule{roots: []directoryPluginRoot{{Path: root, Scope: "legacy"}}, report: func(context.Context) map[string]any {
		return map[string]any{"evidence_partial": true, "errors": []string{"exit status 1"}, "stdout": map[string]any{"text": "module\n", "stream_length": 7}}
	}}
	records, _, err := pluginTestRecords(t, m, &pluginTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.Data["record_kind"] == collection.ErrorRecordKind {
			t.Fatalf("collection_error record %v, want none", record.Data)
		}
	}
	status := pluginTestStatus(t, records)
	if status["command_errors"] != 1 || status["evidence_partial_emitted"] != 1 || status["partial"] != true || status["source_errors"].(map[string]string)["odutil"] != "run: exit status 1" {
		t.Fatalf("status=%v", status)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}
func TestDirectoryPluginsCallbackSkipsReport(t *testing.T) {
	root := pluginTestRoot(t)
	pluginTestBundle(t, root, "fixture", pluginTestValues(), plist.XMLFormat)
	m := pluginFixtureModule(root)
	calls := 0
	m.report = func(context.Context) map[string]any { calls++; return nil }
	run := pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{})
	sentinel := errors.New("stop")
	if err := m.Stream(t.Context(), run, func(types.Record) error { return sentinel }); !errors.Is(err, sentinel) || calls != 0 {
		t.Fatal("report ran after callback failure")
	}
}

func TestDirectoryPluginsApprovedRoots(t *testing.T) {
	want := []directoryPluginRoot{{Path: "/System/Library/OpenDirectory/Modules", Scope: "builtin_modern"}, {Path: "/Library/OpenDirectory/Modules", Scope: "system_modern"}, {Path: "/Library/DirectoryServices/PlugIns", Scope: "legacy"}}
	if got := directoryPluginRoots(); !reflect.DeepEqual(got, want) {
		t.Fatalf("roots=%v", got)
	}
}

func TestDirectoryPluginsLargeBundleAndReportEmittedWhole(t *testing.T) {
	root := pluginTestRoot(t)
	values := pluginTestValues()
	values["LargeUnknownField"] = strings.Repeat("complete decoded source value", 40000)
	pluginTestBundle(t, root, "large.bundle", values, plist.XMLFormat)
	m := pluginFixtureModule(root)
	raw := strings.Repeat("complete raw diagnostic line\n", 40000)
	m.report = func(context.Context) map[string]any {
		return map[string]any{"evidence_partial": false, "unknown_raw_output": raw}
	}
	records, _, err := pluginTestRecords(t, m, &pluginTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[any]int{}
	for _, record := range records {
		data := record.Data
		kinds[data["record_kind"]]++
		switch data["record_kind"] {
		case "bundle":
			if data["info_plist"].(map[string]any)["LargeUnknownField"] != values["LargeUnknownField"] || record.CollectionID != "fixture" {
				t.Error("bundle record lost the whole decoded value")
			}
		case "loaded_modules_report":
			if data["unknown_raw_output"] != raw || record.SourcePath != "/usr/bin/odutil" {
				t.Error("report record lost the whole raw output")
			}
		}
	}
	if kinds["bundle"] != 1 || kinds["loaded_modules_report"] != 1 || kinds["evidence_chunk"] != 0 || kinds["evidence_manifest"] != 0 {
		t.Errorf("record kinds = %v, want one whole bundle and one whole report, no module-written chunks", kinds)
	}
	status := pluginTestStatus(t, records)
	if status["bundles_emitted"] != 1 || status["loaded_reports_emitted"] != 1 {
		t.Errorf("status = %v, want bundles_emitted 1 and loaded_reports_emitted 1", status)
	}
	if _, ok := status["chunks_emitted"]; ok {
		t.Errorf("status has chunks_emitted = %v, want no chunk counter", status["chunks_emitted"])
	}
}

func TestDirectoryPluginsFailedScanDoesNotReportEmpty(t *testing.T) {
	for _, kind := range []string{"read_failure_zero_entries", "read_failure_prefix", "root_mutation_after_read_failure", "root_mutation_after_eof"} {
		t.Run(kind, func(t *testing.T) {
			root := pluginTestRoot(t)
			expectedEntries := 0
			if kind == "read_failure_prefix" {
				pluginTestBundle(t, root, "returned.bundle", pluginTestValues(), plist.BinaryFormat)
				expectedEntries = 1
			}
			m := pluginFixtureModule(root)
			m.readDir = func(file *os.File, limit int) ([]os.DirEntry, error) {
				entries, err := file.ReadDir(limit)
				if err != nil && !errors.Is(err, io.EOF) {
					t.Fatal(err)
				}
				if strings.HasPrefix(kind, "root_mutation") {
					if err := os.Chmod(root, 0750); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "root_mutation_after_eof" {
					return entries, io.EOF
				}
				return entries, errors.New("fixture directory read failure")
			}
			records, _, err := pluginTestRecords(t, m, &pluginTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			partial, failures := 0, 0
			for _, r := range records {
				if r.Data["record_kind"] == collection.ErrorRecordKind && r.SourcePath == root && r.Data["error"] != "" {
					failures++
				}
				if r.Data["record_kind"] != "source_status" {
					continue
				}
				if r.Data["status"] == "empty" {
					t.Fatal("failed or unstable source reported empty")
				}
				if r.Data["status"] == "partial" {
					partial++
				}
			}
			expectedErrors := 1
			if kind == "root_mutation_after_read_failure" {
				expectedErrors = 2
			}
			if partial != expectedErrors || failures != expectedErrors || len(pluginTestData(records)) != expectedEntries {
				t.Fatalf("partial=%d collection_error=%d entries=%d", partial, failures, len(pluginTestData(records)))
			}
			status := pluginTestStatus(t, records)
			if status["source_read_errors"] != expectedErrors || status["entries_count"] != expectedEntries || status["bundles_emitted"] != expectedEntries || status["partial"] != true || status["loaded_reports_emitted"] != 1 {
				t.Fatalf("status=%v", status)
			}
		})
	}
}

func emptyDirectoryPluginsModule() directoryPluginsModule {
	return directoryPluginsModule{
		roots: []directoryPluginRoot{},
		report: func(context.Context) map[string]any {
			return map[string]any{"evidence_partial": false, "errors": []string{}}
		},
	}
}

func TestStatusContractDirectoryServicePlugins(t *testing.T) {
	m := emptyDirectoryPluginsModule()
	run := pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{})
	status := statustest.Completed(t, "directory_service_plugins", m, run)
	for _, key := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "bundles_emitted", "evidence_partial_emitted", "source_read_errors", "command_errors", "enrichment_failed_count", "symlinks_excluded"} {
		if status.Data[key] != 0 {
			t.Errorf("collection_status.%s = %v, want 0", key, status.Data[key])
		}
	}
	if status.Data["loaded_reports_emitted"] != 1 || status.Data["partial"] != false {
		t.Errorf("collection_status = %#v, want loaded_reports_emitted 1 and partial false", status.Data)
	}
}

func TestStatusContractDirectoryServicePluginsSinkFailure(t *testing.T) {
	m := emptyDirectoryPluginsModule()
	statustest.SinkFailure(t, m, pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{}), 1)
}

// TestDirectoryPluginsKeepDirectoryOrderWithWorkers checks that the plugins
// of one directory are checked at the same time and that the records keep
// the directory order when the checks finish out of order.
func TestDirectoryPluginsKeepDirectoryOrderWithWorkers(t *testing.T) {
	root := pluginTestRoot(t)
	for i := range 8 {
		pluginTestBundle(t, root, fmt.Sprintf("item%d.dsplug", i), pluginTestValues(), plist.XMLFormat)
	}
	var work outOfOrderWork
	records, _, err := pluginTestRecords(t, pluginFixtureModule(root), outOfOrderSign(&work))
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, rec := range pluginTestData(records) {
		paths = append(paths, rec.SourcePath)
	}
	work.assertOrder(t, paths, readDirOrder(t, root))
}

// A sink that rejects the record after the first bundle stops the run:
// Stream returns the sink error after exactly that call, with no status.
func TestDirectoryPluginsCallbackRejectsLaterRecord(t *testing.T) {
	root := pluginTestRoot(t)
	for _, name := range []string{"a.bundle", "b.bundle", "c.bundle"} {
		pluginTestBundle(t, root, name, pluginTestValues(), plist.XMLFormat)
	}
	m := pluginFixtureModule(root)
	sentinel := errors.New("later record rejected")
	calls := 0
	err := m.Stream(t.Context(), pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{}), func(r types.Record) error {
		calls++
		if r.Data["record_kind"] == "collection_status" {
			t.Error("status record emitted after the sink failure")
		}
		if calls == 2 {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) || calls != 2 {
		t.Fatalf("Stream = %v after %d calls, want the sink error after 2 calls", err, calls)
	}
}

// A cancel after the first bundle record ends the run with the cause: the
// status record says cancelled and partial.
func TestDirectoryPluginsCancelAfterFirstBundle(t *testing.T) {
	root := pluginTestRoot(t)
	for _, name := range []string{"a.bundle", "b.bundle", "c.bundle"} {
		pluginTestBundle(t, root, name, pluginTestValues(), plist.XMLFormat)
	}
	m := pluginFixtureModule(root)
	cause := errors.New("fixture cancel")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	var records []types.Record
	err := m.Stream(ctx, pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{}), func(r types.Record) error {
		records = append(records, r)
		if len(records) == 1 {
			cancel(cause)
		}
		return nil
	})
	if !errors.Is(err, cause) {
		t.Fatalf("Stream = %v, want the cancel cause", err)
	}
	status := pluginTestStatus(t, records)
	if status["termination"] != "cancelled" || status["partial"] != true {
		t.Fatalf("status = %v, want cancelled and partial", status)
	}
	if status["bundles_emitted"] == 3 {
		t.Errorf("bundles_emitted = 3, want the run to stop before the last bundle")
	}
}
