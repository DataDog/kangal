// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

func writeDocumentPluginFixture(t *testing.T, root, name string, format int, values map[string]any) string {
	t.Helper()
	bundle := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Join(bundle, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(values, format)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "MacOS", "Handler"), []byte("fixture executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bundle
}
func documentPluginFixtureValues() map[string]any {
	return map[string]any{"CFBundleIdentifier": "com.apple.claimed.but.untrusted", "CFBundleVersion": "1", "CFBundleExecutable": "Handler", "CFBundleDocumentTypes": []any{map[string]any{"CFBundleTypeRole": "MDImporter", "LSItemContentTypes": []any{"public.example", "public.data"}, "UnknownTypeField": map[string]any{"zero": uint64(0)}}}, "UnknownRootField": map[string]any{"bytes": []byte{0, 1, 2}, "empty": "", "boolean": false}}
}
func documentPluginBundles(records []types.Record) []types.Record {
	var out []types.Record
	for _, rec := range records {
		if rec.Data["record_kind"] == "bundle" {
			out = append(out, rec)
		}
	}
	return out
}

func TestSpotlightInventoryPreservesCompletePlist(t *testing.T) {
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		t.Run(plist.FormatNames[format], func(t *testing.T) {
			root := documentPluginTestRoot(t)
			values := documentPluginFixtureValues()
			writeDocumentPluginFixture(t, root, "Example.MDIMPORTER", format, values)
			m := newSpotlightImportersModule()
			m.fixtureRoots = []documentPluginRoot{{path: root, scope: "system"}}
			handles := newDocumentPluginTestHandles()
			handles.CodeSign.AppleResult = collection.AppleSignatureResult{Status: "non_apple", SignatureValid: boolPointerForTest(true), AppleAnchor: boolPointerForTest(false)}
			handles.Notarization.BundleResult = collection.NotarizationResult{AssessmentStatus: "not_notarized"}
			records, err := collectSystemTestModule(t.Context(), m, handles)
			if err != nil {
				t.Fatal(err)
			}
			bundles := documentPluginBundles(records)
			if len(bundles) != 1 {
				t.Fatalf("bundle records %d", len(bundles))
			}
			data := bundles[0].Data
			raw := data["info_plist"].(map[string]any)
			if !reflect.DeepEqual(raw, values) {
				t.Fatalf("plist fields changed: %#v", raw)
			}
			if _, duplicated := data["document_types"]; duplicated {
				t.Fatal("document types duplicated outside the complete plist")
			}
			if data["evidence_partial"] != false || data["enrichment_integrity_valid"] != true || data["system_location_anomaly"] != true {
				t.Fatalf("unexpected evidence: %#v", data)
			}
			if !reflect.DeepEqual(data["supported_utis"], []string{"public.example", "public.data"}) {
				t.Fatalf("UTIs %#v", data["supported_utis"])
			}
			if data["info_plist_sha1"] == nil || data["executable_sha1"] == nil {
				t.Fatal("missing hashes")
			}
			if len(handles.CodeSign.AppleCalls) != 1 || len(handles.Notarization.BundleCalls) != 1 {
				t.Fatal("missing assessments")
			}
			status := records[len(records)-1].Data
			if status["record_kind"] != "collection_status" || status["bundles_emitted"] != 1 || status["evidence_partial_emitted"] != 0 {
				t.Fatalf("status %#v", status)
			}
		})
	}
}
func boolPointerForTest(v bool) *bool { return &v }

func TestSpotlightAnomalyDoesNotInferUnknownOrigin(t *testing.T) {
	for _, status := range []string{"apple", "non_apple", "unsigned", "invalid", "unknown"} {
		t.Run(status, func(t *testing.T) {
			root := documentPluginTestRoot(t)
			writeDocumentPluginFixture(t, root, "Example.mdimporter", plist.XMLFormat, documentPluginFixtureValues())
			m := newSpotlightImportersModule()
			m.fixtureRoots = []documentPluginRoot{{path: root, scope: "system"}}
			h := newDocumentPluginTestHandles()
			h.CodeSign.AppleResult = collection.AppleSignatureResult{Status: status}
			records, err := collectSystemTestModule(t.Context(), m, h)
			if err != nil {
				t.Fatal(err)
			}
			got := documentPluginBundles(records)[0].Data["system_location_anomaly"]
			var want any
			if status == "apple" {
				want = false
			}
			if status == "non_apple" {
				want = true
			}
			if got != want {
				t.Fatalf("anomaly=%v, want %v", got, want)
			}
		})
	}
}

func TestSpotlightPartialCandidates(t *testing.T) {
	root := documentPluginTestRoot(t)
	target := writeDocumentPluginFixture(t, root, "Good.mdimporter", plist.XMLFormat, documentPluginFixtureValues())
	if err := os.Symlink(target, filepath.Join(root, "Linked.mdimporter")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Regular.mdimporter"), []byte("not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := writeDocumentPluginFixture(t, root, "Corrupt.mdimporter", plist.XMLFormat, documentPluginFixtureValues())
	if err := os.WriteFile(filepath.Join(corrupt, "Contents", "Info.plist"), []byte("<plist><dict><key>broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := documentPluginFixtureValues()
	bad["CFBundleExecutable"] = "../../outside"
	writeDocumentPluginFixture(t, root, "BadExecutable.mdimporter", plist.XMLFormat, bad)
	badTypes := documentPluginFixtureValues()
	badTypes["CFBundleDocumentTypes"] = []any{false, map[string]any{"LSItemContentTypes": []any{uint64(17), "public.valid"}}}
	writeDocumentPluginFixture(t, root, "BadTypes.mdimporter", plist.XMLFormat, badTypes)
	if err := os.Mkdir(filepath.Join(root, "Ignore.app"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "local"}}
	records, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
	if err != nil {
		t.Fatal(err)
	}
	bundles := documentPluginBundles(records)
	if len(bundles) != 6 {
		t.Fatalf("bundle count=%d", len(bundles))
	}
	for _, rec := range bundles {
		name := filepath.Base(rec.SourcePath)
		if name == "Linked.mdimporter" {
			// A bundle symlink is excluded by design, not partial.
			source, _ := rec.Data["source_entry"].(map[string]any)
			file, _ := source["file"].(map[string]any)
			assertSystemFileObjectKeys(t, "linked source_entry.file", file, "symlink_target")
			if rec.Data["evidence_partial"] != false || file["object_type"] != "symlink" || file["symlink_target"] != target || file["path"] != rec.SourcePath {
				t.Fatalf("linked record = %v, want no evidence_partial and a symlink source_entry", rec.Data)
			}
		} else if name != "Good.mdimporter" && rec.Data["evidence_partial"] != true {
			t.Fatalf("missing partial: %s", name)
		}
		if name == "Linked.mdimporter" || name == "Regular.mdimporter" {
			if rec.Data["info_plist"] != nil || rec.Data["apple_signature"] != nil {
				t.Fatalf("unsafe entry inspected: %s", name)
			}
		}
		if name == "BadExecutable.mdimporter" && rec.Data["binary_file"] != nil {
			t.Fatal("escaped executable observed")
		}
		if name == "Corrupt.mdimporter" && rec.Data["info_plist_raw"] == nil {
			t.Fatal("corrupt bytes dropped")
		}
	}
	status := records[len(records)-1].Data
	if status["evidence_partial_emitted"] != 4 || status["symlinks_excluded"] != 1 || status["candidate_entries_count"] != 6 || status["entries_count"] != 7 {
		t.Fatalf("status %#v", status)
	}
}

func TestSpotlightStreamBoundaries(t *testing.T) {
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: filepath.Join(documentPluginTestRoot(t), "absent"), scope: "local"}}
	records, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Data["status"] != "missing" || records[1].Data["roots_excluded"] != 1 || records[1].Data["partial"] != false {
		t.Fatalf("missing source records %#v", records)
	}
	sentinel := errors.New("callback stopped")
	calls := 0
	err = m.Stream(t.Context(), newSystemTestRun(m, nil), func(types.Record) error { calls++; return sentinel })
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("callback error=%v calls=%d", err, calls)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	records, err = collectSystemTestModule(ctx, m, newDocumentPluginTestHandles())
	if !errors.Is(err, context.Canceled) || len(records) != 1 || records[0].Data["record_kind"] != "collection_status" {
		t.Fatalf("cancel result=%v count=%d", err, len(records))
	}
	records = nil
	err = m.Stream(t.Context(), nil, func(rec types.Record) error { records = append(records, rec); return nil })
	if err == nil || len(records) != 1 || records[0].Data["termination"] != "failed" || records[0].Data["partial"] != true {
		t.Fatal("missing resource did not emit a failed status")
	}
}

func TestSpotlightPlanAndRegistration(t *testing.T) {
	m := newSpotlightImportersModule()
	want := collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign, collection.LazyServiceNotarization}}
	if !reflect.DeepEqual(m.Plan(), want) {
		t.Fatalf("plan %#v", m.Plan())
	}
}

func documentPluginTestRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

type documentPluginTestSHA struct{ systemTestSHA1Handle }

func (h *documentPluginTestSHA) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	file, err := openPluginPath(ctx, path, false)
	if err != nil {
		return collection.FileReference{}, err
	}
	defer file.Close()
	identity, err := pluginDescriptorIdentity(file)
	if err != nil {
		return collection.FileReference{}, err
	}
	h.mu.Lock()
	h.ObserveCalls = append(h.ObserveCalls, path)
	h.mu.Unlock()
	return collection.FileReference{Path: path, OriginalPath: path, Identity: identity}, nil
}
func newDocumentPluginTestHandles() *systemTestEnrichmentHandles {
	handles := newSystemTestEnrichmentHandles()
	handles.SHA1 = &documentPluginTestSHA{}
	return handles
}

func TestSpotlightRootFailurePreservesSymlinkObservation(t *testing.T) {
	for _, ancestor := range []bool{false, true} {
		t.Run(fmt.Sprint(ancestor), func(t *testing.T) {
			parent := documentPluginTestRoot(t)
			target := documentPluginTestRoot(t)
			root := filepath.Join(parent, "root")
			if err := os.Symlink(target, root); err != nil {
				t.Fatal(err)
			}
			if ancestor {
				root = filepath.Join(root, "Spotlight")
			}
			m := newSpotlightImportersModule()
			m.fixtureRoots = []documentPluginRoot{{path: root, scope: "user"}}
			records, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
			if err != nil {
				t.Fatal(err)
			}
			observation := records[0].Data["source_entry"].(map[string]any)
			if ancestor {
				refused, ok := observation["refused_component_file"].(map[string]any)
				if !ok || refused["symlink_target"] != target || refused["object_type"] != "symlink" || observation["observation_error"] == nil {
					t.Fatalf("ancestor evidence %#v", observation)
				}
			} else if file, _ := observation["file"].(map[string]any); file["object_type"] != "symlink" || file["symlink_target"] != target {
				t.Fatalf("root evidence %#v", observation)
			}
			if len(documentPluginBundles(records)) != 0 {
				t.Fatal("linked source target inspected")
			}
		})
	}
}

type documentPluginMutatingSign struct {
	*systemTestCodeSignHandle
	mutate func(string) error
}

func (h documentPluginMutatingSign) VerifyAppleBundle(ctx context.Context, path string) (collection.AppleSignatureResult, error) {
	if err := h.mutate(path); err != nil {
		return collection.AppleSignatureResult{}, err
	}
	return collection.AppleSignatureResult{Status: "apple", SignatureValid: boolPointerForTest(true), AppleAnchor: boolPointerForTest(true), Diagnostic: "retained verification report", Source: "fixture verification"}, nil
}
func TestSpotlightRetainsUnassociatedVerification(t *testing.T) {
	root := documentPluginTestRoot(t)
	writeDocumentPluginFixture(t, root, "Example.mdimporter", plist.XMLFormat, documentPluginFixtureValues())
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "system"}}
	handles := newDocumentPluginTestHandles()
	signer := documentPluginMutatingSign{systemTestCodeSignHandle: handles.CodeSign, mutate: func(path string) error {
		return os.WriteFile(filepath.Join(path, "Contents", "MacOS", "Handler"), []byte("changed after original executable hash"), 0o755)
	}}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	sha, err := collection.WithSHA1Handle(handles.SHA1)
	if err != nil {
		t.Fatal(err)
	}
	sign, err := collection.WithCodeSignHandle(signer)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := collection.WithNotarizationHandle(handles.Notarization)
	if err != nil {
		t.Fatal(err)
	}
	run := collection.NewRun(collection.NewSnapshot("test-collection", time.Unix(0, 0), "test-host"), plans, sha, sign, policy)
	var records []types.Record
	if err := m.Stream(t.Context(), run, func(rec types.Record) error { records = append(records, rec); return nil }); err != nil {
		t.Fatal(err)
	}
	data := documentPluginBundles(records)[0].Data
	effective := data["apple_signature"].(map[string]any)
	observed := effective["observed_verification"].(map[string]any)
	if effective["status"] != "unknown" || effective["association_valid"] != false || effective["apple_anchor"] != nil || data["system_location_anomaly"] != nil || data["evidence_partial"] != true {
		t.Fatalf("effective evidence %#v", effective)
	}
	if observed["status"] != "apple" || observed["diagnostic"] != "retained verification report" || observed["source"] != "fixture verification" {
		t.Fatalf("observed evidence lost %#v", observed)
	}
	source := data["source_entry"].(map[string]any)["file"].(map[string]any)["source"]
	if source != "fstatat" {
		t.Fatalf("source label %v", source)
	}
}

func TestDocumentPluginLargeDataPreservesSourceAndCounts(t *testing.T) {
	root := documentPluginTestRoot(t)
	values := documentPluginFixtureValues()
	payload := strings.Repeat("preserved", 150000)
	values["LargeFutureField"] = payload
	writeDocumentPluginFixture(t, root, "Large.mdimporter", plist.XMLFormat, values)
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "system"}}
	records, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if kind := record.Data["record_kind"]; kind == "evidence_chunk" || kind == "evidence_manifest" {
			t.Errorf("module wrote a %v record; the output writer splits large records", kind)
		}
	}
	bundles := documentPluginBundles(records)
	if len(bundles) != 1 || bundles[0].Data["info_plist"].(map[string]any)["LargeFutureField"] != payload {
		t.Fatalf("bundles = %d, want one bundle record with the whole source value", len(bundles))
	}
	status := records[len(records)-1].Data
	if status["bundles_emitted"] != 1 {
		t.Errorf("bundles_emitted = %v, want 1", status["bundles_emitted"])
	}
	if _, ok := status["chunks_emitted"]; ok {
		t.Errorf("status has chunks_emitted = %v, want no chunk counter", status["chunks_emitted"])
	}
}

func TestDocumentPluginDiscoveryIssuesKeepPathsAndRoots(t *testing.T) {
	roots := []documentPluginRoot{{path: documentPluginTestRoot(t), scope: "local"}, {path: documentPluginTestRoot(t), scope: "user", username: "fixture-user"}}
	for _, root := range roots {
		writeDocumentPluginFixture(t, root.path, "Example.mdimporter", plist.XMLFormat, documentPluginFixtureValues())
	}
	issues := []pluginDiscoveryIssue{
		{Path: "directory_service", Error: "fixture dscl error", Stage: "run"},
		{Path: "/Users", Error: "fixture home-directory error", Stage: "read directory"},
		{Path: "/Users/fixture", Error: "fixture account boundary"},
	}
	m := newSpotlightImportersModule()
	m.fixtureRoots, m.fixtureIssues = roots, issues
	records, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
	if err != nil {
		t.Fatal(err)
	}
	var seen []pluginDiscoveryIssue
	for _, record := range records {
		if record.Data["record_kind"] != "source_status" || record.Data["scope"] != "home_discovery" {
			continue
		}
		if record.Data["source_path"] != record.SourcePath {
			t.Fatal("structured discovery path differs from envelope")
		}
		seen = append(seen, pluginDiscoveryIssue{Path: record.SourcePath, Error: record.Data["error"].(string)})
	}
	want := make([]pluginDiscoveryIssue, 0, len(issues))
	for _, issue := range issues {
		want = append(want, pluginDiscoveryIssue{Path: issue.Path, Error: issue.Error})
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("discovery evidence=%v, want %v", seen, want)
	}
	status := records[len(records)-1].Data
	// Only the per-account issue is a status issue. The two whole-source
	// failures are in source_errors with their collection_error records.
	if len(documentPluginBundles(records)) != len(roots) || status["home_discovery_errors"] != len(issues) || status["source_issue_count"] != 1 || status["roots_scanned_count"] != len(roots) || status["partial"] != true {
		t.Fatalf("root or failure counts=%v, issues=%v", status, seen)
	}
	statusIssues, _ := status["source_issues"].([]map[string]any)
	if len(statusIssues) != 1 || statusIssues[0]["kind"] != "home_discovery" || statusIssues[0]["path"] != "/Users/fixture" {
		t.Fatalf("source_issues=%v, want the per-account issue only", status["source_issues"])
	}
	var failureTexts []string
	for _, record := range records {
		if record.Data["record_kind"] == collection.ErrorRecordKind && record.Data["source"] == "home_discovery" {
			failureTexts = append(failureTexts, record.Data["error"].(string))
		}
	}
	if !reflect.DeepEqual(failureTexts, []string{"run: fixture dscl error", "read directory: fixture home-directory error"}) {
		t.Fatalf("collection_error texts=%q, want the two whole-source failures with their stages", failureTexts)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// TestPluginHomeDiscoveryStages checks the stage of each whole-source
// failure and that a per-account issue has no stage.
func TestPluginHomeDiscoveryStages(t *testing.T) {
	_, issues := parseAccountHomes([]byte("not a plist"))
	if len(issues) != 1 || issues[0].Stage != "decode" || issues[0].Path != "directory_service" {
		t.Fatalf("decode issues=%v, want one decode stage", issues)
	}
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array><dict><key>dsAttrTypeStandard:UniqueID</key><array><string>abc</string></array></dict></array></plist>`)
	_, issues = parseAccountHomes(raw)
	if len(issues) != 1 || issues[0].Stage != "" {
		t.Fatalf("per-account issues=%v, want one issue with no stage", issues)
	}
}

func TestDocumentPluginFailedScanRetainsPrefixWithoutEmptyClaim(t *testing.T) {
	for _, matching := range []bool{true, false} {
		t.Run(fmt.Sprintf("matching_%t", matching), func(t *testing.T) {
			root := documentPluginTestRoot(t)
			name := "Example.mdimporter"
			if !matching {
				name = "unrelated.bundle"
			}
			writeDocumentPluginFixture(t, root, name, plist.XMLFormat, documentPluginFixtureValues())
			m := newSpotlightImportersModule()
			m.fixtureRoots = []documentPluginRoot{{path: root, scope: "local"}}
			m.readDirectory = func(dir *os.File, count int) ([]os.DirEntry, error) {
				entries, err := dir.ReadDir(count)
				if err != nil {
					return entries, err
				}
				return entries, errors.New("fixture interrupted directory scan")
			}
			records, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
			if err != nil {
				t.Fatal(err)
			}
			partial, failures := 0, 0
			for _, record := range records {
				if record.Data["record_kind"] == collection.ErrorRecordKind && record.SourcePath == root {
					failures++
				}
				if record.Data["record_kind"] == "source_status" {
					if record.Data["status"] == "empty" {
						t.Fatal("failed scan must not claim empty")
					}
					if record.Data["status"] == "partial" && record.Data["error"] == "fixture interrupted directory scan" {
						partial++
					}
				}
			}
			expectedBundles := 0
			if matching {
				expectedBundles = 1
			}
			status := records[len(records)-1].Data
			if partial != 1 || failures != 1 || len(documentPluginBundles(records)) != expectedBundles || status["source_read_errors"] != 1 || status["entries_count"] != 1 || status["source_errors"].(map[string]string)[root] == "" {
				t.Fatalf("prefix/scan counts incorrect: %v", status)
			}
		})
	}
}

func emptyDocumentPluginModule(m documentPluginModule) documentPluginModule {
	m.fixtureRoots = []documentPluginRoot{}
	return m
}

func TestStatusContractSpotlightImporters(t *testing.T) {
	m := emptyDocumentPluginModule(newSpotlightImportersModule())
	status := statustest.Completed(t, "spotlight_importers", m, newSystemTestRun(m, newDocumentPluginTestHandles()))
	for _, key := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "candidate_entries_count", "bundles_emitted", "evidence_partial_emitted", "source_read_errors", "home_discovery_errors", "event_time_fallback_count"} {
		if status.Data[key] != 0 {
			t.Errorf("collection_status.%s = %v, want 0", key, status.Data[key])
		}
	}
	if status.Data["scope"] != "installed_bundles_in_declared_roots" || status.Data["home_scope"] != "discovered_local_accounts" {
		t.Errorf("collection_status scope = %v, home_scope = %v", status.Data["scope"], status.Data["home_scope"])
	}
}

func TestStatusContractSpotlightImportersSinkFailure(t *testing.T) {
	m := emptyDocumentPluginModule(newSpotlightImportersModule())
	statustest.SinkFailure(t, m, newSystemTestRun(m, newDocumentPluginTestHandles()), 1)
}

// Code signing, Apple signature verification and notarization are
// enrichment (R20): when they fail, the bundle evidence is complete. The
// record keeps the error texts in errors, the status counts the bundle in
// enrichment_failed_count, and nothing sets partial.
func TestSpotlightFailedEnrichmentIsNotPartial(t *testing.T) {
	root := documentPluginTestRoot(t)
	writeDocumentPluginFixture(t, root, "Example.mdimporter", plist.XMLFormat, documentPluginFixtureValues())
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "system"}}
	handles := newDocumentPluginTestHandles()
	handles.CodeSign.BundleErr = errors.New("codesign fixture failure")
	handles.CodeSign.AppleErr = errors.New("verify fixture failure")
	handles.Notarization.BundleErr = errors.New("spctl fixture failure")
	records, err := collectSystemTestModule(t.Context(), m, handles)
	if err != nil {
		t.Fatal(err)
	}
	bundles := documentPluginBundles(records)
	if len(bundles) != 1 {
		t.Fatalf("bundle records %d", len(bundles))
	}
	data := bundles[0].Data
	if data["evidence_partial"] != false {
		t.Errorf("evidence_partial = %v, want false", data["evidence_partial"])
	}
	errs, _ := data["errors"].([]string)
	for _, want := range []string{"codesign fixture failure", "verify fixture failure", "spctl fixture failure"} {
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, want) }) {
			t.Errorf("errors = %q, want an entry with %q", errs, want)
		}
	}
	status := records[len(records)-1].Data
	if status["enrichment_failed_count"] != 1 || status["evidence_partial_emitted"] != 0 || status["partial"] != false {
		t.Errorf("status = %#v, want enrichment_failed_count 1 and partial false", status)
	}
}

// TestSpotlightKeepsDirectoryOrderWithWorkers checks that the bundles of one
// directory are checked at the same time and that the records keep the
// directory order when the checks finish out of order. Quick Look plugins use
// the same scan.
func TestSpotlightKeepsDirectoryOrderWithWorkers(t *testing.T) {
	root := documentPluginTestRoot(t)
	for i := range 8 {
		writeDocumentPluginFixture(t, root, fmt.Sprintf("item%d.mdimporter", i), plist.XMLFormat, documentPluginFixtureValues())
	}
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "local"}}
	handles := newDocumentPluginTestHandles()
	var work outOfOrderWork
	handles.CodeSign.Before = work.delay
	records, err := collectSystemTestModule(t.Context(), m, handles)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, rec := range documentPluginBundles(records) {
		paths = append(paths, rec.SourcePath)
	}
	work.assertOrder(t, paths, readDirOrder(t, root))
}

// A sink that rejects a later record stops the run there: Stream returns the
// sink error after exactly that call, and no status record follows.
func TestSpotlightCallbackRejectsLaterRecord(t *testing.T) {
	root := documentPluginTestRoot(t)
	for _, name := range []string{"A.mdimporter", "B.mdimporter", "C.mdimporter", "D.mdimporter"} {
		writeDocumentPluginFixture(t, root, name, plist.XMLFormat, documentPluginFixtureValues())
	}
	m := newSpotlightImportersModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "local"}}
	sentinel := errors.New("later record rejected")
	calls := 0
	err := m.Stream(t.Context(), newSystemTestRun(m, newDocumentPluginTestHandles()), func(r types.Record) error {
		calls++
		if r.Data["record_kind"] == "collection_status" {
			t.Error("status record emitted after the sink failure")
		}
		if calls == 3 {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) || calls != 3 {
		t.Fatalf("Stream = %v after %d calls, want the sink error after 3 calls", err, calls)
	}
}
