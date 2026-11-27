// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
	"howett.net/plist"
)

func TestPreferencePaneLargeEvidenceUsesBoundedChunks(t *testing.T) {
	root := prefTestRoot(t)
	values := prefTestValues()
	values["large_unknown"] = strings.Repeat("preserved", pluginRecordLimit/4)
	prefTestBundle(t, root, "Large.prefPane", values, plist.BinaryFormat)
	m := preferencePanesModule{roots: func(context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue) {
		return []preferencePaneRoot{{Path: root, Scope: "builtin"}}, nil
	}}
	records, _, err := prefTestRecords(t, m, &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	chunks := 0
	for _, record := range records {
		line, err := record.JSONLine()
		if err != nil || len(line) > pluginRecordLimit {
			t.Errorf("record %v: encoded = %d bytes, want ≤ %d; encode err = %v", record.Data["record_kind"], len(line), pluginRecordLimit, err)
		}
		if record.Data["record_kind"] == "evidence_chunk" {
			part, err := base64.StdEncoding.DecodeString(record.Data["data_base64"].(string))
			if err != nil {
				t.Errorf("evidence chunk %v: decode data_base64: %v", record.Data["chunk_index"], err)
			}
			raw = append(raw, part...)
			chunks++
		}
	}
	var reconstructed map[string]any
	if err := json.Unmarshal(raw, &reconstructed); err != nil {
		t.Fatalf("reconstruct chunked Info.plist data: %v", err)
	}
	if got, want := reconstructed["info_plist"].(map[string]any)["large_unknown"], values["large_unknown"]; got != want {
		t.Fatalf("info_plist.large_unknown = %T, want the %d-byte fixture value", got, len(want.(string)))
	}
	status := prefTestStatus(t, records)
	if chunks < 2 || status["chunks_emitted"] != chunks || status["bundles_emitted"] != 1 {
		t.Errorf("chunks = %d, want ≥ 2; chunks_emitted = %v, want %d; bundles_emitted = %v, want 1", chunks, status["chunks_emitted"], chunks, status["bundles_emitted"])
	}
}

type prefTestSHA struct {
	mu        sync.Mutex
	observed  []string
	digestErr error
	// beforeDigest, when set, runs at the start of Digest.
	beforeDigest func()
}

func (h *prefTestSHA) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	h.mu.Lock()
	h.observed = append(h.observed, path)
	h.mu.Unlock()
	f, e := openPluginPath(ctx, path, false)
	if e != nil {
		// Mirror the production service: a refused final link keeps its
		// identity in the reference, while a refused ancestor link leaves the
		// reference empty and carries its identity only in the typed error.
		var link *collection.FileSymlinkError
		if errors.As(e, &link) {
			if link.Component == path {
				return collection.FileReference{Path: path, OriginalPath: path, SymlinkTarget: link.Target, Identity: link.Identity}, e
			}
			return collection.FileReference{}, e
		}
		return collection.FileReference{OriginalPath: path}, e
	}
	defer func() { _ = f.Close() }() // Read-only fixture descriptor.
	id, e := pluginDescriptorIdentity(f)
	return collection.FileReference{Path: path, OriginalPath: path, Identity: id}, e
}
func (h *prefTestSHA) Digest(ctx context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	if h.beforeDigest != nil {
		h.beforeDigest()
	}
	if h.digestErr != nil {
		return collection.SHA1Result{}, h.digestErr
	}
	if err := verifyPluginPath(ctx, reference.Path, reference.Identity, false); err != nil {
		return collection.SHA1Result{}, err
	}
	raw, err := os.ReadFile(reference.Path)
	if err != nil {
		return collection.SHA1Result{}, err
	}
	return collection.SHA1Result{Digest: sha1Sum(raw), Reference: reference}, nil
}

type prefTestSign struct {
	mu      sync.Mutex
	calls   []string
	inspect func(string) (collection.CodeSignResult, error)
}

func (h *prefTestSign) Inspect(_ context.Context, _ collection.FileReference) (collection.CodeSignResult, error) {
	return collection.CodeSignResult{}, errors.New("unexpected file signing call")
}
func (h *prefTestSign) InspectBundle(_ context.Context, path string) (collection.CodeSignResult, error) {
	h.mu.Lock()
	h.calls = append(h.calls, path)
	h.mu.Unlock()
	if h.inspect != nil {
		return h.inspect(path)
	}
	return collection.CodeSignResult{Signed: true, Authorities: []string{"Fixture authority"}, TeamID: "FIXTURETEAM", Source: "fixture"}, nil
}
func prefTestRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}
func prefTestBundle(t *testing.T, root, name string, values map[string]any, format int) string {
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
func prefTestValues() map[string]any {
	return map[string]any{"CFBundleExecutable": "fixture", "CFBundleIdentifier": "example.fixture", "CFBundlePackageType": "dspi", "CFBundleVersion": "1.0", "UnknownFutureKey": map[string]any{"nested": []any{"preserved", true}}, "record_type": "source-native value", "record_kind": "cannot replace envelope"}
}
func prefTestRun(t *testing.T, m preferencePanesModule, sha *prefTestSHA, sign *prefTestSign) *collection.Run {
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
	policyOption, err := collection.WithNotarizationHandle(&prefTestPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return collection.NewRun(collection.NewSnapshot("fixture", time.Unix(0, 0), "fixture-host"), plans, shaOption, signOption, policyOption)
}
func prefTestRecords(t *testing.T, m preferencePanesModule, sign *prefTestSign) ([]types.Record, *prefTestSHA, error) {
	t.Helper()
	sha := &prefTestSHA{}
	run := prefTestRun(t, m, sha, sign)
	var records []types.Record
	err := m.Stream(t.Context(), run, func(record types.Record) error { records = append(records, record); return nil })
	return records, sha, err
}
func prefTestData(records []types.Record) []types.Record {
	var data []types.Record
	for _, r := range records {
		if r.Data["record_kind"] == "bundle" {
			data = append(data, r)
		}
	}
	return data
}
func prefTestStatus(t *testing.T, records []types.Record) map[string]any {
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
		t.Fatalf("collection_status records = %d, want 1", count)
	}
	return status
}

type prefTestPolicy struct {
	mu     sync.Mutex
	calls  []string
	assess func(string) (collection.NotarizationResult, error)
}

func (*prefTestPolicy) Assess(context.Context, collection.FileReference, collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	return collection.NotarizationResult{}, errors.New("unexpected file assessment")
}
func (h *prefTestPolicy) AssessBundle(_ context.Context, path string, kind collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	h.mu.Lock()
	h.calls = append(h.calls, path)
	h.mu.Unlock()
	if kind != collection.NotarizationAssessmentExecute {
		return collection.NotarizationResult{}, errors.New("wrong policy kind")
	}
	if h.assess != nil {
		return h.assess(path)
	}
	return collection.NotarizationResult{AssessmentStatus: "notarized", Notarized: true, AssessmentTarget: path, Source: "fixture"}, nil
}
func prefRoots(roots ...preferencePaneRoot) preferencePanesModule {
	return preferencePanesModule{roots: func(context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue) { return roots, nil }}
}
func TestPreferencePanesPlan(t *testing.T) {
	want := collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign, collection.LazyServiceNotarization}}
	if got := (preferencePanesModule{}).Plan(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Plan=%v", got)
	}
}
func TestPreferencePanesAllScopesAndCompleteSource(t *testing.T) {
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		t.Run(prefFormatName(format), func(t *testing.T) {
			systemRoot, userRoot, otherRoot := prefTestRoot(t), prefTestRoot(t), prefTestRoot(t)
			for _, root := range []string{systemRoot, userRoot, otherRoot} {
				prefTestBundle(t, root, "Example.PREFpane", prefTestValues(), format)
				if err := os.WriteFile(filepath.Join(root, "ignored.txt"), []byte("out of artifact scope"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			m := prefRoots(preferencePaneRoot{Path: systemRoot, Scope: "system", Username: "root"}, preferencePaneRoot{Path: userRoot, Scope: "user", Username: "fixture-user"}, preferencePaneRoot{Path: otherRoot, Scope: "user", Username: "second-user"})
			policy := &prefTestPolicy{}
			run := prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{})
			option, err := collection.WithNotarizationHandle(policy)
			if err != nil {
				t.Fatal(err)
			}
			plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
			if err != nil {
				t.Fatal(err)
			}
			shaOption, err := collection.WithSHA1Handle(&prefTestSHA{})
			if err != nil {
				t.Fatal(err)
			}
			signOption, err := collection.WithCodeSignHandle(&prefTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			run = collection.NewRun(run.Snapshot(), plans, shaOption, signOption, option)
			var records []types.Record
			err = m.Stream(t.Context(), run, func(r types.Record) error { records = append(records, r); return nil })
			if err != nil {
				t.Fatal(err)
			}
			data := prefTestData(records)
			if len(data) != 3 || len(policy.calls) != 3 {
				t.Fatalf("data=%d policy=%d", len(data), len(policy.calls))
			}
			for _, r := range data {
				d := r.Data
				for _, key := range []string{"bundle_path", "bundle_metadata", "source_path"} {
					if _, exists := d[key]; exists {
						t.Errorf("bundle %s: repeated field %q present, want it stripped from the record data", r.SourcePath, key)
					}
				}
				entry := d["source_entry"].(map[string]any)
				for _, key := range []string{"path", "entry_type", "symlink_target", "metadata"} {
					if _, exists := entry[key]; exists {
						t.Errorf("bundle %s: source_entry.%s present, want it in source_entry.file", r.SourcePath, key)
					}
				}
				if _, exists := d["executable_file"]; exists {
					t.Errorf("bundle %s: old key executable_file present, want binary_file", r.SourcePath)
				}
				executable := d["binary_file"].(map[string]any)
				assertSystemFileObjectKeys(t, "binary_file", executable, "sha1")
				if executable["sha1"] != d["executable_sha1"] {
					t.Errorf("bundle %s: binary_file.sha1 = %v, want executable_sha1 %v", r.SourcePath, executable["sha1"], d["executable_sha1"])
				}
				if _, exists := d["executable_original_path"]; exists {
					t.Errorf("bundle %s: executable_original_path present, want it only when the path differs", r.SourcePath)
				}
				if d["evidence_partial"] != false || d["enrichment_integrity_valid"] != true {
					t.Errorf("bundle %s: partial = %v, want false; enrichment_integrity_valid = %v, want true", r.SourcePath, d["evidence_partial"], d["enrichment_integrity_valid"])
				}
				source := d["info_plist"].(map[string]any)
				if !reflect.DeepEqual(source["UnknownFutureKey"], prefTestValues()["UnknownFutureKey"]) {
					t.Errorf("bundle %s: info_plist.UnknownFutureKey = %#v, want %#v", r.SourcePath, source["UnknownFutureKey"], prefTestValues()["UnknownFutureKey"])
				}
				if d["record_kind"] != "bundle" || d["notarization"].(map[string]any)["assessment_kind"] != "execute" {
					t.Errorf("bundle %s: record_kind = %v, want bundle; notarization.assessment_kind = %v, want execute", r.SourcePath, d["record_kind"], d["notarization"].(map[string]any)["assessment_kind"])
				}
				raw, err := os.ReadFile(filepath.Join(r.SourcePath, "Contents", "Info.plist"))
				if err != nil {
					t.Fatalf("bundle %s: read Info.plist: %v", r.SourcePath, err)
				}
				if d["info_plist_sha1"] != sha1Sum(raw) {
					t.Errorf("bundle %s: info_plist_sha1 = %v, want %v", r.SourcePath, d["info_plist_sha1"], sha1Sum(raw))
				}
				if plistFile := d["info_plist_file"].(map[string]any); plistFile["sha1"] != sha1Sum(raw) {
					t.Errorf("bundle %s: info_plist_file.sha1 = %v, want %v", r.SourcePath, plistFile["sha1"], sha1Sum(raw))
				}
				metadata := d["source_entry"].(map[string]any)["file"].(map[string]any)
				assertSystemFileObjectKeys(t, "source_entry.file", metadata)
				if metadata["source"] != "fstatat" || metadata["write_generation"] != nil || metadata["inode"] == nil || metadata["path"] != r.SourcePath || metadata["object_type"] != "directory" {
					t.Errorf("bundle %s: source_entry.file = %v, want an fstatat directory object of the bundle with an inode and no write_generation", r.SourcePath, metadata)
				}
				if !strings.Contains(r.EventTimeDesc, "not installation") {
					t.Errorf("bundle %s: EventTimeDesc = %q, want the modification-time scope", r.SourcePath, r.EventTimeDesc)
				}
			}
			status := prefTestStatus(t, records)
			if status["roots_count"] != 3 || status["roots_scanned_count"] != 3 || status["entries_count"] != 6 || status["matched_entries_count"] != 3 || status["bundles_emitted"] != 3 {
				t.Errorf("collection_status: roots_count = %v, roots_scanned_count = %v, entries_count = %v, matched_entries_count = %v, bundles_emitted = %v; want 3/3/6/3/3", status["roots_count"], status["roots_scanned_count"], status["entries_count"], status["matched_entries_count"], status["bundles_emitted"])
			}
		})
	}
}
func prefFormatName(f int) string {
	if f == plist.XMLFormat {
		return "xml"
	}
	return "binary"
}
func TestPreferencePanesBoundaryAndDiscoveryEvidence(t *testing.T) {
	root := prefTestRoot(t)
	outside := prefTestRoot(t)
	prefTestBundle(t, outside, "outside.prefPane", prefTestValues(), plist.XMLFormat)
	if err := os.Symlink(filepath.Join(outside, "outside.prefPane"), filepath.Join(root, "linked.prefPane")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "regular.prefPane"), []byte("not a bundle"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "fifo.prefPane"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(outside, "root-link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	m := preferencePanesModule{roots: func(context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue) {
		return []preferencePaneRoot{{Path: root, Scope: "user", Username: "fixture-user"}, {Path: link, Scope: "user"}, {Path: filepath.Join(outside, "absent"), Scope: "user"}}, []pluginDiscoveryIssue{{Path: "directory_service", Error: "fixture discovery failure", Stage: "run"}, {Path: "/Users/fixture", Error: "user-home symlink not followed"}}
	}}
	records, sha, err := prefTestRecords(t, m, &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	data := prefTestData(records)
	if len(data) != 3 || len(sha.observed) != 0 {
		t.Errorf("bundle records = %d, want 3; sha observed = %d, want 0", len(data), len(sha.observed))
	}
	for _, r := range data {
		if filepath.Base(r.SourcePath) == "linked.prefPane" {
			// A bundle symlink is excluded by design, not partial.
			source, _ := r.Data["source_entry"].(map[string]any)
			file, _ := source["file"].(map[string]any)
			if r.Data["evidence_partial"] != false || file["object_type"] != "symlink" || file["symlink_target"] != filepath.Join(outside, "outside.prefPane") {
				t.Errorf("bundle %s = %v, want no evidence_partial and a symlink source_entry", r.SourcePath, r.Data)
			}
			continue
		}
		if r.Data["evidence_partial"] != true {
			t.Errorf("bundle %s: partial = %v, want true", r.SourcePath, r.Data["evidence_partial"])
		}
	}
	rootLinkSeen := false
	for _, r := range records {
		if r.SourcePath == link && r.Data["record_kind"] == "source_status" {
			file := r.Data["source_entry"].(map[string]any)["file"].(map[string]any)
			rootLinkSeen = file["object_type"] == "symlink" && file["symlink_target"] == root && file["path"] == link
		}
	}
	if !rootLinkSeen {
		t.Errorf("no source_status for %q carried a symlink source_entry.file with symlink_target = %q", link, root)
	}
	status := prefTestStatus(t, records)
	if status["roots_count"] != 3 || status["roots_excluded"] != 1 || status["source_read_errors"] != 1 || status["home_discovery_errors"] != 2 || status["evidence_partial_emitted"] != 2 || status["symlinks_excluded"] != 1 || status["partial"] != true {
		t.Errorf("collection_status: roots_count = %v, roots_excluded = %v, source_read_errors = %v, home_discovery_errors = %v, evidence_partial_emitted = %v, symlinks_excluded = %v, partial = %v; want 3/1/1/2/2/1/true", status["roots_count"], status["roots_excluded"], status["source_read_errors"], status["home_discovery_errors"], status["evidence_partial_emitted"], status["symlinks_excluded"], status["partial"])
	}
	if errs, _ := status["source_errors"].(map[string]string); errs[link] == "" {
		t.Errorf("collection_status.source_errors = %v, want an entry for %q", status["source_errors"], link)
	}
	failures := map[string]bool{}
	for _, r := range records {
		if r.Data["record_kind"] == collection.ErrorRecordKind {
			failures[r.SourcePath] = true
		}
	}
	if !failures[link] || !failures["directory_service"] || len(failures) != 2 {
		t.Errorf("collection_error sources = %v, want %q and directory_service", failures, link)
	}
	sample, _ := status["source_issues"].([]map[string]any)
	perAccount := 0
	for _, issue := range sample {
		if issue["kind"] == "home_discovery" {
			perAccount++
			if issue["path"] != "/Users/fixture" {
				t.Errorf("home_discovery issue = %v, want the per-account issue only", issue)
			}
		}
	}
	if perAccount != 1 {
		t.Errorf("home_discovery issues = %d, want 1 (the per-account issue)", perAccount)
	}
	homeSourceStatus := 0
	for _, r := range records {
		if r.Data["record_kind"] == "source_status" && r.Data["scope"] == "home_discovery" {
			homeSourceStatus++
		}
	}
	if homeSourceStatus != 2 {
		t.Errorf("home_discovery source_status records = %d, want 2", homeSourceStatus)
	}
	if errs, _ := status["source_errors"].(map[string]string); errs["home_discovery"] != "run: fixture discovery failure" || !strings.HasPrefix(errs[link], "open: ") {
		t.Errorf("collection_status.source_errors = %v, want home_discovery and an open stage for %q", status["source_errors"], link)
	}
	if err := statustest.Validate(records); err != nil {
		t.Errorf("Validate: %v", err)
	}
}
func TestPreferencePanesFailuresAndGeneration(t *testing.T) {
	for _, kind := range []string{"malformed", "non_dictionary", "unsafe_executable", "plist_link", "executable_link", "signing_error", "policy_error", "policy_mutation"} {
		t.Run(kind, func(t *testing.T) {
			root := prefTestRoot(t)
			values := prefTestValues()
			if kind == "unsafe_executable" {
				values["CFBundleExecutable"] = "../../escaped"
			}
			path := prefTestBundle(t, root, "fixture.prefPane", values, plist.XMLFormat)
			plistPath := filepath.Join(path, "Contents", "Info.plist")
			executable := filepath.Join(path, "Contents", "MacOS", "fixture")
			switch kind {
			case "malformed":
				if err := os.WriteFile(plistPath, []byte("broken"), 0600); err != nil {
					t.Fatal(err)
				}
			case "non_dictionary":
				raw, marshalErr := plist.Marshal([]any{"invalid root"}, plist.XMLFormat)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				if err := os.WriteFile(plistPath, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "plist_link":
				if err := os.Remove(plistPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/not/read", plistPath); err != nil {
					t.Fatal(err)
				}
			case "executable_link":
				if err := os.Remove(executable); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/not/read", executable); err != nil {
					t.Fatal(err)
				}
			}
			sign := &prefTestSign{}
			if kind == "signing_error" {
				sign.inspect = func(string) (collection.CodeSignResult, error) {
					return collection.CodeSignResult{}, errors.New("fixture signer failure")
				}
			}
			policy := &prefTestPolicy{}
			if kind == "policy_error" {
				policy.assess = func(string) (collection.NotarizationResult, error) {
					return collection.NotarizationResult{AssessmentStatus: "assessment_error", Error: "fixture assessment"}, nil
				}
			}
			if kind == "policy_mutation" {
				policy.assess = func(string) (collection.NotarizationResult, error) {
					return collection.NotarizationResult{AssessmentStatus: "notarized", Notarized: true}, os.WriteFile(executable, []byte("changed during assessment"), 0600)
				}
			}
			m := prefRoots(preferencePaneRoot{Path: root, Scope: "system"})
			run := prefTestRun(t, m, &prefTestSHA{}, sign)
			plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
			if err != nil {
				t.Fatal(err)
			}
			so, err := collection.WithSHA1Handle(&prefTestSHA{})
			if err != nil {
				t.Fatal(err)
			}
			co, err := collection.WithCodeSignHandle(sign)
			if err != nil {
				t.Fatal(err)
			}
			no, err := collection.WithNotarizationHandle(policy)
			if err != nil {
				t.Fatal(err)
			}
			run = collection.NewRun(run.Snapshot(), plans, so, co, no)
			var records []types.Record
			err = m.Stream(t.Context(), run, func(r types.Record) error { records = append(records, r); return nil })
			if err != nil {
				t.Fatal(err)
			}
			data := prefTestData(records)
			if len(data) != 1 {
				t.Fatalf("kind %s: bundle records = %d, want 1", kind, len(data))
			} else if want := kind != "signing_error" && kind != "policy_error"; data[0].Data["evidence_partial"] != want {
				// A failed signing or notarization check is enrichment (R20).
				t.Errorf("kind %s: partial = %v, want %t", kind, data[0].Data["evidence_partial"], want)
			}
			switch kind {
			case "malformed", "non_dictionary", "unsafe_executable", "plist_link", "executable_link":
				if len(sign.calls) != 0 || len(policy.calls) != 0 || data[0].Data["enrichment_skipped"] == nil || data[0].Data["code_signing"] != nil {
					t.Errorf("kind %s: sign calls = %v, policy calls = %v, enrichment_skipped = %v, code_signing = %v; want no external enrichment, enrichment_skipped set, code_signing nil", kind, sign.calls, policy.calls, data[0].Data["enrichment_skipped"], data[0].Data["code_signing"])
				}
			}
			if kind == "policy_mutation" && data[0].Data["enrichment_integrity_valid"] != false {
				t.Errorf("kind %s: enrichment_integrity_valid = %v, want false", kind, data[0].Data["enrichment_integrity_valid"])
			}
			prefTestStatus(t, records)
		})
	}
}
func TestPreferencePanesStreamingAndCallback(t *testing.T) {
	root := prefTestRoot(t)
	for i := 0; i < 70; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("%02d.prefPane", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := prefRoots(preferencePaneRoot{Path: root, Scope: "system"})
	records, _, err := prefTestRecords(t, m, &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	status := prefTestStatus(t, records)
	if len(prefTestData(records)) != 70 || status["entries_count"] != 70 || status["evidence_partial_emitted"] != 70 {
		t.Errorf("bundle records = %d, entries_count = %v, evidence_partial_emitted = %v; want 70/70/70", len(prefTestData(records)), status["entries_count"], status["evidence_partial_emitted"])
	}
	sentinel := errors.New("callback")
	calls := 0
	err = m.Stream(t.Context(), prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{}), func(types.Record) error { calls++; return sentinel })
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Errorf("callback err = %v, want %v; calls = %d, want 1", err, sentinel, calls)
	}
}
func TestPreferencePanesEmptyMissingHandlesAndCancellation(t *testing.T) {
	root := prefTestRoot(t)
	m := prefRoots(preferencePaneRoot{Path: root, Scope: "user", Username: "fixture-user"})
	records, _, err := prefTestRecords(t, m, &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2 (source_status + collection_status)", len(records))
	} else if records[0].Data["status"] != "empty" {
		t.Errorf("records[0].status = %v, want empty", records[0].Data["status"])
	}
	prefTestStatus(t, records)
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	records = nil
	err = m.Stream(t.Context(), collection.NewRun(collection.NewSnapshot("fixture", time.Now(), "fixture"), plans), func(r types.Record) error { records = append(records, r); return nil })
	if err == nil || len(records) != 1 {
		t.Errorf("missing handle: err = %v, want non-nil; records = %d, want 1 (collection_status only)", err, len(records))
	}
	prefTestStatus(t, records)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	err = m.Stream(ctx, prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{}), func(types.Record) error {
		calls++
		// The production callback rejects every emit after a cancellation.
		// The module tries to emit the status record once. It does not call
		// the callback again and returns the cancellation cause.
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream after cancellation err = %v, want context.Canceled", err)
	}
	if calls > 1 {
		t.Errorf("callback calls = %d, want at most one best-effort status attempt", calls)
	}
}

func TestPreferencePanesDirectoryReadFailureRetainsPrefix(t *testing.T) {
	for _, matching := range []bool{false, true} {
		name := "no_matching_entry"
		if matching {
			name = "returned_matching_prefix"
		}
		t.Run(name, func(t *testing.T) {
			root := prefTestRoot(t)
			if matching {
				prefTestBundle(t, root, "returned.prefPane", prefTestValues(), plist.XMLFormat)
			} else {
				if err := os.WriteFile(filepath.Join(root, "unrelated.txt"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			m := prefRoots(preferencePaneRoot{Path: root, Scope: "user", Username: "fixture-user"})
			sentinel := errors.New("fixture directory read failure")
			m.readDir = func(file *os.File, limit int) ([]os.DirEntry, error) {
				entries, err := file.ReadDir(limit)
				if err != nil {
					t.Fatal(err)
				}
				return entries, sentinel
			}
			records, _, err := prefTestRecords(t, m, &prefTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			partial := 0
			for _, r := range records {
				if r.Data["record_kind"] != "source_status" {
					continue
				}
				if r.Data["status"] == "empty" {
					t.Errorf("root %s: failed enumeration reported status = empty, want partial", r.SourcePath)
				}
				if r.Data["status"] == "partial" {
					partial++
					if !strings.Contains(r.Data["error"].(string), sentinel.Error()) {
						t.Errorf("root %s: source_status.error = %q, want it to contain %q", r.SourcePath, r.Data["error"], sentinel.Error())
					}
				}
			}
			if partial != 1 {
				t.Errorf("partial source statuses = %d, want 1", partial)
			}
			expected := 0
			if matching {
				expected = 1
			}
			if len(prefTestData(records)) != expected {
				t.Errorf("bundle records after read failure = %d, want %d", len(prefTestData(records)), expected)
			}
			status := prefTestStatus(t, records)
			if status["entries_count"] != 1 || status["matched_entries_count"] != expected || status["bundles_emitted"] != expected || status["source_read_errors"] != 1 || status["partial"] != true {
				t.Errorf("collection_status: entries_count = %v, matched_entries_count = %v, bundles_emitted = %v, source_read_errors = %v, partial = %v; want 1/%d/%d/1/true", status["entries_count"], status["matched_entries_count"], status["bundles_emitted"], status["source_read_errors"], status["partial"], expected, expected)
			}
		})
	}
}
func TestPreferencePanesDirectoryReadFailureStillChecksRoot(t *testing.T) {
	root := prefTestRoot(t)
	m := prefRoots(preferencePaneRoot{Path: root, Scope: "user", Username: "fixture-user"})
	m.readDir = func(file *os.File, limit int) ([]os.DirEntry, error) {
		entries, _ := file.ReadDir(limit)
		if err := os.Chmod(root, 0750); err != nil {
			t.Fatal(err)
		}
		return entries, errors.New("fixture read failure")
	}
	records, _, err := prefTestRecords(t, m, &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	partial := 0
	for _, r := range records {
		if r.Data["record_kind"] == "source_status" {
			if r.Data["status"] == "empty" {
				t.Errorf("root %s: mutated failed source reported status = empty, want partial", r.SourcePath)
			}
			if r.Data["status"] == "partial" {
				partial++
			}
		}
	}
	status := prefTestStatus(t, records)
	if partial != 2 || status["source_read_errors"] != 2 {
		t.Errorf("final root identity failure lost: partial = %d, want 2; source_read_errors = %v, want 2", partial, status["source_read_errors"])
	}
}

// A typed link refusal must survive ENOENT from a subsequent real readlinkat.
func TestPreferencePanesDisappearingRootLinkRetainsEvidence(t *testing.T) {
	for _, intermediate := range []bool{false, true} {
		name := "root link"
		if intermediate {
			name = "intermediate component link"
		}
		t.Run(name, func(t *testing.T) {
			base := prefTestRoot(t)
			link := filepath.Join(base, "vanishing")
			if err := os.Symlink("/not/read", link); err != nil {
				t.Fatalf("create link %q: %v", link, err)
			}
			var stat unix.Stat_t
			if err := unix.Lstat(link, &stat); err != nil {
				t.Fatalf("lstat link %q: %v", link, err)
			}
			original := pluginIdentity(stat)
			root := link
			if intermediate {
				root = filepath.Join(link, "PreferencePanes")
			}
			m := prefRoots(preferencePaneRoot{Path: root, Scope: "user"})
			m.openPath = func(ctx context.Context, path string, directory bool) (*os.File, error) {
				return openPathUsing(ctx, path, directory, func(fd int, component string) (string, error) {
					if err := os.Remove(link); err != nil {
						t.Fatalf("remove observed link %q: %v", link, err)
					}
					target, err := pluginReadlinkAt(fd, component)
					if !errors.Is(err, unix.ENOENT) {
						t.Fatalf("readlinkat(%q) error = %v, want ENOENT", component, err)
					}
					return target, err
				})
			}
			records, _, err := prefTestRecords(t, m, &prefTestSign{})
			if err != nil {
				t.Fatalf("Stream(root=%q) error = %v, want nil", root, err)
			}
			if len(records) != 3 || records[1].Data["record_kind"] != collection.ErrorRecordKind {
				t.Fatalf("Stream(root=%q) records = %d, want 3 (source_status, collection_error, collection_status)", root, len(records))
			}
			source := records[0].Data
			if source["status"] != "unavailable" {
				t.Errorf("root %q: status = %v, want unavailable", root, source["status"])
			}
			observation, ok := source["source_entry"].(map[string]any)
			if !ok {
				t.Fatalf("root %q: source_entry = %#v, want observation map", root, source["source_entry"])
			}
			identityFile, _ := observation["file"].(map[string]any)
			if intermediate {
				identityFile, ok = observation["refused_component_file"].(map[string]any)
				if !ok {
					t.Fatalf("root %q: refused_component_file = %#v, want a file object", root, observation["refused_component_file"])
				}
				if file, _ := observation["file"].(map[string]any); file["source"] != "not_observed" || file["path"] != root {
					t.Errorf("root %q: source_entry.file = %v, want a not_observed object of the root", root, file)
				}
			}
			if want := pluginRefusedFile(&collection.FileSymlinkError{Component: link, Identity: original, ReadlinkError: unix.ENOENT}); !reflect.DeepEqual(identityFile, want) {
				t.Errorf("link %q: file object = %#v, want %#v", link, identityFile, want)
			}
			if identityFile["symlink_target_error"] != unix.ENOENT.Error() {
				t.Errorf("link %q: symlink_target_error = %v, want the readlink error %q", link, identityFile["symlink_target_error"], unix.ENOENT.Error())
			}
			if identityFile["path"] != link || identityFile["object_type"] != "symlink" {
				t.Errorf("link %q: file object path = %v, object_type = %v; want the link and symlink", link, identityFile["path"], identityFile["object_type"])
			}
			if observation["observation_error"] == nil {
				t.Errorf("root %q: observation_error = nil, want link refusal and readlink error", root)
			}
			status := prefTestStatus(t, records)
			for key, want := range map[string]any{"roots_excluded": 0, "source_read_errors": 1, "partial": true} {
				if status[key] != want {
					t.Errorf("root %q: collection_status.%s = %v, want %v", root, key, status[key], want)
				}
			}
		})
	}
}

func TestStatusContractPreferencePanes(t *testing.T) {
	m := prefRoots()
	status := statustest.Completed(t, "preference_panes", m, prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{}))
	for _, key := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "matched_entries_count", "bundles_emitted", "evidence_partial_emitted", "source_read_errors", "home_discovery_errors", "chunks_emitted"} {
		if status.Data[key] != 0 {
			t.Errorf("collection_status.%s = %v, want 0", key, status.Data[key])
		}
	}
}

func TestStatusContractPreferencePanesSinkFailure(t *testing.T) {
	m := prefRoots()
	statustest.SinkFailure(t, m, prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{}), 1)
}

// Code signing and notarization are enrichment (R20): when they fail, the
// bundle evidence is complete and the status is not partial.
func TestPreferencePanesFailedEnrichmentIsNotPartial(t *testing.T) {
	root := prefTestRoot(t)
	prefTestBundle(t, root, "Fixture.prefPane", prefTestValues(), plist.XMLFormat)
	m := preferencePanesModule{roots: func(context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue) {
		return []preferencePaneRoot{{Path: root, Scope: "system"}}, nil
	}}
	sign := &prefTestSign{inspect: func(string) (collection.CodeSignResult, error) {
		return collection.CodeSignResult{}, errors.New("codesign fixture failure")
	}}
	records, _, err := prefTestRecords(t, m, sign)
	if err != nil {
		t.Fatal(err)
	}
	data := prefTestData(records)
	if len(data) != 1 {
		t.Fatalf("bundle records = %d, want 1", len(data))
	}
	if data[0].Data["evidence_partial"] != false {
		t.Errorf("evidence_partial = %v, want false", data[0].Data["evidence_partial"])
	}
	if errs, _ := data[0].Data["errors"].([]string); !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, "codesign fixture failure") }) {
		t.Errorf("errors = %q, want the codesign error", errs)
	}
	status := prefTestStatus(t, records)
	if status["enrichment_failed_count"] != 1 || status["partial"] != false {
		t.Errorf("status = %#v, want enrichment_failed_count 1 and partial false", status)
	}
}

// outOfOrderSign returns a bundle signing fake whose checks finish out of
// order (outOfOrderWork).
func outOfOrderSign(work *outOfOrderWork) *prefTestSign {
	return &prefTestSign{inspect: func(path string) (collection.CodeSignResult, error) {
		work.delay(path)
		return collection.CodeSignResult{Signed: true, Authorities: []string{"Fixture authority"}, TeamID: "FIXTURETEAM", Source: "fixture"}, nil
	}}
}

// TestPreferencePanesKeepDirectoryOrderWithWorkers checks that the panes of
// one directory are checked at the same time and that the records keep the
// directory order when the checks finish out of order.
func TestPreferencePanesKeepDirectoryOrderWithWorkers(t *testing.T) {
	root := prefTestRoot(t)
	for i := range 8 {
		prefTestBundle(t, root, fmt.Sprintf("item%d.prefPane", i), prefTestValues(), plist.XMLFormat)
	}
	var work outOfOrderWork
	records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "user", Username: "fixture-user"}), outOfOrderSign(&work))
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, rec := range prefTestData(records) {
		paths = append(paths, rec.SourcePath)
	}
	work.assertOrder(t, paths, readDirOrder(t, root))
}
