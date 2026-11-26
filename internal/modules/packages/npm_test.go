// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package packages

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic evidence contract.
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/npmlayouttest"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

type fakeNPMFilesystemHandle struct {
	candidates []collection.FilesystemCandidate
	exclusions []collection.Exclusion
	summary    collection.FilesystemSummary
	err        error
	before     func(int)
}

func (h *fakeNPMFilesystemHandle) Consume(ctx context.Context, callbacks collection.FilesystemCallbacks) (collection.FilesystemSummary, error) {
	if err := context.Cause(ctx); err != nil {
		return collection.FilesystemSummary{}, err
	}
	for index, candidate := range h.candidates {
		if err := context.Cause(ctx); err != nil {
			return collection.FilesystemSummary{}, err
		}
		if h.before != nil {
			h.before(index)
		}
		if err := callbacks.Candidate(candidate); err != nil {
			return collection.FilesystemSummary{}, err
		}
	}
	for _, exclusion := range h.exclusions {
		if callbacks.Exclusion == nil {
			return collection.FilesystemSummary{}, errors.New("exclusion callback is nil")
		}
		if err := callbacks.Exclusion(exclusion); err != nil {
			return collection.FilesystemSummary{}, err
		}
	}
	if h.err != nil {
		return collection.FilesystemSummary{}, h.err
	}
	return h.summary, nil
}

func TestNPMPlan(t *testing.T) {
	plan := module{}.Plan()
	want := []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests}
	if !slices.Equal(plan.Filesystem, want) || len(plan.UnifiedLog) != 0 || len(plan.Lazy) != 0 {
		t.Fatalf("Plan() = %+v, want only npm_manifests", plan)
	}
}

func TestNPMStreamProcessesMixedPackageCandidatesWithoutOrderDependency(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	anchor := filepath.Join(project, "node_modules")
	dependency := filepath.Join(anchor, "dep")
	nested := filepath.Join(dependency, "node_modules", "nested")
	writeNPMManifest(t, project, `{"name":"project-name","version":"1.0.0","custom_project":true}`)
	writeNPMManifest(t, dependency, `{"name":"dep-name","version":"2.0.0","dependencies":{"nested":"3"},"custom_dep":{"kept":true}}`)
	writeNPMManifest(t, nested, `{"name":"nested-name","version":"3.0.0","custom_nested":[1,2]}`)

	globalRoot := filepath.Join(t.TempDir(), "node_modules")
	globalPackage := filepath.Join(globalRoot, "global-package")
	scopedPackage := filepath.Join(globalRoot, "@scope", "scoped")
	writeNPMManifest(t, globalPackage, `{"name":"global-name","version":"4.0.0","custom_global":"yes"}`)
	writeNPMManifest(t, scopedPackage, `{"name":"@scope/scoped","version":"5.0.0"}`)

	childCandidate := newNPMTestCandidate(t, home, nested, "")
	globalCandidate := newNPMTestCandidate(t, globalRoot, globalPackage, "")
	anchorCandidate := newNPMTestCandidate(t, home, anchor, "")
	scopedCandidate := newNPMTestCandidate(t, globalRoot, scopedPackage, "")
	dependencyCandidate := newNPMTestCandidate(t, home, dependency, "")
	summary := collection.FilesystemSummary{Roots: []string{home, globalRoot}, SourceEntries: 42, SourceDirectories: 21,
		RoutedCandidates: 5, QueueCapacity: 64, BackpressureEvents: 2, BackpressureDuration: 3 * time.Millisecond}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		// The nested dependency arrives before its parent candidate on purpose.
		candidates: []collection.FilesystemCandidate{childCandidate, globalCandidate, anchorCandidate, scopedCandidate, dependencyCandidate},
		summary:    summary,
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	packages, status := splitNPMRecords(records)
	if len(packages) != 5 || len(status) != 1 {
		t.Fatalf("records = %d packages and %d status, want 5 and 1", len(packages), len(status))
	}

	byName := npmRecordsByName(packages)
	assertNPMContext(t, byName["project-name"], false, "", project)
	assertNPMAnchorPaths(t, byName["project-name"], anchorCandidate, anchor, project)
	assertNPMContext(t, byName["global-name"], false, "", globalPackage)
	assertNPMContext(t, byName["@scope/scoped"], false, "", scopedPackage)
	assertNPMContext(t, byName["dep-name"], true, "project-name", dependency)
	assertNPMContext(t, byName["nested-name"], true, "dep-name", nested)
	if got := byName["global-name"].Data["custom_global"]; got != "yes" {
		t.Errorf("custom_global = %#v, want yes", got)
	}
	if got := byName["dep-name"].Data["custom_dep"]; !reflect.DeepEqual(got, map[string]any{"kept": true}) {
		t.Errorf("custom_dep = %#v", got)
	}
	if got := byName["nested-name"].Data["custom_nested"]; !reflect.DeepEqual(got, []any{json.Number("1"), json.Number("2")}) {
		t.Errorf("custom_nested = %#v", got)
	}
	if got := byName["nested-name"].Data["filesystem_observation"]; !reflect.DeepEqual(got, childCandidate.ObservationData()) {
		t.Errorf("filesystem_observation = %#v, want complete candidate observation", got)
	}
	for name, path := range map[string]string{"nested-name": nested, "global-name": globalPackage, "project-name": project} {
		data := byName[name].Data
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		file := requireNPMFileObject(t, data, path)
		if file["object_type"] != "directory" || file["modified_time"] != fi.ModTime().UTC().Format(time.RFC3339Nano) || file["birth_time"] == nil {
			t.Errorf("%s file = %#v, want the fstat object of the package directory", name, file)
		}
		forbidNPMStatKeys(t, data)
	}
	if byName["global-name"].Hostname != "test-host" {
		t.Errorf("hostname = %q, want snapshot hostname", byName["global-name"].Hostname)
	}
	if byName["global-name"].Username == "" || byName["global-name"].EventTime.IsZero() {
		t.Errorf("record attribution is incomplete: %+v", byName["global-name"])
	}
	statusData := status[0].Data
	if statusData["source_entries"] != 42 || statusData["packages_emitted"] != 5 || statusData["backpressure_events"] != 2 {
		t.Errorf("status = %#v", statusData)
	}
	if statusData["partial"] != false {
		t.Errorf("status partial = %#v, want false", statusData["partial"])
	}
}

func TestNPMStreamKeepsAnchorPathUntilParentIsIdentified(t *testing.T) {
	t.Run("incomplete anchor metadata", func(t *testing.T) {
		base := t.TempDir()
		project := filepath.Join(base, "project")
		anchor := filepath.Join(project, "node_modules")
		writeNPMManifest(t, project, `{"name":"project","version":"1"}`)
		if err := os.MkdirAll(anchor, 0o755); err != nil {
			t.Fatal(err)
		}
		candidate := newNPMTestCandidateWithFields(
			t,
			base,
			anchor,
			npmAllTestMetadataFields()&^collection.FilesystemMetadataInode,
			"bulk metadata incomplete",
		)

		records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
			candidates: []collection.FilesystemCandidate{candidate},
		}))
		if err != nil {
			t.Fatalf("Stream() error = %v", err)
		}
		ordinary, statuses := splitNPMRecords(records)
		if len(ordinary) != 1 || len(statuses) != 1 {
			t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
		}
		assertNPMAnchorPaths(t, ordinary[0], candidate, anchor, anchor)
		if ordinary[0].EventTimeDesc != "observed filesystem entry creation time" {
			t.Errorf("event_time_desc = %q, want neutral entry creation label", ordinary[0].EventTimeDesc)
		}
		if ordinary[0].Data["observation_error"] == nil {
			t.Errorf("record = %#v, want incomplete-observation evidence", ordinary[0].Data)
		}
	})

	t.Run("parent identification failure", func(t *testing.T) {
		preserveNPMTestOperations(t)
		base := t.TempDir()
		project := filepath.Join(base, "project")
		anchor := filepath.Join(project, "node_modules")
		writeNPMManifest(t, project, `{"name":"project","version":"1"}`)
		if err := os.MkdirAll(anchor, 0o755); err != nil {
			t.Fatal(err)
		}
		candidate := newNPMTestCandidate(t, base, anchor, "")
		realFstat := npmFstat
		calls := 0
		injected := errors.New("injected parent identification failure")
		npmFstat = func(fd int, stat *unix.Stat_t) error {
			calls++
			if calls == 2 {
				return injected
			}
			return realFstat(fd, stat)
		}

		records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
			candidates: []collection.FilesystemCandidate{candidate},
		}))
		if err != nil {
			t.Fatalf("Stream() error = %v", err)
		}
		ordinary, statuses := splitNPMRecords(records)
		if len(ordinary) != 1 || len(statuses) != 1 {
			t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
		}
		assertNPMAnchorPaths(t, ordinary[0], candidate, anchor, anchor)
		openError, ok := ordinary[0].Data["open_error"].(string)
		if !ok || !strings.Contains(openError, injected.Error()) {
			t.Errorf("open_error = %#v, want injected parent identification failure", ordinary[0].Data["open_error"])
		}
		if statuses[0].Data["open_errors"] != 1 {
			t.Errorf("status = %#v, want one open error", statuses[0].Data)
		}
	})
}

func TestNPMStreamPreservesCollectorFieldsWhenManifestKeysCollide(t *testing.T) {
	root := filepath.Join(t.TempDir(), "node_modules")
	packagePath := filepath.Join(root, "collision-package")
	manifestContent := []byte(`{
		"name":"collision-package",
		"version":"1.0.0",
		"filesystem_observation":"manifest observation",
		"path_installed":"/manifest/path",
		"record_kind":"manifest kind",
		"manifest_sha1":"manifest digest",
		"evidence_partial":true
	}`)
	writeNPMManifest(t, packagePath, string(manifestContent))
	candidate := newNPMTestCandidate(t, root, packagePath, "")

	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	packages, status := splitNPMRecords(records)
	if len(packages) != 1 || len(status) != 1 {
		t.Fatalf("records = %d packages and %d status, want 1 and 1", len(packages), len(status))
	}
	record := packages[0]
	wantDigest := sha1.Sum(manifestContent) // #nosec G401 -- SHA-1 is the required forensic evidence contract.
	if got := record.Data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Errorf("filesystem_observation = %#v, want collector observation", got)
	}
	if got := record.Data["path_installed"]; got != packagePath {
		t.Errorf("path_installed = %#v, want %q", got, packagePath)
	}
	if got := record.Data["record_kind"]; got != npmPackageRecordKind {
		t.Errorf("record_kind = %#v, want %q", got, npmPackageRecordKind)
	}
	if got := record.Data["manifest_sha1"]; got != hex.EncodeToString(wantDigest[:]) {
		t.Errorf("manifest_sha1 = %#v, want collector digest", got)
	}
	if got := record.Data["evidence_partial"]; got != false {
		t.Errorf("evidence_partial = %#v, want false", got)
	}
	manifest, ok := record.Data["manifest"].(map[string]any)
	if !ok {
		t.Fatalf("manifest = %#v, want complete dynamic map", record.Data["manifest"])
	}
	for key, want := range map[string]any{
		"filesystem_observation": "manifest observation",
		"path_installed":         "/manifest/path",
		"record_kind":            "manifest kind",
		"manifest_sha1":          "manifest digest",
		"evidence_partial":       true,
	} {
		if got := manifest[key]; got != want {
			t.Errorf("manifest[%q] = %#v, want %#v", key, got, want)
		}
	}
}

func TestAddNPMManifestDataDoesNotPromoteCollectorOwnedKeys(t *testing.T) {
	collectorKeys := []string{
		"record_kind",
		"filesystem_observation",
		"path_installed",
		"evidence_partial",
		"observation_error",
		"discovery_role",
		"node_modules_path",
		"scope_packages_unexpanded",
		"scope_container_records",
		"target_packages_unexpanded",
		"unexpanded_package_link_records",
		"non_regular_reason",
		"open_error",
		"symlink_resolution_error",
		"symlink",
		"symlink_target",
		"resolved_package_path",
		"target_followed",
		"file",
		"is_dependency",
		"installed_by",
		"installed_by_lookup_error",
		"manifest",
		"manifest_path",
		"manifest_bytes",
		"manifest_sha1",
		"manifest_truncated",
		"manifest_retained_bytes",
		"manifest_raw",
		"manifest_raw_encoding",
		"read_error",
		"directory_post_stat_error",
		"candidate_post_stat_error",
		"candidate_post_lstat_error",
		"symlink_post_lstat_error",
		"symlink_post_readlink_error",
		"close_error",
		"parse_error",
		"missing_identity_fields",
		"manifest_absent",
		"pnpm_store_path",
		"pnpm_store_entry",
		"pnpm_store_link_retained",
		"target_pnpm_store_path",
		"integrity_error",
		"integrity_issues",
		"validation_errors",
		"anchor_link_not_followed",
		"resolved_node_modules_path",
		"target_exists",
		"target_file",
		"target_resolution_error",
	}
	manifest := make(map[string]any, len(collectorKeys)+1)
	for _, key := range collectorKeys {
		manifest[key] = "source:" + key
	}
	manifest["custom_unreserved"] = "mirrored"

	data := make(map[string]any)
	addNPMManifestData(data, manifest)
	for _, key := range collectorKeys {
		if key == "manifest" {
			continue
		}
		if value, exists := data[key]; exists {
			t.Errorf("collector-owned key %q was promoted with value %#v", key, value)
		}
	}
	if got := data["custom_unreserved"]; got != "mirrored" {
		t.Errorf("custom_unreserved = %#v, want mirrored", got)
	}
	retained, ok := data["manifest"].(map[string]any)
	if !ok {
		t.Fatalf("manifest = %#v, want complete source map", data["manifest"])
	}
	for _, key := range collectorKeys {
		if got, want := retained[key], "source:"+key; got != want {
			t.Errorf("manifest[%q] = %#v, want %#v", key, got, want)
		}
	}
}

func TestNPMStreamReadsPackageSymlinkManifestAndReportsUnexpandedChildren(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "node_modules")
	target := filepath.Join(base, "store", "real-package")
	alias := filepath.Join(root, "alias")
	writeNPMManifest(t, target, `{"name":"linked-name","version":"1.2.3"}`)
	writeNPMManifest(t, filepath.Join(target, "node_modules", "child"), `{"name":"child","version":"1"}`)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "store", "real-package"), alias); err != nil {
		t.Fatal(err)
	}
	candidate := newNPMTestCandidate(t, root, alias, "")
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	packages, statuses := splitNPMRecords(records)
	if len(packages) != 1 {
		t.Fatalf("package records = %d, want 1: %#v", len(packages), records)
	}
	data := packages[0].Data
	resolved, err := filepath.EvalSymlinks(alias)
	if err != nil {
		t.Fatal(err)
	}
	if data["symlink"] != true || data["target_followed"] != true || data["resolved_package_path"] != resolved {
		t.Errorf("symlink evidence = %#v", data)
	}
	if data["filesystem_observation"] == nil || packages[0].SourcePath != alias || data["path_installed"] != alias {
		t.Errorf("symlink provenance = %#v", packages[0])
	}
	// The file object is the fstat of the opened target directory.
	if file := requireNPMFileObject(t, data, resolved); file["object_type"] != "directory" {
		t.Errorf("symlink file = %#v, want the target directory object", file)
	}
	forbidNPMStatKeys(t, data)
	if data["evidence_partial"] != true || data["target_packages_unexpanded"] != true {
		t.Errorf("linked-package coverage evidence = %#v", data)
	}
	if len(statuses) != 1 {
		t.Fatalf("status records = %d, want 1", len(statuses))
	}
	status := statuses[0].Data
	// The packages under an unexpanded package link are not in the output.
	// The record has evidence_partial: true, so the status is partial (R5).
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	if status["packages_emitted"] != 1 || status["evidence_partial_emitted"] != 1 || status["symlinks_emitted"] != 1 ||
		status["unexpanded_package_links_emitted"] != 1 || status["partial"] != true {
		t.Errorf("status = %#v, want one package symlink with unexpanded children", status)
	}
}

func TestNPMStreamReportsUnexpandedPackageLinkWhenManifestIsMissing(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "node_modules")
	target := filepath.Join(base, "store", "real-package")
	alias := filepath.Join(root, "alias")
	for _, directory := range []string{root, target} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join("..", "store", "real-package"), alias); err != nil {
		t.Fatal(err)
	}

	candidate := newNPMTestCandidate(t, root, alias, "")
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	data := ordinary[0].Data
	if data["target_followed"] != true || data["target_packages_unexpanded"] != true || data["evidence_partial"] != true {
		t.Errorf("linked-package coverage evidence = %#v", data)
	}
	if data["manifest_absent"] != true || data["read_error"] != nil {
		t.Errorf("manifest evidence = %#v, want manifest_absent and no read_error", data)
	}
	status := statuses[0].Data
	if status["packages_emitted"] != 0 || status["evidence_partial_emitted"] != 1 || status["symlinks_emitted"] != 1 ||
		status["unexpanded_package_links_emitted"] != 1 || status["read_errors"] != 0 || status["manifests_absent_count"] != 1 ||
		status["partial"] != true {
		t.Errorf("status = %#v, want one partial package symlink with a missing manifest", status)
	}
}

func TestNPMStreamEmitsSymlinkScopeContainerWithoutExpansion(t *testing.T) {
	preserveNPMTestOperations(t)
	base := t.TempDir()
	root := filepath.Join(base, "node_modules")
	target := filepath.Join(base, "scope-target")
	writeNPMManifest(t, filepath.Join(target, "child"), `{"name":"@scope/child","version":"1"}`)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	scopePath := filepath.Join(root, "@scope")
	linkText := filepath.Join("..", "scope-target")
	if err := os.Symlink(linkText, scopePath); err != nil {
		t.Fatal(err)
	}
	candidate := newNPMTestCandidate(t, root, scopePath, "")
	npmLstat = func(string, *unix.Stat_t) error {
		t.Error("scope container was inspected after provider observation")
		return errors.New("unexpected lstat")
	}
	npmReadlink = func(string) (string, error) {
		t.Error("scope container target was read by the module")
		return "", errors.New("unexpected readlink")
	}

	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	data := ordinary[0].Data
	if data["discovery_role"] != "scope_container" || data["target_followed"] != false ||
		data["scope_packages_unexpanded"] != true || data["evidence_partial"] != true {
		t.Errorf("scope evidence = %#v", data)
	}
	if data["symlink"] != true || data["symlink_target"] != linkText || data["resolved_package_path"] != nil {
		t.Errorf("scope link evidence = %#v", data)
	}
	if got := data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Errorf("filesystem_observation = %#v, want complete scope observation", got)
	}
	status := statuses[0].Data
	if status["scope_containers_emitted"] != 1 || status["evidence_partial_emitted"] != 1 || status["non_regular_emitted"] != 1 {
		t.Errorf("status = %#v, want one partial scope container", status)
	}
}

func TestNPMStreamEmitsNonDirectoryScopeContainer(t *testing.T) {
	root := filepath.Join(t.TempDir(), "node_modules")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	scopePath := filepath.Join(root, "@scope")
	if err := os.WriteFile(scopePath, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidate := newNPMTestCandidate(t, root, scopePath, "")
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	data := ordinary[0].Data
	if data["discovery_role"] != "scope_container" || data["target_followed"] != false ||
		data["scope_packages_unexpanded"] != true || data["evidence_partial"] != true || data["symlink"] != nil {
		t.Errorf("scope evidence = %#v", data)
	}
	if got := data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Errorf("filesystem_observation = %#v, want complete scope observation", got)
	}
	if statuses[0].Data["scope_containers_emitted"] != 1 {
		t.Errorf("status = %#v, want one scope container", statuses[0].Data)
	}
}

func TestNPMStreamEmitsPartialCandidateFailures(t *testing.T) {
	root := t.TempDir()
	unreadableManifest := filepath.Join(root, "node_modules", "linked-manifest")
	malformed := filepath.Join(root, "node_modules", "malformed")
	// A node_modules anchor that is a regular file is not a directory. A
	// non-directory package slot entry is excluded instead
	// (TestNPMStreamExcludesNonDirectoryPackageSlotEntries).
	regularFile := filepath.Join(root, "project", "node_modules")
	for _, path := range []string{unreadableManifest, malformed, filepath.Dir(regularFile)} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(malformed, npmManifestName), []byte(`{"name":`), 0o600); err != nil {
		t.Fatal(err)
	}
	// A package.json symlink is not followed (ELOOP): a read error.
	writeNPMManifest(t, filepath.Join(root, "elsewhere"), `{"name":"elsewhere","version":"1"}`)
	if err := os.Symlink(filepath.Join(root, "elsewhere", npmManifestName), filepath.Join(unreadableManifest, npmManifestName)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regularFile, []byte("not a package directory"), 0o600); err != nil {
		t.Fatal(err)
	}

	validForMissingIdentity := filepath.Join(root, "node_modules", "missing-identity")
	writeNPMManifest(t, validForMissingIdentity, `{"name":"hidden","version":"1"}`)
	missingIdentityCandidate := newNPMTestCandidateWithFields(t, root, validForMissingIdentity,
		npmAllTestMetadataFields()&^collection.FilesystemMetadataInode, "bulk metadata incomplete")
	candidates := []collection.FilesystemCandidate{
		missingIdentityCandidate,
		newNPMTestCandidate(t, root, unreadableManifest, ""),
		newNPMTestCandidate(t, root, malformed, ""),
		newNPMTestCandidate(t, root, regularFile, ""),
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 4 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 4 and 1", len(ordinary), len(statuses))
	}
	fields := map[string]bool{}
	for _, record := range ordinary {
		// A manifest that does not parse keeps its raw bytes, so the parse
		// failure does not make its record partial (R4). Its failed
		// installed_by lookup is enrichment and does not either (R20).
		isMalformed := record.SourcePath == malformed || strings.HasPrefix(record.SourcePath, malformed+string(filepath.Separator))
		if isMalformed && record.Data["parse_error"] == nil {
			t.Errorf("malformed manifest record has no parse_error: %#v", record.Data)
		}
		wantPartial := !isMalformed
		if record.Data["filesystem_observation"] == nil || record.Data["evidence_partial"] != wantPartial {
			t.Errorf("record lacks complete provenance or has evidence_partial != %t: %#v", wantPartial, record.Data)
		}
		for _, field := range []string{"observation_error", "read_error", "parse_error", "non_regular_reason"} {
			if _, ok := record.Data[field]; ok {
				fields[field] = true
			}
		}
	}
	for _, field := range []string{"observation_error", "read_error", "parse_error", "non_regular_reason"} {
		if !fields[field] {
			t.Errorf("no partial record has %s", field)
		}
	}
	status := statuses[0].Data
	if status["partial"] != true || status["evidence_partial_emitted"] != 3 || status["manifest_unparsed_count"] != 1 ||
		status["read_errors"] != 1 || status["manifests_absent_count"] != 0 {
		t.Errorf("status = %#v", status)
	}
	observationError, ok := ordinary[0].Data["observation_error"].(string)
	if !ok || !strings.Contains(observationError, "bulk metadata incomplete") || !strings.Contains(observationError, "inode") {
		t.Errorf("observation_error = %#v, want provider error and missing identity detail", ordinary[0].Data["observation_error"])
	}
}

func TestNPMStreamKeepsManifestGapsWithoutPartialEvidence(t *testing.T) {
	preserveNPMTestOperations(t)
	home := t.TempDir()
	project := filepath.Join(home, "private-project")
	anchor := filepath.Join(project, "node_modules")
	noVersion := filepath.Join(anchor, "no-version")
	noIdentity := filepath.Join(anchor, "no-identity")
	wrongType := filepath.Join(anchor, "wrong-type")
	noManifest := filepath.Join(anchor, "no-manifest")
	noManifestChild := filepath.Join(noVersion, "node_modules", "child")
	orphanAnchor := filepath.Join(home, "no-project-manifest", "node_modules")
	writeNPMManifest(t, project, `{"private":true}`)
	writeNPMManifest(t, noVersion, `{"name":"no-version","description":"stripped manifest"}`)
	writeNPMManifest(t, noIdentity, `{"description":"kept despite missing identity fields"}`)
	writeNPMManifest(t, wrongType, `{"name":"wrong-type","version":1}`)
	writeNPMManifest(t, noManifestChild, `{"name":"child","version":"1.0.0"}`)
	for _, directory := range []string{noManifest, orphanAnchor} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var noVersionStat unix.Stat_t
	if err := unix.Lstat(noVersion, &noVersionStat); err != nil {
		t.Fatal(err)
	}
	// The no-version record fills the installed-by cache with its name, so
	// its child does not read the no-version manifest again.
	noVersionReads := 0
	npmParentDirectoryPostFstat = func(fd int, stat *unix.Stat_t) error {
		err := unix.Fstat(fd, stat)
		if err == nil && stat.Ino == noVersionStat.Ino && stat.Dev == noVersionStat.Dev {
			noVersionReads++
		}
		return err
	}
	candidates := []collection.FilesystemCandidate{
		newNPMTestCandidate(t, home, anchor, ""),
		newNPMTestCandidate(t, home, noVersion, ""),
		newNPMTestCandidate(t, home, noIdentity, ""),
		newNPMTestCandidate(t, home, wrongType, ""),
		newNPMTestCandidate(t, home, noManifest, ""),
		newNPMTestCandidate(t, home, noManifestChild, ""),
		newNPMTestCandidate(t, home, orphanAnchor, ""),
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != len(candidates) || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want %d and 1", len(ordinary), len(statuses), len(candidates))
	}
	byPath := map[string]map[string]any{}
	for _, record := range ordinary {
		byPath[record.SourcePath] = record.Data
		if record.Data["evidence_partial"] != false || record.Data["read_error"] != nil || record.Data["validation_errors"] != nil {
			t.Errorf("%s: record = %#v, want complete evidence", record.SourcePath, record.Data)
		}
	}
	wantMissing := map[string][]string{
		project:    {"name", "version"},
		noVersion:  {"version"},
		noIdentity: {"name", "version"},
		wrongType:  {"version"},
	}
	for path, want := range wantMissing {
		data := byPath[path]
		if got, _ := data["missing_identity_fields"].([]string); !slices.Equal(got, want) {
			t.Errorf("%s: missing_identity_fields = %#v, want %v", path, data["missing_identity_fields"], want)
		}
		if data["manifest"] == nil {
			t.Errorf("%s: parsed manifest is not kept: %#v", path, data)
		}
	}
	if got := byPath[noVersion]["description"]; got != "stripped manifest" {
		t.Errorf("no-version description = %#v, want the manifest key kept", got)
	}
	for _, path := range []string{noManifest, filepath.Dir(orphanAnchor)} {
		data := byPath[path]
		if data["manifest_absent"] != true || data["missing_identity_fields"] != nil || data["manifest_raw"] != nil {
			t.Errorf("%s: record = %#v, want manifest_absent only", path, data)
		}
	}
	// A package with no version still names its dependents.
	if got := byPath[noManifestChild]["installed_by"]; got != "no-version" {
		t.Errorf("installed_by = %#v, want no-version", got)
	}
	if noVersionReads != 0 {
		t.Errorf("no-version manifest lookups = %d, want 0 (the cache has the name)", noVersionReads)
	}
	// The project has no name, so its packages use the project directory name
	// with no lookup error.
	for _, path := range []string{noVersion, noIdentity, wrongType, noManifest} {
		if data := byPath[path]; data["installed_by"] != "private-project" || data["installed_by_lookup_error"] != nil {
			t.Errorf("%s: installed_by = %#v, error = %#v; want private-project and no error", path, data["installed_by"], data["installed_by_lookup_error"])
		}
	}
	status := statuses[0].Data
	if status["partial"] != false || status["evidence_partial_emitted"] != 0 || status["read_errors"] != 0 ||
		status["manifests_missing_identity_count"] != 4 || status["manifests_absent_count"] != 2 || status["packages_emitted"] != 5 ||
		status["installed_by_lookup_failed_count"] != 0 {
		t.Errorf("status = %#v", status)
	}
	if _, ok := status["validation_errors"]; ok {
		t.Errorf("status has validation_errors: %#v", status)
	}
}

func TestNPMStreamKeepsManifestAccessFailuresAsReadErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	root := t.TempDir()
	unreadable := filepath.Join(root, "node_modules", "unreadable")
	writeNPMManifest(t, unreadable, `{"name":"unreadable","version":"1"}`)
	if err := os.Chmod(filepath.Join(unreadable, npmManifestName), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(unreadable, npmManifestName), 0o600) })
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{newNPMTestCandidate(t, root, unreadable, "")},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	data := ordinary[0].Data
	if readError, _ := data["read_error"].(string); !strings.Contains(readError, "permission denied") ||
		data["manifest_absent"] != nil || data["evidence_partial"] != true {
		t.Errorf("record = %#v, want a partial read error", data)
	}
	if status := statuses[0].Data; status["read_errors"] != 1 || status["manifests_absent_count"] != 0 || status["partial"] != true {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStreamCollectsPNPMStore uses the pnpm layout: a top-level link
// into the project's .pnpm store, real package directories in store
// entries, and sibling dependency links inside the store.
func TestNPMStreamCollectsPNPMStore(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(home, "project")
	anchor := filepath.Join(project, "node_modules")
	store := filepath.Join(anchor, ".pnpm")
	leftPad := filepath.Join(store, "left-pad@1.3.0", "node_modules", "left-pad")
	dep := filepath.Join(store, "dep@2.0.0", "node_modules", "dep")
	scoped := filepath.Join(store, "@scope+tool@1.0.0", "node_modules", "@scope", "tool")
	depLink := filepath.Join(store, "left-pad@1.3.0", "node_modules", "dep")
	scopedLink := filepath.Join(store, "left-pad@1.3.0", "node_modules", "@scope", "tool")
	oddLink := filepath.Join(store, "left-pad@1.3.0", "node_modules", "odd")
	danglingLink := filepath.Join(store, "left-pad@1.3.0", "node_modules", "gone")
	topLink := filepath.Join(anchor, "left-pad")
	outsideLink := filepath.Join(anchor, "outside")
	elsewhere := filepath.Join(home, "elsewhere", "odd")
	writeNPMManifest(t, project, `{"name":"project","version":"1.0.0"}`)
	writeNPMManifest(t, leftPad, `{"name":"left-pad","version":"1.3.0"}`)
	writeNPMManifest(t, dep, `{"name":"dep","version":"2.0.0"}`)
	writeNPMManifest(t, scoped, `{"name":"@scope/tool","version":"1.0.0"}`)
	writeNPMManifest(t, elsewhere, `{"name":"odd","version":"9.0.0"}`)
	// A store entry that is a link: the walker does not follow it, so a store
	// link through it must keep its record.
	planted := filepath.Join(home, "planted")
	writeNPMManifest(t, filepath.Join(planted, "node_modules", "linked"), `{"name":"linked","version":"1.0.0"}`)
	linkedEntryLink := filepath.Join(store, "left-pad@1.3.0", "node_modules", "linked")
	hoistedLink := filepath.Join(store, "node_modules", "dep")
	for _, directory := range []string{filepath.Dir(scopedLink), filepath.Dir(hoistedLink)} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		depLink:                              filepath.Join("..", "..", "dep@2.0.0", "node_modules", "dep"),
		scopedLink:                           filepath.Join("..", "..", "..", "@scope+tool@1.0.0", "node_modules", "@scope", "tool"),
		hoistedLink:                          filepath.Join("..", "dep@2.0.0", "node_modules", "dep"),
		oddLink:                              elsewhere,
		danglingLink:                         filepath.Join("..", "..", "gone@1.0.0", "node_modules", "gone"),
		filepath.Join(store, "linked@1.0.0"): planted,
		linkedEntryLink:                      filepath.Join("..", "..", "linked@1.0.0", "node_modules", "linked"),
		topLink:                              filepath.Join(".pnpm", "left-pad@1.3.0", "node_modules", "left-pad"),
		outsideLink:                          filepath.Join("..", "..", "elsewhere", "odd"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	var candidates []collection.FilesystemCandidate
	for _, path := range []string{anchor, topLink, outsideLink, leftPad, dep, scoped, depLink, scopedLink, hoistedLink, oddLink, danglingLink, linkedEntryLink} {
		candidates = append(candidates, newNPMTestCandidate(t, home, path, ""))
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	byPath := map[string]map[string]any{}
	recordsByPath := map[string]types.Record{}
	for _, record := range ordinary {
		byPath[record.SourcePath] = record.Data
		recordsByPath[record.SourcePath] = record
	}
	// Each candidate has one record. The in-store links to real store
	// package directories have compact link records.
	wantPaths := []string{project, topLink, outsideLink, leftPad, dep, scoped, depLink, scopedLink, hoistedLink, oddLink, danglingLink, linkedEntryLink}
	if len(ordinary) != len(wantPaths) || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want %d and 1: %v", len(ordinary), len(statuses), len(wantPaths), byPath)
	}
	for _, path := range wantPaths {
		if byPath[path] == nil {
			t.Errorf("no record for %s", path)
		}
	}
	for path, entry := range map[string]string{leftPad: "left-pad@1.3.0", dep: "dep@2.0.0", scoped: "@scope+tool@1.0.0"} {
		data := byPath[path]
		if data["pnpm_store_path"] != store || data["pnpm_store_entry"] != entry || data["evidence_partial"] != false ||
			data["discovery_role"] != "package_directory" || data["symlink"] != nil {
			t.Errorf("%s: store package = %#v", path, data)
		}
		if data["is_dependency"] != true || data["installed_by"] != "project" || data["installed_by_lookup_error"] != nil {
			t.Errorf("%s: dependency context = %#v, want installed_by project", path, data)
		}
	}
	assertNPMStoreLinkRecord(t, recordsByPath[depLink], store, "left-pad@1.3.0", filepath.Join("..", "..", "dep@2.0.0", "node_modules", "dep"), dep)
	assertNPMStoreLinkRecord(t, recordsByPath[scopedLink], store, "left-pad@1.3.0",
		filepath.Join("..", "..", "..", "@scope+tool@1.0.0", "node_modules", "@scope", "tool"), scoped)
	assertNPMStoreLinkRecord(t, recordsByPath[hoistedLink], store, "", filepath.Join("..", "dep@2.0.0", "node_modules", "dep"), dep)
	top := byPath[topLink]
	if top["target_pnpm_store_path"] != store || top["target_packages_unexpanded"] != nil || top["evidence_partial"] != false ||
		top["name"] != "left-pad" || top["pnpm_store_path"] != nil {
		t.Errorf("top-level store link = %#v, want complete evidence with the store target", top)
	}
	outside := byPath[outsideLink]
	if outside["target_packages_unexpanded"] != true || outside["evidence_partial"] != true || outside["target_pnpm_store_path"] != nil {
		t.Errorf("link outside the store = %#v, want unexpanded target", outside)
	}
	for _, path := range []string{oddLink, danglingLink, linkedEntryLink} {
		data := byPath[path]
		if data["pnpm_store_link_retained"] != true || data["pnpm_store_path"] != store ||
			data["target_packages_unexpanded"] != true || data["evidence_partial"] != true || data["discovery_role"] != "package_directory" {
			t.Errorf("%s: unexpected store link = %#v", path, data)
		}
	}
	if byPath[oddLink]["name"] != "odd" {
		t.Errorf("unexpected store link manifest = %#v, want the target manifest", byPath[oddLink])
	}
	if byPath[danglingLink]["symlink_resolution_error"] == nil {
		t.Errorf("dangling store link = %#v, want symlink_resolution_error", byPath[danglingLink])
	}
	status := statuses[0].Data
	want := map[string]any{
		"candidates_count":                  len(candidates),
		"evidence_emitted":                  len(candidates),
		"symlinks_emitted":                  8,
		"pnpm_store_packages_emitted":       3,
		"pnpm_store_package_links_emitted":  1,
		"pnpm_store_links_emitted":          3,
		"pnpm_store_retained_links_emitted": 3,
		"unexpanded_package_links_emitted":  4,
		"evidence_partial_emitted":          4,
		"partial":                           true,
	}
	for key, value := range want {
		if status[key] != value {
			t.Errorf("status[%s] = %#v, want %#v", key, status[key], value)
		}
	}
	if _, ok := status["pnpm_store_links_excluded"]; ok {
		t.Errorf("status has the retired pnpm_store_links_excluded counter: %#v", status)
	}
}

// assertNPMStoreLinkRecord checks the compact record of a link in a pnpm
// store to a package directory of the same store.
func assertNPMStoreLinkRecord(t *testing.T, record types.Record, store, entry, linkText, target string) {
	t.Helper()
	data := record.Data
	if data == nil {
		t.Fatalf("no store link record for target %s", target)
	}
	want := map[string]any{
		"record_kind":            npmPackageRecordKind,
		"discovery_role":         "pnpm_store_link",
		"path_installed":         record.SourcePath,
		"evidence_partial":       false,
		"symlink":                true,
		"symlink_target":         linkText,
		"resolved_package_path":  target,
		"target_followed":        false,
		"target_pnpm_store_path": store,
		"pnpm_store_path":        store,
	}
	for key, value := range want {
		if data[key] != value {
			t.Errorf("%s: data[%s] = %#v, want %#v", record.SourcePath, key, data[key], value)
		}
	}
	if got, _ := data["pnpm_store_entry"].(string); got != entry {
		t.Errorf("%s: pnpm_store_entry = %#v, want %q", record.SourcePath, data["pnpm_store_entry"], entry)
	}
	for _, key := range []string{"manifest", "manifest_path", "name", "target_packages_unexpanded", "pnpm_store_link_retained", "is_dependency", "installed_by"} {
		if _, ok := data[key]; ok {
			t.Errorf("%s: compact store link record has %s: %#v", record.SourcePath, key, data[key])
		}
	}
	if data["filesystem_observation"] == nil {
		t.Errorf("%s: no filesystem_observation", record.SourcePath)
	}
	object, ok := data["file"].(map[string]any)
	if !ok || object["path"] != record.SourcePath || object["source"] != collection.FileSourceLstat ||
		object["object_type"] != "symlink" || object["symlink_target"] != linkText || object["birth_time"] == nil {
		t.Errorf("%s: file = %#v, want the lstat object of the link", record.SourcePath, data["file"])
	}
	if record.EventTimeDesc != "pnpm store link creation time" || record.Username == "" {
		t.Errorf("%s: event_time_desc = %q, username = %q", record.SourcePath, record.EventTimeDesc, record.Username)
	}
}

func TestNPMStoreLinkTargetIsCheckedOncePerStream(t *testing.T) {
	preserveNPMTestOperations(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, "project", "node_modules", ".pnpm")
	dep := filepath.Join(store, "dep@2.0.0", "node_modules", "dep")
	writeNPMManifest(t, dep, `{"name":"dep","version":"2.0.0"}`)
	var links []collection.FilesystemCandidate
	for _, entry := range []string{"a@1.0.0", "b@1.0.0"} {
		link := filepath.Join(store, entry, "node_modules", "dep")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "..", "dep@2.0.0", "node_modules", "dep"), link); err != nil {
			t.Fatal(err)
		}
		links = append(links, newNPMTestCandidate(t, home, link, ""))
	}
	lstat := npmLstat
	targetChecks := 0
	npmLstat = func(path string, stat *unix.Stat_t) error {
		if path == dep {
			targetChecks++
		}
		return lstat(path, stat)
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: links}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 2 || len(statuses) != 1 || statuses[0].Data["pnpm_store_links_emitted"] != 2 ||
		statuses[0].Data["partial"] != false || statuses[0].Data["evidence_partial_emitted"] != 0 {
		t.Fatalf("records = %d ordinary, statuses = %#v; want two store link records", len(ordinary), statuses)
	}
	for _, record := range ordinary {
		assertNPMStoreLinkRecord(t, record, store, filepath.Base(filepath.Dir(filepath.Dir(record.SourcePath))),
			filepath.Join("..", "..", "dep@2.0.0", "node_modules", "dep"), dep)
	}
	if targetChecks != 1 {
		t.Errorf("target lstat calls = %d, want 1", targetChecks)
	}
}

func TestNPMStoreLinkCoverageNeedsProjectStore(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// A workspace package links into the store of the workspace root, which
	// the walker routes. A link into another project's store stays partial.
	workspaceStore := filepath.Join(home, "workspace", "node_modules", ".pnpm")
	otherStore := filepath.Join(home, "other", "node_modules", ".pnpm")
	for _, store := range []string{workspaceStore, otherStore} {
		writeNPMManifest(t, filepath.Join(store, "lib@1.0.0", "node_modules", "lib"), `{"name":"lib","version":"1.0.0"}`)
	}
	member := filepath.Join(home, "workspace", "packages", "app", "node_modules")
	if err := os.MkdirAll(member, 0o755); err != nil {
		t.Fatal(err)
	}
	covered := filepath.Join(member, "lib")
	foreign := filepath.Join(member, "foreign")
	if err := os.Symlink(filepath.Join(workspaceStore, "lib@1.0.0", "node_modules", "lib"), covered); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(otherStore, "lib@1.0.0", "node_modules", "lib"), foreign); err != nil {
		t.Fatal(err)
	}
	// The same link seen from a walk root below the workspace: the store is
	// outside that root, so the walker of that root does not route it.
	memberRoot := filepath.Join(home, "workspace", "packages")
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: []collection.FilesystemCandidate{
		newNPMTestCandidate(t, home, covered, ""),
		newNPMTestCandidate(t, home, foreign, ""),
		newNPMTestCandidate(t, memberRoot, covered, ""),
	}}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 3 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 3 and 1", len(ordinary), len(statuses))
	}
	for index, record := range ordinary {
		wantCovered := index == 0
		if (record.Data["target_pnpm_store_path"] == workspaceStore) != wantCovered ||
			(record.Data["target_packages_unexpanded"] == true) == wantCovered ||
			(record.Data["evidence_partial"] == true) == wantCovered {
			t.Errorf("record %d %s: record = %#v, covered = %t", index, record.SourcePath, record.Data, wantCovered)
		}
	}
	status := statuses[0].Data
	if status["pnpm_store_package_links_emitted"] != 1 || status["unexpanded_package_links_emitted"] != 2 ||
		status["evidence_partial_emitted"] != 2 || status["partial"] != true {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMPNPMStoreLocationSharedLayoutCases runs the table that the walker
// tests also run. The module puts a path in a pnpm store only when the
// walker routes it.
func TestNPMPNPMStoreLocationSharedLayoutCases(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "Users", "analyst")
	for _, test := range npmlayouttest.Cases {
		t.Run(test.Name, func(t *testing.T) {
			if test.InStore && !test.Routed {
				t.Fatal("table error: a store path must also be routed")
			}
			path := filepath.Join(append([]string{root}, test.Path...)...)
			wantStore := ""
			if test.InStore {
				wantStore = filepath.Join(append([]string{root}, test.Store...)...)
			}
			got, ok := npmPNPMStoreLocation(path)
			if ok != test.InStore || got.path != wantStore || got.entry != test.Entry {
				t.Errorf("npmPNPMStoreLocation(%q) = %#v, %t; want %q, %q, %t", path, got, ok, wantStore, test.Entry, test.InStore)
			}
		})
	}
}

func TestNPMStreamUsesArtifactAccurateTimestampDescriptions(t *testing.T) {
	tests := []struct {
		name      string
		directory bool
		fields    collection.FilesystemMetadataField
		wantDesc  string
		wantTime  string
	}{
		{
			name:     "non-directory birth time",
			fields:   collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode | collection.FilesystemMetadataBirthTime,
			wantDesc: "observed filesystem entry creation time",
			wantTime: "birth",
		},
		{
			name:     "non-directory modification fallback",
			fields:   collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode | collection.FilesystemMetadataModificationTime,
			wantDesc: "observed filesystem entry modification time",
			wantTime: "modification",
		},
		{
			name:     "non-directory collection fallback",
			fields:   collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode,
			wantDesc: "collection time (observed filesystem entry timestamps unavailable)",
			wantTime: "collection",
		},
		{
			name:      "opened package directory",
			directory: true,
			fields:    npmAllTestMetadataFields(),
			wantDesc:  "directory creation time",
			wantTime:  "birth",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "node_modules")
			path := filepath.Join(root, "timestamp-package")
			if !test.directory {
				// A non-directory scope container keeps an observed-entry
				// record. Another non-directory slot entry is excluded.
				path = filepath.Join(root, "@scope")
			}
			if test.directory {
				writeNPMManifest(t, path, `{"name":"timestamp-package","version":"1"}`)
			} else {
				if err := os.MkdirAll(root, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("not a directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			candidate := newNPMTestCandidateWithFields(t, root, path, test.fields, "")

			records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
				candidates: []collection.FilesystemCandidate{candidate},
			}))
			if err != nil {
				t.Fatalf("Stream() error = %v", err)
			}
			ordinary, _ := splitNPMRecords(records)
			if len(ordinary) != 1 {
				t.Fatalf("ordinary records = %d, want 1", len(ordinary))
			}
			record := ordinary[0]
			if record.EventTimeDesc != test.wantDesc {
				t.Errorf("event_time_desc = %q, want %q", record.EventTimeDesc, test.wantDesc)
			}
			identity := candidate.Identity()
			var wantTime time.Time
			switch test.wantTime {
			case "birth":
				wantTime = time.Unix(identity.BTimeSec, identity.BTimeNsec).UTC()
			case "modification":
				wantTime = time.Unix(identity.MTimeSec, identity.MTimeNsec).UTC()
			case "collection":
				wantTime = record.Collected
			default:
				t.Fatalf("unknown test time source %q", test.wantTime)
			}
			if !record.EventTime.Equal(wantTime) {
				t.Errorf("event_time = %s, want %s", record.EventTime, wantTime)
			}
		})
	}
}

func TestNPMStreamRetainsBoundedPrefixAndHashesWholeManifest(t *testing.T) {
	root := filepath.Join(t.TempDir(), "node_modules")
	directory := filepath.Join(root, "oversized")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("x"), npmManifestRetainedBytes-1)
	content = append(content, []byte("€")...)
	content = append(content, bytes.Repeat([]byte("y"), 12345)...)
	if err := os.WriteFile(filepath.Join(directory, npmManifestName), content, 0o600); err != nil {
		t.Fatal(err)
	}
	candidate := newNPMTestCandidate(t, root, directory, "")
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, _ := splitNPMRecords(records)
	if len(ordinary) != 1 {
		t.Fatalf("ordinary records = %d, want 1", len(ordinary))
	}
	data := ordinary[0].Data
	digest := sha1.Sum(content) // #nosec G401 -- independent expected SHA-1 evidence.
	if data["manifest_sha1"] != hex.EncodeToString(digest[:]) || data["manifest_bytes"] != int64(len(content)) {
		t.Errorf("whole-stream evidence = sha1 %#v bytes %#v", data["manifest_sha1"], data["manifest_bytes"])
	}
	retained := content[:npmManifestRetainedBytes]
	if utf8.Valid(retained) {
		t.Fatal("test retained prefix is valid UTF-8, want a prefix that ends inside a rune")
	}
	if data["manifest_retained_bytes"] != npmManifestRetainedBytes {
		t.Errorf("retained evidence is not bounded: %#v", data)
	}
	assertNPMSerializedManifestRaw(t, ordinary[0], retained, "base64")
	if _, exists := data["sha256"]; exists {
		t.Error("unexpected SHA-256 field")
	}
}

func TestNPMStreamRejectsAndPreservesInvalidUTF8Manifest(t *testing.T) {
	root := filepath.Join(t.TempDir(), "node_modules")
	directory := filepath.Join(root, "invalid-utf8")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	content := append([]byte(`{"name":"pack`), 0xff)
	content = append(content, []byte(`age","version":"1"}`)...)
	if err := os.WriteFile(filepath.Join(directory, npmManifestName), content, 0o600); err != nil {
		t.Fatal(err)
	}
	candidate := newNPMTestCandidate(t, root, directory, "")

	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	parseError, ok := ordinary[0].Data["parse_error"].(string)
	if !ok || !strings.Contains(parseError, "not valid UTF-8") {
		t.Errorf("parse_error = %#v, want invalid UTF-8 error", ordinary[0].Data["parse_error"])
	}
	if _, exists := ordinary[0].Data["manifest"]; exists {
		t.Errorf("manifest = %#v, want no silently repaired parsed manifest", ordinary[0].Data["manifest"])
	}
	assertNPMSerializedManifestRaw(t, ordinary[0], content, "base64")
	if ordinary[0].Data["evidence_partial"] != false {
		t.Errorf("evidence_partial = %v, want false: the raw manifest is kept", ordinary[0].Data["evidence_partial"])
	}
	if statuses[0].Data["manifest_unparsed_count"] != 1 || statuses[0].Data["partial"] != false {
		t.Errorf("status = %#v, want one unparsed manifest and no partial status", statuses[0].Data)
	}
}

func TestNPMManifestRawSerializationKeepsValidUTF8AsText(t *testing.T) {
	raw := []byte(`{"name":"incomplete"`)
	data := map[string]any{}
	addNPMManifestRaw(data, raw)
	record := types.Record{Data: data}

	assertNPMSerializedManifestRaw(t, record, raw, "utf-8")
}

func TestNPMStreamAcquisitionCallbackCancellationAndSourceSummary(t *testing.T) {
	t.Run("handle acquisition", func(t *testing.T) {
		plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{npmModuleName: module{}.Plan()})
		if err != nil {
			t.Fatal(err)
		}
		run := collection.NewRun(testNPMSnapshot(), plans)
		var records []types.Record
		err = module{}.Stream(t.Context(), run, func(record types.Record) error { records = append(records, record); return nil })
		if err == nil {
			t.Fatal("Stream() error = nil, want missing handle error")
		}
		if verr := statustest.Validate(records); verr != nil {
			t.Fatalf("status record: %v", verr)
		}
		ordinary, statuses := splitNPMRecords(records)
		if len(ordinary) != 1 || ordinary[0].Data["record_kind"] != collection.ErrorRecordKind ||
			!strings.HasPrefix(ordinary[0].Data["error"].(string), "acquire: ") {
			t.Errorf("records = %#v, want one acquire collection_error", records)
		}
		sourceErrors, _ := statuses[0].Data["source_errors"].(map[string]string)
		if !strings.HasPrefix(sourceErrors["filesystem"], "acquire: ") || statuses[0].Data["termination"] != collection.TerminationFailed {
			t.Errorf("status = %#v", statuses[0].Data)
		}
	})

	t.Run("callback", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "node_modules")
		directory := filepath.Join(root, "pkg")
		writeNPMManifest(t, directory, `{"name":"pkg","version":"1"}`)
		run := newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: []collection.FilesystemCandidate{newNPMTestCandidate(t, root, directory, "")}})
		sentinel := errors.New("stop output")
		calls := 0
		err := module{}.Stream(t.Context(), run, func(types.Record) error { calls++; return sentinel })
		if !errors.Is(err, sentinel) || calls != 1 {
			t.Fatalf("error = %v calls = %d, want sentinel and one", err, calls)
		}
	})

	t.Run("pre-canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		records, err := streamNPMTest(ctx, newNPMTestRun(t, &fakeNPMFilesystemHandle{}))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		if verr := statustest.Validate(records); verr != nil {
			t.Fatalf("status record: %v", verr)
		}
		if len(records) != 1 || records[0].Data["termination"] != collection.TerminationCancelled {
			t.Fatalf("records = %#v, want one cancelled status", records)
		}
	})

	t.Run("provider failure is status", func(t *testing.T) {
		summary := collection.FilesystemSummary{PrepareError: "prepare failed", WalkError: "walk failed", IssueCount: 1,
			Issues: []collection.FilesystemIssue{{Kind: collection.FilesystemIssueWalk, Path: "/root", Error: "denied"}}}
		records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{summary: summary}))
		if err != nil {
			t.Fatalf("Stream() error = %v", err)
		}
		if verr := statustest.Validate(records); verr != nil {
			t.Fatalf("status record: %v", verr)
		}
		ordinary, statuses := splitNPMRecords(records)
		// R15: the provider owns its failure. The consumer writes no
		// collection_error record for it.
		if len(ordinary) != 0 || len(statuses) != 1 {
			t.Fatalf("records = %#v, want only the status", records)
		}
		sourceErrors, _ := statuses[0].Data["source_errors"].(map[string]string)
		if statuses[0].Data["partial"] != true || sourceErrors["filesystem"] != "prepare: prepare failed; walk: walk failed" {
			t.Errorf("status = %#v", statuses[0].Data)
		}
	})

	t.Run("consume failure is status", func(t *testing.T) {
		wantErr := errors.New("filesystem stream stopped")
		records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{err: wantErr}))
		if !errors.Is(err, wantErr) {
			t.Fatalf("Stream() error = %v, want %v", err, wantErr)
		}
		if verr := statustest.Validate(records); verr != nil {
			t.Fatalf("status record: %v", verr)
		}
		ordinary, statuses := splitNPMRecords(records)
		if len(ordinary) != 1 || ordinary[0].Data["error"] != "consume: "+wantErr.Error() {
			t.Errorf("records = %#v, want one consume collection_error", records)
		}
		if statuses[0].Data["termination"] != collection.TerminationFailed {
			t.Errorf("status = %#v", statuses[0].Data)
		}
	})
}

func TestNPMStreamDetectsCandidateChangeBeforeRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), "node_modules")
	directory := filepath.Join(root, "changed")
	writeNPMManifest(t, directory, `{"name":"changed","version":"1"}`)
	candidate := newNPMTestCandidate(t, root, directory, "")
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: []collection.FilesystemCandidate{candidate}}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, _ := splitNPMRecords(records)
	if len(ordinary) != 1 || ordinary[0].Data["integrity_error"] == nil || ordinary[0].Data["filesystem_observation"] == nil {
		t.Errorf("records = %#v", records)
	}
}

func TestNPMStreamPreservesPostReadOperationErrors(t *testing.T) {
	tests := []struct {
		name    string
		anchor  bool
		symlink bool
		issue   string
		field   string
		install func(error)
	}{
		{
			name:   "candidate fstat",
			anchor: true,
			issue:  "candidate_post_stat_failed",
			field:  "candidate_post_stat_error",
			install: func(injected error) {
				npmCandidatePostFstat = func(int, *unix.Stat_t) error { return injected }
			},
		},
		{
			name:  "candidate lstat",
			issue: "candidate_post_lstat_failed",
			field: "candidate_post_lstat_error",
			install: func(injected error) {
				npmCandidatePostLstat = func(string, *unix.Stat_t) error { return injected }
			},
		},
		{
			name:    "symlink lstat",
			symlink: true,
			issue:   "symlink_post_lstat_failed",
			field:   "symlink_post_lstat_error",
			install: func(injected error) {
				npmCandidatePostLstat = func(string, *unix.Stat_t) error { return injected }
			},
		},
		{
			name:    "symlink readlink",
			symlink: true,
			issue:   "symlink_post_readlink_failed",
			field:   "symlink_post_readlink_error",
			install: func(injected error) {
				npmCandidatePostReadlink = func(string) (string, error) { return "", injected }
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			preserveNPMTestOperations(t)
			base := t.TempDir()
			root := filepath.Join(base, "node_modules")
			packagePath := filepath.Join(root, "package")
			if test.anchor {
				root = base
				packagePath = filepath.Join(base, "project", "node_modules")
				writeNPMManifest(t, filepath.Dir(packagePath), `{"name":"project","version":"1"}`)
				if err := os.MkdirAll(packagePath, 0o755); err != nil {
					t.Fatal(err)
				}
			} else if test.symlink {
				target := filepath.Join(base, "store", "package")
				writeNPMManifest(t, target, `{"name":"package","version":"1"}`)
				if err := os.MkdirAll(root, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join("..", "store", "package"), packagePath); err != nil {
					t.Fatal(err)
				}
			} else {
				writeNPMManifest(t, packagePath, `{"name":"package","version":"1"}`)
			}
			candidate := newNPMTestCandidate(t, root, packagePath, "")
			injected := errors.New("injected " + test.name + " failure")
			test.install(injected)

			records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
				candidates: []collection.FilesystemCandidate{candidate},
			}))
			if err != nil {
				t.Fatalf("Stream() error = %v", err)
			}
			packages, statuses := splitNPMRecords(records)
			if len(packages) != 1 || len(statuses) != 1 {
				t.Fatalf("records = %d packages and %d status, want 1 and 1", len(packages), len(statuses))
			}
			data := packages[0].Data
			issues, ok := data["integrity_issues"].([]string)
			if !ok || !slices.Contains(issues, test.issue) {
				t.Errorf("integrity_issues = %#v, want %q", data["integrity_issues"], test.issue)
			}
			detail, ok := data[test.field].(string)
			if !ok || !strings.Contains(detail, injected.Error()) || !strings.Contains(detail, packagePath) {
				t.Errorf("%s = %#v, want operation error and path", test.field, data[test.field])
			}
			if statuses[0].Data["integrity_errors"] != 1 {
				t.Errorf("status = %#v, want one integrity error", statuses[0].Data)
			}
		})
	}
}

func TestReadNPMManifestJoinsCloseErrorAfterCancellation(t *testing.T) {
	preserveNPMTestOperations(t)
	packagePath := filepath.Join(t.TempDir(), "package")
	writeNPMManifest(t, packagePath, `{"name":"package","version":"1"}`)
	directory, _, err := openNPMDirectory(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	realClose := npmFileClose
	t.Cleanup(func() { _ = realClose(directory) })
	closeFailure := errors.New("injected manifest close failure")
	npmFileClose = func(file *os.File) error {
		closeErr := realClose(file)
		if file.Name() == npmManifestName {
			return errors.Join(closeErr, closeFailure)
		}
		return closeErr
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("injected cancellation"))

	_, _, _, err = readNPMManifest(ctx, directory)
	if !errors.Is(err, context.Cause(ctx)) || !errors.Is(err, closeFailure) {
		t.Fatalf("readNPMManifest() error = %v, want cancellation and close failure", err)
	}
}

func TestOpenNPMPackageCandidateJoinsCloseErrorAfterIntegrityMismatch(t *testing.T) {
	preserveNPMTestOperations(t)
	root := filepath.Join(t.TempDir(), "node_modules")
	packagePath := filepath.Join(root, "changed")
	writeNPMManifest(t, packagePath, `{"name":"changed","version":"1"}`)
	candidate := newNPMTestCandidate(t, root, packagePath, "")
	if err := os.Chmod(packagePath, 0o700); err != nil {
		t.Fatal(err)
	}
	realClose := npmFileClose
	closeFailure := errors.New("injected candidate close failure")
	npmFileClose = func(file *os.File) error {
		closeErr := realClose(file)
		if file.Name() == packagePath {
			return errors.Join(closeErr, closeFailure)
		}
		return closeErr
	}

	access, field, err := openNPMPackageCandidate(candidate, false)
	if access != nil || field != "integrity_error" || !errors.Is(err, closeFailure) {
		t.Fatalf("openNPMPackageCandidate() = %#v, %q, %v, want integrity and close failure", access, field, err)
	}
}

func TestNPMStreamPreservesCachedInstalledByLookupFailures(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	firstPackage := filepath.Join(project, "node_modules", "first")
	secondPackage := filepath.Join(project, "node_modules", "second")
	writeNPMManifest(t, project, `{malformed`)
	writeNPMManifest(t, firstPackage, `{"name":"first","version":"1"}`)
	writeNPMManifest(t, secondPackage, `{"name":"second","version":"1"}`)

	handle := &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{
			newNPMTestCandidate(t, home, firstPackage, ""),
			newNPMTestCandidate(t, home, secondPackage, ""),
		},
		before: func(index int) {
			if index != 1 {
				return
			}
			// A repeated lookup would now succeed. Both records must retain the
			// first cached failure instead.
			writeNPMManifest(t, project, `{"name":"repaired-project","version":"1"}`)
		},
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, handle))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	packages, statuses := splitNPMRecords(records)
	if len(packages) != 2 || len(statuses) != 1 {
		t.Fatalf("records = %d packages and %d status, want 2 and 1", len(packages), len(statuses))
	}
	firstError, ok := packages[0].Data["installed_by_lookup_error"].(string)
	if !ok || firstError == "" {
		t.Fatalf("first installed_by_lookup_error = %#v", packages[0].Data["installed_by_lookup_error"])
	}
	for _, record := range packages {
		if got := record.Data["installed_by"]; got != "project" {
			t.Errorf("installed_by = %#v, want project", got)
		}
		if got := record.Data["installed_by_lookup_error"]; got != firstError {
			t.Errorf("installed_by_lookup_error = %#v, want cached %q", got, firstError)
		}
		// installed_by is enrichment (R20): its failure loses no package
		// evidence.
		if got := record.Data["evidence_partial"]; got != false {
			t.Errorf("evidence_partial = %#v, want false", got)
		}
	}
	status := statuses[0].Data
	if status["installed_by_lookup_failed_count"] != 2 || status["evidence_partial_emitted"] != 0 || status["partial"] != false {
		t.Errorf("status = %#v, want two cached lookup failures and no partial", status)
	}
	if _, ok := status["installed_by_lookup_errors"]; ok {
		t.Errorf("status = %#v, want no installed_by_lookup_errors", status)
	}
}

func TestNPMStreamBoundsOversizedInstalledByNameInEitherCandidateOrder(t *testing.T) {
	tests := []struct {
		name        string
		parentFirst bool
	}{
		{name: "parent before child", parentFirst: true},
		{name: "child before parent"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			home := t.TempDir()
			project := filepath.Join(home, "project")
			anchor := filepath.Join(project, "node_modules")
			child := filepath.Join(anchor, "child")
			oversizedName := strings.Repeat("p", npmInstalledByNameBytes+1)
			writeNPMManifest(t, project, `{"name":"`+oversizedName+`","version":"1"}`)
			writeNPMManifest(t, child, `{"name":"child","version":"1"}`)

			parentCandidate := newNPMTestCandidate(t, home, anchor, "")
			childCandidate := newNPMTestCandidate(t, home, child, "")
			candidates := []collection.FilesystemCandidate{childCandidate, parentCandidate}
			if test.parentFirst {
				candidates[0], candidates[1] = candidates[1], candidates[0]
			}
			records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
			if err != nil {
				t.Fatalf("Stream() error = %v", err)
			}
			packages, statuses := splitNPMRecords(records)
			if len(packages) != 2 || len(statuses) != 1 {
				t.Fatalf("records = %d packages and %d status, want 2 and 1", len(packages), len(statuses))
			}

			byName := npmRecordsByName(packages)
			parent := byName[oversizedName]
			if parent.Data == nil {
				t.Fatal("parent package record is absent")
			}
			manifest, ok := parent.Data["manifest"].(map[string]any)
			if !ok || manifest["name"] != oversizedName || parent.Data["name"] != oversizedName {
				t.Error("parent name was not preserved in the complete manifest and record")
			}
			if parent.Data["evidence_partial"] != false || parent.Data["installed_by_lookup_error"] != nil {
				t.Errorf("parent evidence = %#v, want a complete parent record", parent.Data)
			}

			childRecord := byName["child"]
			if childRecord.Data == nil {
				t.Fatal("child package record is absent")
			}
			lookupError, ok := childRecord.Data["installed_by_lookup_error"].(string)
			if childRecord.Data["installed_by"] != "project" || childRecord.Data["evidence_partial"] != false ||
				!ok || !strings.Contains(lookupError, "installed-by cache limit") {
				t.Errorf("child attribution evidence = %#v, want bounded path fallback", childRecord.Data)
			}
			if strings.Contains(lookupError, oversizedName) {
				t.Error("installed-by lookup error retained the oversized parent name")
			}

			status := statuses[0].Data
			if status["packages_emitted"] != 2 || status["evidence_partial_emitted"] != 0 ||
				status["installed_by_lookup_failed_count"] != 1 || status["partial"] != false {
				t.Errorf("status = %#v, want one failed child attribution and no partial", status)
			}
		})
	}
}

func TestNPMInstalledByNameChecksParentDirectoryAfterRead(t *testing.T) {
	tests := []struct {
		name          string
		install       func(error)
		wantErrorText string
	}{
		{
			name: "post-read stat failure",
			install: func(injected error) {
				npmParentDirectoryPostFstat = func(int, *unix.Stat_t) error { return injected }
			},
			wantErrorText: "fstat parent package directory",
		},
		{
			name: "post-read identity change",
			install: func(_ error) {
				npmParentDirectoryPostFstat = func(fd int, stat *unix.Stat_t) error {
					if err := unix.Fstat(fd, stat); err != nil {
						return err
					}
					stat.Mtim.Nsec++
					return nil
				}
			},
			wantErrorText: "mtime_changed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			preserveNPMTestOperations(t)
			project := filepath.Join(t.TempDir(), "project")
			writeNPMManifest(t, project, `{"name":"real-project","version":"1"}`)
			injected := errors.New("injected parent post-read stat failure")
			test.install(injected)
			cache := newNPMBoundedCache[npmInstalledByCacheEntry](2)

			name, err := npmInstalledByName(t.Context(), project, "fallback-project", cache)
			if name != "fallback-project" || err == nil {
				t.Fatalf("npmInstalledByName() = %q, %v, want fallback and error", name, err)
			}
			if !strings.Contains(err.Error(), project) || !strings.Contains(err.Error(), test.wantErrorText) {
				t.Errorf("error = %q, want path and %q", err, test.wantErrorText)
			}

			npmParentDirectoryPostFstat = func(int, *unix.Stat_t) error {
				t.Error("cached parent result performed another post-read stat")
				return nil
			}
			cachedName, cachedErr := npmInstalledByName(t.Context(), project, "different-fallback", cache)
			if cachedName != name || cachedErr == nil || cachedErr.Error() != err.Error() {
				t.Errorf("cached result = %q, %v, want %q, %v", cachedName, cachedErr, name, err)
			}
		})
	}
}

func TestNPMInstalledByNameSurfacesParentDirectoryCloseFailure(t *testing.T) {
	preserveNPMTestOperations(t)
	project := filepath.Join(t.TempDir(), "project")
	writeNPMManifest(t, project, `{"name":"real-project","version":"1"}`)
	closeFailure := errors.New("injected parent directory close failure")
	realClose := npmFileClose
	npmFileClose = func(file *os.File) error {
		closeErr := realClose(file)
		if file.Name() == project {
			return errors.Join(closeErr, closeFailure)
		}
		return closeErr
	}

	name, err := npmInstalledByName(
		t.Context(),
		project,
		"fallback-project",
		newNPMBoundedCache[npmInstalledByCacheEntry](2),
	)
	if name != "fallback-project" || err == nil || !strings.Contains(err.Error(), closeFailure.Error()) {
		t.Fatalf("npmInstalledByName() = %q, %v, want fallback and close failure", name, err)
	}
}

func TestNPMInstalledByNameBoundsCachedName(t *testing.T) {
	project := filepath.Join(t.TempDir(), "project")
	writeNPMManifest(t, project, `{"name":"`+strings.Repeat("x", npmInstalledByNameBytes+1)+`","version":"1"}`)
	cache := newNPMBoundedCache[npmInstalledByCacheEntry](2)

	name, err := npmInstalledByName(t.Context(), project, "fallback-project", cache)
	if name != "fallback-project" || err == nil || !strings.Contains(err.Error(), "installed-by cache limit") {
		t.Fatalf("npmInstalledByName() = %q, %v, want bounded fallback and error", name, err)
	}
	entry, ok := cache.get(project)
	if !ok || entry.name != "fallback-project" || strings.Contains(entry.errorText, strings.Repeat("x", npmInstalledByNameBytes)) {
		t.Fatalf("cached entry = %#v, %v, want bounded fallback evidence", entry, ok)
	}
}

func TestNPMInstalledByNameAcceptsMaximumCachedName(t *testing.T) {
	project := filepath.Join(t.TempDir(), "project")
	want := strings.Repeat("x", npmInstalledByNameBytes)
	writeNPMManifest(t, project, `{"name":"`+want+`","version":"1"}`)
	cache := newNPMBoundedCache[npmInstalledByCacheEntry](2)

	name, err := npmInstalledByName(t.Context(), project, "fallback-project", cache)
	if err != nil {
		t.Fatalf("npmInstalledByName() error = %v", err)
	}
	if name != want {
		t.Fatalf("npmInstalledByName() length = %d, want %d", len(name), len(want))
	}
	entry, ok := cache.get(project)
	if !ok || entry.name != want || entry.errorText != "" {
		t.Fatalf("cached entry length = %d, error = %q, present = %v; want complete maximum-length name", len(entry.name), entry.errorText, ok)
	}
}

func TestNPMBoundedCacheIsBounded(t *testing.T) {
	cache := newNPMBoundedCache[string](2)
	cache.put("a", "one")
	cache.put("b", "two")
	cache.put("c", "three")
	if len(cache.values) != 2 {
		t.Fatalf("cache size = %d, want 2", len(cache.values))
	}
	if _, ok := cache.get("a"); ok {
		t.Error("oldest entry was not evicted")
	}
}

// TestNPMStoreLinkVerdictFollowsKernelResolution checks that a link in a
// pnpm store gets the compact store link record only when the kernel
// resolves its fresh link text to the store package. The kernel resolves
// ".." after it follows a symlink, so link text through a hidden link can
// clean to a store package but load a different directory.
func TestNPMStoreLinkVerdictFollowsKernelResolution(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, "project", "node_modules", ".pnpm")
	links := filepath.Join(store, "a@1.0.0", "node_modules")
	dep := filepath.Join(store, "dep@2.0.0", "node_modules", "dep")
	planted := filepath.Join(home, "dep@2.0.0", "node_modules", "dep")
	writeNPMManifest(t, dep, `{"name":"dep","version":"2.0.0"}`)
	writeNPMManifest(t, planted, `{"name":"dep","version":"6.6.6"}`)
	if err := os.MkdirAll(filepath.Join(home, "m", "n", "o"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(links, 0o755); err != nil {
		t.Fatal(err)
	}
	// .x is a hidden link that the walker does not route.
	if err := os.Symlink(filepath.Join(home, "m", "n", "o"), filepath.Join(links, ".x")); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	tests := []struct {
		name     string
		text     string
		covered  bool
		resolved string
	}{
		{name: "relative", text: ".." + sep + ".." + sep + "dep@2.0.0" + sep + "node_modules" + sep + "dep", covered: true, resolved: dep},
		{name: "through hidden link", text: ".x" + sep + ".." + sep + ".." + sep + ".." + sep + "dep@2.0.0" + sep + "node_modules" + sep + "dep", resolved: planted},
		{name: "absolute with dot-dot", text: store + sep + "a@1.0.0" + sep + "node_modules" + sep + ".." + sep + ".." + sep + "dep@2.0.0" + sep + "node_modules" + sep + "dep", covered: true, resolved: dep},
		{name: "absolute through hidden link", text: links + sep + ".x" + sep + ".." + sep + ".." + sep + ".." + sep + "dep@2.0.0" + sep + "node_modules" + sep + "dep", resolved: planted},
	}
	var candidates []collection.FilesystemCandidate
	for index, test := range tests {
		link := filepath.Join(links, fmt.Sprintf("dep%d", index))
		if err := os.Symlink(test.text, link); err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, newNPMTestCandidate(t, home, link, ""))
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != len(tests) || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want %d and 1", len(ordinary), len(statuses), len(tests))
	}
	for index, test := range tests {
		record := ordinary[index]
		t.Run(test.name, func(t *testing.T) {
			if test.covered {
				assertNPMStoreLinkRecord(t, record, store, "a@1.0.0", test.text, test.resolved)
				return
			}
			data := record.Data
			if data["discovery_role"] != "package_directory" || data["pnpm_store_link_retained"] != true ||
				data["resolved_package_path"] != test.resolved || data["version"] != "6.6.6" ||
				data["target_packages_unexpanded"] != true || data["evidence_partial"] != true {
				t.Errorf("record = %#v, want a retained link record of the planted target", data)
			}
		})
	}
	status := statuses[0].Data
	if status["pnpm_store_links_emitted"] != 2 || status["pnpm_store_retained_links_emitted"] != 2 || status["partial"] != true {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStoreLinkKeepsRecordWhenCheckFails checks the store links that keep
// a normal link record: an observation error, a link replaced after the walk,
// and link text that changed after the walk.
func TestNPMStoreLinkKeepsRecordWhenCheckFails(t *testing.T) {
	preserveNPMTestOperations(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, "project", "node_modules", ".pnpm")
	dep := filepath.Join(store, "dep@2.0.0", "node_modules", "dep")
	writeNPMManifest(t, dep, `{"name":"dep","version":"2.0.0"}`)
	links := filepath.Join(store, "a@1.0.0", "node_modules")
	if err := os.MkdirAll(links, 0o755); err != nil {
		t.Fatal(err)
	}
	depText := filepath.Join("..", "..", "dep@2.0.0", "node_modules", "dep")
	observed := filepath.Join(links, "observed")
	replaced := filepath.Join(links, "replaced")
	retexted := filepath.Join(links, "retexted")
	for link, target := range map[string]string{
		observed: depText,
		replaced: depText,
		retexted: depText,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	candidates := []collection.FilesystemCandidate{
		newNPMTestCandidate(t, home, observed, "bulk metadata incomplete"),
		newNPMTestCandidate(t, home, replaced, ""),
		newNPMTestCandidate(t, home, retexted, ""),
	}
	// The link is replaced after the walk, with the same text.
	if err := os.Remove(replaced); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(depText, replaced); err != nil {
		t.Fatal(err)
	}
	// The link text changes after the walk read it.
	readlink := npmReadlink
	npmReadlink = func(path string) (string, error) {
		if path == retexted {
			// Different text that also resolves to the store package.
			return "../../dep@2.0.0/node_modules/./dep", nil
		}
		return readlink(path)
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != len(candidates) || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want %d and 1", len(ordinary), len(statuses), len(candidates))
	}
	for _, record := range ordinary {
		data := record.Data
		if data["discovery_role"] != "package_directory" || data["pnpm_store_link_retained"] != true || data["evidence_partial"] != true {
			t.Errorf("%s: record = %#v, want a retained link record", record.SourcePath, data)
		}
	}
	if ordinary[0].Data["observation_error"] != "bulk metadata incomplete" {
		t.Errorf("observed link = %#v, want its observation error", ordinary[0].Data)
	}
	for _, record := range ordinary[1:3] {
		if record.Data["integrity_error"] == nil {
			t.Errorf("%s: record = %#v, want an integrity error", record.SourcePath, record.Data)
		}
	}
	status := statuses[0].Data
	if status["pnpm_store_links_emitted"] != 0 || status["pnpm_store_retained_links_emitted"] != len(candidates) || status["observation_errors"] != 1 {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStoreLinkToUnlistableStoreEntryKeepsRecord checks a link whose
// target is below a directory that the walker cannot list. The kernel can
// still resolve the link, so the link record reads the target manifest.
func TestNPMStoreLinkToUnlistableStoreEntryKeepsRecord(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a mode 0311 directory")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, "project", "node_modules", ".pnpm")
	hidden := filepath.Join(store, "evil@1.0.0", "node_modules")
	writeNPMManifest(t, filepath.Join(hidden, "evil"), `{"name":"evil","version":"1.0.0"}`)
	link := filepath.Join(store, "a@1.0.0", "node_modules", "evil")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "evil@1.0.0", "node_modules", "evil"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hidden, 0o311); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o755) })
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{newNPMTestCandidate(t, home, link, "")},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	data := ordinary[0].Data
	if data["pnpm_store_link_retained"] != true || data["name"] != "evil" || data["target_packages_unexpanded"] != true ||
		data["target_pnpm_store_path"] != nil || data["evidence_partial"] != true {
		t.Errorf("link = %#v, want a retained record with the target manifest", data)
	}
	if status := statuses[0].Data; status["pnpm_store_links_emitted"] != 0 || status["partial"] != true {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStreamCollectsCaseVariantPNPMStore uses a pnpm layout whose
// node_modules and .pnpm directories have a different letter case. The
// walker routes it, so the store packages and links are store records that
// keep the names on the disk.
func TestNPMStreamCollectsCaseVariantPNPMStore(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(home, "project")
	anchor := filepath.Join(project, "Node_Modules")
	store := filepath.Join(anchor, ".PNPM")
	dep := filepath.Join(store, "dep@2.0.0", "NODE_MODULES", "dep")
	link := filepath.Join(store, "a@1.0.0", "NODE_MODULES", "dep")
	linkText := filepath.Join("..", "..", "dep@2.0.0", "NODE_MODULES", "dep")
	writeNPMManifest(t, project, `{"name":"project","version":"1.0.0"}`)
	writeNPMManifest(t, dep, `{"name":"dep","version":"2.0.0"}`)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkText, link); err != nil {
		t.Fatal(err)
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: []collection.FilesystemCandidate{
		newNPMTestCandidate(t, home, anchor, ""),
		newNPMTestCandidate(t, home, dep, ""),
		newNPMTestCandidate(t, home, link, ""),
	}}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 3 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 3 and 1", len(ordinary), len(statuses))
	}
	if data := ordinary[0].Data; data["discovery_role"] != "local_node_modules_anchor" || ordinary[0].SourcePath != project {
		t.Errorf("anchor = %#v, want the project anchor", data)
	}
	if data := ordinary[1].Data; data["pnpm_store_path"] != store || data["pnpm_store_entry"] != "dep@2.0.0" ||
		data["installed_by"] != "project" || data["evidence_partial"] != false {
		t.Errorf("store package = %#v", data)
	}
	assertNPMStoreLinkRecord(t, ordinary[2], store, "a@1.0.0", linkText, dep)
	if status := statuses[0].Data; status["pnpm_store_links_emitted"] != 1 || status["pnpm_store_packages_emitted"] != 1 ||
		status["anchors_emitted"] != 1 || status["partial"] != false {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStoreLinkToCaseVariantNodeModulesKeepsRecord checks a link whose
// target slot is node_modules in a different letter case. On a volume that
// ignores letter case, it opens a nested node_modules directory, which the
// walker does not route as a package slot.
func TestNPMStoreLinkToCaseVariantNodeModulesKeepsRecord(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, "project", "node_modules", ".pnpm")
	writeNPMManifest(t, filepath.Join(store, "dep@2.0.0", "node_modules", "node_modules"), `{"name":"hidden","version":"6.6.6"}`)
	if _, err := os.Lstat(filepath.Join(store, "dep@2.0.0", "node_modules", "Node_Modules")); errors.Is(err, fs.ErrNotExist) {
		t.Skip("the temporary volume does not ignore letter case")
	}
	link := filepath.Join(store, "a@1.0.0", "node_modules", "case-variant")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "dep@2.0.0", "node_modules", "Node_Modules"), link); err != nil {
		t.Fatal(err)
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{newNPMTestCandidate(t, home, link, "")},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	data := ordinary[0].Data
	if data["pnpm_store_link_retained"] != true || data["target_packages_unexpanded"] != true || data["version"] != "6.6.6" ||
		data["target_pnpm_store_path"] != nil || data["evidence_partial"] != true {
		t.Errorf("case-variant link = %#v, want the unexpanded target manifest", data)
	}
	if status := statuses[0].Data; status["pnpm_store_links_emitted"] != 0 || status["partial"] != true {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStreamStorePackagesWithoutCompleteManifest checks a store directly
// below a global node_modules root, the store of a project that has no
// package.json, and package-slot parents without a name.
func TestNPMStreamStorePackagesWithoutCompleteManifest(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	globalRoot := filepath.Join(home, "global", "lib", "node_modules")
	globalPackage := filepath.Join(globalRoot, ".pnpm", "tool@1.0.0", "node_modules", "tool")
	writeNPMManifest(t, globalPackage, `{"name":"tool","version":"1.0.0"}`)
	storePackage := filepath.Join(home, "unnamed-project", "node_modules", ".pnpm", "open@1.0.0", "node_modules", "open")
	writeNPMManifest(t, storePackage, `{"name":"open","version":"1.0.0"}`)
	// A package slot without a name is a real lookup failure.
	var candidates []collection.FilesystemCandidate
	for _, slotParent := range []string{
		filepath.Join(home, "named", "node_modules", "nameless"),
		filepath.Join(home, "named", "node_modules", "@scope", "nameless"),
	} {
		child := filepath.Join(slotParent, "node_modules", "child")
		writeNPMManifest(t, slotParent, `{"version":"1.0.0"}`)
		writeNPMManifest(t, child, `{"name":"child","version":"1.0.0"}`)
		candidates = append(candidates, newNPMTestCandidate(t, home, child, ""))
	}
	candidates = append([]collection.FilesystemCandidate{
		newNPMTestCandidate(t, globalRoot, globalPackage, ""),
		newNPMTestCandidate(t, home, storePackage, ""),
	}, candidates...)
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != len(candidates) || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want %d and 1", len(ordinary), len(statuses), len(candidates))
	}
	global := ordinary[0].Data
	if global["is_dependency"] != false || global["installed_by"] != "" || global["pnpm_store_entry"] != "tool@1.0.0" {
		t.Errorf("global store package = %#v, want a top-level package", global)
	}
	if data := ordinary[1].Data; data["installed_by"] != "unnamed-project" || data["installed_by_lookup_error"] != nil {
		t.Errorf("store package = %#v, want installed_by unnamed-project and no error", data)
	}
	for index, want := range []string{"nameless", "@scope/nameless"} {
		if data := ordinary[2+index].Data; data["installed_by"] != want || data["installed_by_lookup_error"] == nil {
			t.Errorf("child of %s = %#v, want a lookup error", want, data)
		}
	}
	status := statuses[0].Data
	if status["pnpm_store_packages_emitted"] != 2 || status["installed_by_lookup_failed_count"] != 2 || status["partial"] != false {
		t.Errorf("status = %#v", status)
	}
}

// TestNPMStreamCountsUnreadableStorePackage checks that a store package with
// a read error is still a store package record.
func TestNPMStreamCountsUnreadableStorePackage(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(home, "project", "node_modules", ".pnpm")
	unreadable := filepath.Join(store, "locked@1.0.0", "node_modules", "locked")
	writeNPMManifest(t, unreadable, `{"name":"locked","version":"1.0.0"}`)
	if err := os.Chmod(filepath.Join(unreadable, npmManifestName), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(unreadable, npmManifestName), 0o600) })
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		candidates: []collection.FilesystemCandidate{newNPMTestCandidate(t, home, unreadable, "")},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != 1 || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want 1 and 1", len(ordinary), len(statuses))
	}
	if data := ordinary[0].Data; data["read_error"] == nil || data["pnpm_store_path"] != store || data["evidence_partial"] != true {
		t.Errorf("unreadable store package = %#v, want a partial read error", data)
	}
	if status := statuses[0].Data; status["pnpm_store_packages_emitted"] != 1 || status["read_errors"] != 1 ||
		status["partial"] != true || status["evidence_partial_emitted"] != 1 {
		t.Errorf("status = %#v", status)
	}
}

func preserveNPMTestOperations(t *testing.T) {
	t.Helper()
	fstat := npmFstat
	lstat := npmLstat
	openDirectory := npmOpenDirectory
	readlink := npmReadlink
	fileClose := npmFileClose
	descriptorClose := npmDescriptorClose
	parentDirectoryPostFstat := npmParentDirectoryPostFstat
	candidatePostFstat := npmCandidatePostFstat
	candidatePostLstat := npmCandidatePostLstat
	candidatePostReadlink := npmCandidatePostReadlink
	t.Cleanup(func() {
		npmFstat = fstat
		npmLstat = lstat
		npmOpenDirectory = openDirectory
		npmReadlink = readlink
		npmFileClose = fileClose
		npmDescriptorClose = descriptorClose
		npmParentDirectoryPostFstat = parentDirectoryPostFstat
		npmCandidatePostFstat = candidatePostFstat
		npmCandidatePostLstat = candidatePostLstat
		npmCandidatePostReadlink = candidatePostReadlink
	})
}

func writeNPMManifest(t *testing.T, directory, content string) {
	t.Helper()
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", directory, err)
	}
	if err := os.WriteFile(filepath.Join(directory, npmManifestName), []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(package.json): %v", err)
	}
}

func newNPMTestCandidate(t *testing.T, root, path, observationError string) collection.FilesystemCandidate {
	t.Helper()
	return newNPMTestCandidateWithFields(t, root, path, npmAllTestMetadataFields(), observationError)
}

func newNPMTestCandidateWithFields(t *testing.T, root, path string, fields collection.FilesystemMetadataField, observationError string) collection.FilesystemCandidate {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		t.Fatalf("Lstat(%q): %v", path, err)
	}
	identity := npmIdentityFromStat(stat)
	metadata, err := collection.NewFilesystemMetadata("lstat", identity, 0, 0, fields)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata(): %v", err)
	}
	var mode os.FileMode
	switch uint32(stat.Mode) & uint32(unix.S_IFMT) {
	case uint32(unix.S_IFDIR):
		mode = fs.ModeDir
	case uint32(unix.S_IFLNK):
		mode = fs.ModeSymlink
	default:
		mode = 0
	}
	linkTarget := ""
	if mode&fs.ModeSymlink != 0 {
		linkTarget, _ = os.Readlink(path)
	}
	candidate, err := collection.NewFilesystemCandidateWithMetadata(root, path, mode, metadata, linkTarget, observationError,
		[]collection.FilesystemInterest{collection.FilesystemInterestNPMManifests})
	if err != nil {
		t.Fatalf("NewFilesystemCandidateWithMetadata(): %v", err)
	}
	return candidate
}

func npmAllTestMetadataFields() collection.FilesystemMetadataField {
	return collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode | collection.FilesystemMetadataStatGeneration |
		collection.FilesystemMetadataAccessMask | collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID | collection.FilesystemMetadataGID | collection.FilesystemMetadataLogicalSize |
		collection.FilesystemMetadataFlags | collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime
}

func testNPMSnapshot() collection.Snapshot {
	return collection.NewSnapshot("test-collection", time.Unix(1, 0).UTC(), "test-host")
}

func newNPMTestRun(t *testing.T, handle collection.FilesystemHandle) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{npmModuleName: module{}.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	handles, err := collection.WithFilesystemHandles(map[string]collection.FilesystemHandle{npmModuleName: handle})
	if err != nil {
		t.Fatal(err)
	}
	return collection.NewRun(testNPMSnapshot(), plans, handles)
}

func streamNPMTest(ctx context.Context, run *collection.Run) ([]types.Record, error) {
	var records []types.Record
	err := module{}.Stream(ctx, run, func(record types.Record) error { records = append(records, record); return nil })
	return records, err
}

func splitNPMRecords(records []types.Record) ([]types.Record, []types.Record) {
	var ordinary, status []types.Record
	for _, record := range records {
		if record.Data["record_kind"] == collection.StatusRecordKind {
			status = append(status, record)
		} else {
			ordinary = append(ordinary, record)
		}
	}
	return ordinary, status
}

func npmRecordsByName(records []types.Record) map[string]types.Record {
	result := make(map[string]types.Record, len(records))
	for _, record := range records {
		if name, ok := record.Data["name"].(string); ok {
			result[name] = record
		}
	}
	return result
}

func assertNPMAnchorPaths(
	t *testing.T,
	record types.Record,
	candidate collection.FilesystemCandidate,
	anchorPath, installedPath string,
) {
	t.Helper()
	if record.SourcePath != installedPath || record.Data["path_installed"] != installedPath {
		t.Errorf(
			"installed path = source %q data %#v, want %q",
			record.SourcePath,
			record.Data["path_installed"],
			installedPath,
		)
	}
	if record.Data["node_modules_path"] != anchorPath {
		t.Errorf("node_modules_path = %#v, want %q", record.Data["node_modules_path"], anchorPath)
	}
	observation, ok := record.Data["filesystem_observation"].(map[string]any)
	if !ok {
		t.Fatalf("filesystem_observation = %#v, want map", record.Data["filesystem_observation"])
	}
	if !reflect.DeepEqual(observation, candidate.ObservationData()) || observation["path"] != anchorPath {
		t.Errorf("filesystem_observation = %#v, want complete anchor observation for %q", observation, anchorPath)
	}
}

func assertNPMSerializedManifestRaw(t *testing.T, record types.Record, want []byte, wantEncoding string) {
	t.Helper()
	line, err := record.JSONLine()
	if err != nil {
		t.Fatalf("JSONLine() error = %v", err)
	}
	var decoded types.Record
	if err := json.Unmarshal(line, &decoded); err != nil {
		t.Fatalf("Unmarshal(JSONLine()) error = %v", err)
	}
	if got := decoded.Data["manifest_raw_encoding"]; got != wantEncoding {
		t.Fatalf("manifest_raw_encoding = %#v, want %q", got, wantEncoding)
	}
	raw, ok := decoded.Data["manifest_raw"].(string)
	if !ok {
		t.Fatalf("manifest_raw = %#v, want string", decoded.Data["manifest_raw"])
	}
	got := []byte(raw)
	if wantEncoding == "base64" {
		got, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			t.Fatalf("DecodeString(manifest_raw) error = %v", err)
		}
	}
	if !bytes.Equal(got, want) {
		t.Errorf("serialized manifest bytes differ: got %d bytes, want %d", len(got), len(want))
	}
}

func assertNPMContext(t *testing.T, record types.Record, dependency bool, installedBy, path string) {
	t.Helper()
	if record.Data == nil {
		t.Fatalf("record for %q is absent", path)
	}
	if record.Data["is_dependency"] != dependency || record.Data["installed_by"] != installedBy || record.Data["path_installed"] != path || record.SourcePath != path {
		t.Errorf("package context = %#v source=%q", record.Data, record.SourcePath)
	}
	if !strings.HasSuffix(record.Data["manifest_path"].(string), npmManifestName) || record.Data["manifest_sha1"] == "" {
		t.Errorf("manifest evidence = %#v", record.Data)
	}
}

func TestNPMPackagesStatusContract(t *testing.T) {
	statustest.Completed(t, "npm_packages", module{}, newNPMTestRun(t, &fakeNPMFilesystemHandle{}))
	statustest.SinkFailure(t, module{}, newNPMTestRun(t, &fakeNPMFilesystemHandle{}), 1)
}

// npmFileObjectKeys are the keys that every file metadata object has (record
// schema, "File metadata object").
var npmFileObjectKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid",
	"owner_user", "owner_group", "device", "inode", "link_count", "logical_size",
	"flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

// requireNPMFileObject returns data["file"]. It fails the test when it is not
// an fstat file object of path with exactly the file object keys.
func requireNPMFileObject(t *testing.T, data map[string]any, path string) map[string]any {
	t.Helper()
	object, ok := data["file"].(map[string]any)
	if !ok {
		t.Fatalf("data[file] = %#v (%T), want a file object", data["file"], data["file"])
	}
	if len(object) != len(npmFileObjectKeys) {
		t.Errorf("data[file] has %d keys, want %d: %#v", len(object), len(npmFileObjectKeys), object)
	}
	for _, key := range npmFileObjectKeys {
		if _, present := object[key]; !present {
			t.Errorf("data[file] has no %q key: %#v", key, object)
		}
	}
	if object["path"] != path || object["source"] != collection.FileSourceFstat {
		t.Errorf("data[file] path, source = %v, %v, want %q, fstat", object["path"], object["source"], path)
	}
	return object
}

// forbidNPMStatKeys fails the test when data has a directory stat key
// outside the file object.
func forbidNPMStatKeys(t *testing.T, data map[string]any) {
	t.Helper()
	for _, key := range []string{"dir_created", "dir_modified", "directory_identity"} {
		if _, present := data[key]; present {
			t.Errorf("data has stat key %q outside the file object: %#v", key, data[key])
		}
	}
}

// A directory that macOS protects, which the walker delivers through the
// Exclusion callback, gets an excluded_entry and counts one time. It does
// not set partial.
func TestNPMRecordsWalkerExclusions(t *testing.T) {
	issue := collection.FilesystemIssue{Kind: collection.FilesystemIssueDataVault, Path: "/Library/Caches/com.apple.aned", Error: "operation not permitted"}
	exclusion, _ := collection.FilesystemIssueExclusion(issue, nil)
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{
		exclusions: []collection.Exclusion{exclusion},
		summary:    collection.FilesystemSummary{IssueCount: 1, KeptEvidenceIssueCount: 1, Issues: []collection.FilesystemIssue{issue}},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	excluded := 0
	for _, record := range records {
		if record.Data["record_kind"] == collection.ExcludedRecordKind && record.Data["path"] == issue.Path {
			excluded++
		}
	}
	status := records[len(records)-1].Data
	if excluded != 1 || status[collection.DataVaultCounter] != 1 || status["partial"] != false {
		t.Fatalf("excluded_entry records = %d, status = %v; want one record, data_vaults_excluded 1 and not partial", excluded, status)
	}
}
