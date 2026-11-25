// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package packages

import (
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// TestNPMStreamDescribesSymlinkedAnchorWithoutFollowing checks that a
// node_modules anchor that is a symlink gets a complete project record that
// describes the link. Kangal does not follow the link, so the packages behind
// it are out of scope by design and the record is not partial, also when the
// link is dangling.
func TestNPMStreamDescribesSymlinkedAnchorWithoutFollowing(t *testing.T) {
	tests := []struct {
		name       string
		linkText   func(t *testing.T, base string) string
		wantExists bool
	}{
		{
			name: "target exists",
			linkText: func(t *testing.T, base string) string {
				target := filepath.Join(base, "elsewhere", "node_modules")
				writeNPMManifest(t, filepath.Join(target, "hidden"), `{"name":"hidden","version":"1"}`)
				return target
			},
			wantExists: true,
		},
		{
			name:     "dangling relative link",
			linkText: func(*testing.T, string) string { return filepath.Join("..", "missing", "node_modules") },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			project := filepath.Join(base, "project")
			anchor := filepath.Join(project, "node_modules")
			writeNPMManifest(t, project, `{"name":"linked-project","version":"1.2.3"}`)
			linkText := test.linkText(t, base)
			if err := os.Symlink(linkText, anchor); err != nil {
				t.Fatal(err)
			}
			candidate := newNPMTestCandidate(t, base, anchor, "")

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
			record := ordinary[0]
			data := record.Data
			assertNPMAnchorPaths(t, record, candidate, anchor, project)
			if data["discovery_role"] != "local_node_modules_anchor" || data["name"] != "linked-project" ||
				data["version"] != "1.2.3" || data["manifest_sha1"] == nil {
				t.Errorf("project evidence = %#v, want the sibling project manifest", data)
			}
			if data["evidence_partial"] != false {
				t.Errorf("evidence_partial = %#v, want false", data["evidence_partial"])
			}
			for _, key := range []string{"target_packages_unexpanded", "non_regular_reason", "integrity_error", "resolved_package_path", "target_resolution_error"} {
				if _, present := data[key]; present {
					t.Errorf("data has %q = %#v, want no such key", key, data[key])
				}
			}
			if data["symlink"] != true || data["symlink_target"] != linkText ||
				data["anchor_link_not_followed"] != true || data["target_followed"] != false {
				t.Errorf("link evidence = %#v, want the link text %q and the not-followed markers", data, linkText)
			}
			requireNPMFileObject(t, data, project)
			if data["target_exists"] != test.wantExists {
				t.Errorf("target_exists = %#v, want %t", data["target_exists"], test.wantExists)
			}
			if test.wantExists {
				resolved, err := filepath.EvalSymlinks(linkText)
				if err != nil {
					t.Fatal(err)
				}
				if data["resolved_node_modules_path"] != resolved {
					t.Errorf("resolved_node_modules_path = %#v, want %q", data["resolved_node_modules_path"], resolved)
				}
				target, ok := data["target_file"].(map[string]any)
				if !ok || target["path"] != resolved || target["source"] != collection.FileSourceLstat ||
					target["object_type"] != "directory" || target["inode"] == nil {
					t.Errorf("target_file = %#v, want the lstat object of %q", data["target_file"], resolved)
				}
			} else {
				for _, key := range []string{"resolved_node_modules_path", "target_file"} {
					if value, present := data[key]; present {
						t.Errorf("%s = %#v, want no key for a dangling link", key, value)
					}
				}
			}
			status := statuses[0].Data
			if status["partial"] != false || status["anchor_link_targets_excluded"] != 1 || status["anchors_emitted"] != 1 ||
				status["unexpanded_package_links_emitted"] != 0 || status["non_regular_emitted"] != 0 ||
				status["packages_emitted"] != 1 || status["anchor_link_resolution_failed_count"] != 0 {
				t.Errorf("status = %#v", status)
			}
		})
	}
}

// TestNPMStreamKeepsSymlinkedAnchorChangeAsIntegrityError checks that a
// symlinked anchor that is replaced after the walk gives a partial record
// with an integrity error, not a description of the new link.
func TestNPMStreamKeepsSymlinkedAnchorChangeAsIntegrityError(t *testing.T) {
	// "new text" checks the walker text compare; "same text" checks the
	// identity compare of the fresh lstat.
	for name, replacement := range map[string]string{"new text": "second", "same text": "first"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			project := filepath.Join(base, "project")
			anchor := filepath.Join(project, "node_modules")
			writeNPMManifest(t, project, `{"name":"linked-project","version":"1"}`)
			if err := os.Symlink(filepath.Join(base, "first"), anchor); err != nil {
				t.Fatal(err)
			}
			candidate := newNPMTestCandidate(t, base, anchor, "")
			// Keep the first link alive, so the new link gets a new inode.
			if err := os.Rename(anchor, filepath.Join(base, "old-link")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(base, replacement), anchor); err != nil {
				t.Fatal(err)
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
			if data["evidence_partial"] != true || data["integrity_error"] == nil || data["name"] != nil {
				t.Errorf("record = %#v, want a partial integrity error and no manifest", data)
			}
			if statuses[0].Data["integrity_errors"] != 1 || statuses[0].Data["partial"] != true {
				t.Errorf("status = %#v, want one integrity error", statuses[0].Data)
			}
		})
	}
}

// TestNPMStreamExcludesNonDirectoryPackageSlotEntries checks that a file or
// another non-directory entry in a package slot is not a package. It gets an
// excluded_entry record with the walker observation, and no package record.
func TestNPMStreamExcludesNonDirectoryPackageSlotEntries(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "project", "node_modules")
	if err := os.MkdirAll(filepath.Join(modules, "@scope"), 0o755); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(modules, "leaked-token.txt")
	if err := os.WriteFile(regular, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}
	scoped := filepath.Join(modules, "@scope", "file")
	if err := os.WriteFile(scoped, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(modules, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	candidates := []collection.FilesystemCandidate{
		newNPMTestCandidate(t, root, regular, ""),
		newNPMTestCandidate(t, root, scoped, ""),
		newNPMTestCandidate(t, root, fifo, ""),
	}

	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, statuses := splitNPMRecords(records)
	if len(ordinary) != len(candidates) || len(statuses) != 1 {
		t.Fatalf("records = %d ordinary and %d status, want %d and 1", len(ordinary), len(statuses), len(candidates))
	}
	for index, record := range ordinary {
		candidate := candidates[index]
		data := record.Data
		if data["record_kind"] != collection.ExcludedRecordKind || data["path"] != candidate.Path() ||
			record.SourcePath != candidate.Path() || data["reason"] != "entry in a package slot is not a directory; it is not a package" {
			t.Errorf("record = %#v, want an excluded_entry for %q", data, candidate.Path())
		}
		if got := data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
			t.Errorf("filesystem_observation = %#v, want the complete walker observation", got)
		}
		if _, present := data["evidence_partial"]; present {
			t.Errorf("evidence_partial = %#v, want no key on an excluded entry", data["evidence_partial"])
		}
	}
	status := statuses[0].Data
	if status["partial"] != false || status["non_directory_slot_entries_excluded"] != len(candidates) ||
		status["evidence_emitted"] != 0 || status["non_regular_emitted"] != 0 || status["candidates_count"] != len(candidates) {
		t.Errorf("status = %#v", status)
	}
}

// streamOneNPMAnchorLink streams one symlinked anchor candidate of a project
// with a manifest and returns its record and the status record.
func streamOneNPMAnchorLink(t *testing.T, base, linkText string) (types.Record, types.Record) {
	t.Helper()
	return streamOneNPMAnchorLinkWithManifest(t, base, linkText, `{"name":"linked-project","version":"1"}`)
}

// streamOneNPMAnchorLinkWithManifest is streamOneNPMAnchorLink with the
// project manifest content.
func streamOneNPMAnchorLinkWithManifest(t *testing.T, base, linkText, manifest string) (types.Record, types.Record) {
	t.Helper()
	project := filepath.Join(base, "project")
	anchor := filepath.Join(project, "node_modules")
	writeNPMManifest(t, project, manifest)
	if err := os.Symlink(linkText, anchor); err != nil {
		t.Fatal(err)
	}
	candidate := newNPMTestCandidate(t, base, anchor, "")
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
	return ordinary[0], statuses[0]
}

// TestNPMAnchorLinkTargetFollowsKernelResolution checks that ".." in the link
// text applies after a symlink in the text, as in the kernel, and not to a
// lexical clean of the text.
func TestNPMAnchorLinkTargetFollowsKernelResolution(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(base, "project")
	deep := filepath.Join(base, "deep")
	// project/via -> deep/inner. The kernel resolves via/../target to
	// deep/target. A lexical clean gives project/target, which also exists.
	for _, directory := range []string{filepath.Join(deep, "inner"), filepath.Join(deep, "target"), filepath.Join(project, "target")} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(deep, "inner"), filepath.Join(project, "via")); err != nil {
		t.Fatal(err)
	}
	record, status := streamOneNPMAnchorLink(t, base, "via/../target")
	want := filepath.Join(deep, "target")
	if record.Data["resolved_node_modules_path"] != want || record.Data["target_exists"] != true {
		t.Errorf("resolved_node_modules_path, target_exists = %#v, %#v, want %q, true",
			record.Data["resolved_node_modules_path"], record.Data["target_exists"], want)
	}
	if record.Data["evidence_partial"] != false || status.Data["partial"] != false {
		t.Errorf("record = %#v, status partial = %#v, want no partial evidence", record.Data, status.Data["partial"])
	}
}

// TestNPMAnchorLinkTargetFailureIsNotPartial checks that a link that does not
// resolve for a reason other than a missing path (here a link loop) keeps
// the project record. The target only describes the link, so the failure
// is in target_resolution_error and is not partial.
func TestNPMAnchorLinkTargetFailureIsNotPartial(t *testing.T) {
	record, status := streamOneNPMAnchorLink(t, t.TempDir(), "node_modules")
	data := record.Data
	resolutionError, ok := data["target_resolution_error"].(string)
	if !ok || resolutionError == "" {
		t.Errorf("target_resolution_error = %#v, want the resolution failure", data["target_resolution_error"])
	}
	for _, key := range []string{"target_exists", "resolved_node_modules_path", "target_file"} {
		if value, present := data[key]; present {
			t.Errorf("%s = %#v, want no key when the target does not resolve", key, value)
		}
	}
	if data["evidence_partial"] != false || data["name"] != "linked-project" || status.Data["partial"] != false {
		t.Errorf("record = %#v, status partial = %#v, want a complete project record", data, status.Data["partial"])
	}
	// The failed description is an enrichment failure: it is counted (OUT-7).
	if status.Data["anchor_link_resolution_failed_count"] != 1 {
		t.Errorf("anchor_link_resolution_failed_count = %#v, want 1", status.Data["anchor_link_resolution_failed_count"])
	}
}

// TestNPMAnchorLinkChangeAfterReadIsIntegrityError checks the post-read
// readlink of a symlinked anchor.
func TestNPMAnchorLinkChangeAfterReadIsIntegrityError(t *testing.T) {
	preserveNPMTestOperations(t)
	npmCandidatePostReadlink = func(string) (string, error) { return "changed", nil }
	record, status := streamOneNPMAnchorLink(t, t.TempDir(), "missing")
	issues, _ := record.Data["integrity_issues"].([]string)
	if record.Data["evidence_partial"] != true || !slices.Contains(issues, "symlink_target_changed") {
		t.Errorf("record = %#v, want a partial record with symlink_target_changed", record.Data)
	}
	if status.Data["integrity_errors"] != 1 {
		t.Errorf("status = %#v, want one integrity error", status.Data)
	}
}

// TestNPMAnchorLinkManifestCannotFakeTargetFields checks that a project
// manifest cannot put the collector's link description fields on the record.
// The dangling link has no resolved path or target file, so a promoted
// manifest key would fill them.
func TestNPMAnchorLinkManifestCannotFakeTargetFields(t *testing.T) {
	manifest := `{"name":"linked-project","version":"1","anchor_link_not_followed":"fake",` +
		`"resolved_node_modules_path":"/fake","target_exists":true,"target_file":{"path":"/fake"},` +
		`"target_resolution_error":"fake"}`
	record, _ := streamOneNPMAnchorLinkWithManifest(t, t.TempDir(), "missing", manifest)
	data := record.Data
	if data["anchor_link_not_followed"] != true || data["target_exists"] != false {
		t.Errorf("anchor_link_not_followed, target_exists = %#v, %#v, want true, false",
			data["anchor_link_not_followed"], data["target_exists"])
	}
	for _, key := range []string{"resolved_node_modules_path", "target_file", "target_resolution_error"} {
		if value, present := data[key]; present {
			t.Errorf("%s = %#v, want no key: the manifest value must stay in data.manifest", key, value)
		}
	}
	source, ok := data["manifest"].(map[string]any)
	if !ok || source["resolved_node_modules_path"] != "/fake" {
		t.Errorf("manifest = %#v, want the source keys kept in data.manifest", data["manifest"])
	}
}

// npmTestUsername is the account name of uid, or the decimal UID when the
// lookup fails, as npmUsername gives it.
func npmTestUsername(t *testing.T, uid uint32) string {
	t.Helper()
	key := strconv.FormatUint(uint64(uid), 10)
	if entry, err := user.LookupId(key); err == nil {
		return entry.Username
	}
	return key
}

// TestNPMStreamResolvesUsernameOnEveryRecordKind checks that placeholder
// records, symlinked anchor records and excluded entries use the account
// name of the owner UID, as package records do (ACQ-6), and that a
// candidate without UID metadata keeps an empty username.
func TestNPMStreamResolvesUsernameOnEveryRecordKind(t *testing.T) {
	base := t.TempDir()
	modules := filepath.Join(base, "project", "node_modules")
	if err := os.MkdirAll(modules, 0o755); err != nil {
		t.Fatal(err)
	}
	slotFile := filepath.Join(modules, "leaked-token.txt")
	scopeFile := filepath.Join(modules, "@scope")
	for _, path := range []string{slotFile, scopeFile} {
		if err := os.WriteFile(path, []byte("not a package"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	linkedProject := filepath.Join(base, "linked")
	writeNPMManifest(t, linkedProject, `{"name":"linked","version":"1"}`)
	linkedAnchor := filepath.Join(linkedProject, "node_modules")
	if err := os.Symlink("missing", linkedAnchor); err != nil {
		t.Fatal(err)
	}
	noUID := filepath.Join(modules, "no-uid")
	if err := os.WriteFile(noUID, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidates := []collection.FilesystemCandidate{
		newNPMTestCandidate(t, base, slotFile, ""),
		newNPMTestCandidate(t, base, scopeFile, ""),
		newNPMTestCandidate(t, base, linkedAnchor, ""),
		newNPMTestCandidateWithFields(t, base, noUID, npmAllTestMetadataFields()&^collection.FilesystemMetadataUID, ""),
	}
	records, err := streamNPMTest(t.Context(), newNPMTestRun(t, &fakeNPMFilesystemHandle{candidates: candidates}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	ordinary, _ := splitNPMRecords(records)
	if len(ordinary) != len(candidates) {
		t.Fatalf("records = %d, want %d", len(ordinary), len(candidates))
	}
	want := npmTestUsername(t, candidates[0].Identity().UID)
	for index, record := range ordinary[:3] {
		if record.Username != want {
			t.Errorf("record %d (%s, %v) username = %q, want %q", index, record.SourcePath, record.Data["record_kind"], record.Username, want)
		}
	}
	if got := ordinary[3].Username; got != "" {
		t.Errorf("username without UID metadata = %q, want empty", got)
	}
}
