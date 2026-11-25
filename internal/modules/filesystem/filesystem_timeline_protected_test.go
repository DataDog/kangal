// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"io/fs"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// A directory that macOS protects keeps its entry record and gets one
// excluded_entry with uf_datavault, counted one time. A missing firmlink
// side gets no record. Neither sets partial or counts as a coverage error.
func TestFilesystemTimelineProtectedDirectoriesAreExcludedNotPartial(t *testing.T) {
	metadata := newTimelineTestMetadata(t, "getattrlistbulk", timelineTestIdentity(), 1, 7, timelineTestAllBulkFields())
	vaultEntry := newTimelineTestCandidate(t, "/Library/Caches/com.apple.aned", fs.ModeDir, metadata, "", "")
	issues := []collection.FilesystemIssue{
		{Kind: collection.FilesystemIssueDataVault, Path: vaultEntry.Path(), Error: "operation not permitted"},
		{Kind: collection.FilesystemIssueProtectedByMacOS, Path: "/private/var/db/lockdown", Error: "operation not permitted"},
		{Kind: collection.FilesystemIssueFirmlinkNotPresent, Path: "/System/Volumes/Data/AppleInternal", Error: "firmlink not present on this Mac: observe logical path: no such file or directory"},
	}
	vault, ok := collection.FilesystemIssueExclusion(issues[0], &vaultEntry)
	if !ok {
		t.Fatal("no exclusion for the data vault")
	}
	protected, ok := collection.FilesystemIssueExclusion(issues[1], nil)
	if !ok {
		t.Fatal("no exclusion for the protected directory")
	}
	handle := &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{
			{candidate: &vaultEntry},
			{exclusion: &vault},
			{exclusion: &protected},
		},
		summary: collection.FilesystemSummary{IssueCount: 3, KeptEvidenceIssueCount: 3, Issues: issues},
	}
	var emitted []types.Record
	if err := (module{}).Stream(t.Context(), newTimelineTestRun(t, handle), func(record types.Record) error {
		emitted = append(emitted, record)
		return nil
	}); err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if verr := statustest.Validate(emitted); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	if len(emitted) != 4 {
		t.Fatalf("records = %d, want entry, two excluded entries and status", len(emitted))
	}
	if emitted[0].Data["record_kind"] != filesystemTimelineEntryRecord || emitted[0].SourcePath != vaultEntry.Path() {
		t.Errorf("first record = %#v, want the data-vault entry record", emitted[0].Data)
	}
	for index, want := range []struct {
		path      string
		reason    string
		dataVault bool
		observed  bool
	}{
		{vaultEntry.Path(), collection.DataVaultReason, true, true},
		{"/private/var/db/lockdown", collection.ProtectedByMacOSReason, false, false},
	} {
		data := emitted[index+1].Data
		_, observed := data["filesystem_observation"]
		if data["record_kind"] != collection.ExcludedRecordKind || data["path"] != want.path || data["reason"] != want.reason ||
			data["uf_datavault"] != want.dataVault || data["read_error"] != "operation not permitted" || observed != want.observed ||
			(data["uf_datavault_error"] != nil) != !want.observed {
			t.Errorf("excluded record %d = %#v, want %s with uf_datavault %v", index, data, want.path, want.dataVault)
		}
	}
	status := emitted[3].Data
	if status["partial"] != false || status["coverage_errors"] != 0 ||
		status[collection.DataVaultCounter] != 1 || status[collection.ProtectedByMacOSCounter] != 1 ||
		status["source_issue_count"] != 3 {
		t.Errorf("status = %#v, want not partial with each protected path counted one time", status)
	}
	if _, ok := status["data_vaults_not_descended"]; ok {
		t.Errorf("status has data_vaults_not_descended: %#v", status)
	}
	if reasons := collection.PartialReasons(status); len(reasons) != 0 {
		t.Errorf("PartialReasons = %v, want none (no Full Disk Access hint)", reasons)
	}
}
