// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

// openRegularFileAt and openRegularDirAt observe a refused link through the
// parent descriptor, not through the display path: after the path of the
// parent changes, the link is still the link of the open parent.
func TestOpenAtObservesLinkThroughParentDescriptor(t *testing.T) {
	root := t.TempDir()
	parentPath := filepath.Join(root, "Default")
	if err := os.Mkdir(parentPath, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Preferences", "Platform Notifications"} {
		if err := os.Symlink("/original/"+name, filepath.Join(parentPath, name)); err != nil {
			t.Fatal(err)
		}
	}
	parent, err := os.Open(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	// Another directory with other links replaces the parent path.
	if err := os.Rename(parentPath, filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parentPath, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Preferences", "Platform Notifications"} {
		if err := os.Symlink("/replaced/"+name, filepath.Join(parentPath, name)); err != nil {
			t.Fatal(err)
		}
	}

	file := openRegularFileAt(parent, "Preferences", filepath.Join(parentPath, "Preferences"))
	if file.link == nil || file.link.target != "/original/Preferences" {
		t.Errorf("openRegularFileAt link = %+v, want the link of the open parent", file.link)
	}
	dir := openRegularDirAt(parent, "Platform Notifications", filepath.Join(parentPath, "Platform Notifications"))
	if dir.link == nil || dir.link.target != "/original/Platform Notifications" {
		t.Errorf("openRegularDirAt link = %+v, want the link of the open parent", dir.link)
	}
}

// A Preferences link that another link replaces during the Readlink is not
// an excluded link and not a plain non_regular_file failure: it is a failed
// source with the status opened_file_mismatch and that integrity issue.
func TestNotificationsPreferencesLinkChangedDuringReadlink(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	prefsPath := filepath.Join(profilePath, "Preferences")
	if err := os.Remove(prefsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/first", prefsPath); err != nil {
		t.Fatal(err)
	}
	original := readlinkSameAt
	t.Cleanup(func() { readlinkSameAt = original })
	readlinkSameAt = func(dir *os.File, name string, link os.FileInfo) (string, error, error) {
		if name == "Preferences" {
			if err := os.Remove(prefsPath); err != nil {
				t.Error(err)
			}
			if err := os.Symlink("/second", prefsPath); err != nil {
				t.Error(err)
			}
		}
		return original(dir, name, link)
	}

	recs := collectNotifications(t, home)
	var failures int
	for _, rec := range recs {
		if rec.SourcePath != prefsPath {
			continue
		}
		switch rec.Data["record_kind"] {
		case collection.ExcludedRecordKind:
			t.Errorf("excluded_entry = %v, want no excluded link for a changed link", rec.Data)
		case collection.ErrorRecordKind:
			failures++
			issues, _ := rec.Data["integrity_issues"].([]string)
			if rec.Data["status"] != "opened_file_mismatch" || !slices.Contains(issues, "opened_file_mismatch") {
				t.Errorf("collection_error = %v, want status and integrity issue opened_file_mismatch", rec.Data)
			}
		}
	}
	if failures != 1 {
		t.Errorf("collection_error records for Preferences = %d, want 1", failures)
	}
}
