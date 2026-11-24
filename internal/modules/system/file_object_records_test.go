// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

// oldStatKeys are the stat keys that a record wrote outside the shared file
// object before the object existed. No record may have them at the top of
// data.
var oldStatKeys = []string{"mod_time", "size", "nlink", "mode", "mode_perm", "birth_time", "symlink_target", "symlink_target_error", "file_mode", "file_size"}

// assertRecordFileObject checks that data[role] is the shared file object of
// wantPath from an lstat, with only the optional keys in extra, and that
// data has no stat key outside the object. It returns the object.
func assertRecordFileObject(t *testing.T, label string, data map[string]any, role, wantPath string, extra ...string) map[string]any {
	t.Helper()
	object, ok := data[role].(map[string]any)
	if !ok {
		t.Fatalf("%s: data[%q] = %#v, want a file object", label, role, data[role])
	}
	assertSystemFileObjectKeys(t, label+" "+role, object, extra...)
	if object["path"] != wantPath {
		t.Errorf("%s: %s.path = %#v, want %q", label, role, object["path"], wantPath)
	}
	if object["source"] != collection.FileSourceLstat {
		t.Errorf("%s: %s.source = %#v, want %q", label, role, object["source"], collection.FileSourceLstat)
	}
	if object["inode"] == nil || object["modified_time_raw"] == nil || object["logical_size"] == nil {
		t.Errorf("%s: %s inode, modified_time_raw, logical_size = %#v, %#v, %#v, want values", label, role, object["inode"], object["modified_time_raw"], object["logical_size"])
	}
	for _, key := range oldStatKeys {
		if _, ok := data[key]; ok {
			t.Errorf("%s: data has the stat key %q outside the file object", label, key)
		}
	}
	return object
}
