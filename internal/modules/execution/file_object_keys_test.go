// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package execution

import (
	"slices"
	"testing"
)

// fileObjectBaseKeys is the key set that every shared file metadata object
// has (docs/output/record-schema.md, "File metadata object").
var fileObjectBaseKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid", "owner_user", "owner_group",
	"device", "inode", "link_count", "logical_size", "flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

// fileObjectOptionalKeys are the keys that a file object may also have.
var fileObjectOptionalKeys = []string{
	"modified_time_error", "changed_time_error", "accessed_time_error", "birth_time_error",
	"symlink_target", "symlink_target_error", "sha1",
}

// assertFileObject fails when value is not a file metadata object: a map with
// every base key, no key outside the base and optional keys, and the given
// source.
func assertFileObject(t *testing.T, name string, value any, source string) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%s = %T (%v), want a file object map", name, value, value)
	}
	for _, key := range fileObjectBaseKeys {
		if _, exists := object[key]; !exists {
			t.Errorf("%s has no %q key; object=%v", name, key, object)
		}
	}
	for key := range object {
		if !slices.Contains(fileObjectBaseKeys, key) && !slices.Contains(fileObjectOptionalKeys, key) {
			t.Errorf("%s has key %q outside the file object key set; object=%v", name, key, object)
		}
	}
	if got := object["source"]; got != source {
		t.Errorf("%s source = %v, want %q", name, got, source)
	}
	return object
}
