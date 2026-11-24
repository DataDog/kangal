// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"slices"
	"testing"
)

// fileObjectKeys are the keys that every file metadata object has (record
// schema, "File metadata object").
var fileObjectKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid",
	"owner_user", "owner_group", "device", "inode", "link_count", "logical_size",
	"flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

// optionalFileObjectKeys are the keys that a file object has only in some
// cases.
var optionalFileObjectKeys = map[string]bool{
	"symlink_target": true, "symlink_target_error": true, "sha1": true,
	"modified_time_error": true, "changed_time_error": true,
	"accessed_time_error": true, "birth_time_error": true,
}

// requireFileObject returns data[key] as a file object. It fails the test
// when the object does not have exactly the file object keys, or when its
// path or source is not the given value.
func requireFileObject(t *testing.T, data map[string]any, key, path, source string) map[string]any {
	t.Helper()
	object, ok := data[key].(map[string]any)
	if !ok {
		t.Fatalf("data[%q] = %#v (%T), want a file object", key, data[key], data[key])
	}
	for _, name := range fileObjectKeys {
		if _, present := object[name]; !present {
			t.Errorf("data[%q] has no %q key: %#v", key, name, object)
		}
	}
	for name := range object {
		if !optionalFileObjectKeys[name] && !slices.Contains(fileObjectKeys, name) {
			t.Errorf("data[%q] has extra key %q: %#v", key, name, object)
		}
	}
	if object["path"] != path || object["source"] != source {
		t.Errorf("data[%q] path, source = %v, %v, want %q, %q", key, object["path"], object["source"], path, source)
	}
	return object
}

// forbidStatKeys fails the test when data has a stat key outside a file
// object.
func forbidStatKeys(t *testing.T, data map[string]any, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, present := data[key]; present {
			t.Errorf("data has stat key %q outside the file object: %#v", key, data[key])
		}
	}
}
