// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package browsertest holds test helpers of the browser modules.
package browsertest

import (
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

// RequireFileObject checks that value is a shared file metadata object
// (collection.FileObject) for path, with the stat source source and the
// object type objectType, and returns it. An empty source or objectType
// accepts any value. The object must have every key of the fixed key set,
// and only the conditional keys besides them.
func RequireFileObject(t testing.TB, value any, path, source, objectType string) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("file object = %#v (%T), want a map", value, value)
	}
	for key := range collection.FileObjectNotObserved(path) {
		if _, present := object[key]; !present {
			t.Errorf("file object %v has no key %q", object, key)
		}
	}
	base := collection.FileObjectNotObserved(path)
	for key := range object {
		if _, fixed := base[key]; fixed {
			continue
		}
		switch {
		case key == "symlink_target", key == "symlink_target_error", key == "sha1", strings.HasSuffix(key, "_time_error"):
		default:
			t.Errorf("file object %v has the extra key %q", object, key)
		}
	}
	if object["path"] != path {
		t.Errorf("file object path = %v, want %q", object["path"], path)
	}
	if source != "" && object["source"] != source {
		t.Errorf("file object source = %v, want %q", object["source"], source)
	}
	if objectType != "" && object["object_type"] != objectType {
		t.Errorf("file object object_type = %v, want %q", object["object_type"], objectType)
	}
	_, hasTarget := object["symlink_target"]
	if hasTarget != (object["object_type"] == "symlink") {
		t.Errorf("file object %v: symlink_target present = %v, want it only for a symlink", object, hasTarget)
	}
	return object
}

// RequireNoKeys checks that data has none of keys. The old stat keys must
// not stay outside the file object.
func RequireNoKeys(t testing.TB, data map[string]any, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, present := data[key]; present {
			t.Errorf("data has the key %q (%v), want it only inside the file object", key, data[key])
		}
	}
}
