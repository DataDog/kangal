// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"errors"
	"testing"
)

func TestFlattenErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want []string
	}{
		{
			name: "nil error returns nil",
			err:  nil,
			want: nil,
		},
		{
			name: "single error returns one-element slice",
			err:  errors.New("boom"),
			want: []string{"boom"},
		},
		{
			name: "joined errors returns all individual error strings",
			err:  errors.Join(errors.New("first"), errors.New("second"), errors.New("third")),
			want: []string{"first", "second", "third"},
		},
		{
			name: "nested joins flatten recursively",
			err: errors.Join(
				errors.Join(errors.New("a"), errors.New("b")),
				errors.New("c"),
				errors.Join(errors.New("d"), errors.Join(errors.New("e"), errors.New("f"))),
			),
			want: []string{"a", "b", "c", "d", "e", "f"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FlattenErrors(tt.err)
			if len(got) != len(tt.want) {
				t.Fatalf("FlattenErrors() = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("FlattenErrors()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestNewStartedManifest(t *testing.T) {
	const collectionID = "test-collection-id"
	requested := []string{"mod_a", "mod_b"}
	resolved := []string{"mod_a"}
	manifestErrors := []string{"mod_b: unknown_module"}

	rec := NewStartedManifest(collectionID, requested, resolved, manifestErrors)

	if rec.Module != ManifestModule {
		t.Errorf("Module = %q, want %q", rec.Module, ManifestModule)
	}
	if rec.Category != ManifestCategory {
		t.Errorf("Category = %q, want %q", rec.Category, ManifestCategory)
	}
	if rec.CollectionID != collectionID {
		t.Errorf("CollectionID = %q, want %q", rec.CollectionID, collectionID)
	}
	if status, _ := rec.Data["status"].(string); status != StatusStarted {
		t.Errorf("data.status = %q, want %q", status, StatusStarted)
	}
	if got, ok := rec.Data["requested_modules"].([]string); !ok || !stringSlicesEqual(got, requested) {
		t.Errorf("data.requested_modules = %v, want %v", rec.Data["requested_modules"], requested)
	}
	if got, ok := rec.Data["resolved_modules"].([]string); !ok || !stringSlicesEqual(got, resolved) {
		t.Errorf("data.resolved_modules = %v, want %v", rec.Data["resolved_modules"], resolved)
	}
	if got, ok := rec.Data["errors"].([]string); !ok || !stringSlicesEqual(got, manifestErrors) {
		t.Errorf("data.errors = %v, want %v", rec.Data["errors"], manifestErrors)
	}
}

func TestNewFinalManifest(t *testing.T) {
	const collectionID = "test-collection-id"
	requested := []string{"mod_a", "mod_b"}
	resolved := []string{"mod_a"}
	manifestErrors := []string{"mod_b: unknown_module"}
	successful := []string{"mod_a"}
	failed := []string{}
	unresolved := []string{"mod_b"}
	counts := map[string]int{"mod_a": 3}
	const totalRecords = 3
	const status = StatusCompleted

	rec := NewFinalManifest(collectionID, status, requested, resolved, manifestErrors, totalRecords, successful, failed, unresolved, counts)

	if rec.Module != ManifestModule {
		t.Errorf("Module = %q, want %q", rec.Module, ManifestModule)
	}
	if rec.Category != ManifestCategory {
		t.Errorf("Category = %q, want %q", rec.Category, ManifestCategory)
	}
	if rec.CollectionID != collectionID {
		t.Errorf("CollectionID = %q, want %q", rec.CollectionID, collectionID)
	}
	if got, _ := rec.Data["status"].(string); got != status {
		t.Errorf("data.status = %q, want %q", got, status)
	}
	if got, _ := rec.Data["total_records"].(int); got != totalRecords {
		t.Errorf("data.total_records = %v, want %v", rec.Data["total_records"], totalRecords)
	}
	if got, ok := rec.Data["completed_modules"].([]string); !ok || !stringSlicesEqual(got, successful) {
		t.Errorf("data.completed_modules = %v, want %v", rec.Data["completed_modules"], successful)
	}
	if got, ok := rec.Data["failed_modules"].([]string); !ok || !stringSlicesEqual(got, failed) {
		t.Errorf("data.failed_modules = %v, want %v", rec.Data["failed_modules"], failed)
	}
	if got, ok := rec.Data["unresolved_modules"].([]string); !ok || !stringSlicesEqual(got, unresolved) {
		t.Errorf("data.unresolved_modules = %v, want %v", rec.Data["unresolved_modules"], unresolved)
	}
	if got, ok := rec.Data["module_record_counts"].(map[string]int); !ok || !stringIntMapsEqual(got, counts) {
		t.Errorf("data.module_record_counts = %v, want %v", rec.Data["module_record_counts"], counts)
	}
	if got, ok := rec.Data["errors"].([]string); !ok || !stringSlicesEqual(got, manifestErrors) {
		t.Errorf("data.errors = %v, want %v", rec.Data["errors"], manifestErrors)
	}
}

func TestCloneStrings(t *testing.T) {
	t.Run("nil input returns empty slice", func(t *testing.T) {
		got := cloneStrings(nil)
		if got == nil {
			t.Fatal("cloneStrings(nil) = nil, want non-nil empty slice")
		}
		if len(got) != 0 {
			t.Errorf("cloneStrings(nil) = %v, want empty", got)
		}
	})

	t.Run("non-nil input returns an independent copy", func(t *testing.T) {
		in := []string{"a", "b", "c"}
		got := cloneStrings(in)
		if !stringSlicesEqual(got, in) {
			t.Errorf("cloneStrings(%v) = %v, want equal copy", in, got)
		}
		// Mutating the copy must not affect the original.
		got[0] = "mutated"
		if in[0] != "a" {
			t.Errorf("cloneStrings mutation leaked into original: %v", in)
		}
	})
}

func TestCloneStringIntMap(t *testing.T) {
	t.Run("nil input returns empty map", func(t *testing.T) {
		got := cloneStringIntMap(nil)
		if got == nil {
			t.Fatal("cloneStringIntMap(nil) = nil, want non-nil empty map")
		}
		if len(got) != 0 {
			t.Errorf("cloneStringIntMap(nil) = %v, want empty", got)
		}
	})

	t.Run("non-nil input returns an independent copy", func(t *testing.T) {
		in := map[string]int{"a": 1, "b": 2}
		got := cloneStringIntMap(in)
		if !stringIntMapsEqual(got, in) {
			t.Errorf("cloneStringIntMap(%v) = %v, want equal copy", in, got)
		}
		// Mutating the copy must not affect the original.
		got["a"] = 99
		if in["a"] != 1 {
			t.Errorf("cloneStringIntMap mutation leaked into original: %v", in)
		}
	})
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stringIntMapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
