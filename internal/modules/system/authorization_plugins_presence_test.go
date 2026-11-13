// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

func TestAuthPlugins_EmptyCLIOriginalRetained(t *testing.T) {
	refs, err := parseAuthorizationRead([]byte(`<plist version="1.0"><dict><key>mechanisms</key><array><string></string></array></dict></plist>`), "fixture.right")
	if err != nil || len(refs) != 1 {
		t.Fatalf("parse = %v/%v", refs, err)
	}
	details := mechanismRefDetails(refs)
	if value, exists := details[0]["raw_entry"]; !exists || value != "" {
		t.Errorf("empty original lost: %v", details)
	}
	var records []types.Record
	w := &authPluginsWalk{stats: &authPluginsStats{}, mechanismRefs: refs, bundleNames: map[string]struct{}{}, fn: func(r types.Record) error { records = append(records, r); return nil }}
	if err := w.emitOrphans(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("orphan records=%d", len(records))
	}
	if value, exists := records[0].Data["raw_entry"]; !exists || value != "" {
		t.Errorf("empty orphan original lost: %v", records[0].Data)
	}
}

func TestAuthPlugins_NegativeSourceOrdinalRetained(t *testing.T) {
	for _, ordinal := range []int64{-1, -7} {
		values := []any{int64(1), int64(2), "fixture.right", float64(1), float64(2), "Missing", "login", int64(1), ordinal}
		ref, _, ok := decodeAuthMapping("fixture", values)
		if !ok {
			t.Fatalf("numeric ordinal %d rejected", ordinal)
		}
		details := mechanismRefDetails([]authMechanismRef{ref})
		if details[0]["ord"] != int(ordinal) {
			t.Errorf("source ord=%d emitted=%v", ordinal, details)
		}
		var records []types.Record
		w := &authPluginsWalk{stats: &authPluginsStats{}, mechanismRefs: []authMechanismRef{ref}, bundleNames: map[string]struct{}{}, fn: func(r types.Record) error { records = append(records, r); return nil }}
		if err := w.emitOrphans(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(records) != 1 || records[0].Data["mechanism_ord"] != int(ordinal) {
			t.Errorf("orphan ordinal %d lost: %v", ordinal, records)
		}
	}
	cli, err := parseAuthorizationRead([]byte(`<plist version="1.0"><dict><key>mechanisms</key><array><string>Missing:login</string></array></dict></plist>`), "fixture.right")
	if err != nil {
		t.Fatal(err)
	}
	if ordinal := mechanismRefDetails(cli)[0]["ord"]; ordinal != 0 {
		t.Errorf("CLI ordinal = %v, want array position 0", ordinal)
	}
}
