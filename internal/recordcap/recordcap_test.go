// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package recordcap

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

// Cap bounds the envelope strings, which a data-only guard
// cannot reach, and the stage composes with the data stages.
func TestCapBoundsEnvelope(t *testing.T) {
	huge := strings.Repeat("u", 2<<20)
	atLimit := strings.Repeat("u", PreviewBytes)
	digest := func(s string) map[string]any {
		sum := sha256.Sum256([]byte(s))
		return map[string]any{"length": len(s), "sha256": hex.EncodeToString(sum[:])}
	}
	tests := []struct {
		name      string
		username  string
		path      string
		data      map[string]any
		wantCaps  map[string]any
		wantShort bool
	}{
		{name: "username", username: huge, path: "unified_log", data: map[string]any{},
			wantCaps: map[string]any{"envelope_username": digest(huge)}},
		{name: "source path", username: "alice", path: huge, data: map[string]any{},
			wantCaps: map[string]any{"envelope_source_path": digest(huge)}},
		{name: "short envelope", username: "alice", path: "unified_log", data: map[string]any{"k": "v"}, wantShort: true},
		{name: "envelope at the preview limit", username: atLimit, path: atLimit, data: map[string]any{"k": "v"}, wantShort: true},
		{name: "envelope and data both oversized", username: huge, path: huge,
			data:     map[string]any{"raw_message": strings.Repeat("d", 2<<20)},
			wantCaps: map[string]any{"envelope_username": digest(huge), "envelope_source_path": digest(huge)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := types.Record{Module: "test", Category: "test", Tool: "kangal", EventTimeDesc: "desc",
				SourcePath: tt.path, Hostname: "host", Username: tt.username, Data: tt.data}
			wantUser, wantPath := tt.username, tt.path
			Cap(&rec)
			line, err := rec.JSONLine()
			if err != nil || len(line) > MaxEncodedBytes {
				t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, MaxEncodedBytes)
			}
			if tt.wantShort {
				if rec.Username != wantUser || rec.SourcePath != wantPath {
					t.Errorf("short envelope changed: %q/%q", rec.Username, rec.SourcePath)
				}
				if _, ok := rec.Data["size_capped_fields"]; ok || rec.Data["evidence_partial"] != nil {
					t.Errorf("size_capped_fields/evidence_partial = %v/%v, want absent", rec.Data["size_capped_fields"], rec.Data["evidence_partial"])
				}
				return
			}
			capped, _ := rec.Data["size_capped_fields"].(map[string]any)
			for key, want := range tt.wantCaps {
				if !maps.Equal(capped[key].(map[string]any), want.(map[string]any)) {
					t.Errorf("size_capped_fields[%s] = %v, want %v", key, capped[key], want)
				}
			}
			if _, ok := tt.wantCaps["envelope_username"]; ok && len(rec.Username) > PreviewBytes {
				t.Errorf("Username = %d bytes, want <= %d", len(rec.Username), PreviewBytes)
			}
			if _, ok := tt.wantCaps["envelope_source_path"]; ok && len(rec.SourcePath) > PreviewBytes {
				t.Errorf("SourcePath = %d bytes, want <= %d", len(rec.SourcePath), PreviewBytes)
			}
			if rec.Data["evidence_partial"] != true {
				t.Errorf("evidence_partial = %v, want true", rec.Data["evidence_partial"])
			}
		})
	}
}
