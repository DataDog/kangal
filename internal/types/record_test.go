// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package types

import (
	"encoding/json"
	"testing"
)

func TestJSONLine(t *testing.T) {
	r := NewRecord("x", map[string]any{"k": "v"})
	b, err := r.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if m["module"].(string) != "x" {
		t.Fatalf("bad module: %v", m["module"])
	}
}
