// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"testing"
)

func TestAuthPlugins_RawBinaryIsLossless(t *testing.T) {
	original := []byte{0xff, 0, 'x'}
	value, ok := authRawValue(original).(map[string]any)
	if !ok {
		t.Fatal("raw binary is not a labeled map")
	}
	encoded, ok := value["base64"].(string)
	if !ok {
		t.Fatal("binary base64 missing")
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || !bytes.Equal(decoded, original) || value["length"] != len(original) {
		t.Fatalf("binary bytes lost: decoded=%x error=%v value=%v", decoded, err, value)
	}
	if _, err := json.Marshal(value); err != nil {
		t.Fatal(err)
	}
}

func TestAuthPlugins_IntegerConversionRejectsOverflow(t *testing.T) {
	for _, value := range []float64{math.Inf(1), math.Inf(-1), math.NaN(), 1e300, -1e300, 0x1p63, 0.5} {
		if _, ok := authDBInt(value); ok {
			t.Errorf("integer conversion accepted %g", value)
		}
	}
	if value, ok := authDBInt(-0x1p63); !ok || value != math.MinInt64 {
		t.Errorf("valid lower integer bound lost")
	}
}

func TestAuthPlugins_NullProjectionRemainsEvidence(t *testing.T) {
	values := []any{int64(1), int64(2), "right", nil, float64(1), "plugin", "mechanism", int64(1), int64(0)}
	_, evidence, complete := decodeAuthMapping("fixture", values)
	if complete {
		t.Error("NULL source value cannot silently disappear into a complete reference")
	}
	raw, ok := evidence["raw_values"].(map[string]any)
	if !ok {
		t.Fatal("selected raw values missing")
	}
	if value, exists := raw["right_created"]; !exists || value != nil {
		t.Errorf("NULL original lost: %v", raw)
	}
	if len(raw) != len(values) {
		t.Errorf("projection fields lost: %v", raw)
	}
	if _, err := json.Marshal(evidence); err != nil {
		t.Fatal(err)
	}
}

func TestAuthPlugins_BinaryProjectionDoesNotBecomeText(t *testing.T) {
	values := []any{int64(1), int64(2), "right", float64(1), float64(1), []byte{0xff, 0}, "mechanism", int64(1), int64(0)}
	_, evidence, complete := decodeAuthMapping("fixture", values)
	if complete {
		t.Error("BLOB plugin value must not be misrepresented as TEXT")
	}
	if _, err := json.Marshal(evidence); err != nil {
		t.Fatal(err)
	}
}
