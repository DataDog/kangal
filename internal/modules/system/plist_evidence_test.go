// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"encoding/base64"
	"reflect"
	"testing"
	"time"
)

func TestDecodePlistEvidenceKeys(t *testing.T) {
	const strict = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Name</key><string>fixture</string></dict></plist>`
	const relaxed = `<?xml version=1.0 encoding=UTF-8?>
<plist version=1.0><dict><key>Name</key><string>fixture</string></dict></plist>`
	const arrayRoot = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><string>fixture</string></array></plist>`
	tests := []struct {
		name      string
		raw       string
		checkRoot func(any) error
		wantErr   string
		wantKeys  map[string]any
	}{
		{name: "decoded", raw: strict, wantKeys: map[string]any{
			"field_sha1": sha1Sum([]byte(strict)), "field_original_length": len(strict),
		}},
		{name: "relaxed retry", raw: relaxed, wantKeys: map[string]any{
			"plist_normalized": true, "field_base64": base64.StdEncoding.EncodeToString([]byte(relaxed)),
			"field_sha1": sha1Sum([]byte(relaxed)), "field_original_length": len(relaxed),
		}},
		{name: "decode failure", raw: "not a plist", wantKeys: map[string]any{
			"field_base64": base64.StdEncoding.EncodeToString([]byte("not a plist")),
			"field_sha1":   sha1Sum([]byte("not a plist")), "field_original_length": len("not a plist"),
		}},
		{name: "root rejected", raw: arrayRoot, checkRoot: plistDictRoot, wantErr: "root is []interface {}, not a dictionary", wantKeys: map[string]any{
			"field_base64": base64.StdEncoding.EncodeToString([]byte(arrayRoot)),
			"field_sha1":   sha1Sum([]byte(arrayRoot)), "field_original_length": len(arrayRoot),
			"parse_error": "root is []interface {}, not a dictionary",
		}},
		{name: "root accepted", raw: arrayRoot, checkRoot: plistArrayRoot, wantKeys: map[string]any{
			"field_sha1": sha1Sum([]byte(arrayRoot)), "field_original_length": len(arrayRoot),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := map[string]any{}
			raw := []byte(tt.raw)
			object, err := decodePlistEvidence(data, "field", raw, sha1Sum(raw), tt.checkRoot)
			if tt.name == "decode failure" {
				// The decoder text belongs to howett.net/plist; the record
				// keeps it verbatim as parse_error.
				if err == nil || object != nil || data["parse_error"] != err.Error() {
					t.Fatalf("decode failure: object = %v, err = %v, parse_error = %v; want nil object and parse_error equal to err", object, err, data["parse_error"])
				}
				delete(data, "parse_error")
			} else if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr || object != nil {
					t.Fatalf("err = %v, object = %v; want %q and nil object", err, object, tt.wantErr)
				}
			} else if err != nil || object == nil {
				t.Fatalf("err = %v, object = %v; want nil error and a decoded object", err, object)
			}
			if !reflect.DeepEqual(data, tt.wantKeys) {
				t.Errorf("data = %v, want %v", data, tt.wantKeys)
			}
		})
	}
}

func TestAddPlistValues(t *testing.T) {
	data := map[string]any{}
	addPlistValues(data, "field", map[string]any{"name": "fixture"})
	if !reflect.DeepEqual(data, map[string]any{"field": map[string]any{"name": "fixture"}}) {
		t.Errorf("data without stand-ins = %v, want only field", data)
	}

	data = map[string]any{}
	date := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	addPlistValues(data, "field", map[string]any{"blob": []byte{0, 255}, "date": date})
	want := map[string]any{
		"field": map[string]any{"blob": "AP8=", "date": "2024-01-02T03:04:05Z"},
		"field_values": map[string]any{
			"/blob": map[string]any{"value_type": "bytes", "sha1": sha1Sum([]byte{0, 255}), "original_length": 2},
		},
	}
	if !reflect.DeepEqual(data, want) {
		t.Errorf("data = %v, want %v", data, want)
	}
}
