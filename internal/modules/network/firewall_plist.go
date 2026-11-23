// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"howett.net/plist"
)

// decodeFirewallPlist decodes a plist root of any type (ACQ-4), retrying once
// through the relaxed-XML normalizer. normalized reports a successful retry.
// A decoder panic is returned as an error.
func decodeFirewallPlist(data []byte) (parsed any, normalized bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			parsed, normalized = nil, false
			err = fmt.Errorf("decode plist: decoder panic: %v", recovered)
		}
	}()
	_, decodeErr := plist.Unmarshal(data, &parsed)
	if decodeErr == nil {
		return parsed, false, nil
	}
	relaxed, changed := normalizeXMLHeader(data)
	if !changed {
		return nil, false, fmt.Errorf("decode plist: %w", decodeErr)
	}
	parsed = nil
	if _, retryErr := plist.Unmarshal(relaxed, &parsed); retryErr != nil {
		return nil, false, fmt.Errorf("decode plist: original decoder: %w; relaxed XML normalization decoder: %w", decodeErr, retryErr)
	}
	return parsed, true, nil
}

// jsonPointerEscaper escapes one JSON Pointer reference token (RFC 6901).
var jsonPointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

// walkFirewallPlist replaces each leaf that JSON cannot carry with an
// encodable stand-in (FIELD). Bytes become base64 text. A NaN or infinite
// float becomes its text form. A date outside the years 0-9999 becomes its
// RFC 3339 text. The details of each stand-in go to values, keyed by the JSON
// Pointer of the leaf. All other values stay as they are.
func walkFirewallPlist(value any, pointer string, values map[string]any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = walkFirewallPlist(item, pointer+"/"+jsonPointerEscaper.Replace(key), values)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for index, item := range v {
			out[index] = walkFirewallPlist(item, pointer+"/"+strconv.Itoa(index), values)
		}
		return out
	case []byte:
		sum := sha1.Sum(v)
		values[pointer] = map[string]any{"value_type": "bytes", "sha1": hex.EncodeToString(sum[:]), "original_length": len(v)}
		return base64.StdEncoding.EncodeToString(v)
	case time.Time:
		utc := v.UTC()
		if year := utc.Year(); year < 0 || year > 9999 {
			values[pointer] = map[string]any{"value_type": "date", "error": "out of range"}
		}
		return utc.Format(time.RFC3339Nano)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			values[pointer] = map[string]any{"value_type": "float", "error": "out of range"}
			return strconv.FormatFloat(v, 'g', -1, 64)
		}
		return v
	default:
		return value
	}
}

// The next two functions are copies of system/plist.go and
// system/plugin_bundles.go. Keep them unchanged until a shared helper exists
// (ACQ-4).

// normalizeRelaxedAppleXMLPlist quotes plist header attributes emitted by some
// Apple tooling without XML-required quotes so howett.net/plist can decode them.
func normalizeRelaxedAppleXMLPlist(raw []byte) ([]byte, bool) {
	replacements := [][2][]byte{
		{
			[]byte(`<?xml version=1.0 encoding=UTF-8?>`),
			[]byte(`<?xml version="1.0" encoding="UTF-8"?>`),
		},
		{
			[]byte(`<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>`),
			[]byte(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`),
		},
		{
			[]byte(`<plist version=1.0>`),
			[]byte(`<plist version="1.0">`),
		},
	}

	normalized := raw
	changed := false
	for _, replacement := range replacements {
		next := bytes.ReplaceAll(normalized, replacement[0], replacement[1])
		if !bytes.Equal(next, normalized) {
			changed = true
		}
		normalized = next
	}
	return normalized, changed
}

// Header recovery must not rewrite matching literal text in the plist body.
func normalizeXMLHeader(raw []byte) ([]byte, bool) {
	probe, changed := normalizeRelaxedAppleXMLPlist(raw)
	if !changed {
		return raw, false
	}
	decoder := xml.NewDecoder(bytes.NewReader(probe))
	for {
		token, err := decoder.Token()
		if err != nil {
			return raw, false
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local != "plist" {
			return raw, false
		}
		// The supported repairs insert quotes only. Map the probe header back
		// to its original byte boundary; never use the repaired body as evidence.
		end := 0
		for _, value := range probe[:int(decoder.InputOffset())] {
			if end < len(raw) && value == raw[end] {
				end++
			} else if value != '"' {
				return raw, false
			}
		}
		header, changed := normalizeRelaxedAppleXMLPlist(raw[:end])
		if !changed {
			return raw, false
		}
		return append(header, raw[end:]...), true
	}
}
