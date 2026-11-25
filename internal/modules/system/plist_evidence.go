// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math"
	"strconv"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/safefile"
)

// decodePlistEvidence decodes raw, the whole bytes of one plist file whose
// SHA-1 is digest, and writes the artifact-retention keys of field to data
// (BOUNDS, ACQ-4):
//   - a decode failure keeps the bytes with parse_error
//     (safefile.AddUnparsedBytes);
//   - a relaxed-XML retry sets plist_normalized and keeps the bytes;
//   - otherwise <field>_sha1 and <field>_original_length.
//
// checkRoot, when not nil, rejects a decoded root; its error is a decode
// failure. It returns the decoded object, or the decode failure.
func decodePlistEvidence(data map[string]any, field string, raw []byte, digest string, checkRoot func(any) error) (any, error) {
	object, decodeMode, decodeErr := decodeRawPlist(raw)
	if decodeErr == nil && checkRoot != nil {
		decodeErr = checkRoot(object)
	}
	switch {
	case decodeErr != nil:
		safefile.AddUnparsedBytes(data, field, raw, decodeErr)
		return nil, decodeErr
	case decodeMode != "":
		data["plist_normalized"] = true
		safefile.AddUnparsedBytes(data, field, raw, nil)
	default:
		data[field+"_sha1"] = digest
		data[field+"_original_length"] = len(raw)
	}
	return object, nil
}

// plistArrayRoot rejects a decoded plist root that is not an array.
func plistArrayRoot(object any) error {
	if _, isArray := object.([]any); !isArray {
		return fmt.Errorf("root is %T, not an array", object)
	}
	return nil
}

// plistDictRoot rejects a decoded plist root that is not a dictionary.
func plistDictRoot(object any) error {
	if _, isDict := object.(map[string]any); !isDict {
		return fmt.Errorf("root is %T, not a dictionary", object)
	}
	return nil
}

// addPlistValues writes the decoded plist value object to data[field], with
// the FIELD stand-ins, and their details to data[field+"_values"] when there
// are any.
func addPlistValues(data map[string]any, field string, object any) {
	values := map[string]any{}
	data[field] = plistStandIns(object, "", values)
	if len(values) > 0 {
		data[field+"_values"] = values
	}
}

// decodeRawPlist retries supported relaxed headers on owned bytes only.
// The caller retains the original stream digest and original bytes on failure.
// The pinned plist decoder re-panics with a runtime slice error on some
// malformed binary plists (for example a data object declaring an overflowing
// extended length); a panic would terminate the whole collector, so panics
// are contained as errors and flow into the retained raw-evidence path.
func decodeRawPlist(raw []byte) (object any, decodeMode string, decodeErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			object, decodeMode = nil, ""
			decodeErr = fmt.Errorf("plist decoder panic: %v", recovered)
		}
	}()
	_, err := plist.Unmarshal(raw, &object)
	if err == nil {
		return object, "", nil
	}
	normalized, changed := normalizeXMLHeader(raw)
	if !changed {
		return nil, "", err
	}
	object = nil
	if _, fallbackErr := plist.Unmarshal(normalized, &object); fallbackErr != nil {
		return nil, "", fmt.Errorf("original plist decoder: %w; relaxed Apple XML decoder: %w", err, fallbackErr)
	}
	return object, "relaxed_apple_xml", nil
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

// plistStandIns returns a copy of a decoded plist value that JSON
// can carry (FIELD stand-in rule). Bytes become base64 text, a NaN or
// infinite real becomes its text, and a date becomes its UTC RFC 3339 text.
// values receives the details of each stand-in, keyed by JSON Pointer.
func plistStandIns(value any, pointer string, values map[string]any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			out[key] = plistStandIns(child, pointer+"/"+jsonPointerEscaper.Replace(key), values)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for index, child := range v {
			out[index] = plistStandIns(child, pointer+"/"+strconv.Itoa(index), values)
		}
		return out
	case []byte:
		values[pointer] = map[string]any{"value_type": "bytes", "sha1": sha1Sum(v), "original_length": len(v)}
		return base64.StdEncoding.EncodeToString(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			values[pointer] = map[string]any{"value_type": "float", "error": "out of range"}
			return strconv.FormatFloat(v, 'g', -1, 64)
		}
	case float32:
		if f := float64(v); math.IsNaN(f) || math.IsInf(f, 0) {
			values[pointer] = map[string]any{"value_type": "float", "error": "out of range"}
			return strconv.FormatFloat(f, 'g', -1, 32)
		}
	case time.Time:
		date := v.UTC()
		if year := date.Year(); year < 0 || year > 9999 {
			values[pointer] = map[string]any{"value_type": "date", "error": "out of range"}
		}
		return date.Format(time.RFC3339Nano)
	}
	return value
}
