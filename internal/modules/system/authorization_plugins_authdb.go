// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"unicode/utf8"
)

// The auth.db projection is decoded field by field instead of through typed
// Scan destinations: a damaged row then keeps every readable selected value,
// its mapping IDs, and per-field diagnostics instead of being discarded whole.

// authRawValue renders one raw SQLite column value for durable evidence.
// Values JSON cannot represent (byte slices, non-finite floats) get an
// explicit, lossless labeled representation instead of being dropped.
func authRawValue(v any) any {
	switch t := v.(type) {
	case nil:
		return nil
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return map[string]any{"value": strconv.FormatFloat(t, 'g', -1, 64), "value_encoding": "non-finite-float"}
		}
		return t
	case []byte:
		return map[string]any{"base64": base64.StdEncoding.EncodeToString(t), "hex": hex.EncodeToString(t), "length": len(t), "value_encoding": "bytes"}
	case string:
		if !utf8.ValidString(t) {
			return map[string]any{"base64": base64.StdEncoding.EncodeToString([]byte(t)), "length": len(t), "value_encoding": "invalid-utf8-text"}
		}
		return t
	default:
		return v
	}
}

// authDBText decodes a SQLite TEXT value. nil means the joined side is absent
// and is reported separately, not as a conversion error.
func authDBText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, utf8.ValidString(t)
	default:
		return "", false
	}
}

// authDBFloat decodes a SQLite numeric value into a CFAbsoluteTime float.
func authDBFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int64:
		return float64(t), true
	default:
		return 0, false
	}
}

// authDBInt decodes a SQLite numeric value into an integer, rejecting floats
// that would lose precision.
func authDBInt(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case float64:
		if !math.IsNaN(t) && !math.IsInf(t, 0) && t >= -0x1p63 && t < 0x1p63 && t == math.Trunc(t) {
			return int64(t), true
		}
		return 0, false
	default:
		return 0, false
	}
}

// authFieldError describes one value that is present but not decodable,
// including its lossless raw rendering.
func authFieldError(name string, v any) string {
	return fmt.Sprintf("%s: %v (%T) is not a decodable auth.db value", name, authRawValue(v), v)
}

// decodeAuthMapping decodes one raw auth.db mechanisms_map row (the 9
// selected projection columns in order) field by field. It returns the decoded
// reference only when both join sides are present and every selected field
// decoded; otherwise ok is false and the evidence map preserves every readable
// value, the raw undecodable values, the absent join sides, and per-field
// errors — without ever classifying the row as a proven orphan.
func decodeAuthMapping(source string, values []any) (authMechanismRef, map[string]any, bool) {
	ref := authMechanismRef{}
	e := map[string]any{"source": source}
	keys := []string{"mapping_r_id", "mapping_m_id", "right", "right_created", "right_modified", "plugin", "mechanism", "privileged", "ord"}
	raw := make(map[string]any, len(keys))
	for i, key := range keys {
		raw[key] = authRawValue(values[i])
	}
	e["raw_values"] = raw
	var missing, fieldErrors []string
	for _, i := range []int{3, 4, 6, 7} {
		present := values[2] != nil
		if i >= 6 {
			present = values[5] != nil
		}
		if present && values[i] == nil {
			fieldErrors = append(fieldErrors, keys[i]+": NULL selected value retained in raw_values")
		}
	}

	if id, ok := authDBInt(values[0]); ok {
		e["mapping_r_id"] = id
	} else {
		fieldErrors = append(fieldErrors, authFieldError("mapping_r_id", values[0]))
	}
	if id, ok := authDBInt(values[1]); ok {
		e["mapping_m_id"] = id
	} else {
		fieldErrors = append(fieldErrors, authFieldError("mapping_m_id", values[1]))
	}

	if values[2] == nil {
		missing = append(missing, "right")
	} else if name, ok := authDBText(values[2]); ok {
		ref.right = name
		e["right"] = name
	} else {
		fieldErrors = append(fieldErrors, authFieldError("right", values[2]))
	}
	if values[3] != nil {
		if v, ok := authDBFloat(values[3]); ok {
			ref.rightCreated = v
			e["right_created"] = cfaTimeField(v)
		} else {
			e["right_created"] = authRawValue(values[3])
			fieldErrors = append(fieldErrors, authFieldError("right_created", values[3]))
		}
	}
	if values[4] != nil {
		if v, ok := authDBFloat(values[4]); ok {
			ref.rightModified = v
			e["right_modified"] = cfaTimeField(v)
		} else {
			e["right_modified"] = authRawValue(values[4])
			fieldErrors = append(fieldErrors, authFieldError("right_modified", values[4]))
		}
	}

	if values[5] == nil {
		missing = append(missing, "mechanism")
	} else if plugin, ok := authDBText(values[5]); ok {
		ref.plugin = plugin
		e["plugin"] = plugin
	} else {
		fieldErrors = append(fieldErrors, authFieldError("plugin", values[5]))
	}
	if values[6] == nil {
		// A NULL param on an existing mechanism row keeps the registration
		// with an empty mechanism name; the NULL itself stays visible.
		e["mechanism"] = nil
	} else if mechanism, ok := authDBText(values[6]); ok {
		ref.mechanism = mechanism
		e["mechanism"] = mechanism
	} else {
		fieldErrors = append(fieldErrors, authFieldError("mechanism", values[6]))
	}
	if values[7] != nil {
		if privileged, ok := authDBInt(values[7]); ok {
			ref.privileged = privileged != 0
			e["privileged"] = ref.privileged
			if privileged != 0 && privileged != 1 {
				fieldErrors = append(fieldErrors, "privileged: non-boolean numeric value retained in raw_values")
			}
		} else {
			e["privileged"] = authRawValue(values[7])
			fieldErrors = append(fieldErrors, authFieldError("privileged", values[7]))
		}
	}
	if ord, ok := authDBInt(values[8]); ok {
		ref.ord = int(ord)
		ref.hasOrd = true
		e["ord"] = ord
	} else {
		e["ord"] = authRawValue(values[8])
		fieldErrors = append(fieldErrors, authFieldError("ord", values[8]))
	}

	if len(missing) > 0 {
		e["missing"] = missing
	}
	if len(fieldErrors) > 0 {
		e["field_errors"] = fieldErrors
	}
	return ref, e, len(missing) == 0 && len(fieldErrors) == 0
}
