// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package types

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"time"
)

// JSONLine returns r as one compact JSON line. The bytes are the same as
// StdJSONLine(r), for every record: JSONLine appends the common value types
// itself, without reflection, and gives every other value to encoding/json.
// When a value does not encode, a time is outside the range that
// encoding/json accepts, or data nests deeper than maxFastDepth, JSONLine
// returns StdJSONLine(r), so the error is the same too.
func (r Record) JSONLine() ([]byte, error) {
	e := recordEncoder{buf: make([]byte, 0, 1024), keys: make([]string, 0, 32)}
	if !e.record(r) {
		return StdJSONLine(r)
	}
	return e.buf, nil
}

// recordEncoder appends one record to buf. Its methods return false when a
// value does not encode.
type recordEncoder struct {
	buf []byte
	// depth is the number of maps and slices that are being appended.
	depth int
	// keys is a stack of the sorted keys of the maps that are being
	// appended, so that nested maps share one slice.
	keys []string
	// std and stdBuf encode the values that recordEncoder does not append
	// itself. JSONLine makes them only for such a value.
	std    *json.Encoder
	stdBuf *bytes.Buffer
}

// record appends the fields of Record in struct order, with the names and
// omitempty rules of their json tags.
//
// Keep it in step with the Record struct: a new field must be added here.
func (e *recordEncoder) record(r Record) bool {
	e.field(`{"module":`, r.Module)
	e.field(`,"category":`, r.Category)
	e.field(`,"collection_id":`, r.CollectionID)
	e.field(`,"hostname":`, r.Hostname)
	e.field(`,"username":`, r.Username)
	if !e.timeField(`,"collected":`, r.Collected) || !e.timeField(`,"event_time":`, r.EventTime) {
		return false
	}
	e.field(`,"event_time_desc":`, r.EventTimeDesc)
	if r.SourcePath != "" {
		e.field(`,"source_path":`, r.SourcePath)
	}
	e.field(`,"tool":`, r.Tool)
	e.field(`,"tool_version":`, r.ToolVersion)
	if r.LogLevel != "" {
		e.field(`,"level":`, r.LogLevel)
	}
	if r.LogMessage != "" {
		e.field(`,"message":`, r.LogMessage)
	}
	e.buf = append(e.buf, `,"data":`...)
	if !object(e, r.Data, e.value) {
		return false
	}
	e.buf = append(e.buf, '}')
	return true
}

// field appends a JSON name with its colon, and a string value.
func (e *recordEncoder) field(name, s string) {
	e.buf = append(e.buf, name...)
	e.string(s)
}

// timeField appends a JSON name and a time as time.Time.MarshalJSON does. A year
// outside [0,9999] or a zone offset of 24 hours or more does not encode.
func (e *recordEncoder) timeField(name string, t time.Time) bool {
	_, offset := t.Zone()
	if y := t.Year(); y < 0 || y > 9999 || offset <= -24*3600 || offset >= 24*3600 {
		return false
	}
	e.buf = append(e.buf, name...)
	e.buf = append(e.buf, '"')
	e.buf = t.AppendFormat(e.buf, time.RFC3339Nano)
	e.buf = append(e.buf, '"')
	return true
}

// string appends s as a JSON string. A string with only printable ASCII
// other than '"' and '\' needs no escape; encoding/json encodes every other
// string, so control characters, U+2028, U+2029 and invalid UTF-8 get its
// escapes.
func (e *recordEncoder) string(s string) {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			e.stdValue(s) // A string always encodes.
			return
		}
	}
	e.buf = append(e.buf, '"')
	e.buf = append(e.buf, s...)
	e.buf = append(e.buf, '"')
}

// value appends one data value. The switch matches exact types; a named type
// (other than json.Number) goes to encoding/json, which can call its
// methods.
func (e *recordEncoder) value(v any) bool {
	switch x := v.(type) {
	case nil:
		e.buf = append(e.buf, "null"...)
	case string:
		e.string(x)
	case bool:
		e.buf = strconv.AppendBool(e.buf, x)
	case int:
		e.buf = strconv.AppendInt(e.buf, int64(x), 10)
	case int8:
		e.buf = strconv.AppendInt(e.buf, int64(x), 10)
	case int16:
		e.buf = strconv.AppendInt(e.buf, int64(x), 10)
	case int32:
		e.buf = strconv.AppendInt(e.buf, int64(x), 10)
	case int64:
		e.buf = strconv.AppendInt(e.buf, x, 10)
	case uint:
		e.buf = strconv.AppendUint(e.buf, uint64(x), 10)
	case uint8:
		e.buf = strconv.AppendUint(e.buf, uint64(x), 10)
	case uint16:
		e.buf = strconv.AppendUint(e.buf, uint64(x), 10)
	case uint32:
		e.buf = strconv.AppendUint(e.buf, uint64(x), 10)
	case uint64:
		e.buf = strconv.AppendUint(e.buf, x, 10)
	case uintptr:
		e.buf = strconv.AppendUint(e.buf, uint64(x), 10)
	case json.Number:
		switch {
		case x == "":
			e.buf = append(e.buf, '0')
		case validNumber(string(x)):
			e.buf = append(e.buf, x...)
		default:
			return false
		}
	case map[string]any:
		return object(e, x, e.value)
	case map[string]string:
		return object(e, x, e.stringValue)
	case []any:
		return array(e, x, e.value)
	case []map[string]any:
		return array(e, x, func(m map[string]any) bool { return object(e, m, e.value) })
	case []string:
		return array(e, x, e.stringValue)
	default:
		return e.stdValue(v)
	}
	return true
}

// maxFastDepth is the nesting depth above which a record goes to
// StdJSONLine. encoding/json fails above 10000 levels and detects a map that
// contains itself after 1000, so the fallback gives its error for both.
const maxFastDepth = 1000

// object appends a map with its keys in sorted order, as encoding/json
// does, and elem for each value. A nil map is null.
func object[V any](e *recordEncoder, m map[string]V, elem func(V) bool) bool {
	if m == nil {
		e.buf = append(e.buf, "null"...)
		return true
	}
	if e.depth++; e.depth > maxFastDepth {
		return false
	}
	start := len(e.keys)
	for k := range m {
		e.keys = append(e.keys, k)
	}
	// A nested map can grow e.keys into a new array; keys keeps the old one.
	keys := e.keys[start:]
	slices.Sort(keys)
	e.buf = append(e.buf, '{')
	for i, k := range keys {
		if i > 0 {
			e.buf = append(e.buf, ',')
		}
		e.string(k)
		e.buf = append(e.buf, ':')
		if !elem(m[k]) {
			return false
		}
	}
	e.buf = append(e.buf, '}')
	e.keys = e.keys[:start]
	e.depth--
	return true
}

// array appends a slice with elem for each element. A nil slice is null.
func array[T any](e *recordEncoder, list []T, elem func(T) bool) bool {
	if list == nil {
		e.buf = append(e.buf, "null"...)
		return true
	}
	if e.depth++; e.depth > maxFastDepth {
		return false
	}
	e.buf = append(e.buf, '[')
	for i, v := range list {
		if i > 0 {
			e.buf = append(e.buf, ',')
		}
		if !elem(v) {
			return false
		}
	}
	e.buf = append(e.buf, ']')
	e.depth--
	return true
}

// stringValue is string in the element-function form that object and array
// take.
func (e *recordEncoder) stringValue(s string) bool {
	e.string(s)
	return true
}

// stdValue appends v as encoding/json encodes it in a record: compact and
// without HTML escapes.
func (e *recordEncoder) stdValue(v any) bool {
	if e.std == nil {
		e.stdBuf = new(bytes.Buffer)
		e.std = json.NewEncoder(e.stdBuf)
		e.std.SetEscapeHTML(false)
	}
	e.stdBuf.Reset()
	if e.std.Encode(v) != nil {
		return false
	}
	e.buf = append(e.buf, bytes.TrimSuffix(e.stdBuf.Bytes(), []byte{'\n'})...)
	return true
}

// validNumber reports whether s is a JSON number: an optional minus, an
// integer part without leading zeros, an optional fraction and an optional
// exponent.
func validNumber(s string) bool {
	digits := func() bool {
		n := len(s)
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
		return len(s) < n
	}
	if s != "" && s[0] == '-' {
		s = s[1:]
	}
	if s != "" && s[0] == '0' {
		s = s[1:]
	} else if !digits() {
		return false
	}
	if s != "" && s[0] == '.' {
		s = s[1:]
		if !digits() {
			return false
		}
	}
	if s != "" && (s[0] == 'e' || s[0] == 'E') {
		s = s[1:]
		if s != "" && (s[0] == '+' || s[0] == '-') {
			s = s[1:]
		}
		if !digits() {
			return false
		}
	}
	return s == ""
}
