// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package types

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"testing"
	"time"
)

// checkSameJSON fails unless JSONLine and StdJSONLine give the same bytes,
// or the same error.
func checkSameJSON(t *testing.T, r Record) {
	t.Helper()
	got, gotErr := r.JSONLine()
	want, wantErr := StdJSONLine(r)
	if (gotErr == nil) != (wantErr == nil) || (gotErr != nil && gotErr.Error() != wantErr.Error()) {
		t.Fatalf("JSONLine error = %v, StdJSONLine error = %v", gotErr, wantErr)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("JSONLine differs from StdJSONLine:\ngot  %s\nwant %s", got, want)
	}
}

type taggedStruct struct {
	Name  string `json:"name"`
	Skip  string `json:"-"`
	Empty int    `json:"empty,omitempty"`
}

type namedString string

type jsonMarshaler struct{}

func (jsonMarshaler) MarshalJSON() ([]byte, error) { return []byte(`{ "m" : "<&>" }`), nil }

type textMarshaler struct{}

func (textMarshaler) MarshalText() ([]byte, error) { return []byte("t\u2028<"), nil }

// manyKeys has more keys than the first key stack of JSONLine, with nested
// maps that grow the stack while their parent map is being appended.
func manyKeys() map[string]any {
	m := map[string]any{}
	for i := range 40 {
		k := strconv.Itoa(i)
		m["k"+k] = map[string]any{"a" + k: map[string]string{"x": k, "y": k}, "b": []any{map[string]any{"z": i}}}
	}
	return m
}

// deep returns data with levels nested maps and slices.
func deep(levels int) map[string]any {
	var v any = "leaf"
	for i := range levels - 1 {
		if i%2 == 0 {
			v = []any{v}
		} else {
			v = map[string]any{"k": v}
		}
	}
	return map[string]any{"k": v}
}

func TestJSONLineMatchesStdJSONLine(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 890, time.UTC)
	far := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		record Record
		err    bool
	}{
		{name: "zero record", record: Record{}},
		{name: "full record", record: Record{
			Module: "m", Category: "c", CollectionID: "id", Hostname: "h", Username: "u",
			Collected: at, EventTime: at.In(time.FixedZone("x", -7*3600-1800)), EventTimeDesc: "d",
			SourcePath: "/p", Tool: "kangal", ToolVersion: "dev", LogLevel: "info", LogMessage: "msg",
			Data: map[string]any{"k": "v"},
		}},
		{name: "empty data map", record: Record{Data: map[string]any{}}},
		{name: "escaped strings", record: Record{SourcePath: "a\"b\\c\n\t\x00\x1f\x7f<>&é", Data: map[string]any{
			"line separators": "\u2028\u2029", "invalid utf-8": "a\xffb\xc3", "html": "<script>&amp;</script>", "backslash": `C:\Users\x`,
			"key \"quoted\"\u2028\xff": "v",
		}}},
		{name: "integers", record: Record{Data: map[string]any{
			"int": -1, "int8": int8(math.MinInt8), "int16": int16(math.MinInt16), "int32": int32(math.MinInt32),
			"int64": int64(math.MinInt64), "uint": uint(math.MaxUint), "uint8": uint8(math.MaxUint8),
			"uint16": uint16(math.MaxUint16), "uint32": uint32(math.MaxUint32), "uint64": uint64(math.MaxUint64),
			"uintptr": uintptr(42), "bool": true, "false": false, "nil": nil,
		}}},
		{name: "numbers", record: Record{Data: map[string]any{
			"empty": json.Number(""), "int": json.Number("-12"), "zero": json.Number("0"),
			"frac": json.Number("1.5e-10"), "exp": json.Number("2E+3"),
		}}},
		{name: "more numbers", record: Record{Data: map[string]any{"neg zero": json.Number("-0"), "zero exp": json.Number("0.0e0")}}},
		{name: "invalid number 01", record: Record{Data: map[string]any{"n": json.Number("01")}}, err: true},
		{name: "invalid number 1.", record: Record{Data: map[string]any{"n": json.Number("1.")}}, err: true},
		{name: "invalid number -", record: Record{Data: map[string]any{"n": json.Number("-")}}, err: true},
		{name: "invalid number .5", record: Record{Data: map[string]any{"n": json.Number(".5")}}, err: true},
		{name: "invalid number +1", record: Record{Data: map[string]any{"n": json.Number("+1")}}, err: true},
		{name: "invalid number 1e+", record: Record{Data: map[string]any{"n": json.Number("1e+")}}, err: true},
		{name: "invalid number 1.5.", record: Record{Data: map[string]any{"n": json.Number("1.5.")}}, err: true},
		{name: "invalid number -01", record: Record{Data: map[string]any{"n": json.Number("-01")}}, err: true},
		{name: "floats", record: Record{Data: map[string]any{"f": 1.5, "big": 1e21, "small": 1e-7, "f32": float32(0.1)}}},
		{name: "NaN", record: Record{Data: map[string]any{"f": math.NaN()}}, err: true},
		{name: "Inf", record: Record{Data: map[string]any{"f": math.Inf(1)}}, err: true},
		{name: "unsupported type", record: Record{Data: map[string]any{"c": make(chan int)}}, err: true},
		{name: "year 0", record: Record{Collected: time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{name: "year 9999", record: Record{EventTime: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)}},
		{name: "year 10000", record: Record{Collected: far}, err: true},
		{name: "negative year", record: Record{EventTime: time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)}, err: true},
		{name: "zone 23:59", record: Record{Collected: at.In(time.FixedZone("x", 24*3600-60))}},
		{name: "zone with seconds", record: Record{Collected: at.In(time.FixedZone("x", -3600-30))}},
		{name: "zone 24h", record: Record{Collected: at.In(time.FixedZone("x", 24*3600))}, err: true},
		{name: "zone -23:59", record: Record{EventTime: at.In(time.FixedZone("x", -24*3600+60))}},
		{name: "zone -24h", record: Record{EventTime: at.In(time.FixedZone("x", -24*3600))}, err: true},
		{name: "time in data", record: Record{Data: map[string]any{"t": at, "zoned": []any{at.In(time.FixedZone("x", 3600))}}}},
		{name: "far time in data", record: Record{Data: map[string]any{"far": []any{far}}}, err: true},
		{name: "typed nils", record: Record{Data: map[string]any{
			"map": map[string]any(nil), "list": []any(nil), "strings": []string(nil),
			"maps": []map[string]any(nil), "string map": map[string]string(nil),
			"bytes": []byte(nil), "ints": []int(nil), "pointer": (*int)(nil),
		}}},
		{name: "empty containers", record: Record{Data: map[string]any{
			"map": map[string]any{}, "list": []any{}, "strings": []string{},
			"maps": []map[string]any{}, "string map": map[string]string{},
		}}},
		{name: "nested containers", record: Record{Data: map[string]any{
			"m":      map[string]any{"b": []any{1, "x\u2028", map[string]any{"z": nil, "a": []string{"q", "\xff"}}}, "a": uint8(1)},
			"maps":   []map[string]any{{"k": json.Number("3")}, nil, {}},
			"labels": map[string]string{"z": "1", "a": "<&>", "\x00": "c"},
			"deep":   []any{[]any{[]any{map[string]any{"x": []map[string]any{{"y": 1.25}}}}}},
		}}},
		{name: "other values", record: Record{Data: map[string]any{
			"bytes": []byte{0, 1, 2, 255}, "struct": taggedStruct{Name: "n", Skip: "s"},
			"named": namedString("<n>"), "ints": []int{1, 2}, "int map": map[string]int{"b": 2, "a": 1},
			"pointer": &taggedStruct{Name: "p"}, "raw": json.RawMessage(`{"a": [1, 2]}`),
		}}},
		{name: "marshalers", record: Record{Data: map[string]any{
			"json": jsonMarshaler{}, "json pointer": &jsonMarshaler{}, "text": textMarshaler{}, "text pointer": &textMarshaler{},
			"text key": map[textMarshaler]int{{}: 1},
		}}},
		{name: "many keys", record: Record{Data: manyKeys()}},
		{name: "deep data", record: Record{Data: deep(maxFastDepth + 1)}},
		{name: "too deep data", record: Record{Data: deep(10001)}, err: true},
		{name: "invalid raw message", record: Record{Data: map[string]any{"raw": json.RawMessage(`{`)}}, err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkSameJSON(t, tt.record)
			if _, err := tt.record.JSONLine(); (err != nil) != tt.err {
				t.Errorf("JSONLine error = %v, want error %v", err, tt.err)
			}
		})
	}
}

func FuzzJSONLine(f *testing.F) {
	f.Add("v", "k", "1", int64(-1), uint64(1))
	f.Add("\u2028\xff\x00\"\\<", "\x7f\u2029", "", int64(math.MinInt64), uint64(math.MaxUint64))
	f.Add("é", "", "-0.5e+7", int64(0), uint64(0))
	f.Add("", "a\nb", "01", int64(1), uint64(2))
	f.Add(`C:\x`, `\`, "1e5", int64(3), uint64(4))
	f.Fuzz(func(t *testing.T, s, key, num string, i int64, u uint64) {
		checkSameJSON(t, Record{
			Module: s, SourcePath: s, LogMessage: key,
			Data: map[string]any{
				key: s, "number": json.Number(num), "int": i, "uint": u,
				"nested": map[string]any{key: []any{s, json.Number(num), int32(i)}},
				"list":   []string{s, key}, "labels": map[string]string{key: s},
				"maps": []map[string]any{{key: i}},
			},
		})
	})
}

// benchRecord is a typical filesystem record.
func benchRecord() Record {
	at := time.Date(2026, 1, 2, 3, 4, 5, 678901234, time.UTC)
	return Record{
		Module: "fsevents", Category: "filesystem", CollectionID: "0123456789abcdef", Hostname: "host", Username: "root",
		Collected: at, EventTime: at, EventTimeDesc: "source journal modification time (not FSEvent occurrence time)",
		SourcePath: "/.fseventsd/0000000010000000", Tool: "kangal", ToolVersion: "dev",
		Data: map[string]any{
			"record_kind": "fsevent", "volume_root": "/", "volume_uuid": "6C1E2B3A-91F0-4D7E-8A2B-0F1E2D3C4B5A",
			"no_log": false, "dls_version": 3, "page_index": 1, "record_offset": int64(12345), "record_length": 99,
			"event_id_hex": "0x00000000000004d2", "path": "/Users/alice/Library/Caches/com.apple.Safari/fsCachedData/0123456789abcdef",
			"event_flags": []string{"created", "modified", "is_file"}, "node_id": int64(77), "dls3_trailing": uint32(5),
			"approximate_time": map[string]any{
				"start_date": "2026-01-01", "end_date": "2026-01-02", "method": "embedded_dated_path",
				"confidence": "low", "uncertainty_days": 2, "exact": false,
			},
		},
	}
}

func BenchmarkJSONLine(b *testing.B) {
	r := benchRecord()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.JSONLine(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStdJSONLine(b *testing.B) {
	r := benchRecord()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := StdJSONLine(r); err != nil {
			b.Fatal(err)
		}
	}
}
