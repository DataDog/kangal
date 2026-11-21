# Planned Unified Log Consumers

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a module of this variant.

Install a typed handle; never an empty run or a private command fallback. The
fake follows the provider contract in
[Planned Resource Fixtures](../SKILL.md#planned-resource-fixtures).
Imports: `context`.

```go
type exampleUnifiedLogFake struct {
	query   collection.UnifiedLogQuery
	items   []collection.UnifiedLogItem
	summary collection.UnifiedLogSummary
}

func (f *exampleUnifiedLogFake) Query() collection.UnifiedLogQuery {
	return f.query
}

func (f *exampleUnifiedLogFake) Consume(
	ctx context.Context,
	fn func(collection.UnifiedLogItem) error,
) (collection.UnifiedLogSummary, error) {
	for _, item := range f.items {
		if err := context.Cause(ctx); err != nil {
			return collection.UnifiedLogSummary{}, err
		}
		if err := fn(item); err != nil {
			return collection.UnifiedLogSummary{}, err
		}
	}
	if err := context.Cause(ctx); err != nil {
		return collection.UnifiedLogSummary{}, err
	}
	return f.summary, nil // UnifiedLogSummary holds no slices, so it has no Clone.
}

// newExampleUnifiedLogRun installs handle for m's declared Unified Log interest.
// opts carries any lazy-service handles m.Plan() also declares.
func newExampleUnifiedLogRun(
	t *testing.T,
	m exampleModule,
	handle collection.UnifiedLogHandle,
	opts ...collection.RunOption,
) *collection.Run {
	t.Helper()
	handles, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{m.Name(): handle})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles(%q) error = %v", m.Name(), err)
	}
	return newExampleRun(t, m, append([]collection.RunOption{handles}, opts...)...)
}
```

Test entry, trailer, malformed, oversized-line, source-phase failure, callback
and cancellation behaviour through this handle. For a `sudo_commands` consumer,
also test a gap control on a broad query (the last test below). Make sure that
it emits no record and counts the gap in `gaps_skipped`, which sets `partial`.
Also test that a malformed line counts in `malformed_emitted`, which does not set `partial`. Assert source-global and routed counters separately.

A malformed item is still emitted with `parse_error` and the
`raw_line*` keys of `addExampleRawLine`. It has no `evidence_partial`, because
the record keeps the complete line ([OUT-6](../../../references/kangal-module-conventions.md#out-6-raw-evidence),
[OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)). An oversized line is chunked (pitfall A9),
and a well-formed one also marks its dropped `entry` with `entry_truncated` and
`entry_encoded_length` ([BOUNDS](../../../references/kangal-module-conventions.md#bounds-limits)).

The golden values are computed outside the module. Imports: `bytes`,
`crypto/sha1`, `encoding/base64`, `encoding/hex`, `maps`, `slices`, `strings`.

```go
func TestExampleStreamKeepsMalformedUnifiedLogItem(t *testing.T) {
	const line = `{"eventMessage":` // a cut-off JSON line
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, []byte(line),
		"unexpected end of JSON input", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem(malformed %q) error = %v", line, err)
	}
	m := exampleModule{}
	fake := &exampleUnifiedLogFake{
		items:   []collection.UnifiedLogItem{item},
		summary: collection.UnifiedLogSummary{SourceLines: 1, SourceMalformed: 1, RoutedLines: 1, RoutedMalformed: 1},
	}
	recs, err := exampleStreamRecords(t, m, newExampleUnifiedLogRun(t, m, fake))
	if err != nil {
		t.Fatalf("Stream(malformed %q) error = %v", line, err)
	}
	if got, want := exampleKinds(recs), []string{"<record_kind>", "collection_status"}; !slices.Equal(got, want) {
		t.Fatalf("Stream(malformed %q) record kinds = %v, want %v", line, got, want)
	}
	exampleVerifyRecord(t, line, recs[0], "", "collection_time (malformed log line)")
	for key, want := range map[string]any{
		"parse_error":              "unexpected end of JSON input",
		"raw_line_base64":          "eyJldmVudE1lc3NhZ2UiOg==",
		"raw_line_sha1":            "61b7a54e9c472d579a01877263e9f6605be8fad0",
		"raw_line_original_length": 16,
		"raw_line":                 line, // valid UTF-8, so the printable form is kept too
	} {
		if got := recs[0].Data[key]; got != want {
			t.Errorf("Stream(malformed %q) %s = %v, want %v", line, key, got, want)
		}
	}
	for key, want := range map[string]any{"malformed_emitted": 1, "evidence_partial_emitted": 0, "partial": false} {
		if got := recs[1].Data[key]; got != want {
			t.Errorf("Stream(malformed %q) status %s = %v, want %v", line, key, got, want)
		}
	}
	for _, key := range []string{"raw_line_truncated", "evidence_partial"} { // OUT-7: the complete line is kept
		if _, ok := recs[0].Data[key]; ok {
			t.Errorf("Stream(malformed %q) %s present, want absent", line, key)
		}
	}
}

func TestExampleStreamChunksOversizedUnifiedLogLine(t *testing.T) {
	long := strings.Repeat("a", 1<<20) // over the BOUNDS encoded record size
	malformed := []byte(`{"eventMessage":"` + long)
	wellFormed := []byte(`{"eventMessage":"` + long + `"}`)
	tests := []struct {
		name   string
		kind   collection.UnifiedLogItemKind
		fields map[string]any
		raw    []byte
		pe     string
		want   map[string]any // parent keys beyond the chunking ones
	}{
		{"malformed", collection.UnifiedLogItemMalformed, nil, malformed, "unexpected end of JSON input",
			map[string]any{"parse_error": "unexpected end of JSON input"}}, // OUT-7: the chunks keep the complete line
		{"well-formed", collection.UnifiedLogItemEntry, map[string]any{"eventMessage": long}, wellFormed, "",
			// BOUNDS: the JSON encoding of fields is the same bytes as the line.
			map[string]any{"entry_truncated": true, "entry_encoded_length": len(wellFormed)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.raw
			item, err := collection.NewUnifiedLogItem(tt.kind, tt.fields, raw, tt.pe, collection.UnifiedLogRawEvidence{})
			if err != nil {
				t.Fatalf("NewUnifiedLogItem(%d-byte line) error = %v", len(raw), err)
			}
			m := exampleModule{}
			summary := collection.UnifiedLogSummary{SourceLines: 1, RoutedLines: 1}
			if tt.pe != "" {
				summary.SourceMalformed, summary.RoutedMalformed = 1, 1
			}
			fake := &exampleUnifiedLogFake{items: []collection.UnifiedLogItem{item}, summary: summary}
			recs, err := exampleStreamRecords(t, m, newExampleUnifiedLogRun(t, m, fake))
			if err != nil {
				t.Fatalf("Stream(%d-byte line) error = %v", len(raw), err)
			}
			const chunks = 6 // BOUNDS chunk size: ceil((1<<20 + 17 or 19 bytes) / (192 << 10))
			if len(recs) != chunks+2 || !exampleIsStatus(recs[chunks+1]) {
				t.Fatalf("Stream(%d-byte line) record kinds = %v, want parent, %d evidence_chunk, status", len(raw), exampleKinds(recs), chunks)
			}
			parent := recs[0].Data
			sum := sha1.Sum(raw)
			want := map[string]any{
				"evidence_chunked":         true,
				"raw_line_original_length": len(raw),
				"raw_line_sha1":            hex.EncodeToString(sum[:]),
			}
			maps.Copy(want, tt.want)
			for key, want := range want {
				if got := parent[key]; got != want {
					t.Errorf("Stream(%d-byte line) parent %s = %v, want %v", len(raw), key, got, want)
				}
			}
			// OUT-6: chunked, no printable twin. The chunks keep the complete
			// line, so no evidence_partial (OUT-4, OUT-7).
			absent := []string{"entry", "raw_line", "raw_line_base64", "evidence_partial"}
			if tt.pe != "" {
				absent = append(absent, "entry_truncated")
			}
			for _, key := range absent {
				if _, ok := parent[key]; ok {
					t.Errorf("Stream(%d-byte line) parent %s present, want absent", len(raw), key)
				}
			}
			var joined []byte
			for i, rec := range recs[:chunks+1] {
				if line, err := rec.JSONLine(); err != nil || len(line) > maxExampleRecordBytes {
					t.Errorf("Stream(%d-byte line) record %d JSONLine() = %d bytes, %v, want <= %d bytes", len(raw), i, len(line), err, maxExampleRecordBytes)
				}
				if i == 0 {
					continue
				}
				for key, want := range map[string]any{
					"record_kind":          "evidence_chunk",
					"evidence_id":          parent["evidence_id"],
					"raw_line_chunk_index": i - 1,
					"raw_line_chunk_count": chunks,
				} {
					if got := rec.Data[key]; got != want {
						t.Errorf("Stream(%d-byte line) chunk %d %s = %v, want %v", len(raw), i-1, key, got, want)
					}
				}
				encoded, _ := rec.Data["raw_line_base64"].(string)
				part, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil {
					t.Fatalf("Stream(%d-byte line) chunk %d raw_line_base64 decode error = %v", len(raw), i-1, err)
				}
				joined = append(joined, part...)
			}
			if !bytes.Equal(joined, raw) {
				t.Errorf("Stream(%d-byte line) joined chunks = %d bytes, want the %d-byte line", len(raw), len(joined), len(raw))
			}
			if got := recs[chunks+1].Data["chunks_emitted"]; got != chunks {
				t.Errorf("Stream(%d-byte line) status chunks_emitted = %v, want %d", len(raw), got, chunks)
			}
		})
	}
}
```

```go
func TestExampleStreamGapControlEmitsNoRecord(t *testing.T) {
	gap, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemGap, nil, nil, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem(gap) error = %v", err)
	}
	m := exampleModule{}
	fake := &exampleUnifiedLogFake{
		items:   []collection.UnifiedLogItem{gap},
		summary: collection.UnifiedLogSummary{SourceLines: 1, UnroutableMalformed: 1},
	}
	recs, err := exampleStreamRecords(t, m, newExampleUnifiedLogRun(t, m, fake))
	if err != nil {
		t.Fatalf("Stream(gap) error = %v", err)
	}
	if got, want := exampleKinds(recs), []string{"collection_status"}; !slices.Equal(got, want) {
		t.Fatalf("Stream(gap) record kinds = %v, want %v", got, want)
	}
	for key, want := range map[string]any{"partial": true, "gaps_skipped": 1} {
		if got := recs[0].Data[key]; got != want {
			t.Errorf("Stream(gap) status %s = %v, want %v", key, got, want)
		}
	}
}
```

Provider-owned behavior is in
[Required validation](../../../references/kangal-collection-orchestration/validation.md#required-validation).
