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

Test entry, trailer, malformed, large-line, source-phase failure, callback
and cancellation behaviour through this handle. For a `sudo_commands` consumer,
also test a gap control on a broad query (the last test below). Make sure that
it emits no record and counts the gap in `gaps_skipped`, which sets `partial`.
Also test that a malformed line counts in `malformed_emitted`, which does not set `partial`. Assert source-global and routed counters separately.

A malformed item is still emitted with `parse_error` and the
`raw_line*` keys of `addExampleRawLine`. It has no `evidence_partial`, because
the record keeps the complete line ([OUT-6](../../../references/kangal-module-conventions.md#out-6-raw-evidence),
[OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)). A line over 1 MiB is
emitted whole in one record, with no `_truncated` key and no `evidence_chunk`
record: the output writer splits a large record with no loss
([BOUNDS](../../../references/kangal-module-conventions.md#bounds-limits)).

The golden values are computed outside the module. Imports: `bytes`,
`crypto/sha1`, `encoding/base64`, `encoding/hex`, `slices`, `strings`.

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

func TestExampleStreamKeepsLargeUnifiedLogLineWhole(t *testing.T) {
	long := strings.Repeat("a", 1<<20) // with the JSON around it, the line is over 1 MiB
	malformed := []byte(`{"eventMessage":"` + long)
	wellFormed := []byte(`{"eventMessage":"` + long + `"}`)
	tests := []struct {
		name   string
		kind   collection.UnifiedLogItemKind
		fields map[string]any
		raw    []byte
		pe     string
	}{
		{"malformed", collection.UnifiedLogItemMalformed, nil, malformed, "unexpected end of JSON input"},
		{"well-formed", collection.UnifiedLogItemEntry, map[string]any{"eventMessage": long}, wellFormed, ""},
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
			// BOUNDS: one whole record, no evidence_chunk. The output writer
			// splits it.
			if got, want := exampleKinds(recs), []string{"<record_kind>", "collection_status"}; !slices.Equal(got, want) {
				t.Fatalf("Stream(%d-byte line) record kinds = %v, want %v", len(raw), got, want)
			}
			data := recs[0].Data
			if tt.pe != "" { // OUT-6, OUT-7: the complete line, base64 and printable
				encoded, _ := data["raw_line_base64"].(string)
				got, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil || !bytes.Equal(got, raw) {
					t.Errorf("Stream(%d-byte line) raw_line_base64 = %d bytes, %v, want the whole line", len(raw), len(got), err)
				}
				sum := sha1.Sum(raw)
				for key, want := range map[string]any{
					"raw_line":                 string(raw),
					"raw_line_original_length": len(raw),
					"raw_line_sha1":            hex.EncodeToString(sum[:]),
				} {
					if got := data[key]; got != want {
						t.Errorf("Stream(%d-byte line) %s does not match the whole line", len(raw), key)
					}
				}
			} else {
				entry, _ := data["entry"].(map[string]any)
				if got := entry["eventMessage"]; got != long {
					t.Errorf("Stream(%d-byte line) entry.eventMessage is not the whole value", len(raw))
				}
			}
			for key := range data {
				if strings.HasSuffix(key, "_truncated") || key == "evidence_partial" || key == "evidence_chunked" {
					t.Errorf("Stream(%d-byte line) %s present, want the record whole", len(raw), key)
				}
			}
			if got := recs[1].Data["partial"]; got != false {
				t.Errorf("Stream(%d-byte line) status partial = %v, want false", len(raw), got)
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
