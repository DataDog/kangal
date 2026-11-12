# Unified Log consumer

Template for [`kangal-implement-module`](../SKILL.md) step 3.
Load it only for a module of this variant.

```go
func (m exampleModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		UnifiedLog: []collection.UnifiedLogInterest{
			collection.UnifiedLogInterestConnectedDevices,
		},
	}
}

func (m exampleModule) Stream(
	ctx context.Context,
	run *collection.Run,
	fn func(types.Record) error,
) error {
	envelope := newExampleEnvelope(run)
	stats := &exampleStats{sourceErrors: map[string]string{}}
	handle, err := run.UnifiedLog(exampleName)
	if err != nil {
		return finalizeExample(ctx, fn, envelope, stats, nil,
			fmt.Errorf("acquire unified log handle: %w", err))
	}

	summary, err := handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		// Emit every routed item; this template filters none.
		data := map[string]any{"record_kind": "<record_kind>"}
		eventTime, eventTimeDesc := envelope.collectedAt, "collection_time (<reason>)" // OUT-2, OUT-8
		if pe := item.ParseError(); pe != "" {
			data["parse_error"] = pe
			data["evidence_partial"] = true // OUT-7
			addExampleRawLine(data, item)
			eventTimeDesc = "collection_time (malformed log line)"
			stats.parseErrors++
			stats.partial = true
		} else {
			data["entry"] = item.Fields() // caller-owned copy
		}
		rec := newExampleRecord(envelope, "", "", eventTime, eventTimeDesc, data)
		return emitExampleLogRecord(ctx, fn, stats, rec, item)
	})
	// A provider failure arrives in summary with a nil err (OUT-7).
	var callbackErr exampleCallbackError
	if err != nil && ctx.Err() == nil && !errors.As(err, &callbackErr) {
		err = fmt.Errorf("consume unified log: %w", err)
	}
	var observed *collection.UnifiedLogSummary // nil: an error return's zero summary is not a count
	if err == nil {
		observed = &summary
	}
	return finalizeExample(ctx, fn, envelope, stats,
		exampleUnifiedLogStatus(stats, handle.Query(), observed), err)
}

const (
	maxExampleRecordBytes = 920 << 10 // BOUNDS encoded record size
	maxExampleChunkBytes  = 192 << 10 // BOUNDS chunk size, raw bytes
)

// addExampleRawLine keeps an item's raw line per OUT-6. item.Raw() is
// read-only: the complete line, or its prefix up to the provider's line limit
// when RawEvidence reports a cut, with the complete length and SHA-1.
func addExampleRawLine(data map[string]any, item collection.UnifiedLogItem) {
	raw := item.Raw()
	data["raw_line_base64"] = base64.StdEncoding.EncodeToString(raw)
	if utf8.Valid(raw) {
		data["raw_line"] = string(raw)
	}
	if info := item.RawEvidence(); info.Truncated {
		data["raw_line_truncated"] = true
		data["raw_line_original_length"] = info.OriginalLength
		data["raw_line_sha1"] = info.OriginalSHA1
		return
	}
	sum := sha1.Sum(raw)
	data["raw_line_original_length"] = len(raw)
	data["raw_line_sha1"] = hex.EncodeToString(sum[:])
}

// emitExampleLogRecord emits rec whole when its JSON line fits the BOUNDS
// record size (pitfall A9). Otherwise the parent keeps the line's length,
// SHA-1 and evidence_id, without the decoded entry or the printable twin, and
// raw_line_base64 follows in evidence_chunk records (OUT-6).
func emitExampleLogRecord(
	ctx context.Context,
	fn func(types.Record) error,
	stats *exampleStats,
	rec types.Record,
	item collection.UnifiedLogItem,
) error {
	if line, err := rec.JSONLine(); err == nil && len(line) <= maxExampleRecordBytes {
		return emitExample(fn, stats, rec)
	}
	addExampleRawLine(rec.Data, item)
	if entry, ok := rec.Data["entry"]; ok { // BOUNDS: an omitted decoded structure is marked
		if b, err := json.Marshal(entry); err == nil {
			rec.Data["entry_encoded_length"] = len(b)
		}
		rec.Data["entry_truncated"] = true
	}
	for _, key := range []string{"entry", "raw_line", "raw_line_base64"} {
		delete(rec.Data, key) // the chunks carry the line
	}
	raw := item.Raw()
	count := max(1, (len(raw)+maxExampleChunkBytes-1)/maxExampleChunkBytes)
	id := fmt.Sprintf("%s-%d", rec.Data["raw_line_sha1"], stats.recordsEmitted)
	rec.Data["evidence_chunked"] = true
	rec.Data["evidence_id"] = id
	if err := emitExample(fn, stats, rec); err != nil {
		return err
	}
	for i := range count {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		chunk := rec
		chunk.Data = map[string]any{
			"record_kind":          "evidence_chunk",
			"evidence_chunked":     true,
			"evidence_id":          id,
			"raw_line_chunk_index": i,
			"raw_line_chunk_count": count,
			"raw_line_base64": base64.StdEncoding.EncodeToString(
				raw[i*maxExampleChunkBytes : min(len(raw), (i+1)*maxExampleChunkBytes)]),
		}
		if err := emitExample(fn, stats, chunk); err != nil {
			return err
		}
		stats.chunksEmitted++
	}
	return nil
}
```

This variant also uses `crypto/sha1`, `encoding/base64`, `encoding/hex`,
`encoding/json` and `unicode/utf8`. The provider's line limit is in
[Unified Log streaming](../../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming).

When the specification excludes routed items from the module's scope, the module
must count each filtered item in a `_skipped` status counter. It must never drop
an item silently. This is a [FIELD](../../../references/kangal-module-conventions.md#field-field-naming) rule and an
[OUT-4](../../../references/kangal-module-conventions.md#out-4-terminal-status-record) `partial` exception.

A module that declares `UnifiedLogInterestSudoCommands` receives
`UnifiedLogItemGap` controls on a broad query only
([Unified Log streaming](../../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming)).
On a combined query, or a query with one focused interest, the module receives
the malformed line itself. Emit its record. Then mark the held state as partial.

Switch on `item.Kind()` at the top of the callback. Emit no record for a gap.
Mark the state the module holds across that position as partial:

```go
switch item.Kind() {
case collection.UnifiedLogItemGap:
	stats.partial = true // part of a held notice can be lost
	return nil
case collection.UnifiedLogItemMalformed:
	stats.partial = true // the line can belong to a held notice
}
```

`exampleUnifiedLogStatus` is a placeholder the author writes:
`func exampleUnifiedLogStatus(stats *exampleStats, query collection.UnifiedLogQuery, summary *collection.UnifiedLogSummary) map[string]any`.
It returns the [OUT-4](../../../references/kangal-module-conventions.md#out-4-terminal-status-record) query keys (`query_scope`, `query_end`, `invocation`)
and, unless `summary` is nil (`Consume` returned an error), the OUT-4 summary
keys. When a phase error field is set, it records `<phase>: <text>` (`prepare`,
`start`, `read` or `wait`) in `stats.sourceErrors["unified_log"]` and sets
`stats.partial` ([OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)); `stderr_truncated` also sets `stats.partial` (OUT-4).
Use `UnifiedLogInterestAll` only when the module needs
the complete retained log. The contract is
[Unified Log streaming](../../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming)
and [pitfall A5](../../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts).
