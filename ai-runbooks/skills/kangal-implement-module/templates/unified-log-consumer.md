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
	st := newExampleStatus(envelope, fn)
	handle, err := run.UnifiedLog(exampleName)
	if err != nil {
		return st.Finish(ctx, fmt.Errorf("acquire unified log handle: %w", err))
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
			addExampleRawLine(data, item)
			eventTimeDesc = "collection_time (malformed log line)"
			if item.RawEvidence().Truncated {
				data["evidence_partial"] = true          // the provider line limit kept only a prefix (OUT-5)
				st.Add("malformed_truncated_skipped", 1) // sets partial
			} else {
				st.Add("malformed_emitted", 1) // OUT-7: the raw line is kept in full; not partial
			}
		} else {
			data["entry"] = item.Fields() // caller-owned copy
		}
		// Emit the record whole. The output writer splits a large record with
		// no loss (BOUNDS): no record-size check, no own chunking.
		return st.Emit(newExampleRecord(envelope, "", "", eventTime, eventTimeDesc, data))
	})
	// A provider failure arrives in summary with a nil err (OUT-7).
	if err != nil && ctx.Err() == nil && !errors.As(err, new(*collection.SinkError)) {
		err = fmt.Errorf("consume unified log: %w", err)
	}
	if err == nil { // an error return's zero summary is not a count
		st.AddUnifiedLogSummary(handle.Query(), summary)
	}
	return st.Finish(ctx, err)
}

// addExampleRawLine keeps the raw line that the provider gives, per OUT-6.
// item.Raw() is read-only: the complete line, or its prefix when RawEvidence
// reports that the provider's line limit cut it, with the complete length and
// SHA-1.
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
```

This variant also uses `crypto/sha1`, `encoding/base64`, `encoding/hex`
and `unicode/utf8`. The provider's line limit is in
[Unified Log streaming](../../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming).

When the specification excludes routed items from the module's scope, the module
must count each filtered item in an `_excluded` status counter. It must never drop
an item silently. This is a [FIELD](../../../references/kangal-module-conventions.md#field-field-naming) rule; an
`_excluded` counter does not set `partial`
([OUT-4](../../../references/kangal-module-conventions.md#out-4-terminal-status-record)).

A module that declares `UnifiedLogInterestSudoCommands` receives
`UnifiedLogItemGap` controls on a broad query only
([Unified Log streaming](../../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming)).
On a combined query, or a query with one focused interest, the module receives
the malformed line itself. Emit its record and count it as above (OUT-7). Add
both malformed counters at 0 in `newExampleStatus` for this variant.

Switch on `item.Kind()` at the top of the callback. Emit no record for a gap.
Count it in a `_skipped` counter: part of a held notice can be lost, so the
counter sets `partial`:

```go
if item.Kind() == collection.UnifiedLogItemGap {
	st.Add("gaps_skipped", 1) // part of a held notice can be lost
	return nil
}
```

`st.AddUnifiedLogSummary` writes the
[OUT-4](../../../references/kangal-module-conventions.md#out-4-terminal-status-record)
query and summary keys and a failed phase
([OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)).
Call it only when `Consume` returned a nil error. Do not copy these keys by
hand.
Use `UnifiedLogInterestAll` only when the module needs
the complete retained log. The contract is
[Unified Log streaming](../../../references/kangal-collection-orchestration/unified-log.md#unified-log-streaming)
and [pitfall A5](../../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts).
