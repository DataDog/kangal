# Shared filesystem consumer

Template for [`kangal-implement-module`](../SKILL.md) step 3.
Load it only for a module of this variant.

For broad discovery covered by the shared walker, declare the exact interest
(the `FilesystemInterest*` constants in `internal/collection/collection.go`):

```go
func (m exampleModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{
			collection.FilesystemInterestIDEArtifacts,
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
	handle, err := run.Filesystem(exampleName)
	if err != nil {
		return st.Finish(ctx, fmt.Errorf("acquire filesystem handle: %w", err))
	}

	summary, err := handle.Consume(ctx, collection.FilesystemCallbacks{
		Candidate: func(candidate collection.FilesystemCandidate) error {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			data := map[string]any{
				"record_kind":            "<record_kind>",
				"filesystem_observation": candidate.ObservationData(),
			}
			// Open, read and parse the candidate here (ACQ-2), adding its
			// fields to data; record a failure inline, as <stage>_error with
			// evidence_partial, and count it with st.Add and st.Issue (OUT-7).
			// A decode failure with the raw bytes kept in full has no
			// evidence_partial and counts in unparsed_count. A candidate out
			// of scope by design goes through st.Excluded.
			// username stays "" unless the specification names its source;
			// consumer roots come from the provider, not ACQ-6.
			username := ""
			eventTime, eventTimeDesc := envelope.collectedAt, "collection_time (<reason>)" // OUT-2, OUT-8
			rec := newExampleRecord(envelope, username, candidate.Path(), eventTime, eventTimeDesc, data)
			return st.Emit(rec)
		},
	})
	// A provider failure arrives in summary with a nil err (OUT-7).
	if err != nil && ctx.Err() == nil && !errors.As(err, new(*collection.SinkError)) {
		err = fmt.Errorf("consume filesystem: %w", err)
	}
	if err == nil { // an error return's zero summary is not a count
		st.AddFilesystemSummary(summary)
	}
	return st.Finish(ctx, err)
}
```

`st.AddFilesystemSummary` writes the OUT-4 walker key set. It merges
`summary.Issues` into `source_issues` and `summary.IssueCount` into
`source_issue_count`. It records `summary.PrepareError` or
`summary.WalkError` as `prepare: <text>` or `walk: <text>` in
`source_errors["filesystem"]`
([OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)).
It sets `partial` when the summary reports more issues than
`summary.SymlinksNotFollowed`; the summary's scope counters are OUT-4
exceptions. Do not copy any of these keys by hand.

Author steps; the contract is
[Darwin filesystem streaming](../../../references/kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming)
and [pitfall A6](../../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts):

1. Put the complete `candidate.ObservationData()` map on every record made
   from a candidate. Use `candidate.Metadata()` for module checks. Do not
   depend on candidate order or retain the candidate.
2. The walker only discovers and observes. The module owns the no-follow open,
   the before/after identity checks, parsing, and SHA-1 over bytes it read
   ([ACQ-2](../../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths)).
3. A broad inventory consumer sets `FilesystemCallbacks.CoverageError` and
   emits every coverage failure as a record.
4. Git-hooks, npm and timeline consumers follow their sections of the
   orchestration contract. npm's top-level manifest mirror is a known
   deviation; do not copy it.
