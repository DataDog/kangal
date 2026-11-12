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
	stats := &exampleStats{sourceErrors: map[string]string{}}
	handle, err := run.Filesystem(exampleName)
	if err != nil {
		return finalizeExample(ctx, fn, envelope, stats, nil,
			fmt.Errorf("acquire filesystem handle: %w", err))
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
			// evidence_partial, and in stats (OUT-7).
			// username stays "" unless the specification names its source;
			// consumer roots come from the provider, not ACQ-6.
			username := ""
			eventTime, eventTimeDesc := envelope.collectedAt, "collection_time (<reason>)" // OUT-2, OUT-8
			rec := newExampleRecord(envelope, username, candidate.Path(), eventTime, eventTimeDesc, data)
			return emitExample(fn, stats, rec)
		},
	})
	// A provider failure arrives in summary with a nil err (OUT-7).
	var callbackErr exampleCallbackError
	if err != nil && ctx.Err() == nil && !errors.As(err, &callbackErr) {
		err = fmt.Errorf("consume filesystem: %w", err)
	}
	var observed *collection.FilesystemSummary // nil: an error return's zero summary is not a count
	if err == nil {
		observed = &summary
	}
	return finalizeExample(ctx, fn, envelope, stats, exampleFilesystemStatus(stats, observed), err)
}
```

`exampleFilesystemStatus` is a placeholder the author writes:
`func exampleFilesystemStatus(stats *exampleStats, summary *collection.FilesystemSummary) map[string]any`.
With a nil `summary` (`Consume` returned an error) it returns nil. Otherwise
it returns the summary under the OUT-4 walker keys, and adds each
`summary.Issues` entry through `addExampleIssue` (step 7), setting
`stats.sourceIssuesTruncated` when `summary.IssuesTruncated`. When
`summary.PrepareError` or `summary.WalkError` is set, it records
`prepare: <text>` or `walk: <text>` in `stats.sourceErrors["filesystem"]` and
sets `stats.partial`
([OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)).
It also sets `stats.partial` for any other issue the summary reports
(`summary.IssueCount > summary.SymlinksNotFollowed`; the summary's scope
counters are OUT-4 exceptions).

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
   orchestration contract. npm's top-level manifest mirror and npm-only
   counters are known deviations; do not copy them.
