# Zero-plan module

Template for [`kangal-implement-module`](../SKILL.md) step 3.
Load it only for a module of this variant.

This variant replaces the step 2 struct with one that has the seam.

```go
type exampleModule struct {
	fixtureRoot string // ACQ-8 test seam set only by tests; "" reads from "/"
}

func (m exampleModule) Stream(
	ctx context.Context,
	run *collection.Run,
	fn func(types.Record) error,
) error {
	envelope := newExampleEnvelope(run)
	st := newExampleStatus(envelope, fn)
	err := m.collect(ctx, envelope, st)
	return st.Finish(ctx, err)
}

// root is the ACQ-8 seam: tests set fixtureRoot, production reads "/".
func (m exampleModule) root() string {
	if m.fixtureRoot != "" {
		return m.fixtureRoot
	}
	return "/"
}

// collect acquires, parses and emits each artifact under m.root().
func (m exampleModule) collect(
	ctx context.Context,
	envelope exampleEnvelope,
	st *collection.Status,
) error {
	path := filepath.Join(m.root(), "<artifact path>")
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	// Open and parse path here (ACQ-2), adding its fields to data; record an
	// item failure inline, as <stage>_error with evidence_partial, count it
	// with st.Add and st.Issue (OUT-7). A decode failure with the raw bytes
	// kept in full has no evidence_partial and counts in unparsed_count. An
	// absent artifact is st.Add("artifacts_excluded", 1).
	data := map[string]any{
		"record_kind": "<record_kind>",
		"source_path": path,
	}
	eventTime, eventTimeDesc := envelope.collectedAt, "collection_time (<reason>)" // OUT-2, OUT-8
	rec := newExampleRecord(envelope, "", path, eventTime, eventTimeDesc, data)
	return st.Emit(rec)
}
```

The author completes `collect`: it loops over every artifact, checks
`ctx` in loops (ACQ-8), and sends every record, including partial and error
records ([OUT-7](../../../references/kangal-module-conventions.md#out-7-errors-as-evidence)),
through `st.Emit`, and returns an `st.Emit` error at once. Every item it
does not emit is counted in the status (`st.Add`, `st.Issue`). A whole
source that fails (a directory, a command with no usable output, a file that
is the only source) goes through `st.SourceFailure(source, path, stage, err)`,
which writes the `collection_error` record and the `source_errors` entry. A
path that exists but is out of scope by design goes through
`st.Excluded(counter, path, reason)`.
Every artifact path starts at `m.root()`. This variant also uses
`path/filepath`.
