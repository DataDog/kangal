---
name: kangal-test-module
description: Write and run unit tests for a kangal module. Use when the user asks to test a module, write tests, or verify module correctness. This is step 2 in the module development flow after kangal-implement-module.
---

# Test a Kangal Module

## Prerequisites

Read the module under test and these reference test files:

- `ai-runbooks/references/kangal-collection-orchestration.md` — the orchestration contract's core, plus only the provider files its "Which files to read" table names for the module's `Plan()`
- `ai-runbooks/references/kangal-module-conventions.md` — TEST section: one test per behavior or risk, tests for fixes that fail first, and test doubles that follow the real contracts
- `internal/collection/` and its tests — current typed resource constructors and planner-backed test fixtures
- `internal/modules/logs/unifiedlogs_test.go` — typed Unified Log handle fixtures and helper collection pattern
- `internal/modules/system/launchd_test.go` — seam `launchdUserHomes` restored with `t.Cleanup` (ACQ-8 seam form only, not its name; `userHomes` discovery is a known deviation). `testHomeDirs` in `system/tal_apps_relaunch.go` is an existing seam whose name carries no stem; do not copy it
- `internal/registry/registry_test.go` — registry behavior tests
- `internal/types/record_test.go` — record serialization tests

Do not copy older tests that use environment variables to redirect collection
paths; existing environment overrides are known deviations listed in the
[conventions header](../../references/kangal-module-conventions.md), never a fixture pattern.

Test names are `Test<Stem><Behavior>` and package-level test helpers are
named per NAME ([TEST-1](../../references/kangal-module-conventions.md#test-1-structure),
[NAME](../../references/kangal-module-conventions.md#name-identifiers); test
function names are exempt from its three-word preference). The templates below use the `example`/`Example` stem placeholder
and the `exampleName`/`exampleCategory` constants from the `kangal-implement-module`
scaffold; replace them with the module's own. Status expectations match the
shared `collection.Status` helper and that skill's `newExampleStatus`
(`termination`, `partial`, `records_emitted`, `evidence_partial_emitted` and
`source_issue_count` (always present), `chunks_emitted`, `artifacts_excluded`,
`unparsed_count`, `parse_errors`, `read_errors`, the ACQ-6
`accounts_excluded` and `homes_excluded`, `source_errors`, `source_issues`,
`source_issues_truncated`), and envelope checks match its record constructor
built from `newExampleEnvelope(run)`. Check the status record with
`internal/collection/statustest`; do not write your own status checks for
the standard fields.

## Templates by Module Variant

Use the templates for the module's `kangal-implement-module` variant, so every
helper is used:

| Variant | Templates |
|---|---|
| Every variant | Run helpers, `exampleCollect`, `exampleVerifyRecord`, the status contract test, tests 1 and 3 to 7 (this file), and [`templates/stand-in.md`](templates/stand-in.md) when the module decodes plist or SQLite values |
| Zero-plan (sets `fixtureRoot`) | `exampleTempDir`, and the data-source template for each format the module reads: [SQLite](templates/sqlite.md), [plist](templates/plist.md), [JSON](templates/json.md) or [directory](templates/directory.md) |
| Filesystem consumer | `exampleTempDir` and [`templates/filesystem-consumer.md`](templates/filesystem-consumer.md): filesystem fake, `newExampleFilesystemRun`, its happy path; the missing-handle test |
| Unified Log consumer | [`templates/unified-log-consumer.md`](templates/unified-log-consumer.md): Unified Log fake, `newExampleUnifiedLogRun`, the malformed-item and oversized-line tests; the missing-handle test |

Load only the template files the module's row names.

Tests 3 to 7 are written for the zero-plan variant. A consumer never sets
`fixtureRoot`: it replaces the lines from `dir := exampleTempDir(t)` to
`run := newExampleRun(t, m)` with `m := exampleModule{}` and
`run := newExampleFilesystemRun(t, m, fake)` (or `newExampleUnifiedLogRun`).
The fake carries no candidates or items for the status contract test and
test 3 (`artifacts_excluded` is then 0: nothing was absent), at least three for tests 4 to 6, and one per
`exampleWriteEntries` value for test 7.

## Test File Location

Place tests alongside the module source:

```
internal/modules/<category>/<package>/
├── <name>.go
├── common.go
├── <name>_test.go     # ← Tests go here
└── testdata/          # ← Captured binary samples (TEST-1)
```

## Fixture Injection Contract

Point the module at fixtures and fake runners only through the seams in
[ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration); never through
`t.Setenv` or a runtime override (pitfall C1). In the zero-plan templates,
`fixtureRoot` stands for the module's actual seam, and two placeholders stand
for the module's own `write*` fixture helpers (TEST-1), which fail `t` on error:

- `exampleWriteArtifacts(t, dir, n)` writes `n` valid real-format artifacts under `dir`;
- `exampleWriteEntries(t, dir, values...)` writes one real-format artifact whose entries carry `values`.

## Shared Test Helpers

### Run Helpers

Every variant uses these helpers. Imports: `testing`, `time`,
`github.com/DataDog/kangal/internal/collection`,
`github.com/DataDog/kangal/internal/collection/statustest`,
`github.com/DataDog/kangal/internal/types`.

```go
// exampleStartedAt is the run snapshot time. Every data record's Collected
// equals it (OUT-1). The status, collection_error and excluded_entry records
// use the status time, the time Stream starts (OUT-4); statustest checks them.
var exampleStartedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// newExampleRun builds the run from the module's exact m.Plan() (TEST-2,
// pitfall C4). Pass one option per declared handle; a zero-plan module passes none.
func newExampleRun(t *testing.T, m exampleModule, opts ...collection.RunOption) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans(%q) error = %v", m.Name(), err)
	}
	snapshot := collection.NewSnapshot("test-collection", exampleStartedAt, "test-host")
	return collection.NewRun(snapshot, append([]collection.RunOption{plans}, opts...)...)
}

// exampleStreamRecords is the TEST-2 sink. Tests may accumulate records; the
// module itself still emits incrementally.
func exampleStreamRecords(t *testing.T, m exampleModule, run *collection.Run) ([]types.Record, error) {
	t.Helper()
	var records []types.Record
	err := m.Stream(t.Context(), run, func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	return records, err
}

func exampleIsStatus(rec types.Record) bool {
	return rec.Data["record_kind"] == collection.StatusRecordKind // OUT-3
}

// exampleKinds lists each record_kind for failure messages.
func exampleKinds(recs []types.Record) []string {
	kinds := make([]string, 0, len(recs))
	for _, rec := range recs {
		kind, _ := rec.Data["record_kind"].(string)
		kinds = append(kinds, kind)
	}
	return kinds
}
```

### Fixture Directory

Zero-plan and filesystem-consumer tests use this helper. Imports: `path/filepath`.

```go
// exampleTempDir resolves t.TempDir(): /var is a symlink, and ACQ-2 refuses
// symlinked ancestors (TEST-1).
func exampleTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks(t.TempDir()) error = %v", err)
	}
	return dir
}
```

### Collecting Records

Every variant uses this helper for tests 3 and 7.

```go
// exampleCollect streams m on run, fails t on a Stream error or a status
// record that breaks the standard (statustest.Validate), and separates data
// records from status records.
func exampleCollect(t *testing.T, m exampleModule, run *collection.Run) (data, status []types.Record) {
	t.Helper()
	recs, err := exampleStreamRecords(t, m, run)
	if err != nil {
		t.Fatalf("Stream(%s) error = %v", m.Name(), err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("Stream(%s) status record: %v", m.Name(), err)
	}
	for _, rec := range recs {
		switch {
		case exampleIsStatus(rec):
			status = append(status, rec)
		case exampleIsDataRecord(rec):
			data = append(data, rec)
		}
	}
	return data, status
}

// exampleIsDataRecord excludes status, collection_error, excluded_entry and
// evidence_chunk records (OUT-3, OUT-6, OUT-7).
func exampleIsDataRecord(rec types.Record) bool {
	switch rec.Data["record_kind"] {
	case collection.StatusRecordKind, collection.ErrorRecordKind, collection.ExcludedRecordKind, "evidence_chunk":
		return false
	}
	return true
}
```

## Test Patterns by Data Source

### SQLite Database Modules

Template: [`templates/sqlite.md`](templates/sqlite.md).

### Planned Filesystem Consumers

Template: [`templates/filesystem-consumer.md`](templates/filesystem-consumer.md).

### Planned Unified Log Consumers

Template: [`templates/unified-log-consumer.md`](templates/unified-log-consumer.md).

### Plist Modules

Template: [`templates/plist.md`](templates/plist.md).

### JSON/Config Modules

Template: [`templates/json.md`](templates/json.md).

### Directory Enumeration Modules

Template: [`templates/directory.md`](templates/directory.md).

## Required Test Cases

Every module covers the TEST-3 list
([TEST-3](../../references/kangal-module-conventions.md#test-3-what-tests-must-prove)). The
callback and cancellation templates add the `errors` import (and `context`).

### Status contract (required)

Every module has this test, in `status_contract_<module_name>_test.go` in
the module's package. Write it first and watch it fail. The registry
coverage test looks for the `statustest.Completed(t, "<module_name>"` call
([OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record),
[TEST-3](../../references/kangal-module-conventions.md#test-3-what-tests-must-prove)).
Use an empty fixture through the module's existing seam. Add an unexported
seam only when none exists.

```go
func TestExampleStatusContract(t *testing.T) {
	m := exampleModule{fixtureRoot: exampleTempDir(t)} // empty: no artifact; an ACQ-6 module also sets its fake dscl runner
	statustest.Completed(t, "<module_name>", m, newExampleRun(t, m))
	statustest.SinkFailure(t, m, newExampleRun(t, m), 1)
}
```

`Completed` runs `statustest.Validate` and requires `termination:
completed`. `Validate` also checks each `collection_error` record
(`record_kind`, `source`, `error` and an optional `path`; `event_time_desc`
`collection_time (source error)`; `source` is a `source_errors` key), each
`excluded_entry` record (`record_kind`, `path` and `reason`), and that
`evidence_partial_emitted` equals the number of records with
`evidence_partial: true`. Other descriptive keys are allowed in these two
records, from `st.SourceFailureWith` or `st.ExcludedWith`. The keys
`stage`, `kind` and `evidence_partial`, and the standard keys of the other
record kind, are not. `SinkFailure(…, 1)` fails the first callback call, which is the
status record of an empty run, and requires no later call. The registry test
also runs `statustest.Cancelled` and `statustest.RejectAfterCancel` on every
module, with no handles. A consumer passes its fake with no candidates or
items (`newExampleFilesystemRun(t, m, fake)` or `newExampleUnifiedLogRun`).

### 1. Declarative Plan

Imports: `reflect` (the repo has no go-cmp; compare per field).

```go
func TestExamplePlan(t *testing.T) {
	got := exampleModule{}.Plan()
	// The exact plan; the zero value only for a module with no shared requirements.
	want := collection.ModulePlan{}
	if !reflect.DeepEqual(got.Filesystem, want.Filesystem) {
		t.Errorf("Plan().Filesystem = %v, want %v", got.Filesystem, want.Filesystem)
	}
	if !reflect.DeepEqual(got.UnifiedLog, want.UnifiedLog) {
		t.Errorf("Plan().UnifiedLog = %v, want %v", got.UnifiedLog, want.UnifiedLog)
	}
	if !reflect.DeepEqual(got.Lazy, want.Lazy) {
		t.Errorf("Plan().Lazy = %v, want %v", got.Lazy, want.Lazy)
	}
}
```

Run it without fixture injection or host setup. Any filesystem access, host
inspection, logging or subprocess in `Plan` is a defect even if the value
compares equal.

### Planned Resource Fixtures

Every fake follows the real provider contract (TEST-3): a cancellation check
before every delivery, including the terminal summary; a zero summary with
every error; the summary with a nil error on terminal delivery.

A nonzero plan gets exactly its declared typed resources: the filesystem or
Unified Log run helper in the variant's template file, and each lazy service as an option, for example
`opt, err := collection.WithSHA1Handle(fake)` (check `err`) passed to
`newExampleRun(t, m, opt)`. The same applies to `WithCodeSignHandle`,
`WithNotarizationHandle` and `WithBundleHandle`. If the provider has no typed
fixture yet, add it with that provider, not a module-local bypass.

Module tests prove that the module obtains the handle through its accessor
(`run.Filesystem(exampleName)`, `run.SHA1(exampleName)`, …), passes
`t.Context()` and the expected target, carries the result into the record,
consumes live candidates incrementally, surfaces a missing or undeclared handle
with no direct-acquisition fallback, and turns a provider failure in the
terminal summary into a `<phase>: <error>` status entry
([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence)). Provider, planner
and scheduler mechanics are in
[Required validation](../../references/kangal-collection-orchestration/validation.md#required-validation);
do not repeat them in module tests.

A missing handle still produces one status with `termination: failed`, and
`Stream` returns the acquisition error. A Unified Log consumer names the same
test `TestExampleStreamFailsWithoutUnifiedLogHandle`:

```go
func TestExampleStreamFailsWithoutFilesystemHandle(t *testing.T) {
	m := exampleModule{}
	recs, err := exampleStreamRecords(t, m, newExampleRun(t, m)) // plan declared, filesystem handle left out (pass any other declared handle as an option)
	if err == nil {
		t.Errorf("Stream(no handle) error = nil, want the acquisition error")
	}
	if len(recs) != 1 || !exampleIsStatus(recs[0]) {
		t.Fatalf("Stream(no handle) record kinds = %v, want [collection_status]", exampleKinds(recs))
	}
	if got := recs[0].Data["termination"]; got != "failed" {
		t.Errorf("Stream(no handle) status termination = %v, want failed", got)
	}
}
```

### 2. Happy Path and Record Structure

Each happy-path template (this file's and the variant's template file's) calls
this envelope check on its data record
(OUT-1, OUT-2, OUT-3):

```go
// input names the fixture in failure messages; sourcePath is the expected
// SourcePath ("" for a record with no source file) and eventTimeDesc the
// expected EventTimeDesc (OUT-2).
func exampleVerifyRecord(t *testing.T, input string, rec types.Record, sourcePath, eventTimeDesc string) {
	t.Helper()
	kind, _ := rec.Data["record_kind"].(string)
	for _, f := range []struct{ field, got, want string }{
		{"Module", rec.Module, exampleName},
		{"Category", rec.Category, exampleCategory},
		{"Hostname", rec.Hostname, "test-host"},
		{"Tool", rec.Tool, "kangal"},
		{"ToolVersion", rec.ToolVersion, types.Version},
		{"SourcePath", rec.SourcePath, sourcePath},
		{"EventTimeDesc", rec.EventTimeDesc, eventTimeDesc},
		{"record_kind", kind, "<record_kind>"},
	} {
		if f.got != f.want {
			t.Errorf("Stream(%s) record %s = %q, want %q", input, f.field, f.got, f.want)
		}
	}
	if !rec.Collected.Equal(exampleStartedAt) {
		t.Errorf("Stream(%s) record Collected = %v, want %v", input, rec.Collected, exampleStartedAt)
	}
	if rec.EventTime.IsZero() {
		t.Errorf("Stream(%s) record EventTime = %v, want non-zero", input, rec.EventTime)
	}
}
```

### 3. Empty/Missing Artifacts

```go
func TestExampleStreamMissingArtifactCompletes(t *testing.T) {
	dir := exampleTempDir(t) // no artifact files; an ACQ-6 module also sets its fake dscl runner
	m := exampleModule{fixtureRoot: dir}
	run := newExampleRun(t, m)
	data, status := exampleCollect(t, m, run)
	if len(data) != 0 {
		t.Errorf("Stream(missing artifact) data kinds = %v, want none", exampleKinds(data))
	}
	if len(status) != 1 {
		t.Fatalf("Stream(missing artifact) status records = %d, want 1", len(status))
	}
	for key, want := range map[string]any{
		"termination":        "completed",
		"partial":            false,
		"records_emitted":    0,
		"source_issue_count": 0,
		"artifacts_excluded":       1, // one per absent artifact (0 for a consumer); not partial
		"unparsed_count":           0,
		"parse_errors":             0,
		"evidence_partial_emitted": 0,
	} {
		if got := status[0].Data[key]; got != want {
			t.Errorf("Stream(missing artifact) status %s = %v, want %v", key, got, want)
		}
	}
}
```

### 4. First-Call Callback Error

```go
func TestExampleStreamStopsOnFirstCallbackError(t *testing.T) {
	dir := exampleTempDir(t)
	exampleWriteArtifacts(t, dir, 3) // the first callback must be an artifact
	m := exampleModule{fixtureRoot: dir}
	run := newExampleRun(t, m)
	stopErr := errors.New("stop")
	calls := 0
	err := m.Stream(t.Context(), run, func(rec types.Record) error {
		calls++
		if exampleIsStatus(rec) {
			t.Errorf("Stream(3 artifacts) first callback = collection_status, want an artifact record")
		}
		return stopErr
	})
	if !errors.Is(err, stopErr) || !errors.As(err, new(*collection.SinkError)) {
		t.Errorf("Stream(3 artifacts) error = %v, want the *collection.SinkError of %v (ACQ-8)", err, stopErr)
	}
	if calls != 1 {
		t.Errorf("Stream(3 artifacts) callback calls = %d, want 1", calls)
	}
}
```

### 5. Context Cancellation

Follow [OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record) with both
sinks: a permissive one, so only `Stream` can report the cancellation cause, and
one that mirrors production by rejecting every record once the context is done.
Both cancel with a custom cause (TEST-3).

```go
func TestExampleStreamReportsPreCancellation(t *testing.T) {
	dir := exampleTempDir(t)
	exampleWriteArtifacts(t, dir, 3) // an artifact record here is a failure
	m := exampleModule{fixtureRoot: dir}
	run := newExampleRun(t, m)
	stopErr := errors.New("operator stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(stopErr)
	var got []types.Record
	err := m.Stream(ctx, run, func(rec types.Record) error {
		got = append(got, rec)
		return nil // Stream itself, not the callback, must report the cause.
	})
	if !errors.Is(err, stopErr) {
		t.Errorf("Stream(canceled ctx) error = %v, want cause %v", err, stopErr)
	}
	if len(got) != 1 || !exampleIsStatus(got[0]) {
		t.Fatalf("Stream(canceled ctx) record kinds = %v, want [collection_status]", exampleKinds(got))
	}
	if term := got[0].Data["termination"]; term != "cancelled" {
		t.Errorf("Stream(canceled ctx) status termination = %v, want cancelled", term)
	}
}

func TestExampleStreamReturnsCauseToProductionSink(t *testing.T) {
	dir := exampleTempDir(t)
	exampleWriteArtifacts(t, dir, 3)
	m := exampleModule{fixtureRoot: dir}
	run := newExampleRun(t, m)
	stopErr := errors.New("operator stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(stopErr)
	calls := 0
	err := m.Stream(ctx, run, func(rec types.Record) error {
		calls++
		if term := rec.Data["termination"]; !exampleIsStatus(rec) || term != "cancelled" {
			t.Errorf("Stream(canceled ctx) attempt %d kind, termination = %v, %v, want collection_status, cancelled",
				calls, rec.Data["record_kind"], term)
		}
		return ctx.Err() // The CLI sink rejects every record once ctx is done.
	})
	if !errors.Is(err, stopErr) {
		t.Errorf("Stream(canceled ctx) error = %v, want cause %v", err, stopErr)
	}
	if calls != 1 {
		t.Errorf("Stream(canceled ctx) callback attempts = %d, want 1", calls)
	}
}
```

Use an injected seam to assert source work never starts when the module can
check the context first.

### 6. Midstream Rejection

Reject the second record of a fixture with at least three artifacts, with and
without cancellation: no callback, including status, follows the rejection, and
`Stream` returns the `*collection.SinkError` of the callback's own error
without cancellation, and `context.Cause(ctx)` with it
([ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)).
The variants are subtests of one scenario
([TEST-1](../../references/kangal-module-conventions.md#test-1-structure)).

```go
func TestExampleStreamStopsAfterMidstreamRejection(t *testing.T) {
	tests := []struct {
		name   string
		cancel bool
	}{
		{name: "callback error", cancel: false},
		{name: "cancellation", cancel: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := exampleTempDir(t)
			exampleWriteArtifacts(t, dir, 3)
			m := exampleModule{fixtureRoot: dir}
			run := newExampleRun(t, m)
			stopErr := errors.New("stop after first accepted artifact")
			ctx, cancel := context.WithCancelCause(t.Context())
			t.Cleanup(func() { cancel(nil) })
			reject := func() error {
				if !tt.cancel {
					return stopErr
				}
				cancel(stopErr)
				return ctx.Err() // Reject just as the production sink does.
			}
			calls := 0
			err := m.Stream(ctx, run, func(rec types.Record) error {
				calls++
				if exampleIsStatus(rec) {
					t.Errorf("Stream(%s) attempt %d = collection_status, want an artifact record", tt.name, calls)
				}
				if calls == 1 {
					return nil
				}
				return reject()
			})
			if !errors.Is(err, stopErr) {
				t.Errorf("Stream(%s) error = %v, want %v (ACQ-8)", tt.name, err, stopErr)
			}
			if calls != 2 {
				t.Errorf("Stream(%s) callback attempts = %d, want 2", tt.name, calls)
			}
		})
	}
}
```

For held-evidence flushes or scope callbacks, inject cancellation before the
flush, reject its first record, and count attempts the same way.

### 7. Data Completeness (Forensic Soundness)

Apply [OUT-5](../../references/kangal-module-conventions.md#out-5-bounded-values),
[OUT-6](../../references/kangal-module-conventions.md#out-6-raw-evidence),
[OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values) and
[BOUNDS](../../references/kangal-module-conventions.md#bounds-limits). Populate every
source column or key, including NULLs and BLOBs, and add one the parser does not
know (for SQLite, an extra column in `exampleWriteDB`'s `CREATE TABLE`); assert
it is emitted. Also assert that `9007199254740993` round-trips exactly and that
hashes match independently computed values. Imports: `strings`.

```go
// The edge of each OUT-5 value cap the module declares (maxExampleValueBytes
// stands for it). The encoded-record-size edge sets neither evidence_partial
// nor partial: see TestExampleStreamChunksOversizedUnifiedLogLine in
// templates/unified-log-consumer.md.
func TestExampleStreamBoundsValueAtLimit(t *testing.T) {
	tests := []struct {
		name          string
		size          int
		wantTruncated bool
	}{
		{name: "at limit", size: maxExampleValueBytes, wantTruncated: false},
		{name: "one byte over", size: maxExampleValueBytes + 1, wantTruncated: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := exampleTempDir(t)
			exampleWriteEntries(t, dir, strings.Repeat("a", tt.size))
			m := exampleModule{fixtureRoot: dir}
			run := newExampleRun(t, m)
			data, status := exampleCollect(t, m, run)
			if len(data) != 1 || len(status) != 1 {
				t.Fatalf("Stream(%d bytes) data, status records = %d, %d, want 1, 1", tt.size, len(data), len(status))
			}
			for _, key := range []string{"<field>_truncated", "evidence_partial"} {
				if _, got := data[0].Data[key]; got != tt.wantTruncated {
					t.Errorf("Stream(%d bytes) %s present = %t, want %t", tt.size, key, got, tt.wantTruncated)
				}
			}
			if got := status[0].Data["partial"]; got != tt.wantTruncated {
				t.Errorf("Stream(%d bytes) status partial = %v, want %t", tt.size, got, tt.wantTruncated)
			}
		})
	}
}

// OUT-8 vectors and the OUT-2 range rule (pitfall A9).
func TestExampleStreamConvertsTimestamps(t *testing.T) {
	tests := []struct {
		name     string
		raw      string // the value as the source spells it
		wantTime any    // nil: <name>_time is absent
		wantRaw  any    // in the type the source decodes to: an integer stays an integer (OUT-8)
		wantErr  any    // nil: <name>_error is absent
	}{
		// 978307200 (Cocoa epoch in Unix seconds) + 700000000, converted outside the module.
		{name: "cocoa integer seconds", raw: "700000000", wantTime: "2023-03-08T20:26:40Z", wantRaw: int64(700000000)},
		{name: "year above 9999", raw: "1e18", wantRaw: 1e18, wantErr: "out of range"}, // a real stays float64
		{name: "NaN has no year", raw: "nan", wantRaw: "NaN", wantErr: "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := exampleTempDir(t)
			exampleWriteEntries(t, dir, tt.raw)
			m := exampleModule{fixtureRoot: dir}
			run := newExampleRun(t, m)
			data, _ := exampleCollect(t, m, run)
			if len(data) != 1 {
				t.Fatalf("Stream(%s) data records = %d, want 1", tt.raw, len(data))
			}
			for key, want := range map[string]any{
				"<name>_time":  tt.wantTime,
				"<name>_raw":   tt.wantRaw,
				"<name>_error": tt.wantErr,
			} {
				if got := data[0].Data[key]; got != want {
					t.Errorf("Stream(%s) %s = %v, want %v", tt.raw, key, got, want)
				}
			}
		})
	}
}

func TestExampleStreamKeepsEntriesAfterCorruptEntry(t *testing.T) {
	dir := exampleTempDir(t)
	exampleWriteEntries(t, dir, "<valid entry>", "<corrupt entry>", "<valid entry>")
	m := exampleModule{fixtureRoot: dir}
	run := newExampleRun(t, m)
	data, status := exampleCollect(t, m, run)
	if len(data) != 3 || len(status) != 1 {
		t.Fatalf("Stream(corrupt middle entry) data, status records = %d, %d, want 3, 1", len(data), len(status))
	}
	for i, want := range []bool{false, true, false} {
		if _, got := data[i].Data["parse_error"]; got != want {
			t.Errorf("Stream(corrupt middle entry) record %d parse_error present = %t, want %t", i, got, want)
		}
		// OUT-7: the raw bytes of the corrupt entry are kept in full, so no record has evidence_partial.
		if _, got := data[i].Data["evidence_partial"]; got {
			t.Errorf("Stream(corrupt middle entry) record %d evidence_partial present, want absent", i)
		}
	}
	for key, want := range map[string]any{"unparsed_count": 1, "parse_errors": 0, "partial": false} {
		if got := status[0].Data[key]; got != want {
			t.Errorf("Stream(corrupt middle entry) status %s = %v, want %v", key, got, want)
		}
	}
}
```

When the timestamp feeds `EventTime`, the unavailable rows also assert
`EventTime` equals `exampleStartedAt` and `EventTimeDesc` starts with
`collection_time` (OUT-2).

### 8. Registry and Group Membership

Add or update registry tests when module registration, category, package path, or
static group membership changes:

- the module is registered by name
- `Category()` matches the top-level source category
- automatic source groups such as `browser` and `browser/chrome` resolve as expected
- relevant static groups such as `triage` or `forensic/persistence` include the
  module through `internal/registry/registry.go`
- no per-module triage/default-group method is needed

### 9. Domain-Specific Parser Fixtures

Cover pitfalls [D1–D4](../../references/kangal-common-pitfalls.md#d-domain-specific-parser-fixtures):
independent golden vectors (captured bytes or values computed outside the
tested function), a `bplist00` fixture when production artifacts commonly use
it, multi-block/boundary/empty-container/malformed-tail cases, and awkward
grammar cases for hand-rolled source-language parsers. Assert durable evidence
(`record_kind`, `parse_error`, raw bytes, diagnostic records, status counters),
not only returned errors or debug logs.

### 10. Acquisition Rules

Add one table test per acquisition rule the module uses (for ACQ-4, one per
format; [TEST-1](../../references/kangal-module-conventions.md#test-1-structure)), driving fixtures and
fake runners through an
[ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)
seam with inline constants for command output. Each row asserts the durable
record and status evidence:

- **[ACQ-2](../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths)**
  (`TestExampleOpenRefusesSymlinks`): a symlinked artifact (`symlink_target`,
  target not read), a symlinked ancestor (refused and surfaced), and a file
  swapped after its baseline, through a seam (an identity mismatch recorded as
  an integrity issue) when the module has a baseline (an enumerated path or a
  walker candidate; a known path opened by name has only the type check).
- **[ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite)**
  (`TestExampleStagesDatabase`): each staged file's `<file>_sha1` and
  `<file>_original_length` against values computed outside the module, and a
  sidecar whose copy fails (for example a symlinked `-wal`), which fails the
  acquisition with surfaced evidence.
- **[ACQ-4](../../references/kangal-module-conventions.md#acq-4-plist-and-json)**
  (one table test per format the module decodes): a JSON module writes
  `TestExampleTrailingJSON`, a table over `decodeExampleJSON` with one case per
  JSON trailing-data rule, plus a stream row asserting the kept evidence per
  BOUNDS. A plist module writes `TestExampleRetriesRelaxedPlist`: a relaxed-header
  XML plist decodes with `plist_normalized: true` and its raw bytes, and one
  that still fails keeps `parse_error` and its raw bytes.
- **[ACQ-6](../../references/kangal-module-conventions.md#acq-6-users-and-homes)**
  (`TestExampleHomeDiscovery`): the home root at `exampleTempDir(t)` and a fake
  `dscl` runner with four modes: fixed `-plist` output, an error exit, a
  timeout (context deadline) and output over the stdout limit. One case per
  behavior:
  - merged sources: a directory-service home outside `/Users`, and a
    `/Users`-only home with `Username: ""` and a `home_without_account` issue;
  - a multi-valued `NFSHomeDirectory` and a `/var`/`/private/var` pair
    deduplicated, and a shared home kept once with a `shared_home` issue;
  - the first `RecordName` value as `Username`;
  - each `accounts_excluded` case, and `/Users/Shared` and a regular file under
    `/Users` (`.localized`) in `homes_excluded`;
  - a symlinked `/Users` entry, and a directory-service home that is a symlink
    or not a directory, as `source_issues` entries;
  - each failing mode: a `collection_error` with `source: "dscl"`, the
    error text as `<stage>: <error>` and no stdout bytes, a
    `source_errors["dscl"]` entry, and the `/Users` homes collected with
    `Username: ""` and no `home_without_account` issue;
  - `partial` set or not as OUT-4 lists for each case.

## Running Tests

```bash
# Run all tests
make test

# Run specific module tests
go test ./internal/modules/<category>/<package>/... -v

# Run with race detector
go test -race ./internal/modules/<category>/<package>/...

# Run specific test function
go test ./internal/modules/<category>/<package>/... -run 'TestExampleStream' -v
```

## Verification Checklist

Before proceeding to live testing (kangal-live-test-module skill):

- [ ] All test cases pass: `go test ./internal/modules/<category>/<package>/... -v`
- [ ] `Plan()` returns the exact expected declarative `ModulePlan` without host inspection or collection I/O
- [ ] Every test run is built from the module's exact `m.Plan()` with one option per declared handle (TEST-2, pitfall C4); the missing-handle test leaves out exactly one
- [ ] Fakes follow the real provider contract; missing or undeclared resources have no direct-acquisition fallback
- [ ] Provider, planner and scheduler behavior is left to the orchestration [Required validation](../../references/kangal-collection-orchestration/validation.md#required-validation)
- [ ] `TestExampleStatusContract` calls `statustest.Completed` and `statustest.SinkFailure(…, 1)` on an empty fixture, and it failed before the module used `collection.Status`
- [ ] `go test ./internal/registry/ -run StatusContract` passes for the module (`Cancelled`, `RejectAfterCancel`, the `Completed` call)
- [ ] Happy path and record envelope verified through `exampleVerifyRecord`
- [ ] Missing/empty artifact: no error, zero data records, one status with `termination: completed`, `partial: false`, counters
- [ ] First-call and midstream callback rejection with exact attempt counts; `errors.Is` finds the callback's own error
- [ ] Both cancellation sinks (permissive and production-like) preserve the cancellation cause
- [ ] Limit edges, OUT-8 vectors, out-of-range and NaN timestamps, unknown columns/keys, and records after a corrupt entry, for every variant
- [ ] Each test fails if the behavior it names is removed; tests for a fix failed before the fix
- [ ] Registry tests cover registration, top-level category, automatic source groups and static groups
- [ ] Domain-specific parser fixtures (D1–D4) and acquisition-rule table tests where relevant
- [ ] Fixtures follow [TEST-1](../../references/kangal-module-conventions.md#test-1-structure) and seams follow [ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)
- [ ] Full test suite passes: `make test`
- [ ] Lint passes: `golangci-lint run`
- [ ] Race detector passes: `go test -race ./...`
