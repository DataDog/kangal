---
name: kangal-implement-module
description: Implement a new kangal forensic collection module. Use when the user asks to create, add, or implement a new module, collector, or artifact parser for kangal.
---

# Implement a Kangal Module

Read and use the [writing standards](../../references/kangal-writing-standards.md) before
you write user-facing text. Do its author check before you send the result.

## Prerequisites

Before starting, read these files for up-to-date patterns:

- `internal/registry/registry.go` — the unified `Module` interface
- `internal/collection/` — `ModulePlan`, `Run`, and immutable `Snapshot` APIs
- `ai-runbooks/references/kangal-collection-orchestration.md` — the orchestration contract's core, plus only the provider files its "Which files to read" table names for the resources the module's `Plan()` declares (before coding, the approved specification's `ModulePlan` shared resource requirements); read an added resource's file before using it
- `ai-runbooks/references/kangal-module-conventions.md` — field naming, output contract, bounds policy, and acquisition patterns; take every limit from its BOUNDS table and every field name from its FIELD vocabulary
- `ai-runbooks/references/kangal-common-pitfalls.md` — the review checklist and worst-offender threats; read it before coding
- `internal/types/record.go` — `Record` struct and helpers
- The package's own `common.go`/`shared.go` — package-local helpers; never reuse a known deviation listed in the [conventions header](../../references/kangal-module-conventions.md)
- `cmd/kangal/modules.go` — blank-import registration file
- One existing module similar to what you're building (see Reference Modules below)

The rules live in the conventions and pitfalls files; this skill gives the
author's steps and code that complies with them. When the two disagree, the
conventions file wins.

## Reference Modules

Pick the closest match for the data source type:

| Data source | Reference module | Path |
|---|---|---|
| SQLite database | chrome_downloads (staged acquisition, `stageDownloads`, only; its record envelope and status record are deviations) | [chrome/downloads.go](../../../internal/modules/browser/chrome/downloads.go) |
| Plist file | safari_downloads (skeleton only; its user iterator, record builder and `os.Stat`/`os.Open` reads are known deviations in the [conventions header](../../references/kangal-module-conventions.md)) | `internal/modules/browser/safari/downloads.go` |
| Plist + filesystem | launchd (skeleton only; see known deviations in the [conventions header](../../references/kangal-module-conventions.md)) | `internal/modules/system/launchd.go` |
| JSON/config files | [ACQ-4](../../references/kangal-module-conventions.md#acq-4-plist-and-json) (`handleLine` is the reference for the trailing check only; its envelope merge, `applyEnvelope`, is a known deviation) | [ai/claude/transcripts.go](../../../internal/modules/ai/claude/transcripts.go) |
| Directory enumeration | vscode_extensions (skeleton only: its `os.Stat`/`os.ReadDir` reads and silent skips break ACQ-2 and OUT-4; read directories as in `openPathUsing`) | `internal/modules/apps/ide/vscode.go` |
| Log/text files | (new pattern — follow SQLite pattern for structure) | — |

## Step-by-Step Implementation

### 1. Choose Category and Package Location

Modules live under `internal/modules/<category>/<optional-subcategory>/`.
`Category()` returns the top-level source category: the first path component
under `internal/modules`; the allowed list is in
[pitfall E1](../../references/kangal-common-pitfalls.md#e-repo-conventions-and-module-conformance).
Subdirectories become registry groups, not categories.

#### How categorization works today

Kangal has two grouping mechanisms, both resolved via `kangal collect -m <name>`:

1. **Source groups (automatic):** The registry auto-builds groups from the package path. A module at `internal/modules/browser/safari/` is automatically in groups `browser` and `browser/safari`.
2. **Static groups (manual):** Named groups defined in `registry init()` (e.g., `triage`). These can reference module names or other groups.

A module has exactly **one** `Category()`. When an artifact could fit several
categories, **pick the category from where the artifact physically comes
from**, not the forensic question it answers. Cross-cutting investigative
queries are handled by static groups in the registry.

#### Decision framework: "Where does this artifact live?"

Ask: **"What application or system component owns this artifact on disk?"**

| Artifact | Tempting category | Correct category | Why |
|---|---|---|---|
| Chrome notifications | system | `browser` | The artifact is a Chrome database under the Chrome profile directory |
| Safari extensions | system | `browser` | Extensions are managed by Safari and stored in Safari's data |
| Login items | apps | `system` | The artifact is a macOS system auto-start mechanism |
| TCC permissions | system | `system` | TCC.db is owned by the macOS security subsystem |
| npm packages | execution | `packages` | Packages live under package-manager roots |

#### Static groups for cross-cutting queries

`internal/registry/registry.go` is the source of truth and wins when it
disagrees with this table. Membership is managed there, never on the module
([pitfall E3](../../references/kangal-common-pitfalls.md#e-repo-conventions-and-module-conformance)).

| Static group | A module belongs when | Notes |
|---|---|---|
| `triage` | Its evidence is a fast, high-value first look at a suspect host | `triage` includes every member of `forensic/persistence`. Every member runs on each triage collection, so weigh its cost: a Unified Log query, long subprocesses, or a large filesystem walk |
| `forensic/persistence` | The artifact keeps code or content active without the user acting again: at boot, login, on a schedule, at application launch (extensions), or through browser push (notifications) | Permission state (TCC grants), history, and inventories of software that does not start on its own are not persistence |
| `forensic/peripherals` | The evidence describes devices attached to the host, now or in the past | |

#### Package directory structure

Sub-categories are allowed when a category has distinct families of artifacts.
Each nesting level automatically creates a registry group.

```
# Flat — module directly under category
internal/modules/packages/npm.go

# One level — sub-category groups related modules
internal/modules/browser/safari/history.go
internal/modules/browser/chrome/history.go

# Two levels — further nesting when needed
internal/modules/apps/ide/vscode.go
```

Each package may contain `<name>.go` (the module), `common.go` (helpers shared
by several modules in the package) and `<name>_test.go` (kangal-test-module
skill). Before adding a helper, inspect the package's `common.go`/`shared.go`
and nearby modules, and reuse a compliant one ([pitfall E5](../../references/kangal-common-pitfalls.md#e-repo-conventions-and-module-conformance)).
Never reuse a known deviation from the
[conventions header](../../references/kangal-module-conventions.md). Do not add
broad cross-module helper packages.

### 2. Module Struct and Interface

Follow [ACQ-1](../../references/kangal-module-conventions.md#acq-1-module-skeleton)
and [NAME](../../references/kangal-module-conventions.md#name-identifiers).
Name package-level identifiers per NAME: replace `example` with the module's
stem; `Name()` is lowercase `snake_case` (`safari_history`)
and `<module_name>` below is that full value.

```go
//go:build darwin

package <packagename>

import (
	"context"
	"errors"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	exampleName     = "<module_name>"
	exampleCategory = "<category>"
)

// exampleModule has no fields. Only the zero-plan variant (step 3) adds one:
// its fixtureRoot seam. Filesystem and Unified Log consumers use the handle.
type exampleModule struct{}

var _ registry.Module = exampleModule{}

func (m exampleModule) Name() string { return exampleName }
func (m exampleModule) Description() string {
	return "<one-line description of what this module collects>"
}
func (m exampleModule) Category() string { return exampleCategory }

// Plan declares every shared resource Stream may use; it is a pure literal
// (ACQ-1, pitfall A3). The zero value means no shared resource.
func (m exampleModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}

func (m exampleModule) Stream(
	ctx context.Context,
	run *collection.Run,
	fn func(types.Record) error,
) error {
	return errors.New("not implemented") // replaced in step 3
}

func init() { registry.Register(exampleModule{}) }
```

Step 3 replaces `Stream`, and `Plan` for a consumer, with one variant's code.

### 3. Implement the Streaming Contract

`Stream` is the module's only collection path. Use `run` only for its snapshot
and the typed handles the plan declares, and do not retain it after `Stream`
returns. Emit each record as it is parsed; never accumulate the full result
set. Live-source admission, cohorts and readiness are orchestration-owned
([pitfall A4](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts),
[Live-source execution](../../references/kangal-collection-orchestration/live-sources.md#live-source-execution)):
declare at most one blocking live source (filesystem or Unified Log), never
subscribe, start a worker, or fall back to a private scan from `Stream`, and
treat an unavailable handle as an error, not an empty artifact set.

The helpers below and in step 6 form one set that compiles with any one of the
three `Plan`/`Stream` variants (zero-plan, filesystem, Unified Log). Besides
the step 2 imports they use `fmt`, `maps` and `time`. Each variant's template
is its own file below; load only the module's variant.

#### Status, emission and the finalize helper

Every module has one stats type, one emit helper and one finalize helper
([OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record),
[ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration),
[pitfall A1](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts)).
Every `Stream` ends with `return finalizeExample(...)`; no other code emits
the status record or unwraps a callback error.

```go
// exampleStats holds the status counters (FIELD status suffixes, OUT-4).
type exampleStats struct {
	recordsEmitted        int               // always emitted (OUT-4)
	chunksEmitted         int               // OUT-6 evidence_chunk records, also counted in recordsEmitted (pitfall A9)
	artifactsSkipped      int               // absent artifacts; not partial
	parseErrors           int               // items emitted with a parse_error
	accountsSkipped       int               // ACQ-6 only; a module without home discovery deletes it
	homesSkipped          int               // ACQ-6 only; a module without home discovery deletes it
	partial               bool              // any omission or failure surfaced, except the OUT-4 exceptions
	sourceErrors          map[string]string // source name -> error text (OUT-7)
	sourceIssues          []map[string]any  // {kind, path, error}, through addExampleIssue (step 7)
	sourceIssuesTruncated bool              // an issue past the BOUNDS issue limit was not listed
}

// exampleCallbackError marks a sink rejection so per-item fail-open handling
// cannot swallow it (ACQ-8).
type exampleCallbackError struct{ err error }

func (e exampleCallbackError) Error() string { return e.err.Error() }
func (e exampleCallbackError) Unwrap() error { return e.err }

// emitExample sends one non-status record (data, collection_error or
// evidence_chunk) and counts it in recordsEmitted (OUT-4).
func emitExample(fn func(types.Record) error, stats *exampleStats, rec types.Record) error {
	if err := fn(rec); err != nil {
		return exampleCallbackError{err: err}
	}
	stats.recordsEmitted++
	return nil
}

// finalizeExample owns every exit path (OUT-4). source holds shared-source
// summary keys, or nil; the keys finalizeExample sets win over it.
func finalizeExample(
	ctx context.Context,
	fn func(types.Record) error,
	envelope exampleEnvelope,
	stats *exampleStats,
	source map[string]any,
	err error,
) error {
	var callbackErr exampleCallbackError
	if errors.As(err, &callbackErr) {
		// The sink rejected a record: never call fn again.
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return callbackErr.err
	}

	termination := "completed"
	switch {
	case ctx.Err() != nil:
		termination = "cancelled"
	case err != nil:
		termination = "failed"
	}
	data := make(map[string]any, len(source)+12)
	maps.Copy(data, source)
	data["record_kind"] = "collection_status"
	data["termination"] = termination
	data["partial"] = stats.partial || termination != "completed"
	data["records_emitted"] = stats.recordsEmitted
	data["chunks_emitted"] = stats.chunksEmitted
	data["artifacts_skipped"] = stats.artifactsSkipped
	data["parse_errors"] = stats.parseErrors
	data["accounts_skipped"] = stats.accountsSkipped // ACQ-6 only
	data["homes_skipped"] = stats.homesSkipped       // ACQ-6 only
	if len(stats.sourceErrors) > 0 {
		data["source_errors"] = stats.sourceErrors
	}
	if len(stats.sourceIssues) > 0 {
		data["source_issues"] = stats.sourceIssues
	}
	if stats.sourceIssuesTruncated {
		data["source_issues_truncated"] = true
	}

	status := newExampleRecord(envelope, "", "", envelope.collectedAt,
		"collection_time (status record)", data)
	if emitErr := fn(status); emitErr != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx) // the production sink rejects after cancellation
		}
		return fmt.Errorf("emit collection status: %w", emitErr)
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}
```

Errors a helper or `Consume` returns to `Stream` are wrapped with `%w` and
context (`fmt.Errorf("read %s: %w", path, err)`). Two are returned unwrapped
(ACQ-8): the callback's own error, which `finalizeExample` takes out of the
typed `exampleCallbackError` from `emitExample`, and `context.Cause(ctx)`. A
rejection of the status record itself, with the context still live, is
wrapped (`emit collection status: %w`). A shared provider failure is never an
error here: `Consume` returns the terminal summary with the failed phase's
field set and a nil error, and the module records that phase in status only
([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence)).
A helper that produces records either emits them through `emitExample` or
returns them to a caller that does
([pitfall A2](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts)).

#### Zero-plan module

Template: [`templates/zero-plan.md`](templates/zero-plan.md).

#### Shared filesystem consumer

Template: [`templates/filesystem-consumer.md`](templates/filesystem-consumer.md).

#### Unified Log consumer

Template: [`templates/unified-log-consumer.md`](templates/unified-log-consumer.md).

#### Lazy enrichment services

SHA-1, code-signing, notarization and bundle metadata go through the shared
services ([ACQ-7](../../references/kangal-module-conventions.md#acq-7-shared-services),
pitfalls A7 and A8 in [section A](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts)).
Author steps:

1. Declare each service in `Plan().Lazy` (`collection.LazyServiceSHA1`,
   `LazyServiceCodeSign`, `LazyServiceNotarization`, `LazyServiceBundle`).
2. Obtain the handle with `run.SHA1(exampleName)`, `run.CodeSign(...)`,
   `run.Notarization(...)` or `run.Bundle(...)`; an error is a module error.
3. For a path, call `SHA1Handle.Observe(ctx, path)` with a canonical path as
   [File identity and SHA-1 enrichment](../../references/kangal-collection-orchestration/file-identity.md#file-identity-and-sha-1-enrichment)
   defines it, and pass the returned `FileReference` to `Digest`, `Inspect` or
   `Assess`. Surface symlink and integrity errors as evidence.
4. Hash bytes the module itself reads locally. A plist, JSON or text artifact
   over the parse limit gets its whole-file `_sha1` either from the module's
   own read streamed to the end of the file, or from `run.SHA1` when the module
   stops reading at the limit, after checking that the identity the service
   reports matches the module's own `Fstat`
   ([BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)).

The contract is
[File identity and SHA-1 enrichment](../../references/kangal-collection-orchestration/file-identity.md#file-identity-and-sha-1-enrichment)
and [Code-signing, notarization, and bundle enrichment](../../references/kangal-collection-orchestration/enrichment.md#code-signing-notarization-and-bundle-enrichment).
If a typed accessor is missing, add it in `internal/collection/` in the owning
provider change; never a `map[string]any` service locator in a module.

### 4. Forensic Parsing Rules

**These rules are critical for forensic soundness:**

- **Parse ALL fields/columns dynamically.** SQLite per [ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite), plist and JSON per [ACQ-4](../../references/kangal-module-conventions.md#acq-4-plist-and-json), undecoded bytes per [OUT-6](../../references/kangal-module-conventions.md#out-6-raw-evidence). Cherry-picking a fixed subset of keys/columns/fields is a forensic-completeness violation.
- **Never silently drop a present-but-unparseable record.** Any `continue`, `return nil`, failed type assertion, size cap, decode failure or parser bail-out that skips a record, field or artifact is a candidate silent loss. Emit a partial, raw or error record ([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence)) and count it in `stats`. Logs are optional ([ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging)); only the durable record counts.
- **Surface unsupported artifact branches** (family, version, extension, block or record type, grammar construct) as durable placeholder, raw or status evidence with the reason.
- **Emit the terminal status record** through `finalizeExample` on every exit path ([OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record)).
- **Faithful values** ([OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values)): decode each timestamp with its source epoch and unit into `<name>_time` plus `<name>_raw`, keep an enum's raw code in `<name>` and add `<name>_label`, and pick the most meaningful `EventTime`.
- **Encodable values**: a promoted timestamp follows [OUT-2](../../references/kangal-module-conventions.md#out-2-event-time); a leaf inside a source container that JSON cannot carry gets a stand-in and a `<container>_values` entry ([FIELD](../../references/kangal-module-conventions.md#field-field-naming), `walkExampleValues` in step 9).
- **Record size**: limit per [BOUNDS](../../references/kangal-module-conventions.md#bounds-limits) and [pitfall A9](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts).
- **Never modify source artifacts.** SQLite is always read from a staged private copy ([ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite)).
- **Privileged reads and artifact values**: symlinks ([pitfall B3](../../references/kangal-common-pitfalls.md#b-privileged-read-and-symlink-security)), artifact values steering privileged work (B4), and cross-module schema coupling ([pitfall C3](../../references/kangal-common-pitfalls.md#c-determinism-and-schema-stability)).
- **Subprocesses**: mechanics per [ACQ-5](../../references/kangal-module-conventions.md#acq-5-subprocesses); per-input dedup and the per-run tool cap (BOUNDS) per [pitfall B6](../../references/kangal-common-pitfalls.md#b-privileged-read-and-symlink-security). Code signing and notarization use the shared handles.
- **File metadata**: a walker candidate carries its complete `ObservationData()`. For a path the module opens itself, record the [ACQ-2](../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths) descriptor fields with FIELD names. A decoded plist, JSON or text artifact keeps `<field>_sha1` and `<field>_original_length` ([BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)); a SQLite record carries the per-staged-file keys of [ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite) instead.
- **No behavior knobs; seams only** ([ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)).

### 5. Logging Pattern

Follow [ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging).
These are fragments; `homes`, `srcPath`, `tmpPath`, `path`, `username` and
`stats` come from the surrounding code, and `log` is
`github.com/rs/zerolog/log`.

```go
log.Debug().Int("candidate_homes", len(homes)).Msg("<module_name>: built home list")

log.Debug().Str("db", srcPath).Str("user", username).Msg("<module_name>: checking artifact")

// Absent artifact: count it in the status record (OUT-4); the log is optional.
stats.artifactsSkipped++
log.Debug().Err(err).Str("path", path).Msg("<module_name>: artifact not present; skipping")

// Partial evidence: emit the partial record first. No .Err: decoder errors
// quote artifact content; that text belongs in the record's parse_error.
log.Debug().Str("path", path).Msg("<module_name>: captured partial evidence")

log.Debug().Str("src_path", srcPath).Str("path", tmpPath).Msg("<module_name>: staged temp copy")

log.Debug().Int("records_emitted", stats.recordsEmitted).Msg("<module_name>: collected records")
```

### 6. Record Construction

Build every record through the module's one constructor
([OUT-1](../../references/kangal-module-conventions.md#out-1-record-construction));
when the package already shares a compliant constructor, the template's
constructor wraps it.
Build the envelope once in `Stream`; every data and status record passes it.

```go
// exampleEnvelope holds the run-level values every record shares (OUT-1).
type exampleEnvelope struct {
	hostname    string
	collectedAt time.Time
}

func newExampleEnvelope(run *collection.Run) exampleEnvelope {
	snapshot := run.Snapshot()
	return exampleEnvelope{
		hostname:    snapshot.Hostname(),
		collectedAt: snapshot.StartedAt().UTC(),
	}
}

// newExampleRecord builds every record of the module. Without a source
// timestamp, pass envelope.collectedAt and a "collection_time (<reason>)"
// description (OUT-2). username is the directory-service account name or "".
func newExampleRecord(
	envelope exampleEnvelope,
	username, sourcePath string,
	eventTime time.Time,
	eventTimeDesc string,
	data map[string]any,
) types.Record {
	return types.Record{
		Module:        exampleName,
		Category:      exampleCategory,
		Hostname:      envelope.hostname,
		Username:      username,
		Collected:     envelope.collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventTimeDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}
```

**`Data` map rules:**
- Every record carries `record_kind` ([OUT-3](../../references/kangal-module-conventions.md#out-3-record-kind)); never `record_type`, `evidence_kind`, `entry_type` or `type` as the discriminator.
- All artifact fields go in `Data`. Kangal-defined keys follow [FIELD](../../references/kangal-module-conventions.md#field-field-naming); source keys keep their spelling and nesting under one Kangal-named key (for example `manifest`).
- Include `source_path` or a `<thing>_path` key for traceability.
- Values follow [OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values) and [OUT-2](../../references/kangal-module-conventions.md#out-2-event-time); a record with raw content follows A9 (step 4).

### 7. User Home Discovery

Discover homes per
[ACQ-6](../../references/kangal-module-conventions.md#acq-6-users-and-homes).
No compliant shared helper exists yet; the existing ones are known deviations
in the conventions header. Never add an environment, flag or configuration
override for homes or artifact paths ([pitfall C1](../../references/kangal-common-pitfalls.md#c-determinism-and-schema-stability)).
Tests reach fixture roots and a fake `dscl` runner through an
[ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration) seam.

Record each ACQ-6 outcome in the step 3 status: `stats.accountsSkipped`,
`stats.homesSkipped`, a `dscl` failure as a failed source (OUT-7: its
`collection_error` through `emitExample`, `stats.sourceErrors["dscl"]` and
`stats.partial`), and every issue through `addExampleIssue`.

```go
const maxExampleIssueCount = 256 // BOUNDS issues listed

// addExampleIssue lists one source_issues entry (OUT-4) up to the BOUNDS issue
// limit; past it, only source_issues_truncated records the rest. losesEvidence
// is false for an issue that keeps the evidence (shared_home,
// home_without_account) and true for a home that cannot be collected (ACQ-6).
// A walker issue passes false: exampleFilesystemStatus sets partial by count.
func addExampleIssue(stats *exampleStats, kind, path, errText string, losesEvidence bool) {
	if losesEvidence {
		stats.partial = true
	}
	if len(stats.sourceIssues) >= maxExampleIssueCount {
		stats.sourceIssuesTruncated = true
		return
	}
	stats.sourceIssues = append(stats.sourceIssues, map[string]any{
		"kind": kind, "path": path, "error": errText,
	})
}
```

### 8. Register the Module Import

For a new package, add a blank import to `cmd/kangal/modules.go` (a module in an existing package is already imported), kept alphabetized:

```go
_ "github.com/DataDog/kangal/internal/modules/<category>/<package>"
```

### 9. Data Source-Specific Patterns

Each decoder below returns an error to its caller, which emits the item with
`parse_error`, `evidence_partial: true`
([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence))
and the raw bytes kept per
[BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)
and OUT-6. On success the record keeps the decoded value under one
Kangal-named key plus the BOUNDS file keys (`<field>_sha1`,
`<field>_original_length`) for a plist or JSON file, or the ACQ-3 keys for each
staged SQLite file, and the A9 size check from step 4 applies. Each source
format's template is its own file below; load only the formats the module
reads.

A decoded plist or SQLite value can hold leaves JSON cannot carry (raw bytes,
NaN/±Inf, dates outside years 0–9999). Pass it through `walkExampleValues`,
which applies the
[FIELD](../../references/kangal-module-conventions.md#field-field-naming)
stand-in rule. A JSON value decoded with `UseNumber` never needs it. Uses
`crypto/sha1`, `encoding/base64`, `encoding/hex`, `math`, `strconv`,
`strings` and `time`.

```go
var examplePointerEscaper = strings.NewReplacer("~", "~0", "/", "~1") // RFC 6901

// walkExampleValues returns v with every unencodable leaf replaced by its
// stand-in, and records the leaf's details in values under its JSON Pointer.
// Call it with path "" and store a non-empty values as "<container>_values".
func walkExampleValues(v any, path string, values map[string]any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			out[key] = walkExampleValues(child, path+"/"+examplePointerEscaper.Replace(key), values)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = walkExampleValues(child, path+"/"+strconv.Itoa(i), values)
		}
		return out
	case []byte:
		sum := sha1.Sum(v)
		values[path] = map[string]any{
			"value_type": "bytes", "sha1": hex.EncodeToString(sum[:]), "original_length": len(v),
		}
		return base64.StdEncoding.EncodeToString(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			values[path] = map[string]any{"value_type": "float", "error": "out of range"}
			return strconv.FormatFloat(v, 'g', -1, 64) // "NaN", "+Inf", "-Inf"
		}
		return v
	case time.Time:
		formatted := v.UTC().Format(time.RFC3339Nano)
		if year := v.UTC().Year(); year < 0 || year > 9999 {
			values[path] = map[string]any{"value_type": "date", "error": "out of range"}
		}
		return formatted
	default:
		return v
	}
}
```

#### SQLite Databases

Template: [`templates/sqlite.md`](templates/sqlite.md).

#### Plist Files

Template: [`templates/plist.md`](templates/plist.md).

#### JSON/Config Files

Template: [`templates/json.md`](templates/json.md).

#### Directory Enumeration

Template: [`templates/directory.md`](templates/directory.md).

## Verification Checklist

Before proceeding to testing (kangal-test-module skill):

- [ ] Skeleton follows [ACQ-1](../../references/kangal-module-conventions.md#acq-1-module-skeleton) and [NAME](../../references/kangal-module-conventions.md#name-identifiers) (build tag, `Plan` + `Stream`, `init` registration, interface assertion, receiver `m`, package identifiers named per NAME)
- [ ] `Category()` is the top-level source category (pitfall E1); static groups updated in the registry with tests (E3)
- [ ] Blank import added to `cmd/kangal/modules.go` and kept alphabetized (E2)
- [ ] `Plan` is a pure literal that declares every shared resource `Stream` may use, with at most one blocking live source (ACQ-1, pitfalls A3, A4)
- [ ] `Stream` uses only typed planned handles, emits incrementally, and treats an unavailable handle as an error
- [ ] Filesystem and Unified Log consumers follow the orchestration contract (pitfalls A5, A6); every candidate record carries the complete `ObservationData()`
- [ ] SHA-1, code-signing, notarization and bundle metadata go through the shared services (pitfalls A7, A8)
- [ ] One constructor builds every record with the run-level envelope ([OUT-1](../../references/kangal-module-conventions.md#out-1-record-construction)); every record has `record_kind` (OUT-3)
- [ ] Every exit path goes through the one finalize helper; callback-error stop and cancellation follow [OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record) and [ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)
- [ ] All artifact fields parsed dynamically; no present-but-unparseable item dropped without a durable record and a counter (OUT-6, OUT-7)
- [ ] Unsupported artifact branches emit durable placeholder, raw or status evidence
- [ ] Helper-returned records are consumed by every caller (pitfall A2)
- [ ] Values are faithful ([OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values)) and encodable (OUT-2, pitfall A9)
- [ ] Source artifacts never modified; SQLite read from a staged private copy ([ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite))
- [ ] User-writable reads follow [ACQ-2](../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths); artifact values cannot steer privileged work (pitfalls B1, B3, B4)
- [ ] Subprocesses follow [ACQ-5](../../references/kangal-module-conventions.md#acq-5-subprocesses) and pitfall B6
- [ ] Every limit comes from [BOUNDS](../../references/kangal-module-conventions.md#bounds-limits) or a declared specification exception
- [ ] No module parses another module's emitted `Record.Data` (pitfall C3)
- [ ] Logging follows [ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging)
- [ ] No env var, flag or config changes collection; tests use an [ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration) seam (pitfall C1)
- [ ] `Data` keys follow [FIELD](../../references/kangal-module-conventions.md#field-field-naming)
- [ ] Compliant package-local helpers reused; no known deviation reused
- [ ] Code compiles: `go build ./...`
- [ ] Code passes lint: `golangci-lint run`
- [ ] Comments explain non-obvious logic
