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
- `ai-runbooks/references/kangal-module-conventions.md` — field naming, output contract, bounds policy, and acquisition patterns; put no limit on evidence (BOUNDS), and take every field name from its FIELD vocabulary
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
| SQLite database | chrome_downloads (staged acquisition, `stageDownloads`, only; its record envelope is a deviation) | [chrome/downloads.go](../../../internal/modules/browser/chrome/downloads.go) |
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
A subdirectory is a subcategory, such as `browser/chrome`. `kangal list` shows
it under its category, and `-m` accepts it, but `Category()` and the record
field `category` keep the top-level value.

#### How categorization works today

Kangal has two grouping mechanisms, both resolved via `kangal collect -m <name>`:

1. **Source groups (automatic):** The registry auto-builds groups from the package path. A module at `internal/modules/browser/safari/` is automatically in groups `browser` and `browser/safari`.
2. **Static groups (manual):** Named groups defined in `registry init()` (e.g., `triage`). These can reference module names or other groups.

`kangal list` shows a short summary for each module. Add one line for the new
module to `moduleSummaries` in `internal/cli/list.go`. A test fails when a
registered module has no summary. Can the module write tens of millions of
records? Then add it to `largeOutputModules` in the same file. Add the
large-output warning to its documentation page.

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
| `triage` | Its evidence is a fast, high-value first look at a suspect host | `triage` names each module itself and refers to no group. Its list order is: the `live` modules, then the `forensic/persistence` modules except `git_hooks` and `ide_automation`, then the user-activity modules. The list order does not set the start order; the scheduler sets it. When you add a module to `live` or `forensic/persistence`, also add it to `triage`. If you do not add it, record the reason. Every member runs on each triage collection, so weigh its cost: a Unified Log query, long subprocesses, or a large filesystem walk |
| `live` | The evidence is live system state that changes quickly: processes, sockets, neighbors or sessions. A module that reads the Unified Log is slow and does not belong here | Add the module to the live part of `triage` too |
| `forensic/persistence` | The artifact keeps code or content active without the user acting again: at boot, login, on a schedule, at application launch (extensions), or through browser push (notifications) | History and inventories of software that does not start on its own are not persistence |
| `forensic/peripherals` | The evidence describes devices attached to the host or near it, now or in the past: attached devices, wireless devices, devices on the local network, or open network connections | |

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
the step 2 imports they use `fmt` and `time`. Each variant's template
is its own file below; load only the module's variant.

#### Status and emission

Every module uses the shared status helper `collection.Status`
([OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record),
[ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration),
[pitfall A1](../../references/kangal-common-pitfalls.md#a-kangal-collection-contracts)).
Do not write a stats type, an emit helper or a finalize helper. `Stream`
makes one `st` with `newExampleStatus`, sends every record through
`st.Emit`, and ends with `return st.Finish(ctx, err)`. No other code calls
`fn` or builds the status record.

```go
// newExampleStatus makes the one status of a run (OUT-4). CollectedAt
// stays zero, so the status time is the time Stream starts. It adds every
// counter of the module at 0, so a clean run shows its zeros.
func newExampleStatus(envelope exampleEnvelope, fn func(types.Record) error) *collection.Status {
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:   exampleName,
		Category: exampleCategory,
		Hostname: envelope.hostname,
	}, fn)
	for _, counter := range []string{
		"artifacts_excluded", // absent artifacts; not partial
		"unparsed_count",     // items not decoded, raw bytes kept in full; not partial
		"parse_errors",       // items not decoded, raw bytes cut or not kept; partial
		"read_errors",        // items emitted with a read_error; partial
	} {
		st.Add(counter, 0)
	}
	return st
}
```

The helper writes the standard fields and derives `partial`. Record each
outcome with the call that matches it (OUT-4, OUT-7):

| Outcome | Call |
|---|---|
| A record (emit it whole; the output writer splits a large record, BOUNDS) | `if err := st.Emit(rec); err != nil { return err }` |
| A counter (FIELD suffix) | `st.Add("read_errors", 1)` |
| A whole source that fails (OUT-7) | `if err := st.SourceFailure(source, path, "open", err); err != nil { return err }` |
| A command that fails but gave usable output | `st.SourceError("<tool>", "run: "+err.Error())`, then parse the output |
| One item that fails | Its record with `<stage>_error` and `evidence_partial: true`, `st.Add("<stage>_errors", 1)` and `st.Issue(…)` |
| An item not decoded, raw bytes kept in full | Its record with `parse_error` and the raw bytes, no `evidence_partial`; `st.Add("unparsed_count", 1)` |
| A failed enrichment | `st.Add("<x>_count", 1)` or an issue of kind `enrichment`; no `evidence_partial` |
| A path excluded by design | `if err := st.Excluded("<x>_excluded", path, reason); err != nil { return err }` |
| An issue about one item | `st.Issue(collection.Issue{Kind: kind, Path: path, Error: text})` |
| A note to the analyst | `st.Set("note", "<a full sentence>")` |
| A shared provider summary | `st.AddFilesystemSummary(summary)` or `st.AddUnifiedLogSummary(query, summary)` |

Errors a helper or `Consume` returns to `Stream` are wrapped with `%w` and
context (`fmt.Errorf("read %s: %w", path, err)`). Two are returned as they
are (ACQ-8): the `*collection.SinkError` from `st.Emit`, and
`context.Cause(ctx)`. `st.Finish` picks the result. A shared
provider failure is never an error here: `Consume` returns the terminal
summary with the failed phase's field set and a nil error, and the summary
call records that phase in status only
([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence)).
A helper that produces records either emits them through `st.Emit` or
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
4. Hash bytes the module itself reads locally. The module reads a plist, JSON
   or text artifact whole, with no read limit, so its `_sha1` is over the whole
   file ([BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)).

The contract is
[File identity and SHA-1 enrichment](../../references/kangal-collection-orchestration/file-identity.md#file-identity-and-sha-1-enrichment)
and [Code-signing, notarization, and bundle enrichment](../../references/kangal-collection-orchestration/enrichment.md#code-signing-notarization-and-bundle-enrichment).
If a typed accessor is missing, add it in `internal/collection/` in the owning
provider change; never a `map[string]any` service locator in a module.

### 4. Forensic Parsing Rules

**These rules are critical for forensic soundness:**

- **Parse ALL fields/columns dynamically.** SQLite per [ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite), plist and JSON per [ACQ-4](../../references/kangal-module-conventions.md#acq-4-plist-and-json), undecoded bytes per [OUT-6](../../references/kangal-module-conventions.md#out-6-raw-evidence). Cherry-picking a fixed subset of keys/columns/fields is a forensic-completeness violation.
- **Never silently drop a present-but-unparseable record.** Any `continue`, `return nil`, failed type assertion, size limit, decode failure or parser bail-out that skips a record, field or artifact is a candidate silent loss. Emit a partial, raw or error record ([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence)) and count it in the status (`st.Add`, `st.Issue`). Logs are optional ([ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging)); only the durable record counts.
- **Surface unsupported artifact branches** (family, version, extension, block or record type, grammar construct) as durable placeholder, raw or status evidence with the reason.
- **Emit the terminal status record** through `st.Finish` on every exit path ([OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record)).
- **Faithful values** ([OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values)): decode each timestamp with its source epoch and unit into `<name>_time` plus `<name>_raw`, keep an enum's raw code in `<name>` and add `<name>_label`, and pick the most meaningful `EventTime`.
- **Encodable values**: a promoted timestamp follows [OUT-2](../../references/kangal-module-conventions.md#out-2-event-time); a leaf inside a source container that JSON cannot carry gets a stand-in and a `<container>_values` entry ([FIELD](../../references/kangal-module-conventions.md#field-field-naming), `walkExampleValues` in step 9).
- **No limit on evidence** ([BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)): read each artifact file whole, keep all subprocess output, and emit each record whole. The output writer splits a large record with no loss (`writeRecordLines` in `internal/output/record_chunks.go`: one `evidence_manifest` record and linked `evidence_chunk` records). Do not add a record-size check, a preview or your own chunking ([pitfall B7](../../references/kangal-common-pitfalls.md#b-privileged-read-and-symlink-security)).
- **Never modify source artifacts.** SQLite is always read from a staged private copy ([ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite)).
- **Privileged reads and artifact values**: symlinks ([pitfall B3](../../references/kangal-common-pitfalls.md#b-privileged-read-and-symlink-security)), artifact values steering privileged work (B4), and cross-module schema coupling ([pitfall C3](../../references/kangal-common-pitfalls.md#c-determinism-and-schema-stability)).
- **Subprocesses**: mechanics per [ACQ-5](../../references/kangal-module-conventions.md#acq-5-subprocesses); per-input dedup and a fixed worker count, with no limit on the number of runs, per [pitfall B6](../../references/kangal-common-pitfalls.md#b-privileged-read-and-symlink-security). Code signing and notarization use the shared handles.
- **File metadata**: a walker candidate carries its complete `ObservationData()`. For a path the module opens itself, record the [ACQ-2](../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths) descriptor stat as the [file metadata object](../../references/kangal-module-conventions.md#field-field-naming) (`collection.FileObject` or `collection.FileObjectFromInfo`). A decoded plist, JSON or text artifact keeps `<field>_sha1` and `<field>_original_length` ([BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)); a SQLite record carries the per-staged-file keys of [ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite) instead.
- **No behavior knobs; seams only** ([ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)).

### 5. Logging Pattern

Follow [ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging).
These are fragments; `homes`, `srcPath`, `tmpPath`, `path`, `username` and
`st` come from the surrounding code, and `log` is
`github.com/rs/zerolog/log`.

```go
log.Debug().Int("candidate_homes", len(homes)).Msg("<module_name>: built home list")

log.Debug().Str("db", srcPath).Str("user", username).Msg("<module_name>: checking artifact")

// Absent artifact: count it in the status record (OUT-4); the log is optional.
st.Add("artifacts_excluded", 1)
log.Debug().Err(err).Str("path", path).Msg("<module_name>: artifact not present; skipping")

// Partial evidence: emit the partial record first. No .Err: decoder errors
// quote artifact content; that text belongs in the record's parse_error.
log.Debug().Str("path", path).Msg("<module_name>: captured partial evidence")

log.Debug().Str("src_path", srcPath).Str("path", tmpPath).Msg("<module_name>: staged temp copy")

log.Debug().Str("path", path).Msg("<module_name>: collected artifact")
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
- Values follow [OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values) and [OUT-2](../../references/kangal-module-conventions.md#out-2-event-time); a value that can fail to encode follows A9.

### 7. User Home Discovery

Discover homes per
[ACQ-6](../../references/kangal-module-conventions.md#acq-6-users-and-homes).
No compliant shared helper exists yet; the existing ones are known deviations
in the conventions header. Never add an environment, flag or configuration
override for homes or artifact paths ([pitfall C1](../../references/kangal-common-pitfalls.md#c-determinism-and-schema-stability)).
Tests reach fixture roots and a fake `dscl` runner through an
[ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration) seam.

Record each ACQ-6 outcome in the step 3 status:
`st.Add("accounts_excluded", n)` and `st.Add("homes_excluded", n)`, a `dscl`
or `/Users` failure as a failed source (OUT-7:
`st.SourceFailure("dscl", "", "run", err)` or
`st.SourceFailure("/Users", "/Users", "list", err)`), and every other
discovery issue through `st.Issue` with its `Account`. A `shared_home` or
`home_without_account` issue keeps the evidence, so it does not set
`partial`. A module in the `system` package calls `addHomeDiscovery(st,
issues)` and `emitHomeDiscoveryFailures` instead
(`system/home_discovery_status.go`).

```go
// A home that cannot become a home loses its evidence: the issue sets partial.
st.Issue(collection.Issue{Kind: "home_not_directory", Path: home, Error: err.Error(), Account: account})
```

### 8. Register the Module Import

For a new package, add a blank import to `cmd/kangal/modules.go` (a module in an existing package is already imported), kept alphabetized:

```go
_ "github.com/DataDog/kangal/internal/modules/<category>/<package>"
```

### 9. Data Source-Specific Patterns

Each decoder below returns an error to its caller, which emits the item with
`parse_error` and all the raw bytes kept per
[BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)
and OUT-6. The record has no `evidence_partial` and counts in
`unparsed_count`
([OUT-7](../../references/kangal-module-conventions.md#out-7-errors-as-evidence)). On success the record keeps the decoded value under one
Kangal-named key plus the BOUNDS file keys (`<field>_sha1`,
`<field>_original_length`) for a plist or JSON file, or the ACQ-3 keys for each
staged SQLite file. Emit the record whole: the output writer splits a large
record with no loss (step 4). Each source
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
- [ ] Every record goes through `st.Emit` and every exit path ends in `st.Finish`; callback-error stop and cancellation follow [OUT-4](../../references/kangal-module-conventions.md#out-4-terminal-status-record) and [ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration)
- [ ] All artifact fields parsed dynamically; no present-but-unparseable item dropped without a durable record and a counter (OUT-6, OUT-7)
- [ ] Unsupported artifact branches emit durable placeholder, raw or status evidence
- [ ] Helper-returned records are consumed by every caller (pitfall A2)
- [ ] Values are faithful ([OUT-8](../../references/kangal-module-conventions.md#out-8-faithful-values)) and encodable (OUT-2, pitfall A9)
- [ ] Source artifacts never modified; SQLite read from a staged private copy ([ACQ-3](../../references/kangal-module-conventions.md#acq-3-sqlite))
- [ ] User-writable reads follow [ACQ-2](../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths); artifact values cannot steer privileged work (pitfalls B1, B3, B4)
- [ ] Subprocesses follow [ACQ-5](../../references/kangal-module-conventions.md#acq-5-subprocesses) and pitfall B6
- [ ] No size, count or depth limit on evidence, no record-size check and no module chunking; every other limit is a permitted kind in [BOUNDS](../../references/kangal-module-conventions.md#bounds-limits)
- [ ] No module parses another module's emitted `Record.Data` (pitfall C3)
- [ ] Logging follows [ACQ-9](../../references/kangal-module-conventions.md#acq-9-logging)
- [ ] No env var, flag or config changes collection; tests use an [ACQ-8](../../references/kangal-module-conventions.md#acq-8-context-callbacks-seams-configuration) seam (pitfall C1)
- [ ] `Data` keys follow [FIELD](../../references/kangal-module-conventions.md#field-field-naming)
- [ ] Compliant package-local helpers reused; no known deviation reused
- [ ] Code compiles: `go build ./...`
- [ ] Code passes lint: `golangci-lint run`
- [ ] Comments explain non-obvious logic
