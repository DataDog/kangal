# Kangal module conventions

This reference is the authoring standard for Kangal modules. It is derived
from the existing modules and records the patterns new and fixed code must
follow. Read it before writing or fixing module code.

**Ownership.**
- This file owns the technical rules below. LANG delegates language rules to
  the [writing standards](kangal-writing-standards.md). Skills and reviewers
  link to the owner. Do not copy its rules.
- Severity is not defined here. `kangal-common-pitfalls.md` and the review
  agents own severity.
- Each rule has one enforcing reviewer, listed in
  [Lane ownership](../commands/kangal-review.md#lane-ownership). Full and fix
  reviews apply the same rules.
- When a skill, reviewer prompt or example disagrees with this file, this file
  wins. Report the disagreement as a runbook defect.

Existing modules may deviate; do not copy a deviation into new code, and touch
it only when triage scopes it. PR121's record discriminators and SHA-256 shapes
are not migrated. That preserves output shape, not correctness obligations (safe
acquisition, durable evidence, stopping after callback rejection). Known
deviations that new code must not reuse:
- nested `{value, formatted}` timestamps (use FIELD `_time` and `_raw`);
- `{value, hex, base64, length}` blobs from `browser.FormatBinaryData` (use
  OUT-6);
- `browser.NewUserIterator`, `userHomes` in `system/launchd.go`,
  `CandidateHomes` in `apps/ide/common.go` (`/Users` only) and
  `resolveShellHistoryHomesWith` in `execution/shell_history.go` (`dscl` or a
  filesystem fallback, never merged) for home discovery (use ACQ-6);
- `fileMetadata.toMap` and `buildFileMetadata` in `system/shared.go`
  (`os.Readlink`, `mod_time` without `_raw`; use ACQ-2 and FIELD), and its
  `canonicalPath` (`filepath.EvalSymlinks`; use ACQ-2) and `copyFile` /
  `copyDBWithSidecars` (`os.Open`, no `O_EXCL`; use ACQ-3);
- the `browser` copy helpers `CopyFile` and its sidecar variant (`os.Open`;
  use ACQ-3);
- `browser.RecordBuilder.BuildRecord` (`time.Now()` per record; use OUT-1);
- existing environment overrides such as `browser.BuildCandidateHomes`
  (pitfall C1; never add one);
- module-specific prefixes on source keys (for example `hi_`, `hv_`; use
  FIELD);
- the file-metadata copies in `ai/claude/transcripts.go` and
  `fileMeta.toMap` in `filesystem/fsevents.go` (`os.Readlink`, `mod_time`;
  use ACQ-2 and FIELD), and in `transcripts.go` `applyEnvelope` (Kangal keys
  inside the source map; use FIELD), `candidateHomes` (`/Users` only,
  basenames, `os.UserHomeDir`; use ACQ-6) and the `testHomeDirs` seam (also in
  `system/tal_apps_relaunch.go`), whose name carries no stem (use ACQ-8 and
  NAME);
- `discoverPluginHomes` in `system/plugin_users.go` (basename usernames; use
  ACQ-6), the `os.ReadFile` reads in `system/launchd.go`, and `decodePlist` in
  `system/plist.go` (`os.ReadFile`, then a whole-buffer normalizer retry; use
  ACQ-2 and ACQ-4);
- the `os.Stat` and `os.Open` reads in `browser/safari` (`downloads.go`, and
  `decodePlist` in `common.go`; use ACQ-2);
- npm's output shape: manifest keys mirrored at the top level of its data
  records and `manifest_raw` with an encoding key (use FIELD and OUT-6), and
  its 1,024-entry parent-name cache (a limit outside BOUNDS; a new module
  takes its limits from BOUNDS or records an exception);
- `filesystem_timeline`'s `coverage_error` records for terminal provider
  phases (use OUT-7's provider-failure rule);
- the per-root `source_status` data records of the plugin-bundle family in
  `system` (`directory_service_plugins`, `preference_panes`,
  `spotlight_importers`, `quicklook_plugins`); they are data records, not a
  second status record (OUT-4).

## FIELD: field naming

Keys that Kangal defines are `snake_case`, built from full words. Keys copied
from a parsed source structure, in any format (plist, JSON, SQLite column
names, command output), keep their source spelling under a Kangal-named key.
Never rename, case-fold or merge source keys: `fooBar` and `foo_bar` are two
pieces of evidence.

Name a field after what it holds, then add at most one suffix from this
vocabulary so the same meaning always has the same name:

| Suffix | Meaning | Example |
|---|---|---|
| `_path` | An absolute filesystem path | `source_path` |
| `_target` | Where a symlink points, read without following it | `symlink_target` |
| `_time` | A formatted timestamp (`time.RFC3339Nano` in UTC: trailing zero fraction digits trimmed) | `install_time` |
| `_raw` | The original value of a converted timestamp (an enum or bitfield keeps its code in `<name>`, OUT-8) | `last_modified_raw` |
| `_base64` | Raw bytes, base64-encoded | `raw_line_base64` |
| `_sha1` | SHA-1 of the complete original value | `content_sha1` |
| `_prefix_sha1` | SHA-1 of a retained prefix only | `content_prefix_sha1` |
| `_original_length` | Length in bytes of the complete source value | `content_original_length` |
| `_encoded_length` | Length in bytes of the JSON encoding of a decoded structure omitted for size (BOUNDS) | `entry_encoded_length` |
| `_truncated` | `true` when the value was cut; present only when it was | `content_truncated` |
| `_error` | A failure while acquiring or decoding this item, as text (OUT-2's out-of-range `<name>_error` is a value error, not a `<stage>_error`) | `read_error`, `parse_error` |
| `_count` | A neutral number of items: it never shows missing evidence, for example items not decoded whose raw bytes a record keeps in full (`<x>_unparsed_count`, OUT-7) | `grant_count`, `unparsed_count` |
| `_emitted` / `_errors` / `_skipped` / `_excluded` | Status counters: records written; things that failed; evidence left out by a limit or a condition; items absent or out of scope by design (OUT-4) | `records_emitted` |
| `source_errors` | The one non-counter `_errors` key: a map from source name to error text, in the status record | `source_errors` |
| `_label` | A human-readable decoding of the raw code kept in `<name>` | `auth_value_label` |
| `_chunk_index` / `_chunk_count` | Position and total of an OUT-6 chunk | `content_chunk_index` |
| `_values` | Per-leaf details for stand-in values inside a source container, keyed by JSON Pointer (see below) | `manifest_values` |
| `evidence_partial` | `true` when this record's evidence is incomplete: a `<stage>_error` that loses evidence, or a value cut by a limit (OUT-5, OUT-7). A record whose raw bytes are kept in full does not set it, also with a `parse_error`. Present only when it is `true`. `st.Emit` counts these records in the status `evidence_partial_emitted`, which sets `partial`; a module never counts them. With OUT-6's `evidence_chunked` and `evidence_id`, the only `evidence_` keys on a data record | `evidence_partial` |

Rules:

- Do not invent a synonym for a meaning in the table (`_size`, `_len`,
  `_b64`, `_hash`, `_cap`).
- Every integer key of a status record ends in `_emitted`, `_errors`,
  `_skipped`, `_excluded` or `_count`. A measurement keeps its unit suffix
  (`_ms`, `_bytes`). The OUT-4 shared key sets are the only exception.
  `collection.Status.Add` panics on a name without one of these suffixes.
- A field that only exists for one record kind still follows the vocabulary.
- A converted timestamp is two flat keys: `<name>_time` (formatted) and
  `<name>_raw` (the original value), for example `last_modified_time` and
  `last_modified_raw`. Do not nest `{value, formatted}`.
- Source keys sit under one Kangal-named key (for example `manifest`), at the
  depth the source has. Do not flatten them into dotted keys or prefix them.
- A leaf inside a source structure that JSON cannot carry faithfully (raw
  bytes, a NaN/±Inf float, a date outside years 0–9999) is replaced in place
  by an encodable stand-in: bytes become their base64 string; a NaN/±Inf
  float becomes its raw string form (the OUT-2 string); an out-of-range date
  becomes its UTC RFC 3339 string as `time.Format(time.RFC3339Nano)` writes it
  (for example a five-digit year). Its details go in one top-level
  Kangal key, `<container>_values`: a map from the leaf's JSON Pointer path
  (RFC 6901, for example `/items/3/lastUsed`) to an entry with `value_type`
  (`"bytes"`, `"float"` or `"date"`), plus `sha1` and `original_length` of
  the bytes (OUT-6 values), or `error: "out of range"` (OUT-2). This map is
  the one nested shape FIELD allows. An in-range date stays a date string (RFC 3339
  with nanoseconds, UTC).
- Source structures stay verbatim: never add Kangal keys inside them. Convert
  only the source values the specification promotes to the record's top
  level; `<name>` is the source key in `snake_case` (`lastUsed` →
  `last_used_time`, `last_used_raw`).

## OUT: output contract

### OUT-1 Record construction

- Build records through one constructor per module, or a compliant
  constructor the package already shares. When the package shares one, the
  module's constructor wraps it instead of rebuilding `types.Record` (pitfall
  E5; for example `newRecord` in `system/shared.go`).
- The envelope always sets `Module`, `Category`, `Hostname`, `Username`,
  `Collected`, `EventTime`, `EventTimeDesc`, `SourcePath`, `Tool: "kangal"`,
  `ToolVersion` and `Data`.
- `Collected` is one run-level `collectedAt`, not `time.Now()` per record.
  The status, `collection_error` and `excluded_entry` records take the
  status time instead (OUT-4); the helper sets it.
- `Hostname` comes from `run.Snapshot().Hostname()`.
- Leave `CollectionID` to the writer; it overwrites the field.

### OUT-2 Event time

- `EventTime` is never zero.
- With a source timestamp, `EventTimeDesc` names the artifact field and what
  it means, with a caveat when it is not the event itself. Example:
  `"bundle entry modification time; not installation or execution time"`.
- Without one, set `EventTime` to `collectedAt` and start `EventTimeDesc` with
  the token `collection_time`, followed by the reason in parentheses:
  `collection_time (file modification time unavailable)`. Status records use
  `collection_time (status record)` (`collection.StatusEventTimeDesc`),
  `collection_error` records `collection_time (source error)`
  (`collection.ErrorEventTimeDesc`) and `excluded_entry` records
  `collection_time (excluded entry)` (`collection.ExcludedEventTimeDesc`).
  Their `EventTime` equals `Collected`. The OUT-4 helper sets both.
- A source timestamp counts only when it converts to a year within 0–9999,
  which is the range `encoding/json` can encode (pitfall A9). Otherwise treat
  it as unavailable: keep `<name>_raw`, omit `<name>_time`, and set
  `<name>_error: "out of range"` (the one fixed error text; OUT-7 otherwise
  requires `err.Error()`). This is a value error, not an OUT-7 `<stage>_error`:
  the raw value is kept, so it sets neither `evidence_partial` nor `partial`
  (OUT-4).
- A float that is NaN or ±Inf is emitted as the string `"NaN"`, `"+Inf"` or
  `"-Inf"`. As a timestamp it is out of range: `<name>_raw` holds that string,
  `<name>_time` is omitted, and `<name>_error` is `"out of range"`.

### OUT-3 Record kind

- Every record carries `data["record_kind"]`, a `snake_case` string.
- The terminal status record is `record_kind: "collection_status"`
  (`collection.StatusRecordKind`). Only `collection.Status.Finish` writes
  it (OUT-4). Never build a status record by hand, and never use
  `record_kind: "status"` (CHK-7).
- Source-level failures use `record_kind: "collection_error"`
  (`collection.ErrorRecordKind`). Only `st.SourceFailure` writes it (OUT-7).
- A path the module does not collect by design uses
  `record_kind: "excluded_entry"` (`collection.ExcludedRecordKind`). Only
  `st.Excluded` writes it (OUT-4).
- Never build a `collection_error` or an `excluded_entry` record by hand
  (CHK-8).
- `source_type` may add a second axis on a data record, never on a status
  record. `kind` is reserved for issue kinds.
- Do not use `record_type`, `evidence_kind`, `entry_type` or `type` as the
  record discriminator.

### OUT-4 Terminal status record

Analysts read the [status record page](../../docs/status-record.md). This
section is the author rule for the same schema.

**The helper is mandatory.**
- Every module builds its status with `collection.NewStatus`
  (`internal/collection/status.go`). Do not write a stats type, an emit
  helper or a finalize helper of your own.
- Every record of the run goes through `st.Emit`, `evidence_chunk`,
  `collection_error` and `excluded_entry` records included. No code calls
  `fn` directly.
- A whole source that fails goes through
  `st.Fail(collection.Failure{Source, Path, Stage, Err, Username, Fields})`
  (OUT-7). A path excluded by design goes through
  `st.Exclude(collection.Exclusion{Counter, Path, Reason, Username, Fields})`.
  These are the only ways to write those two record kinds.
  `Failure.Username` and `Exclusion.Username` (optional) set the record
  envelope `Username`. `Failure.Fields` and `Exclusion.Fields` are other
  descriptive keys for the record (for example the raw output of a failed
  command). Do not put the account in a data field: use `Username`. They
  panic on a reserved key: `record_kind`, `source`, `error`, `path`,
  `reason`, `stage`, `kind` or `evidence_partial`. `st.SourceFailure(source,
  path, stage, err)` and `st.SourceFailureWith(..., fields)` are thin
  wrappers of `st.Fail` with no username. `st.Excluded(counter, path,
  reason)` and `st.ExcludedWith(..., fields)` are thin wrappers of
  `st.Exclude` with no username.
- Every exit path ends in `return st.Finish(ctx, err)`. Only `Finish`
  writes the status record (OUT-3, CHK-7).
- `Status` is safe for concurrent use. Goroutines share the one `st`.

**When it is emitted.**
- Exactly one status record on every exit path: completion, source failure,
  and cancellation. `Finish` writes it.
- The only exception is after the sink callback itself returned an error.
  After that, `Emit` and `Finish` never call `fn` again.
- After cancellation, emission is best effort. The production sink rejects
  records once the context is done. `Finish` treats that rejection as the
  cancellation and returns `context.Cause(ctx)` (`context.DeadlineExceeded`
  maps to `termination: "cancelled"`).
- Cancellation is not a source failure (R12). When
  `collection.CancelledFailure(ctx, err)` is true (ctx is done and err is
  `context.Canceled`, `context.DeadlineExceeded`, `context.Cause(ctx)` or a
  command stopped by a signal, also by its text), the module writes no
  `source_errors` entry and no `collection_error` record for it. `Finish`
  writes the cancel cause once to `source_errors["context"]` when
  `context.Cause(ctx)` is a custom cause, that is, not exactly
  `context.Canceled` or `context.DeadlineExceeded`. A module's own command
  timeout while ctx is live is a source failure. A cancel cause text
  shorter than 8 characters matches only through `errors.Is`. `Finish` uses
  the same check for the error that the module returns.
- On CLI interrupt the status may not reach output; a provider may skip its
  summary on cancellation, but the module still attempts its own.

**Status time.** Leave `StatusEnvelope.CollectedAt` zero: `NewStatus` then
uses the time `Stream` starts. The status, `collection_error` and
`excluded_entry` records all use that time. Set `CollectedAt` only when the
module's data records share that exact time, for example the snapshot start
of a module whose data records all use it.

**Fields the helper writes.**
- `record_kind: "collection_status"`.
- `termination`: `"completed"`, `"cancelled"` or `"failed"`. `failed` means
  the module returned a non-cancellation error. `Finish` puts its text in
  `source_errors` under the last stage given to `SourceError`, else under
  the module name. A source failure the module survives is `completed` with
  `partial: true`.
- `partial`: derived only; a module never sets it. It is `true` when
  `termination` is not `completed`, when `source_errors` has an entry, when an
  issue loses evidence, when a `*_errors` or `*_skipped` counter is above 0,
  when `evidence_partial_emitted` is above 0, when the walker reports more
  issues than `symlinks_not_followed`, or when `stderr_truncated` is set.
  `partial` always means "some evidence is missing".
- `records_emitted`: every record emitted before the status record,
  `evidence_chunk`, `collection_error` and `excluded_entry` records included.
- `evidence_partial_emitted`: on every status record, `0` when there is
  none. `st.Emit` counts each record whose `evidence_partial` is `true`.
  `st.Add` panics on this name: a module never counts it.
- `source_errors`: a map from source name to error text, present only when a
  source failed. `st.SourceFailure` and `st.SourceError(source, text)` add an
  entry; a second text for the same source is joined with `"; "`. The map
  has no cap. The key is:

  | Source | Key |
  |---|---|
  | A file or a directory | Its path |
  | A command | The tool name: `lsof`, `ps`, `dscl`, `profiles`, `atq`, `kmutil`, `xcode-select` |
  | A shared provider | `filesystem` or `unified_log` |
  | Home discovery done as one step | `home_discovery` |

  The text is `<stage>: <error>`, where `<stage>` names the step that
  failed (`open`, `read`, `run`, `prepare`, `walk`).
  Only `st.AddFilesystemSummary` and `st.AddUnifiedLogSummary` write the
  `filesystem` and `unified_log` entries. The consumer writes no
  `collection_error` record for a provider failure (OUT-7).
- `source_issues`: a list of `{kind, path, error}`, plus `account` for an
  ACQ-6 issue, through `st.Issue`. The list keeps the first
  `collection.MaxStatusIssues` (256) entries.
- `source_issue_count`: on every status record, `0` when there is no issue.
  It counts every issue, also the issues not in the list.
- `source_issues_truncated: true` only when the list is shorter than the
  count.
- Size guard: `Finish` keeps the record under the encoded record size
  (BOUNDS). It drops issues from the tail of the list only. The count stays
  complete.

**Counters.**
- `st.Add(name, n)` creates the key also when `n` is 0. Add every counter
  of the module at the start of the run, so a clean run shows its zeros.
- The suffix sets the meaning and the effect on `partial` (FIELD):

  | Suffix | Meaning | Sets `partial` |
  |---|---|---|
  | `_emitted` | Records of one kind written | No |
  | `_errors` | Things that failed | Above 0 |
  | `_skipped` | Evidence left out by a limit or a condition | Above 0 |
  | `_excluded` | Absent or out of scope by design | No |
  | `_count` | A neutral count | No |

- Use these names for the common counts: `artifacts_excluded` (an absent
  artifact), `accounts_excluded` and `homes_excluded` (ACQ-6),
  `unparsed_count` (an item not decoded whose raw bytes a record keeps in
  full; not partial), `parse_errors` (an item not decoded whose raw bytes are
  cut or not kept; partial), `read_errors`, `chunks_emitted`. A routed item
  that the specification excludes from the module's scope goes in an
  `_excluded` counter.
- An absent artifact is a counter only: `st.Add("artifacts_excluded", 1)`.
- A path that exists but that the module does not collect by design (out of
  scope, or a kind the specification leaves out) goes through
  `st.Excluded("<x>_excluded", path, reason)`. It emits one
  `excluded_entry` record `{record_kind, path, reason}` and adds 1 to the
  counter. `reason` is a short sentence. An excluded path does not set
  `partial`. Never use `collection_error` or `st.SourceError` for it.
- `st.Set(key, v)` writes a descriptive key. It panics on a helper key
  (`record_kind`, `termination`, `partial`, `records_emitted` and every
  `source_` key) and on an integer value.

**Issues that keep evidence.** These issue kinds do not set `partial`
(`collection.IssueKeepsEvidence`): `symlink_not_followed`, `shared_home`,
`home_without_account`, `stderr` (stderr of a command that succeeded),
`reported_count_unparsed` and `enrichment` (an enrichment step failed, but
the record keeps the evidence it enriches). Every other kind sets it. These cases also keep
the complete evidence and do not set `partial`:
- an out-of-range or NaN/±Inf value whose raw form is kept (OUT-2, and the
  FIELD stand-in rule);
- an item that Kangal could not decode, whose raw bytes a record keeps in
  full (an `_unparsed_count` or `malformed_emitted` count, OUT-7);
- a path excluded by design (an `excluded_entry` record and an `_excluded`
  count);
- a decoded structure omitted for size while the file or line bytes are
  chunked (BOUNDS);
- a full issue list (`source_issues_truncated`): an issue that loses
  evidence still sets `partial`, also when the list does not show it;
- a scope boundary the shared filesystem provider reports by design
  (`pruned_directories`, `symlinks_not_followed`,
  `mount_boundaries_not_descended`, `firmlink_duplicates_not_descended`;
  [orchestration contract](kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming)).

**Shared key sets.** These are the only integer keys without a counter
suffix. Write them only through the helper:
- `st.AddFilesystemSummary(summary)` writes the walker key set:
  `source_roots`, `source_entries`, `source_directories`,
  `routed_candidates`, `pruned_directories`, `symlinks_not_followed`,
  `mount_boundaries_not_descended`, `firmlink_duplicates_not_descended`,
  `queue_capacity`, `backpressure_events` and `backpressure_duration_ms`.
  It merges the walker issues into `source_issues` and
  `source_issue_count`, and records a prepare or walk failure in
  `source_errors["filesystem"]`.
- `st.AddUnifiedLogSummary(query, summary)` writes the Unified Log key set:
  `query_scope`, `query_end`, `invocation`, `source_lines_read`,
  `source_entries`, `source_malformed`, `source_trailers`, `routed_lines`,
  `routed_entries`, `routed_malformed`, `routed_trailers`,
  `unroutable_malformed`, `queue_capacity`, `backpressure_events` and
  `backpressure_duration_ms`; plus `source_reported_count` when the source
  reported one, and `stderr` and `stderr_truncated` when set. A failed phase
  goes to `source_errors["unified_log"]`; a reported count that is not an
  integer becomes a `reported_count_unparsed` issue.

**Banned status keys.** `statustest.Validate` rejects them: `status`,
`record_type`, `source_type`, `canceled`, `cancelled`,
`cancellation_reason`, `callback_failed`, `collection_interrupted`,
`evidence_partial`, `warning`, `error`, `errors`, `context_error`,
`count_mismatch`, `source_count_raw`, `trailer_count_parse_error`,
`api_visible_metadata_complete`, `file_errors`, `dir_errors`,
`partial_rows`, `source_warnings`, and the flat phase keys
(`prepare_error`, `walk_error`, `start_error`, `read_error`, `wait_error`,
`acquisition_error`, `consume_error`). Use these instead:
- a note to the analyst: `note`, a full sentence (OUT-7);
- a count mismatch: an issue, which sets `partial`;
- stderr of a command that succeeded: an issue of kind `stderr`;
- a failed source: `st.SourceFailure` (OUT-7);
- a command that failed but gave usable output: `st.SourceError` only;
- a failed provider phase: the summary helper below.

**Tests.** `internal/collection/statustest` checks the record
([TEST-3](#test-3-what-tests-must-prove)).

### OUT-5 Bounded values

When a value is capped (BOUNDS), keep the bounded part and add:

- `<field>_truncated: true`, and `evidence_partial: true` on the record
  (FIELD);
- `<field>_original_length`;
- `<field>_sha1` over the complete original. When only a prefix could be
  hashed, use `<field>_prefix_sha1`. Never label a prefix hash as the whole.

Use SHA-1 for evidence identity, matching the shared SHA-1 service.

### OUT-6 Raw evidence

- Raw bytes in a field Kangal defines use flat FIELD keys (a leaf inside a
  source container follows the FIELD stand-in rule instead): `<field>_base64`, `<field>_sha1` and
  `<field>_original_length`. When the bytes are valid UTF-8 text, also add the
  printable `<field>`; this is the only second encoding allowed.
- Do not add `hex`, `value` or a nested object.
- Oversized content is chunked, never cut silently:
  - each chunk record has `record_kind: "evidence_chunk"` and carries
    `evidence_chunked: true`, `evidence_id`, `<field>_chunk_index` and
    `<field>_chunk_count`;
  - chunks follow the chunk size in BOUNDS;
  - the parent keeps the complete length and SHA-1, the same `evidence_id`,
    and `evidence_chunked: true`;
  - chunk size counts raw bytes before base64; only `<field>_base64` is
    chunked, and the printable `<field>` is omitted from a chunked value.

### OUT-7 Errors as evidence

- An item is one thing the module emits a record for (an artifact file, row,
  entry or line). A source is an input the module gets items from (a
  directory listing, a database, a command, a store). A stat, open or read
  failure on one artifact file is an item failure, not a source failure.
- An item that partly fails is still emitted, with an inline `<stage>_error`
  field (`read_error`, `parse_error`, `stat_error`). It also has
  `evidence_partial: true` when its evidence is incomplete, that is, in
  every case except a decode failure whose raw bytes the record keeps in
  full (see "Raw kept is not partial" below).
- A whole source that fails calls
  `st.Fail(collection.Failure{Source, Path, Stage, Err, Username, Fields})`
  (or its wrappers `st.SourceFailure` / `st.SourceFailureWith`). A whole
  source is a
  directory, a command with no usable output, a provider the module opens
  itself, or a file that is the only source of the module. `SourceFailure`
  writes `source_errors[source] = "<stage>: <err>"` (OUT-4 keys) and emits
  one `collection_error` record through `st.Emit`:
  `{record_kind: "collection_error", source, error[, path]}`, where `error`
  is `"<stage>: <err>"` and `event_time_desc` is
  `collection_time (source error)`. The record has no `stage` key. Other
  descriptive keys come only from `Failure.Fields`, and the envelope
  `Username` only from `Failure.Username`. Return its error at once when it
  is not nil (ACQ-8). This is required, also in a module that only logged
  the failure before.
- A failure that the cancellation caused is not a source failure (R12):
  skip it when `collection.CancelledFailure(ctx, err)` is true. `Finish`
  keeps a custom cancel cause in `source_errors["context"]`.
- A single item that fails keeps its item record, with its `<stage>_error`
  and `evidence_partial: true`, an `_errors` counter (`st.Add`) and an issue
  (`st.Issue`). It gets no `collection_error` record.
- A command that fails but printed usable output records
  `st.SourceError(<tool>, "<stage>: <err>")` only, with no
  `collection_error` record. The module parses its output.
- Raw kept is not partial. An item that fails to decode, but whose raw bytes
  a record keeps in full, sets no `evidence_partial`. Count it in a neutral
  counter: `<x>_unparsed_count`, or `malformed_emitted` when the module
  writes a malformed-item record. Only when the raw value is cut or not kept
  does the record set `evidence_partial: true` and the item count in an
  `_errors` or `_skipped` counter (for example
  `malformed_truncated_skipped` when only a prefix of a line is kept).
- Never drop bytes that Kangal read. A decode failure keeps the raw bytes on
  the item record: `<field>_base64`, `<field>_sha1`,
  `<field>_original_length` and `parse_error`. Chunk the bytes only when the
  record would exceed the encoded record size (OUT-6, BOUNDS).
- Keep the command output and stderr that Kangal captured in full, on
  success and on failure. Use the descriptive keys `<tool>_output` and
  `<tool>_stderr`, or `Failure.Fields`. Use base64 when a value is not valid
  UTF-8. The per-line `stderr` issues do not replace these keys.
- An error list moves to `st.Issue` only when each entry also has an item
  record or a `collection_error` record. Emit that record first, so no raw
  value is lost.
- A shared provider declared in `Plan()` is not a module source. When the
  provider fails, it reports its own typed source error to the scheduler,
  which marks the module failed. `Consume` then returns the terminal summary,
  counters intact and the failed phase's error field set, with a nil error.
  The module records the failure only in its
  status record, through `st.AddFilesystemSummary` or
  `st.AddUnifiedLogSummary` (a `source_errors` entry keyed by the provider
  name, `filesystem` or `unified_log`, whose text is `<phase>: <error>`:
  `<phase>` names the
  summary's failed field (`prepare`, `walk`, `start`, `read`, `wait`) and
  `<error>` is its text; and `partial: true`, `termination: "completed"` unless the run was
  cancelled; the scheduler's failed mark lives in run statistics), and does not
  emit a `collection_error` or return that provider error again (pitfalls A5
  and A6, orchestration contract). Its own handle, callback,
  context and processing errors are returned normally.
- Error text is `err.Error()` verbatim.
- A status note is the descriptive key `note` (`st.Set("note", …)`): a full
  sentence that tells the analyst what to do next. Never `warning`.
- Never leave a failure only in the logs.

### OUT-8 Faithful values

- Decode every timestamp with its source epoch and unit (Unix, Cocoa 2001,
  WebKit/Chrome 1601 µs, FILETIME 100 ns; seconds, milliseconds,
  microseconds), keep `<name>_raw`, and never lose integer precision (JSON:
  `UseNumber`, ACQ-4).
- An enum or bitfield keeps its raw code in `<name>` (no `<name>_raw`) and
  adds `<name>_label` (FIELD).
- `EventTime` is the most forensically meaningful timestamp the artifact
  offers, as the specification records it (OUT-2).

## BOUNDS: limits

BOUNDS governs limits a module owns, including a module's own directory walk.
Shared providers own theirs in the orchestration contract's
[filesystem](kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming)
and [Unified Log](kangal-collection-orchestration/unified-log.md#unified-log-streaming)
files.

Choose limits from this table at the specification gate. A module that needs
a different value records it as a named exception with its reason in the
specification. Inside a fix, a new kind of limit (one with no row below) or
a value other than its row's is a user decision: a specification exception, or
a row in the fix ledger's "Decisions" table when there is no specification.
Never add one silently.

| Limit | Value |
|---|---|
| Encoded record size, measured on the JSON line | 920 KiB (`920 << 10`) |
| Chunk size when content is split across records | 192 KiB |
| Retained command output not parsed as an artifact | 256 KiB |
| Raw diagnostic excerpt | 64 KiB |
| Preview of a value repeated across records (joins, identifiers) | 4 KiB |
| Bytes read to parse one artifact file | 8 MiB |
| One unit of a streamed store (page, fragment) | 64 MiB |
| Directory walk depth / reference-following depth | 16 / 8 |
| Items per artifact / issues listed / enrichments per record | 4096 / 256 / 32 |
| Runs of one tool that no shared handle covers, per run (pitfall B6) | 4096 |
| Subprocess timeout: lookup tools (`dscl`, `id`) / inventory tools | 5 s / 30 s |
| Subprocess stdout the module parses (artifact or discovery output) | 8 MiB (the parse limit) |
| Subprocess stderr retained | 64 KiB |
| Subprocess `cmd.WaitDelay` | 5 s |

Rules:

- **Limit hit.** Never drop data silently; count every omission in the
  status record. The handling depends on the limit type:
  - a byte limit: OUT-5 for a capped value, OUT-6 for chunked content;
  - a count or depth limit (walk or reference depth, items, enrichments):
    stop, and count the rest in a `_skipped` counter (the issue list sets
    `source_issues_truncated` instead, and `source_issue_count` stays
    complete, OUT-4);
  - a subprocess timeout, or truncated discovery output (ACQ-6): a failed
    source (OUT-7).
- **Artifact retention.** These four rules cover files a module reads into
  memory to parse (plist, JSON, text); staged SQLite stores follow ACQ-3.
  - A fully decoded artifact keeps the decoded structure plus the file's
    `<field>_sha1` and `<field>_original_length` (a relaxed-plist retry also
    keeps the bytes, ACQ-4).
  - When decoding fails or is incomplete, its bytes, up to the parse limit,
    are kept in full per OUT-6 with the `parse_error`: inline as
    `<field>_base64`, chunked only when the record would exceed the encoded
    record size. The raw diagnostic excerpt applies only to diagnostics such
    as stderr (OUT-5). With the bytes kept in full, the record sets no
    `evidence_partial`, and the module counts it in an `_unparsed_count`
    counter (OUT-7).
  - An artifact over the parse limit is not decoded: keep its first
    parse-limit bytes chunked (OUT-6), set `<field>_truncated: true`,
    `<field>_original_length` from `Fstat`, and `<field>_sha1` over the whole
    file: either computed locally while the module's own read streams to the
    end of the file (retaining only the parse limit), or through `run.SHA1`
    (ACQ-7; declare the SHA-1 service in `Plan()`) after checking that the
    identity the service reports matches the module's own `Fstat` (ACQ-2),
    when the module stops reading at the limit; count it in the status record.
  - When the decoded structure would push a record over the encoded record
    size, omit it, emit the file bytes chunked (OUT-6) instead, and set
    `<container>_truncated: true` with `<container>_encoded_length`. The
    chunks keep the complete evidence, so this sets neither
    `evidence_partial` nor `partial` (OUT-4 exceptions).
- Do not write custom depth or nesting pre-parsers for JSON or plist. The byte
  cap and the real decoder's errors are the only gate.
- 920 KiB keeps records under the streamed-record limit (quoted as both 1 MiB
  and 1,000,000 bytes).
- The status helper owns two limits: `collection.MaxStatusIssues` (the 256
  issues listed) and the status size guard (the encoded record size). A
  module does not define them again (OUT-4).
- The other values become shared constants when the shared-helpers work
  lands. Until then, define them in the module with the values above.

## ACQ: acquisition and runtime

### ACQ-1 Module skeleton

- `//go:build darwin` on every file.
- Value-receiver methods `Name`, `Description`, `Category`, `Plan` and
  `Stream(ctx, run, fn)`. `Name` and `Category` return package constants.
- `func init() { registry.Register(xModule{}) }`.
- `var _ registry.Module = xModule{}`.
- `Plan()` is a pure literal declaring every shared resource `Stream` may use,
  including one used only on some paths (for example `run.SHA1` for an
  over-limit artifact, BOUNDS).

### ACQ-2 Reading user-writable paths

- Open with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, walking path
  components with `Openat` when any ancestor is user-writable.
- After opening, confirm `Fstat` reports the expected type (a regular file,
  or a directory for a directory open) and compare it with the baseline
  source, recording a mismatch as an integrity issue:
  - a path the module enumerated itself: dev, inode, uid, gid and size from
    its earlier `Lstat`;
  - a shared-walker candidate: the available walker fields in the module's
    stable comparison set before the read, and the descriptor again after the
    read ([orchestration contract](kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming));
  - a known path opened by name has no earlier observation: the type check
    is the whole check.
- Cap the retained bytes at the parse limit (BOUNDS); an over-limit read
  follows the BOUNDS `_sha1` rule.
- These rules apply to every user-writable file that Kangal reads as root:
  `O_NOFOLLOW` and `O_NONBLOCK`, an `Fstat` check for a regular file, a match
  with the `Lstat` baseline, and a read size limit.
- Record a symlink in `symlink_target`; never follow it implicitly. Only when
  artifact semantics require resolution, keep the original link evidence and
  acquire the resolved non-symlink target, within the artifact's boundary, as a
  new path with the same no-follow and identity checks (never
  `filepath.EvalSymlinks`, `os.ReadFile` or `os.Open` on user-writable paths).
  Provider and hashing rules: the orchestration contract's
  [file identity and SHA-1 enrichment](kangal-collection-orchestration/file-identity.md#file-identity-and-sha-1-enrichment).
- Reference implementation: `openPathUsing` in
  [plugin_bundles.go](../../internal/modules/system/plugin_bundles.go).

### ACQ-3 SQLite

- Stage the database and every sidecar into a private `os.MkdirTemp`
  directory, with no-follow opens and `O_EXCL` copies. Records made from the
  copy carry, per staged file, `<file>_sha1` and `<file>_original_length` of
  its copied bytes, where `<file>` is `database`, `wal`, `shm` or `journal`
  (the BOUNDS artifact-retention keys do not apply to SQLite).
- A failed sidecar copy fails the acquisition and is surfaced.
- Open only the private copy, never the live source.
- Capture every column dynamically: `SELECT *` with `rows.Columns()`, or
  `PRAGMA table_info` with identifier validation.
- Reference implementation: `stageDownloads` in
  [chrome/downloads.go](../../internal/modules/browser/chrome/downloads.go).
  This is a checked byte-copy acquisition, not an atomic SQLite snapshot. Its
  nested `acquisition.files` map predates the per-file keys above; do not copy
  it.

### ACQ-4 Plist and JSON

- **Plist.** Read the bytes with ACQ-2, decode with `howett.net/plist`, retry
  once through the relaxed-XML normalizer, and record a decode failure as
  `parse_error` while emission continues. A successful retry sets
  `plist_normalized: true` and keeps the raw bytes per OUT-6. The retry step is
  `normalizeXMLHeader` in
  [plugin_bundles.go](../../internal/modules/system/plugin_bundles.go): it
  repairs only the header and wraps `normalizeRelaxedAppleXMLPlist`
  (`system/plist.go`), which alone also rewrites matching text in the body.
  Outside the `system` package, copy both unchanged, names included, until a shared helper
  exists (a tracked follow-up). Reference for the retry: `decodePluginPlist`
  in the same file (decoder panics contained as errors); its
  `info_plist_decode_mode` key predates `plist_normalized`.
- **JSON.** Decode into `any` (a top-level array or scalar is valid) with
  `json.NewDecoder` and `UseNumber()`, then a second `Decode` that
  must return `io.EOF`. A second value or malformed trailing bytes are a
  `parse_error`, and the original bytes are kept (BOUNDS). Trailing whitespace
  is valid. Decode into `map[string]any` instead only when the format
  requires an object; any other value, including `null` (which decodes into a
  nil map without an error), is then a `parse_error`. Reference for the
  trailing check only (its envelope merge is a deviation): `handleLine` in
  [transcripts.go](../../internal/modules/ai/claude/transcripts.go).

### ACQ-5 Subprocesses

- An absolute tool path, always (pitfall B5).
- `exec.CommandContext` under a timeout from BOUNDS, with `cmd.WaitDelay` set.
- A fixed environment (`PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LC_ALL=C`,
  `LANG=C`, `HOME=/var/empty`) and `cmd.Dir = "/"`.
- Bounded stdout and stderr (BOUNDS). Keep the captured output and stderr
  in full in the records, on success and on failure (OUT-7).

### ACQ-6 Users and homes

- Use both sources and merge them: `/usr/bin/dscl -plist . -readall /Users
  RecordName UniqueID NFSHomeDirectory` (a lookup tool, ACQ-5; add attributes
  only when the specification lists them), and a no-follow `/Users`
  enumeration.
- `NFSHomeDirectory` can hold several values (`/var/root /private/var/root`):
  use each. Deduplicate homes by path in its `/private` form (`/var`, `/etc`
  and `/tmp` are root-owned symlinks into `/private`; map the prefix, never
  resolve a user-writable path). A home shared by several accounts is collected once, as the account
with the lowest `UniqueID`, with one `shared_home` issue per other account;
each issue carries that account's `RecordName` in its `account` field (not
`partial`, OUT-4).
- Until a shared home-discovery helper exists (a tracked follow-up), each
  module implements this itself. In the `system` package,
  `addHomeDiscovery` and `emitHomeDiscoveryFailures`
  (`system/home_discovery_status.go`) write the outcome to the status.
- A `dscl` failure, timeout or truncated output is a failed source (OUT-7:
  `st.SourceFailure("dscl", "", stage, err)`, which writes the
  `collection_error` record and `source_errors["dscl"]`, `partial: true`). A
  `/Users` listing failure is a failed source with the key `/Users`. A module
  whose home discovery is one step uses the key `home_discovery`.
  Its stdout is discovery output, not an artifact: the BOUNDS
  artifact-retention rules do not keep its bytes, and the `collection_error`
  carries the error text. Continue with the `/Users` homes, each with
  `Username: ""` and no `home_without_account` issue. Neither source is enough
  alone: `/Users` misses homes stored elsewhere, and the directory service
  misses home directories with no account record.
- Use the directory service's account name (the first `RecordName` value),
  never a home directory's basename. One exception applies to the home of the
  user that runs Kangal. When the fallback gives this home, it keeps the
  account-database name of that user (`user.Current`). This rule also applies
  when `dscl` failed or Kangal could not list `/Users`.
- These accounts are not homes; count each in `accounts_excluded`, with no
  issue entry (not `partial`, OUT-4):
  - no `NFSHomeDirectory` value;
  - `/var/empty`, in either spelling;
  - a value outside the filesystem, that is, not an absolute path;
  - a path that does not exist (`ENOENT` from the no-follow `Lstat`).
- `/Users/Shared`, and a `/Users` entry that is neither a directory nor a
  symlink (stock macOS has a `.localized` file), are not homes either
  (`homes_excluded`).
- Any other record that cannot become a home (for example a symlinked
  `/Users` entry, a directory-service home that is a symlink or not a
  directory, or an `Lstat` failure other than `ENOENT`) is a `source_issues`
  entry and sets `partial`: that home's evidence is not collected.
- A home found only under `/Users`, with no account record, has `Username: ""`
  and a `home_without_account` issue in the status record. That home is still
  collected (not `partial`, OUT-4). The status record's `Username` is `""`.
- The shared filesystem provider's root discovery does not use the directory
  service: a named exception in the
  [orchestration contract](kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming),
  not a pattern to copy.

### ACQ-7 Shared services

- Hash files the module does not own through `run.SHA1`, passing a canonical
  path as the
  [orchestration contract](kangal-collection-orchestration/file-identity.md#file-identity-and-sha-1-enrichment)
  defines it. The one owned file that goes through it is an over-limit
  artifact the module stops reading at the parse limit (BOUNDS artifact
  retention).
- Code signing, notarization and bundle metadata go through their handles.
- Hash with local `crypto/sha1` only for bytes the module itself reads.
- Broad filesystem discovery and Unified Log data come only from the shared
  providers declared in `Plan()`. Reads of known artifact paths and home
  enumeration (ACQ-6) are module-owned and follow ACQ-2.

### ACQ-8 Context, callbacks, seams, configuration

- Check `ctx.Err()` in loops, and return `context.Cause(ctx)` unwrapped so a
  custom cause survives.
- A callback error stops the module immediately, with no further callback
  calls. `st.Emit` returns it as the typed `*collection.SinkError`, so
  per-item fail-open handling can find it and must not swallow it: return
  it at once. `st.Finish` then returns that `*collection.SinkError`
  (`errors.Is` finds the callback's own error) while the context is still
  live, and `context.Cause(ctx)` after cancellation (OUT-4). A rejection of
  the status record itself comes back wrapped as
  `emit collection status: %w`.
- Do not wrap `context.Cause(ctx)` or a `*collection.SinkError` with `%w` in
  module code. Wrap other errors with context before they reach `Finish`.
- Test seams are unexported package variables named per NAME, restored with
  `t.Cleanup`, or unexported fields set when the module value is constructed
  (a struct literal in tests).
- No environment-variable, flag or configuration knobs that change what is
  collected (pitfall C1).

### ACQ-9 Logging

This is the single logging policy; `go-logging-reviewer` enforces it.

- The global zerolog `log`, at Debug only, in module code. No Info, Warn or
  Error. Context loggers (`log.Ctx(ctx)`, `zerolog.Ctx(ctx)`) and sub-loggers
  (`log.With()…Logger()`) are not the global `log`; module code does not use
  them.
- All code outside `internal/modules/` (for example the CLI, orchestration,
  registry, output and upload) logs at Debug.
  It logs at Error only for a failure that also reaches the command result:
  the returned error, the exit code or the manifest. It does not use Info or
  Warn. `TestNoInfoOrWarnLogging` (`internal/cli/loglevel_test.go`) finds
  Info, Warn, Trace, Fatal, Panic, WithLevel and Log calls on `log`,
  `log.Logger` and context loggers.
- When an option or a module name is not correct, the CLI returns an error
  before collection starts. It does not log a warning. A run that succeeds
  prints nothing. The CLI logs run results, such as the output path and the
  upload result, at Debug.
- Logs are optional diagnostics. The durable record (OUT-4, OUT-7) is the
  contract; a missing log line is never a defect on its own.
- Prefix every message with `"<module_name>: "`. A helper shared by several
  modules uses the caller's module name when it gets it as a parameter, and
  the package name otherwise. The `collect` debug log copies the prefix into
  `data.log_source`, so analysts filter on it.
- The only allowed structured fields are values Kangal derives: `module`, counts,
  `err` (set with `.Err()`), the path Kangal opened (`path`, `db`,
  `src_path`), and the directory service account name (`user`, ACQ-6).
- Never log artifact content or values parsed from it (profile display names,
  URLs, keys, values, command output other than the ACQ-6 account name); they
  belong in records. Error text that
  quotes artifact content (`url.Parse`, `strconv`) counts: keep it in the
  record's `<stage>_error` and do not log it.

## TEST: tests

### TEST-1 Structure

- One top-level `Test<Stem><Behavior>` function per scenario (NAME). Variants of
  one scenario (for example with and without cancellation) may be subtests.
- Table tests for small parsers and classifiers, and one table test per
  acquisition rule (TEST-3; for ACQ-4, one per format the module decodes),
  one row per case.
- Fixtures go in a temp directory resolved with
  `filepath.EvalSymlinks(t.TempDir())` (`/var` is a symlink, and ACQ-2 refuses
  symlinked ancestors) with `write*` helpers, or inline constants for
  command output; binary samples go in `testdata/`.
- Use `t.Context()` everywhere.

### TEST-2 Running a module in a test

- Build the run from the module's exact `Plan()`: `plans, err :=
  collection.WithModulePlans(map[string]collection.ModulePlan{name: m.Plan()})`,
  one option per declared handle (`collection.WithFilesystemHandles(...)` and
  so on, each returning `(RunOption, error)`; check every `err`), then
  `collection.NewRun(snapshot, append([]collection.RunOption{plans}, handles...)...)`
  (or list each option argument). Never a run built from the
  snapshot alone (pitfall C4). The one exception is the missing-handle test,
  which leaves out exactly one declared handle to prove `Stream` fails with
  one `failed` status.
- The run helper takes `t` and fails the test on error.
- Collect records through a sink helper that returns `(records, err)`.

### TEST-3 What tests must prove

- Write one test per behavior or risk. Never one test per review finding;
  several findings often share one behavior.
- A test for a fix must fail before the fix and pass after it.
- Test doubles follow the real contracts: a zero summary with every error
  return ([orchestration contract](kangal-collection-orchestration.md#completion-failure-and-cancellation));
  on terminal delivery, a source failure included, the summary (counters and
  failed phase) with a nil error (OUT-7).
- Cover:
  - the plan;
  - the happy path;
  - empty or missing sources;
  - malformed input that keeps the raw evidence;
  - first-call and midstream callback rejection, with exact attempt counts and
    no later callbacks, including status;
  - cancellation, with the permissive sink and with a sink that mirrors
    production (rejects after cancellation), preserving a custom cause: cancel
    a `context.WithCancelCause` context with `cancel(stopErr)` and assert
    `errors.Is(err, stopErr)`;
  - status counters, and exactly one status per exit path (OUT-4);
  - the status contract: `status_contract_<module>_test.go` calls
    `statustest.Completed(t, "<module_name>", …)` and
    `statustest.SinkFailure(t, m, run, 1)` on an empty fixture. The
    registry test runs `statustest.Cancelled` and
    `statustest.RejectAfterCancel` on every module, and requires the
    `Completed` call. `statustest.Validate` also checks the shape of each
    `collection_error` and `excluded_entry` record, that each
    `collection_error` source is a `source_errors` key, and that
    `evidence_partial_emitted` equals the number of records with
    `evidence_partial: true`;
  - each failed source: its `collection_error` record and its
    `source_errors` entry; each excluded path: its `excluded_entry` record
    and its `_excluded` counter;
  - the edges of every limit the module declares;
  - each acquisition rule the module uses, for example ACQ-4 trailing JSON
    data and ACQ-6 merged and account-less homes;
  - OUT-8 conversions, each with a known raw input and expected output, an
    unexpected extra column or key (still emitted), and records after a
    corrupt middle entry (still emitted).

## LANG: user-facing language

The [writing standards](kangal-writing-standards.md) own language rules,
loading instructions, author scope, and author checks. AI agents use LANG during module design,
implementation, documentation, and review. `kangal-reviewer` enforces LANG
through the [docs review component](../review-components/kangal-review-docs/README.md#language-review).
Technical contracts keep their owners. Use the
[protected-text guidance](kangal-writing-standards.md#kangal-terms-and-protected-text) for language changes.

## DOC: documentation

- [`kangal-document-module`](../skills/kangal-document-module/SKILL.md) owns
  the page template and the writing steps.
- The [docs review README](../review-components/kangal-review-docs/README.md)
  owns the review procedure. LANG owns the language rules.

## NAME: identifiers

- **Module-specific limits.** Named constants: `max<Stem><Subject><Unit>`
  (`maxHistoryRowBytes`) and `<stem><Tool>Timeout` (`historyDsclTimeout`).
  Avoid `*Limit`, `*Cap`, `*Size` and `<stem>Max*`. Never an inline literal.
- **Identifiers.** Prefer at most three words; a type name such as
  `UnifiedLog` counts as one. A longer name is a suggestion, not a required
  refactor, until a lint gate enforces it. Test function names are exempt
  (TEST-1).
- **Package-level identifiers.** A package holds several modules, so
  package-level names carry the module's stem, anywhere in the identifier
  (`historyModule`, `historyName`, `historyEnvelope`, `newHistoryRecord`,
  `parseHistoryRow`). The stem is the part of `Name()` after a leading package
  name: `history` for `safari_history`, not `safariHistory`; otherwise the
  whole `Name()` (`launch_items` gives `launchItems`). A helper shared by
  several modules of the package (in `common.go` or `shared.go`, such as
  `sha1Sum`) carries no stem, and its log prefix is the package name (ACQ-9);
  neither does a helper copied unchanged per ACQ-4 (`normalizeXMLHeader`,
  `normalizeRelaxedAppleXMLPlist`). Elsewhere, "module
  name" means the full `Name()` value (the ACQ-9 log prefix).
- **Receivers and parameters.** Module receivers are `m`. The Stream callback
  parameter is `fn`.
- **Errors.** Package sentinels are `err<Thing>`; local errors are
  `<what>Err`.
- Limit and timeout names, helpers whose stem pushes them past three words,
  and helpers copied unchanged per ACQ-4 may exceed the three-word
  preference; the pattern above wins.

Commit messages are author guidance, not a review rule: conventional commits
with the module as scope (`fix(<module>): …`, `feat(<module>): …`,
`docs(<module>): …`).

## CHECKS: deterministic checks

Load [`kangal-checks.sh`](../scripts/kangal-checks.sh) as its header shows; the
header documents the interface, and exit 2 is never a pass.
`kangal_fix_checks` reports these candidates on lines a fix adds. They are
regex candidates, not an exhaustive check; reviewers still enforce the rule
(a type-aware lint is a tracked follow-up):

| ID | Hit means | Convention |
|---|---|---|
| CHK-1 | A tool launched by a string-literal name without an absolute path, as the first argument or after one identifier argument (`ctx`, `m.ctx`). It also flags `exec.Command(tool, "-x")`, a false candidate; a call expression before the name, or a raw-string tool name, is not detected | ACQ-5, pitfall B5 |
| CHK-2 | A path-based read, stat, walk or resolution, which follows symlinked ancestors and, for some calls, the final component; allowed only for root-owned system paths or the ACQ-3 private staged copy, with the reason in the fix ledger (or, in the pre-review self-check, the decision log) | ACQ-2, pitfall B1 |
| CHK-3 | A log level other than Debug in module code, through the global `log`, `log.Logger`, `log.Ctx(ctx)` or `zerolog.Ctx(ctx)` (a sub-logger held in a variable is not detected) | ACQ-9 |
| CHK-4 | An environment knob in module code | ACQ-8, pitfall C1 |
| CHK-5 | A new `const`, `var` or `=` line assigning a decimal numeric or duration literal (`<<` and `*` forms included): confirm it is not a limit, or that it is its BOUNDS row's value; a kind with no row, or a value other than its row's, needs a specification exception or a user decision ID. Not detected: `:=`, selector targets, multi-name declarations, hex, float, converted (`int64(8 << 20)`), parenthesised and inline literals, and `time.Second * 5` order | BOUNDS, pitfall B7 |
| CHK-6 | A non-standard record discriminator key (`record_type`, `evidence_kind`, `entry_type`; `type` is not detected because typed-value maps and source keys use it) | OUT-3 |
| CHK-7 | A hand-built status record: a `"collection_status"` literal, or `record_kind` set to `"status"`. Use `collection.StatusRecordKind` only to read records; `collection.Status.Finish` writes the record | OUT-3, OUT-4 |
| CHK-8 | A hand-built helper record or counter: a `"collection_error"`, `"excluded_entry"` or `"evidence_partial_emitted"` literal, or `collection.ErrorRecordKind`, `collection.ExcludedRecordKind` or `collection.EvidencePartialCounter` in module code. `st.SourceFailure`, `st.Excluded` and `st.Emit` write them | OUT-3, OUT-4, OUT-7 |
