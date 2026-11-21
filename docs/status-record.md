# Status record

Each module writes one `collection_status` record as its last record. The
record tells you how the module ended, if some evidence is missing, and why.
All modules use the same standard fields. Each module page gives only the
fields that the module adds.

## When Kangal writes the record

A module writes its status record at the end of each run. It writes the
record when it completes, when it fails, and when the run stops.

- `records_emitted` counts the records before the status record. A module
  that ran and found nothing has a status record with `records_emitted: 0`.
- When the output writer rejects a record, the module stops at once. It
  does not write a status record after that.

!!! warning "Cancellation"
    When you stop the run (Ctrl-C) or a deadline stops it, the writer
    rejects new records. The module tries to write its status record, but
    the record can be missing from the output. A module without a status
    record did not finish. A missing status record does not show that the
    module found no evidence.

The status record has the same envelope as the other records of the module.
`event_time` and `collected` are both the status time. The status time is
the time that the module started its run. Some modules, for example `utmpx`
and `tcc_sudo`, give their data records the collection start time. For
these modules, the status time is the collection start time.
`event_time_desc` is always `collection_time (status record)`. The `collection_error` and
`excluded_entry` records of the module have the same time as the status
record.

## Standard fields

### `data.record_kind`

Always `collection_status`.

### `data.termination`

How the module ended:

| Value | Meaning |
|---|---|
| `completed` | The module ran to its end. Some sources can have failed: see `partial`. |
| `cancelled` | The run stopped the module before its end, for example after Ctrl-C or a deadline. |
| `failed` | An error stopped the module. `source_errors` gives the error text. |

### `data.partial`

`true` when some evidence is missing. Kangal sets the value from the other
standard fields. A module does not set it directly. `partial` is `true` when
one or more of these conditions is true:

- `termination` is not `completed`.
- `source_errors` has an entry.
- A counter that ends in `_errors` or `_skipped` is more than 0.
- A record of the module has `evidence_partial: true`
  (`evidence_partial_emitted` is more than 0).
- `source_issues` has an issue whose kind loses evidence. The kinds
  `symlink_not_followed`, `shared_home`, `home_without_account`, `stderr`,
  `reported_count_unparsed` and `enrichment` keep the evidence, so they do
  not set `partial`. An `enrichment` issue tells you that an extra step
  failed, but the record keeps the evidence of the item.
- The shared filesystem walker reports more issues than symbolic links that
  it did not follow.
- Kangal cut the `stderr` text of the Unified Log provider
  (`stderr_truncated`).

When `partial` is `false`, the module collected all the evidence in its
scope.

### `data.records_emitted`

The number of records that the module wrote before the status record.
`evidence_chunk`, `collection_error` and `excluded_entry` records are
included.

### `data.evidence_partial_emitted`

The number of records that the module wrote with `evidence_partial: true`.
Kangal counts these records itself, so the value is always correct. The
field is on every status record, and it is `0` when no record has
incomplete evidence. A value above 0 sets `partial`. See
[Records with incomplete evidence](#records-with-incomplete-evidence).

### Counters

Each other integer field of the status record ends in one of these
suffixes. The suffix tells you if the counter can set `partial`.

| Suffix | Meaning | Sets `partial` |
|---|---|---|
| `_emitted` | The number of records of one kind that the module wrote. | No |
| `_errors` | The number of things that failed, for example files that Kangal could not read. | Yes, when more than 0 |
| `_skipped` | The number of items that a limit or a condition left out. Their evidence is missing. | Yes, when more than 0 |
| `_excluded` | The number of items that are absent or out of scope by design, for example an artifact that is not on the host. No evidence is missing. | No |
| `_count` | A neutral count. It does not show missing evidence. | No |

An item that Kangal could not decode, but whose raw bytes are in a record,
is not missing evidence. A module counts it in a neutral counter, for
example `unparsed_count`, or in `malformed_emitted` when it writes a record
for a malformed item. When Kangal cut the raw bytes or did not keep them,
the module counts the item in an `_errors` or `_skipped` counter, which sets
`partial`.

A measurement ends in its unit instead, for example `_ms` or `_bytes`. The
[shared key sets](#shared-key-sets) are the only integer fields without one
of these suffixes.

### `data.source_errors`

A map from the name of a failed source to its error text. A source is an
input that the module reads items from, for example a directory, a
database, a command or a shared provider. When one source fails more than
one time, Kangal joins the texts with `; `. The map has an entry for each
failed source. Kangal does not limit the number of entries.

The key tells you which source failed:

| Source | Key | Example |
|---|---|---|
| A file or a directory | Its path | `"/Library/LaunchDaemons"` |
| A command | The tool name | `"dscl"`, `"profiles"`, `"lsof"`, `"kmutil"` |
| A shared provider | The provider name | `"filesystem"`, `"unified_log"` |
| Home discovery as one step | `home_discovery` | `"home_discovery"` |

The text starts with the stage that failed, for example
`"open: …"`, `"run: …"` or, for a shared provider, `"walk: …"` or
`"read: …"`.

When the module fails (`termination: failed`), the map also holds the error
text of the module. The key is the last source that failed, or the module
name when no source failed.

A source that fails because the run stopped is not a failed source. It
gets no entry and no `collection_error` record. When the run stopped with a
specific cause, the map has the cause text under the key `context`, for
example `"context": "signal: interrupt"`. A plain Ctrl-C cancellation or
deadline gives no `context` entry: `termination: cancelled` tells you
that.

The field is present only when a source failed.

### `data.source_issues`

A list of issues about single items. Each entry has these fields:

| Field | Meaning |
|---|---|
| `kind` | The type of issue, for example `symlink_not_followed` or `shared_home`. |
| `path` | The path of the item, or `""` when there is none. |
| `error` | The error text, or `""` when there is none. |
| `account` | The account name, only for a home discovery issue that has one. |

The list has 256 entries or less. The field is present only when there is
an issue.

### `data.source_issue_count`

The number of all issues, also the issues that are not in `source_issues`.
This count is always complete. It is on every status record, and it is `0`
when there is no issue.

### `data.source_issues_truncated`

`true` when `source_issues` does not list all the issues. The field is
present only when it is `true`. Then `source_issue_count` is more than the
number of entries in the list.

A record must stay under the output limit of 920 KiB. When the issues make
the record too large, Kangal removes entries from the end of the list. The
count stays complete.

A full list does not set `partial` alone. An issue that loses evidence sets
`partial`, also when it is not in the list.

## Shared key sets

A module that reads a shared provider writes the provider summary under one
standard key set. These integer keys have no counter suffix.

### Filesystem walker

| Key | Meaning |
|---|---|
| `source_roots` | The roots that the walker searched. |
| `source_entries` | The number of entries that the walker found. |
| `source_directories` | The number of directories that the walker read. |
| `routed_candidates` | The number of entries that the walker sent to this module. |
| `pruned_directories` | The number of directories that the walker did not enter, by design. |
| `symlinks_not_followed` | The number of symbolic links that the walker did not follow, by design. |
| `mount_boundaries_not_descended` | The number of mount points that the walker did not enter, by design. |
| `firmlink_duplicates_not_descended` | The number of firmlink paths that the walker did not enter again, by design. |
| `queue_capacity` | The size of the queue between the walker and the module. |
| `backpressure_events` | The number of times that the walker waited for the module. |
| `backpressure_duration_ms` | The total time that the walker waited for the module. |

The walker issues are in `source_issues` and `source_issue_count`. A prepare
or walk failure is in `source_errors["filesystem"]`.

### Unified Log

| Key | Meaning |
|---|---|
| `query_scope` | The query interests, separated by commas. |
| `query_end` | The end time of the query, in RFC 3339 format. |
| `invocation` | The `log` command that the provider ran. |
| `source_lines_read` | The number of lines that the provider read. |
| `source_entries` | The number of log entries that the provider decoded. |
| `source_malformed` | The number of lines that the provider could not decode. |
| `source_trailers` | The number of trailer lines from `log`. |
| `routed_lines` | The number of lines that the provider sent to this module. |
| `routed_entries` | The number of entries that the provider sent to this module. |
| `routed_malformed` | The number of lines that the provider could not decode and sent to this module. |
| `routed_trailers` | The number of trailer lines that the provider sent to this module. |
| `unroutable_malformed` | The number of lines that the provider could not decode or send to a module. |
| `queue_capacity` | The size of the queue between the provider and the module. |
| `backpressure_events` | The number of times that the provider waited for the module. |
| `backpressure_duration_ms` | The total time that the provider waited for the module. |
| `source_reported_count` | The count that `log` reported, only when it reported one. |
| `stderr` | The `stderr` text of `log`, only when there is some. |
| `stderr_truncated` | `true` when Kangal cut the `stderr` text. This sets `partial`. |

When `log` reports a count that is not an integer, Kangal adds an issue of
kind `reported_count_unparsed`. A failed phase is in
`source_errors["unified_log"]`, for example `"read: …"`.

## Records with incomplete evidence

A data record for one item can have `evidence_partial: true`. Then the
record does not hold the complete evidence of that item, for example
because Kangal could not read the file or cut a value. The record also has
an error field that names the stage, for example `read_error`, and the
module counts the item in an `_errors` or `_skipped` counter and in
`source_issues`. `evidence_partial` is present only when it is `true`.

Kangal counts these records in `evidence_partial_emitted`, which sets
`partial`. A record whose raw bytes are complete does not have
`evidence_partial`, also when Kangal could not decode the bytes.

## `collection_error` records

A module writes one `collection_error` record for each source that failed
as a whole, before its status record. Examples of a whole source are a
directory that Kangal cannot list, a command that gave no usable output,
and a file that is the only source of the module. All modules write the
same fields:

| Field | Meaning |
|---|---|
| `data.record_kind` | Always `collection_error`. |
| `data.source` | The name of the failed source. It is the same key as in `source_errors`. |
| `data.error` | The stage and the error text, as `<stage>: <error>`, for example `"open: permission denied"`. |
| `data.path` | The path of the source, when there is one. |

A module can add other fields that describe the failure, for example the
raw output of a failed command. The module page lists them. When the
failed source belongs to one user, for example a file in a home directory,
the record `username` is that user. Else `username` is `""`.
`event_time` and `collected` are the same time as on the status record.
`event_time_desc` is always `collection_time (source error)`.

The status record gives the same text in `source_errors` under the same
key. These failures do not get a `collection_error` record:

- A single item that fails, for example one file of many. The item keeps its
  own record with an error field and `evidence_partial: true`.
- A command that failed but gave usable output. Kangal reads the output,
  and the failure is only in `source_errors`.
- A failed shared provider. The module records it only in its status
  record.
- A source that failed because the run stopped. See
  [`data.source_errors`](#datasource_errors).

## `excluded_entry` records

A module writes one `excluded_entry` record for each path that it found but
does not collect by design. For example, a path is out of the scope of the
module. No evidence is missing, so these records do not set `partial`. All
modules write the same fields:

| Field | Meaning |
|---|---|
| `data.record_kind` | Always `excluded_entry`. |
| `data.path` | The path that the module did not collect. |
| `data.reason` | Why the module did not collect the path. |

A module can add other fields that describe the path. The module page lists
them. When the path belongs to one account, the record envelope `username`
can have that account.

The module also counts each of these records in a counter that ends in
`_excluded`. `event_time` and `collected` are the same time as on the
status record. `event_time_desc` is always
`collection_time (excluded entry)`.

## Find partial modules

This example lists each module whose status record is partial, with its
errors and its issue count:

```bash
gzip -dc records.json.gz | jq -c '
  select(.data.record_kind == "collection_status" and .data.partial)
  | {module, termination: .data.termination,
     errors: .data.source_errors, issues: .data.source_issue_count,
     incomplete_records: .data.evidence_partial_emitted}'
```

This example lists each failed source:

```bash
gzip -dc records.json.gz | jq -c '
  select(.data.record_kind == "collection_error")
  | {module, source: .data.source, path: .data.path, error: .data.error}'
```

## Partial reasons in the progress display

`collect --progress` marks a module with `!` when its status record has
`partial: true`. The display finds the reasons only from the standard
fields: `termination`, `source_errors`, the issues that lose evidence, the
issues not in the list, the `_errors` and `_skipped` counters above 0,
`evidence_partial_emitted` above 0, and `stderr_truncated`.

The display puts each reason into one of three causes:

| Cause | How Kangal finds it | Fix |
|---|---|---|
| Privacy | The error text has `operation not permitted`. The macOS privacy controls stopped the read. | Give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent). |
| Root | The error text has `permission denied`. The file permissions stopped the read. | Run Kangal as root. |
| Other | All other reasons. | Read the status record. |

At the end, the summary lists the causes of each partial module. It gives
up to 3 paths for each cause and a fix hint.
