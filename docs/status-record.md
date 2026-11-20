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
`event_time` and `collected` are both the collection time of the module.
`event_time_desc` is always `collection_time (status record)`.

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
- `source_issues` has an issue whose kind loses evidence. The kinds
  `symlink_not_followed`, `shared_home`, `home_without_account`, `stderr`
  and `reported_count_unparsed` keep the evidence, so they do not set
  `partial`.
- The shared filesystem walker reports more issues than symbolic links that
  it did not follow.
- Kangal cut the `stderr` text of the Unified Log provider
  (`stderr_truncated`).

When `partial` is `false`, the module collected all the evidence in its
scope.

### `data.records_emitted`

The number of records that the module wrote before the status record.
`evidence_chunk` records are included.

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

A measurement ends in its unit instead, for example `_ms` or `_bytes`. The
[shared key sets](#shared-key-sets) are the only integer fields without one
of these suffixes.

### `data.source_errors`

A map from the name of a failed source to its error text. A source is an
input that the module reads items from, for example a directory, a
database, a command or a shared provider. When one source fails more than
one time, Kangal joins the texts with `; `.

When the module fails (`termination: failed`), the map also holds the error
text. The key is the stage that failed, or the module name when no stage is
known. For a shared provider, the key is the provider name and the text
starts with the phase, for example `"filesystem": "walk: …"` or
`"unified_log": "read: …"`.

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

## `collection_error` records

A module writes one `collection_error` record for each failed source, before
its status record. The record has these fields:

| Field | Meaning |
|---|---|
| `data.record_kind` | Always `collection_error`. |
| `data.source` | The name of the failed source. |
| `data.error` | The error text. |
| `data.path` | The path of the source, when there is one. |

The status record also gives the same source in `source_errors`. A failed
shared provider is the exception: the module records it only in its status
record.

## Find partial modules

This example lists each module whose status record is partial, with its
errors and its issue count:

```bash
gzip -dc records.json.gz | jq -c '
  select(.data.record_kind == "collection_status" and .data.partial)
  | {module, termination: .data.termination,
     errors: .data.source_errors, issues: .data.source_issue_count}'
```

## Partial reasons in the progress display

`collect --progress` marks a module with `!` when its status record has
`partial: true`. The display finds the reasons only from the standard
fields: `termination`, `source_errors`, the issues that lose evidence, the
issues not in the list, the `_errors` and `_skipped` counters above 0, and
`stderr_truncated`.

The display puts each reason into one of three causes:

| Cause | How Kangal finds it | Fix |
|---|---|---|
| Privacy | The error text has `operation not permitted`. The macOS privacy controls stopped the read. | Give Full Disk Access to the terminal or to Kangal. |
| Root | The error text has `permission denied`. The file permissions stopped the read. | Run Kangal as root. |
| Other | All other reasons. | Read the status record. |

At the end, the summary lists the causes of each partial module. It gives
up to 3 paths for each cause and a fix hint.
