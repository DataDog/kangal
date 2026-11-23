# Sudo History

**Category**: execution<br>
**Evidence type**: Unified Log<br>
**Default paths**: none; the module reads the shared Unified Log source (`/usr/bin/log show`)<br>
**Source code**: `internal/modules/execution/sudo_history.go`<br>
**Last updated**: 2026-11-23

## Description

### Evidence context

Sudo logs each command that it runs, and each rejection or error, as a Unified Log entry.[^1][^2][^3] A record shows what sudo logged. The Unified Log keeps entries for a limited time, so no sudo record does not prove that sudo did not run a command.

### What Kangal collects

Kangal reads sudo entries from the shared Unified Log source.[^1][^2] It emits one record for each sudo notice and for each continuation part.

## Record kinds

`data.evidence_kind` names the kind, except status and chunks use `record_kind`. Run-level `collection_meta` records are separate.

### `sudo_command`

One sudo command execution, or an entry that did not parse. For each notice.

### `sudo_notice`

A sudo rejection or error notice. It is not an execution. For each notice.

### `sudo_command_exit`

A sudo exit event for an earlier execution. For each corroborated exit.

### `sudo_command_continuation`

One `(command continued)` part of a split notice. For each part.

### `sudo_log_line`

A log line that the provider could not decode. Emitted when the provider sends an undecodable raw line.

### `evidence_chunk`

One part of a raw line that is too large for its sudo record. Right after that record, one for each 192 KiB of the line.

### `collection_status`

The module writes one standard status record as its last record. See [Status record](../output/status-record.md) for the standard fields, and [Unified Log status keys](../output/status-record.md#unified-log-status-keys) for the shared Unified Log fields.

This module adds the sudo counts: `sudo_routed_count`, `sudo_commands_emitted`, `sudo_unparsed_count`, `sudo_malformed_emitted`, `sudo_malformed_truncated_skipped`, `sudo_gap_errors`, `sudo_notices_emitted`, `sudo_exits_emitted`, `sudo_attached_count`, `sudo_orphaned_count`, `sudo_reassembled_count` and `sudo_pending_bound_count`.

The Field reference describes each counter.

Read `collection_status` first. If `termination` is `completed` and `partial` is `false`, the module read the log source. If `partial` is `true`, check `source_errors` and the log keys. If `termination` is `cancelled` or `failed`, the run ended early. A failed Unified Log source has no `collection_error` record, and a cancellation is not a failed source.

The keys of `source_errors` are:

- `unified_log`: `<phase>: <error>` for each failed phase of the shared `log show`. The phase is `prepare`, `start`, `read` or `wait`. The text is `acquire: <error>` when the module cannot acquire the shared log handle, and `consume: <error>` for a `Consume` handle error.
- `context`: the cancel cause, when the run was cancelled with a cause that is not the plain cancellation or deadline error.

Each entry keeps its full text.

An acquire or `Consume` handle error sets `termination` to `failed`. The module returns the error to Kangal. The log summary keys are absent in both cases. After an acquire error, the `query_scope`, `query_end` and `invocation` keys are absent too.

With `query_scope` `sudo_commands` alone, a completed run with no sudo records shows `routed_trailers` of 1 and `routed_entries` of 0. That is a recorded empty window. A broad or combined query routes no trailer to this module, so zero sudo records alone do not show an empty window.

The shared provider cannot always tell whether an undecodable line was sudo evidence. A gap control is a signal that the provider sends instead of the line. It carries no data and produces no record. Only a consumer with the `sudo_commands` interest gets a gap control. A consumer with only the `all` or `connected_devices` interest gets none. The line reaches this module as the table shows, according to `query_scope`.

| Query | Undecodable line | Who keeps the raw line |
|---|---|---|
| `sudo_commands` alone | Delivered to this module. | This module emits `sudo_log_line`. |
| `all` (broad) | This module gets a gap control. | The `all` consumer keeps the line. The status counts it in `unroutable_malformed`. |
| `sudo_commands` with another focused interest (combined) | The provider sends the line to every focused consumer that is reading. | Each consumer keeps an unclassified copy. This module emits `sudo_log_line`. |

A combined query sends no gap controls and counts no line in `unroutable_malformed`. Each consumer counts the malformed lines that it receives in `routed_malformed`.

A gap control and a malformed line that arrives in place have the same effect. Each notice that the module holds at that moment gets `parse_ambiguous: true`. The module counts each gap control in `sudo_gap_errors`. The provider contract is in [Shared Unified Log provider](../ARCHITECTURE.md#shared-unified-log-provider).

## Data formatting

- **Size guard**: a record over 920 KiB loses its largest values first. Each cut value keeps a preview, its length and a digest in `size_capped_fields`, and the record gets `evidence_partial: true`.
- **Raw lines**: a raw line that makes a sudo record larger than 920 KiB is not cut. It moves to `evidence_chunk` records, and the parent keeps its length and SHA-1.

### Limits

The module has the limits below. Each limit shows in the output when it acts.

| Limit | Value | Effect when reached |
|---|---|---|
| Envelope value | 4096 bytes | The module keeps a preview with the length and a digest. A cut value sets `evidence_partial: true`. |
| Encoded record size | 920 KiB | The size guard cuts the largest values first and sets `evidence_partial: true`. A raw line moves to `evidence_chunk` records first. The status record keeps every other value. |
| Raw bytes in one `evidence_chunk` record | 192 KiB | The parent record names the number of chunks in `raw_line_chunk_count`. |
| Continuation window | 2 seconds of log time | The module completes the held notice with `window_gap`. A later part is orphaned. |
| Held notices | 32 | The module completes the oldest notice early, with `pending_bound`. It counts the event in `sudo_pending_bound_count`. |
| Reassembled message | 128 KiB | The module keeps a prefix and sets `reassembled_message_truncated`. The length and digest cover the complete message. |
| Tracked executions | 1024 processes | The module forgets the oldest process. A later exit event of that process becomes an execution with `exit_trailer_ambiguous`. |

## Field reference

### `module`

**Source:** Derived

Standard Kangal envelope.

### `category`

**Source:** Derived

Standard Kangal envelope.

### `tool`

**Source:** Derived

Standard Kangal envelope.

### `tool_version`

**Source:** Derived

Standard Kangal envelope.

### `collection_id`

**Source:** Derived

Standard Kangal envelope.

### `collected`

**Source:** Derived

Start time of the collection run. Every record of one run has the same value. The status and `collection_error` records also use this time as `event_time`.

### `hostname`

**Source:** Derived

Host name that Kangal recorded for the run. It is the same on every record.

### `username`

**Source:** The sudo message

The acting user for sudo records and their `evidence_chunk` records. Empty for the status record, and for `sudo_log_line` and its `evidence_chunk` records. Cut to 4096 bytes.

### `source_path`

**Source:** Derived

`unified_log` on every record.

### `event_time`

**Source:** Derived

Time of the evidence. See the table below.

| Kind | `event_time` | `event_time_desc` |
|---|---|---|
| `collection_status` | Collection time. | `collection_time (status record)` |
| `sudo_command` | Unified Log entry timestamp. | `unified log entry timestamp (sudo command execution)`, or `unified log entry timestamp (unparsed sudo log entry)` when the message did not parse |
| `sudo_notice` | Unified Log entry timestamp. | `unified log entry timestamp (sudo rejection or error notice, not an execution)` |
| `sudo_command_exit` | Unified Log entry timestamp. | `unified log entry timestamp (sudo command exit, not a new execution)` |
| `sudo_command_continuation` | Unified Log entry timestamp. | `unified log entry timestamp (sudo command-line continuation part)` |
| Any of the four kinds above, no usable log timestamp | Collection time. | `collection_time (log timestamp unknown)` |
| `sudo_log_line` | Collection time. | `collection_time (malformed unified log line)` |
| `evidence_chunk` | The value of its parent record. | The value of its parent record. |

### `event_time_desc`

**Source:** Derived

Names the source of `event_time`.

### `data.evidence_kind`

**Source:** Derived

Kind of a sudo record. See Record kinds.

### `data.record_kind`

**Source:** Derived

`collection_status` or `evidence_chunk`.

### `data.evidence_partial`

**Source:** Derived

`true` when the size guard cut a value, or the provider cut the raw line. It is also `true` for the last four causes under `data.parse_ambiguous`. A message that did not parse is not partial evidence by itself: the record keeps the raw message.

### `data.size_capped_fields`

**Source:** Derived

Present only when the size guard acted.

The key is the cut field. A top-level field uses its own name, for example `raw_message`. A field inside a nested map uses `<container>.<key>`, for example `log_fields.eventMessage` or `sudo_fields.PWD`. The value depends on the cut.

The guard cuts top-level fields and some nested maps. On sudo records, the maps are `log_fields` and `sudo_fields`. When the `<container>.<key>` entries of a map do not fit, the container name holds a count instead.

| Value keys | Cut |
| --- | --- |
| `length`, `sha256` | A string. The field keeps a 4096-byte preview. `sha256` covers the original. |
| `length`, `items`, `sha256` | A list of strings. The field keeps the leading items that fit in 4096 bytes. `length` and `sha256` cover the list with its items separated by newlines. |
| `encoded_length`, `items`, `encoded_sha256` | A list of objects. The digest covers the JSON form of the list. |
| `length`, `sha256` | Under a container name, such as `log_fields`. The whole map became `{omitted_for_size, key_count, keys}`. `sha256` covers the JSON form of the map. |
| `length`, `sha256` under `envelope_username` or `envelope_source_path` | The envelope value was over 4096 bytes. |

### `data.sudo_routed_count`

**Source:** Unified Log provider

Status: Items routed to this module: entries, trailers and malformed lines. Gap controls are not counted.

### `data.sudo_commands_emitted`

**Source:** Derived

Status: Executions emitted, including unparsed ones.

### `data.sudo_unparsed_count`

**Source:** Derived

Status: Executions that did not parse. Each record keeps the raw message, so this count does not set `partial`.

### `data.sudo_malformed_emitted`

**Source:** Derived

Status: `sudo_log_line` records that keep the complete raw line. It does not set `partial`.

### `data.sudo_malformed_truncated_skipped`

**Source:** Derived

Status: `sudo_log_line` records that keep only a prefix of the raw line, because the provider cut the line. A value above 0 sets `partial`.

### `data.sudo_gap_errors`

**Source:** Unified Log provider

Status: Gap controls received.

### `data.sudo_notices_emitted`

**Source:** Derived

Status only. Number of `sudo_notice` records.

### `data.sudo_exits_emitted`

**Source:** Derived

Status only. Number of `sudo_command_exit` records.

### `data.sudo_attached_count`

**Source:** Derived

Status only. Continuation parts attached to a held notice.

### `data.sudo_orphaned_count`

**Source:** Derived

Status only. Continuation parts with no matching held notice.

### `data.sudo_reassembled_count`

**Source:** Derived

Status: Notices that the module reassembled from more than one part.

### `data.sudo_pending_bound_count`

**Source:** Derived

Status: Held notices completed early at the 32-notice bound.

### `data.acting_user`

**Source:** Message text before ` : `

Sudo records: User that ran sudo.

### `data.tty`

**Source:** `TTY`, `PWD`, `USER` fields

Sudo records: `TTY` value. Empty when sudo did not log it.

### `data.cwd`

**Source:** `TTY`, `PWD`, `USER` fields

Sudo records: `PWD` value. Empty when sudo did not log it.

### `data.target_user`

**Source:** `TTY`, `PWD`, `USER` fields

Sudo records: `USER` value. Empty when sudo did not log it.

### `data.command`

**Source:** `COMMAND` field

Sudo records: Full `COMMAND` value.

### `data.command_path`

**Source:** `COMMAND` field

Sudo records: First token of `COMMAND`.

### `data.argv`

**Source:** `COMMAND` field

Sudo records: Rest of `COMMAND` after the first token.

### `data.command_path_decoded`

**Source:** Derived

Sudo records: Path with `#0nn` escapes decoded. Present when the decoded path is different from `command_path`.

### `data.command_path_resolved`

**Source:** Derived

Sudo records: Relative path resolved against `cwd`. Present when it applies. The module does not resolve `validate` and `list`, the operation names that `sudo -v` and `sudo -l` log.

### `data.sudo_fields`

**Source:** Message fields

Sudo records: Every `KEY=value` field except `COMMAND`. Exit events add `SIGNAL` and `EXIT`.

### `data.notice_reason`

**Source:** Message text

Reason of a rejection or error notice. Included on `sudo_notice` only.

### `data.raw_message`

**Source:** `eventMessage`

Sudo records: Message as logged. For a split notice, the first part.

### `data.log_fields`

**Source:** Unified Log entry

Sudo records: Every field of the log entry, verbatim.

### `data.process_image_path`

**Source:** `processImagePath`

Sudo records: Process that wrote the entry. Present when the entry names one. A binary that is not `/usr/bin/sudo` can write sudo-format text.

### `data.process_image_unverified`

**Source:** Derived

Sudo records: Present, and `true`, when `process_image_path` is absent or is not `/usr/bin/sudo`.

### `data.raw_line`

**Source:** Provider

Sudo records: The retained raw line. Present only when the retained bytes are valid UTF-8 and the line is not chunked.

`sudo_log_line` records keep the raw-line fields, `evidence_kind` and `parse_error`. They have `evidence_partial: true` only when the provider cut the raw line. A chunked parent omits `raw_line` and `raw_line_base64`.

### `data.raw_line_base64`

**Source:** Provider

Base64 of retained raw bytes. Absent on a parent whose line is chunked. Each `evidence_chunk` holds up to 192 KiB of those bytes.

### `data.raw_line_sha1`

**Source:** Provider

Sudo records: SHA-1 of the complete line.

### `data.raw_line_original_length`

**Source:** Provider

Sudo records: Length of the complete line in bytes.

### `data.raw_line_truncated`

**Source:** Provider

Sudo records: Present, and `true`, only when the provider cut the line. The retained bytes are then a prefix.

### `data.evidence_chunked`

**Source:** Derived

`true` on a chunked parent and its `evidence_chunk` records.

A raw line is chunked when it makes its record larger than 920 KiB. The parent record comes first, and its chunks follow in order. Decode each `raw_line_base64` value. Join the decoded bytes in `raw_line_chunk_index` order. The result is the retained line. Its SHA-1 is the parent's `raw_line_sha1` when the provider did not cut the line.

### `data.evidence_id`

**Source:** Derived

Shared identifier on a chunked parent and all its `evidence_chunk` records.

### `data.raw_line_chunk_count`

**Source:** Derived

Number of chunks for the line. Included on a chunked parent and its `evidence_chunk` records.

### `data.parse_error`

**Source:** Derived

Sudo records: Why the message did not parse.

### `data.parse_ambiguous`

**Source:** Derived

Sudo records: Field boundaries or the command are uncertain. See the causes below.

A notice is `parse_ambiguous` when its field boundaries or its command are uncertain. A value that an attacker chose can forge field boundaries. These are the causes:

- A key repeats. `sudo_fields_duplicates` lists the keys.
- The message holds more than one ` COMMAND=` text.
- A part boundary with an `unknown` join falls in the COMMAND segment, or the command is relative and resolves against `PWD`.
- The module cut the reassembled message at 128 KiB.
- A malformed line or a gap control arrived while the module held the notice.
- The source failed, or the run was cancelled, before the notice was complete.
- The module completed the notice early at the 32-notice bound.

The last four causes also set `evidence_partial: true`, whatever the number of parts.

### `data.sudo_fields_duplicates`

**Source:** Derived

Sudo records: Repeated keys. Only the first value is kept. Present with `parse_ambiguous` when a key repeats.

### `data.exit_trailer_ambiguous`

**Source:** Derived

Sudo records: The command ends like an exit event that nothing corroborated. This includes an exit of a process beyond the 1024-process limit. A `sudo_notice` whose command ends like an exit event can also carry it.

A command that ends in `; SIGNAL=` or `; EXIT=` is an exit event only when the same process logged that exact command earlier. The module tracks the latest command of at most 1024 processes. Otherwise the module keeps the notice as an execution and sets `exit_trailer_ambiguous`. This includes an exit event of a process that the module no longer tracks.

### `data.reassembly_completed_by`

**Source:** Derived

Sudo records: `next_notice`, `window_gap`, `pending_bound` or `source_end`. Present when the module held the notice.

Sudo logs each command in a documented format.[^3][^4] Sudo splits a notice longer than 960 bytes into parts. The module assumes this default `syslog_maxlen`. With a different value in sudoers, the `space` and `unknown` join marks can be wrong. The module holds a notice until the first of these events:

- the next notice from the same process
- a gap of more than two seconds in log time
- 32 held notices
- the end of the source

The module then reassembles the parts and records the event in `reassembly_completed_by`. It keeps every part as a `sudo_command_continuation` record. A part with no held notice is orphaned. A notice with no process identity is never held. The module emits it as logged.

A split notice without process identity is emitted part by part. A `COMMAND=` value in one part can be the only command seen.

### `data.command_reassembled`

**Source:** Derived

Sudo records: `true` when the module reassembled more than one part. Present only when the notice had more than one part or the module cut the message.

### `data.command_fragments`

**Source:** Derived

Number of parts in a reassembled or truncated notice.

### `data.command_fragment_joins`

**Source:** Derived

Sudo records: `space` or `unknown` for each boundary between parts. `space`: sudo dropped the spaces at the break, and the module inserted one space. `unknown`: the earlier part filled its budget. sudo then cut a word, or it dropped the spaces after a word that ended at the budget. The module joins these parts with no space. Holds at most the first 1024 boundaries. Present only for a notice with more than one part, or a truncated notice.

### `data.command_fragment_joins_omitted`

**Source:** Derived

Sudo records: The number of part boundaries after the first 1024. The module does not keep their join marks. The module calculates `command_fragments`, the length and the SHA-256 from all parts. Present only when the notice has more than 1024 boundaries.

### `data.reassembled_message_length`

**Source:** Derived

Number of bytes in the complete reassembled message. Included for a notice with more than one part or a truncated notice.

### `data.reassembled_message_sha256`

**Source:** Derived

SHA-256 of the complete reassembled message. Included for a notice with more than one part or a truncated notice.

### `data.reassembled_message_truncated`

**Source:** Derived

Sudo records: The retained message was cut at 128 KiB.

Included only for a notice with more than one part or a truncated notice.

### `data.reassembled_message`

**Source:** Derived

Sudo records: Reassembled message. Only when a split notice did not parse.

### `data.reassembly_gap_suspected`

**Source:** Derived

Sudo records: Present only on a reassembled notice. A gap control or malformed line arrived while the notice was held, or the source ended in failure or cancellation.

### `data.cwd_boundary_uncertain`

**Source:** Derived — order of `PWD` and subsequent fields

`true` when the command path is relative and a field other than `USER` follows `PWD`. An unescaped working directory can contain ` ; KEY=` and make an incorrect field boundary. The module then does not resolve the command against `cwd`. The record has no `command_path_resolved`. Included only when true.

### `data.raw_line_chunk_index`

**Source:** Derived

Evidence chunks: Position of the chunk, from 0.

### `data.continues`

**Source:** Derived

Link to the initial fragment. Included on an attached `sudo_command_continuation`.

### `data.continues.boot_uuid`

**Source:** Unified Log entry

Boot UUID of the process that logged the first part. `null` when unavailable.

### `data.continues.process_id`

**Source:** Unified Log entry

Process ID of the process that logged the first part.

### `data.continues.first_fragment_time`

**Source:** Unified Log entry

RFC 3339 time of the first part. `null` when unknown.

### `data.continuation_text`

**Source:** Sudo message

Text of one continuation part.

Continuation records also keep `acting_user`, `raw_message`, `log_fields`, process-image fields and raw-line fields. An attached part adds `fragment_index` and `continues`.

### `data.fragment_index`

**Source:** Derived

Part position on an attached continuation. The initial part is 1. The first continuation is 2.

### `data.orphan`

**Source:** Derived

Whether a continuation has no matching held notice.

### `data.orphan_reason`

**Source:** Derived

Reason that a continuation is orphaned. An orphan also has `evidence_partial: true`.

- `the log entry has no process identity`
- `the module holds no sudo notice from the same process within the continuation window`
- `the held notice of the same process was completed early at the pending bound`
- `the continuation user differs from the user of the held notice of the same process`

## Join with tcc_grants

Join the records at query time. Use these rules.

- Use only records that have `evidence_kind` `sudo_command`. Exit, rejection and unparsed records do not show a command run.
- Do not use a record that has `parse_ambiguous`, `process_image_unverified` or a `sudo_fields.CHROOT` value. A forged line can cause these.
- Join `command_path`, `command_path_decoded` or `command_path_resolved` to `client` of a [`tcc_grants`](../system/tcc_grants.md) `tcc_grant` record that has `client_type` 1. Use `command_path_decoded` when the path has a space.
- Compare only absolute paths that have no `..` component.
- Join `username` only when it is not empty. A `sudo_log_line` record has an empty `username`.

When you sort the sudo `event_time` and the grant time (`last_modified`, shown as `event_time`) together, a grant followed by a sudo event shows the order of the two. A match does not prove that the granted binary ran. A missing sudo record does not prove that sudo did not run the client.

## Retention period

The Unified Log store has a limit that macOS sets. The module did not measure that limit on the tested host (macOS 26.6.2). <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Kangal queries the Unified Log up to a fixed end time that is not later than one second after the collection start. It sets no start time. The `query_end` and `invocation` keys of the status record show the query.

## Example output

The record below is anonymised live output from a root run on macOS 26.6.2. It keeps the keys of this module. This run emitted no sudo record, so the status record is the only record. The field reference describes the sudo record shapes.

`collection_status`:

```json
{
  "module": "sudo_history",
  "category": "execution",
  "collection_id": "5d1c7e42-9a3b-4f08-b6e1-2c47a90d3f15",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-24T09:42:45.797005Z",
  "event_time": "2026-10-24T09:42:45.797005Z",
  "event_time_desc": "collection_time (status record)",
  "source_path": "unified_log",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "backpressure_duration_ms": 0,
    "backpressure_events": 0,
    "evidence_partial_emitted": 0,
    "invocation": "/usr/bin/log show --style ndjson --info --debug --end 2026-10-24 09:42:46+0000 --predicate eventType == \"logEvent\" AND process == \"sudo\" AND (eventMessage CONTAINS \"COMMAND=\" OR eventMessage CONTAINS \" : TTY=\" OR eventMessage CONTAINS \" ; TTY=\" OR eventMessage CONTAINS \" : PWD=\" OR eventMessage CONTAINS \" ; PWD=\" OR eventMessage CONTAINS \"(command continued)\")",
    "partial": false,
    "query_end": "2026-10-24T09:42:46Z",
    "query_scope": "sudo_commands",
    "queue_capacity": 16,
    "record_kind": "collection_status",
    "records_emitted": 0,
    "routed_entries": 0,
    "routed_lines": 1,
    "routed_malformed": 0,
    "routed_trailers": 1,
    "source_entries": 0,
    "source_lines_read": 1,
    "source_malformed": 0,
    "source_reported_count": 0,
    "source_trailers": 1,
    "sudo_attached_count": 0,
    "sudo_commands_emitted": 0,
    "sudo_exits_emitted": 0,
    "sudo_gap_errors": 0,
    "sudo_malformed_emitted": 0,
    "sudo_malformed_truncated_skipped": 0,
    "sudo_notices_emitted": 0,
    "sudo_orphaned_count": 0,
    "sudo_pending_bound_count": 0,
    "sudo_reassembled_count": 0,
    "sudo_routed_count": 1,
    "sudo_unparsed_count": 0,
    "termination": "completed",
    "unroutable_malformed": 0
  }
}
```

## References

[^1]: [Apple, Unified Logging](https://developer.apple.com/documentation/os/logging) - the unified log store.
[^2]: [sudo(8) man page](https://www.sudo.ws/docs/man/sudo.man/) - sudo logs each command that it runs.
[^3]: [sudoers(5), event logging](https://www.sudo.ws/docs/man/sudoers.man/#EVENT_LOGGING) - the sudo log format, the denial reasons, `#0nn` escaping and the `(command continued)` split at `syslog_maxlen`.
[^4]: [sudo source, `lib/eventlog/eventlog.c` (v1.9.17p2)](https://github.com/sudo-project/sudo/blob/v1.9.17p2/lib/eventlog/eventlog.c) - the field order and the split algorithm. The 960-byte default is `MAXSYSLOGLEN` in [`include/sudo_eventlog.h`](https://github.com/sudo-project/sudo/blob/v1.9.17p2/include/sudo_eventlog.h).
