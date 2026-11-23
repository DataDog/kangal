---
alpha: true
---
# Unified Logs

**Category**: Logs<br>
**Evidence type**: Unified Logging System (`.tracev3` via `/usr/bin/log`)<br>
**Default paths**: `/var/db/diagnostics` (with format/string data in `/var/db/uuidtext`)<br>
**Source code**: `internal/modules/logs/unifiedlogs.go`<br>
**Last updated**: 2026-11-22

!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.

## Description

### Evidence context

The Unified Logging System keeps messages selected by applications and macOS. It does not record all activity. Debug and info messages can be absent from storage, and privacy controls can hide values. No matching entry does not prove that an activity did not occur.[^1][^3]

### What Kangal collects

Kangal reads retained entries through `log show` and keeps every decoded source field. A shared query can also supply Connected Devices. The query ends at the first whole second at or after the collection snapshot; this can include less than one second after the snapshot.

For a source line larger than 8 MiB, Kangal keeps bounded raw evidence. It does not keep the full line. The query has no provider-specific timeout. A slow consumer can delay it; source and output failures can prevent full delivery.

## Record kinds

Every record carries `data.record_kind`. Consumers filter on it.

### `log_entry`

One unified-log entry with all fields from `log show`. A line that does not parse as a JSON object also produces a `log_entry` with bounded raw evidence and `parse_error`.

### `stream_trailer`

The source end-of-stream summary from `log show`, with `finished` and `count`. Use this summary for the completeness cross-check, not as a log event.

### `collection_error`

The module could not get the shared Unified Log stream. The record gives `source` (`unified_log`), `path` (`/var/db/diagnostics`), and `error` (`acquire: <error>`).

### `collection_status`

The last record of the run uses the standard fields of the [status record](../ARCHITECTURE.md#status-record). This module adds:

- `log_store`: the on-disk unified-log location (`/var/db/diagnostics`).
- `lines_read_count`: source items, including blank and malformed lines.
- `entries_emitted`: `log_entry` records written for decoded entries. This count does not include malformed lines, although their records also use `log_entry`.
- `malformed_emitted`: malformed source lines that Kangal kept in full. Each one has a `log_entry` record with `raw_line`, `raw_line_b64` and `parse_error`. No evidence is missing, so this count does not set `partial`.
- `malformed_truncated_skipped`: malformed source lines that are larger than the retention limit. Each one has a `log_entry` record that keeps only a prefix, with `raw_line_truncated: true` and `evidence_partial: true`. Evidence is missing, so a value above zero sets `partial`.
- `timestamp_unparsed_count`: decoded entries without a usable timestamp. The original value stays in `data.timestamp`, so this count does not set `partial`.
- `trailers_emitted`: `stream_trailer` records written.
- `note`: a sentence that tells you what to do when the run collected zero entries because the stream or the log store was not available.

The status record also has the shared Unified Log key set:

- `invocation`: a human-readable flattened form of the shared `log` command, including its effective fixed `--end` boundary. Arguments that contain spaces are not shell quoted, so this field is not a replayable command line.
- `query_scope`: the planned source scope, `all`.
- `query_end`: the UTC whole-second query boundary. It identifies the same instant as `--end` in `invocation`.
- `source_lines_read`, `source_entries`, `source_malformed`, `source_trailers`: source items, decoded entries, malformed items, and trailer objects from the one command. For this full-log route, each source counter usually equals its routed counter.
- `routed_lines`, `routed_entries`, `routed_malformed`, `routed_trailers`: the same counts for the items offered to this module.
- `unroutable_malformed`: malformed broad-query items that cannot go to a focused route. Usually zero for this full route.
- `source_reported_count`: the `count` that `log show` reported in its trailer. This field is absent when the trailer has no integer count.
- `queue_capacity`: the fixed item capacity of this module queue.
- `backpressure_events`: the number of times the provider waited for capacity.
- `backpressure_duration_ms`: the time that the provider waited for capacity, in milliseconds.
- `stderr`, `stderr_truncated`: the captured command stderr, and true when stderr is larger than the capture limit. A permission error can show here.

A failed stream phase goes to `source_errors["unified_log"]` as `<phase>: <error>` (`acquire`, `prepare`, `start`, `read`, `wait`, or `consume`). When the parsed entry count differs from `source_reported_count`, `source_issues` has an entry of kind `count_mismatch`; entries can be lost or counted twice. A trailer count that is not an integer becomes an entry of kind `reported_count_unparsed` with the raw value and type.

## Data formatting

- **Passthrough fields**: Every field `log show` emits for an entry is copied into `data` under its original (camelCase) name. The set of fields varies by entry type and macOS version; the collector imposes no fixed schema.
- **Large integers**: Numeric fields are decoded with integer-precision preservation (`json.Number`), so identifiers such as `traceID` (which can exceed 2⁶³) are never rounded by floating-point coercion.
- **Timestamps**: The entry's original `timestamp` string (e.g. `2026-05-25 18:59:16.270141+0200`) is preserved verbatim in `data.timestamp`, and the canonical `event_time` is the same instant normalized to UTC RFC3339Nano.
- **Nested structures**: Compound fields such as `backtrace` are preserved with their full nested structure (`backtrace.frames[].imageOffset`, `imageUUID`).

## Field reference

Source fields keep their camelCase names and source values, including unexpected values and null. Kangal keeps unknown source keys. The known source fields below are not a fixed inventory of possible log entries.

### `event_time`

**Source:** Derived — entry `timestamp`

The instant the log entry was recorded, parsed from the entry's `timestamp` field and normalized to UTC. If an entry has no parseable timestamp, `event_time` falls back to the collection time and `event_time_desc` says so; the original string remains in `data.timestamp`.

### `event_time_desc`

**Source:** Derived

Label for `event_time`. Parsed entries use `"log entry timestamp"`. An entry with a missing or unparseable timestamp uses a `"collection time (…)"` variant. The trailer uses `"log show stream trailer (collection time)"`. A `collection_error` record uses `"collection_time (source error)"`, and the status record uses `"collection_time (status record)"`.

### `data.record_kind`

**Source:** Derived

`log_entry`, `stream_trailer`, `collection_error`, or `collection_status` (see [Record kinds](#record-kinds)).

### `data.timestamp`

**Source:** `log show` — `timestamp`

Original timestamp string for the entry, including the wall-clock offset of the host at the time (e.g. `+0200`). Preserved verbatim alongside the UTC-normalized `event_time`.

### `data.eventMessage`

**Source:** `log show` — `eventMessage`

The fully formatted, human-readable log message — the primary content of the entry.

### `data.formatString`

**Source:** `log show` — `formatString`

The `printf`-style format template the message was rendered from (e.g. `corerepaird has started: %s`). Useful for grouping semantically identical events whose `eventMessage` differs only in arguments.

### `data.eventType`

**Source:** `log show` — `eventType`

The kind of event, e.g. `logEvent`, `activityCreateEvent`, `signpostEvent`, `timesyncEvent`, `stateEvent`, `traceEvent`.

### `data.messageType`

**Source:** `log show` — `messageType`

Severity/level of a log event: `Default`, `Info`, `Debug`, `Error`, or `Fault`. (Absent for non-`logEvent` types.).

### `data.subsystem`

**Source:** `log show` — `subsystem`

The reverse-DNS subsystem that emitted the entry (e.g. `com.apple.corerepair`). A primary pivot for filtering activity by component.

### `data.category`

**Source:** `log show` — `category`

The subsystem-defined category for the entry (e.g. `device`, `query`). Sub-classifies entries within a subsystem.

### `data.processID`

**Source:** `log show` — `processID`

PID of the process that logged the entry.

### `data.processImagePath`

**Source:** `log show` — `processImagePath`

On-disk path of the process executable that logged the entry — key attribution evidence.

### `data.processImageUUID`

**Source:** `log show` — `processImageUUID`

UUID of the process's Mach-O image, tying the entry to a specific binary build.

### `data.senderImagePath`

**Source:** `log show` — `senderImagePath`

Path of the image (often a library/framework) that actually contained the logging call site — may differ from `processImagePath` when the log originates in a loaded dylib.

### `data.senderImageUUID`

**Source:** `log show` — `senderImageUUID`

UUID of the sender image.

### `data.senderProgramCounter`

**Source:** `log show` — `senderProgramCounter`

Offset of the logging call site within the sender image.

### `data.threadID`

**Source:** `log show` — `threadID`

Identifier of the thread that logged the entry. Preserved as an exact integer.

### `data.traceID`

**Source:** `log show` — `traceID`

Trace identifier for the entry. A large 64-bit value, preserved with full precision.

### `data.machTimestamp`

**Source:** `log show` — `machTimestamp`

The Mach absolute (continuous) timestamp counter value for the entry — a monotonic value useful for precise relative ordering within a boot session.

### `data.activityIdentifier`

**Source:** `log show` — `activityIdentifier`

Identifier of the activity the entry belongs to, used to correlate related entries.

### `data.parentActivityIdentifier`

**Source:** `log show` — `parentActivityIdentifier`

Identifier of the parent activity, allowing reconstruction of nested activity trees.

### `data.bootUUID`

**Source:** `log show` — `bootUUID`

UUID identifying the boot session in which the entry was recorded. Distinguishes entries across reboots.

### `data.backtrace`

**Source:** `log show` — `backtrace`

Optional captured backtrace, preserved as a nested object (`frames[].imageOffset`, `frames[].imageUUID`). Present mainly for faults and some diagnostics.

### `data.source`

**Source:** `log show` — `source`

Source-location information for the call site when available (frequently `null`).

### `data.timezoneName`

**Source:** `log show` — `timezoneName`

Timezone name associated with the entry's timestamp, when reported by `log`.

### `data.userID`

**Source:** `log show` — `userID`

UID associated with the logging context, when present.

### `data.raw_line`

**Source:** Derived — captured on parse failure

Present only on a `log_entry` whose NDJSON line could not be parsed. Holds a best-effort string rendering of the raw line (invalid UTF-8 may be replaced during JSON serialization). For the exact raw bytes, see `data.raw_line_b64`. Accompanied by `data.parse_error`.

### `data.raw_line_b64`

**Source:** Derived — captured on parse failure

Base64 encoding of the retained raw bytes of an unparseable NDJSON line. It is
lossless when `raw_line_truncated` is absent.

### `data.raw_line_truncated`

**Source:** Derived — bounded source line

True when a source line is larger than 8 MiB. Its raw byte field contains only a prefix.

### `data.raw_line_cap`

**Source:** Derived — bounded source line

Captured prefix length in bytes. The production provider keeps 8 MiB for an oversized line.

### `data.raw_original_length`

**Source:** Derived — bounded source line

Full oversized source-line length in bytes, including the bytes not kept in the record.

### `data.raw_original_sha1`

**Source:** Derived — bounded source line

SHA-1 of the full oversized source line, not only its captured prefix.

### `data.evidence_partial`

**Source:** Derived — bounded source line

True when the record keeps only a prefix of the source line. Present only together with `raw_line_truncated`.

### `data.parse_error`

**Source:** Derived

Why the source line could not become a decoded item. This is a JSON decode error
for invalid NDJSON, or a retention-limit error for an over-limit line. It pairs
with `raw_line` and `raw_line_b64`.

### `data.finished`

**Source:** `log show` — `finished`

Flag from the end-of-stream summary indicating the log query completed.

### `data.count`

**Source:** `log show` — `count`

The number of entries `log show` reports it emitted. Kangal compares it with the parsed entry count.

## Retention period

The unified log is a fixed-size ring buffer; entries are evicted as the store fills, so retention is activity-dependent — commonly several days to a few weeks on a busy host, longer on an idle one. There is no guaranteed retention window, and kangal collects the retained entries exposed by `log show`.

## Example output

A single `log_entry` record (anonymized):

```json
{
  "module": "unifiedlogs",
  "category": "logs",
  "collection_id": "00be1f2e-ee61-4e3a-b43d-7a7971d3a6b0",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-06-11T09:34:26.196912Z",
  "event_time": "2026-05-25T20:39:15.859043Z",
  "event_time_desc": "log entry timestamp",
  "source_path": "/var/db/diagnostics",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "activityIdentifier": 0,
    "backtrace": {
      "frames": [
        {
          "imageOffset": 4044,
          "imageUUID": "5B89A79A-5C75-370C-832A-4ED406B36C7F"
        }
      ]
    },
    "bootUUID": "753A645B-DB6E-4AE8-8F25-B99DA27FDD2A",
    "category": "device",
    "eventMessage": "corerepaird has started: @(#)PROGRAM:corerepaird  PROJECT:CoreRepair-921.101.1",
    "eventType": "logEvent",
    "formatString": "corerepaird has started: %s",
    "machTimestamp": 316977612261,
    "messageType": "Default",
    "parentActivityIdentifier": 0,
    "processID": 667,
    "processImagePath": "/usr/libexec/corerepaird",
    "processImageUUID": "5B89A79A-5C75-370C-832A-4ED406B36C7F",
    "record_kind": "log_entry",
    "senderImagePath": "/usr/libexec/corerepaird",
    "senderImageUUID": "5B89A79A-5C75-370C-832A-4ED406B36C7F",
    "senderProgramCounter": 4044,
    "source": null,
    "subsystem": "com.apple.corerepair",
    "threadID": 8925,
    "timestamp": "2026-05-25 22:39:15.859043+0200",
    "timezoneName": "",
    "traceID": 44530321719300,
    "userID": 0
  }
}
```

The matching `collection_status` record for the run:

```json
{
  "module": "unifiedlogs",
  "category": "logs",
  "collection_id": "00be1f2e-ee61-4e3a-b43d-7a7971d3a6b0",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-06-11T09:34:26.196912Z",
  "event_time": "2026-06-11T09:34:26.196912Z",
  "event_time_desc": "collection_time (status record)",
  "source_path": "/var/db/diagnostics",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": false,
    "records_emitted": 8621,
    "source_issue_count": 0,
    "log_store": "/var/db/diagnostics",
    "lines_read_count": 8621,
    "entries_emitted": 8620,
    "malformed_emitted": 0,
    "malformed_truncated_skipped": 0,
    "timestamp_unparsed_count": 0,
    "trailers_emitted": 1,
    "invocation": "/usr/bin/log show --style ndjson --info --debug --end 2026-06-11 09:34:27+0000",
    "query_scope": "all",
    "query_end": "2026-06-11T09:34:27Z",
    "source_lines_read": 8621,
    "source_entries": 8620,
    "source_malformed": 0,
    "source_trailers": 1,
    "source_reported_count": 8620,
    "routed_lines": 8621,
    "routed_entries": 8620,
    "routed_malformed": 0,
    "routed_trailers": 1,
    "unroutable_malformed": 0,
    "queue_capacity": 16,
    "backpressure_events": 0,
    "backpressure_duration_ms": 0
  }
}
```

## References

[^1]: [Apple Developer — Generating Log Messages from Your Code & viewing with the `log` tool](https://developer.apple.com/documentation/os/logging)

[^3]: [Apple Developer — Generating Log Messages from Your Code](https://developer.apple.com/documentation/os/generating-log-messages-from-your-code) — log levels, storage defaults, configuration changes, and privacy.
