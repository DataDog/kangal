# Unified Logs

**Category**: Logs<br>
**Evidence type**: Unified Logging System (`.tracev3` via `/usr/bin/log`)<br>
**Default paths**: `/var/db/diagnostics` (with format/string data in `/var/db/uuidtext`)<br>
**Source code**: `internal/modules/logs/unifiedlogs.go`<br>
**Last updated**: 2026-11-27

!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.

## Description

### Evidence context

The Unified Logging System keeps the messages that applications and macOS select. It does not record all activity. Debug and info messages can be absent from storage, and privacy controls can hide values. The absence of a matching entry does not prove that an activity did not occur.[^1][^3]

### What Kangal collects

Kangal reads retained entries through `log show` and keeps every decoded source field. A shared query can also supply Connected Devices. The query ends at the first whole second at or after the collection snapshot. Thus the query can include less than one second after the snapshot.

Kangal reads each source line whole, with no size limit. The query has no provider-specific timeout. A slow consumer can delay it. Source and output failures can prevent full delivery.

## Record kinds

Every record has `data.record_kind`. Filter on it.

### `log_entry`

One unified-log entry with all fields from `log show`. A line that does not parse as a JSON object also produces a `log_entry` with the whole raw line and `parse_error`.

### `stream_trailer`

The source end-of-stream summary from `log show`, with `finished` and `count`. Use this summary for the completeness cross-check. Do not use it as a log event.

### `collection_error`

The module could not get the shared Unified Log stream. The record gives `source` (`unified_log`), `path` (`/var/db/diagnostics`), and `error` (`acquire: <error>`).

### `collection_status`

The last record of the run uses the standard fields of the [status record](../output/status-record.md). This module adds:

- `log_store`: the on-disk unified-log location (`/var/db/diagnostics`).
- `lines_read_count`: source items, including blank and malformed lines.
- `entries_emitted`: `log_entry` records written for decoded entries. This count does not include malformed lines, although their records also use `log_entry`.
- `malformed_emitted`: malformed source lines that Kangal kept in full. Each one has a `log_entry` record with `raw_line`, `raw_line_b64` and `parse_error`. No evidence is missing, so this count does not set `partial`.
- `timestamp_unparsed_count`: decoded entries without a usable timestamp. The original value stays in `data.timestamp`, so this count does not set `partial`.
- `trailers_emitted`: `stream_trailer` records written.
- `note`: a sentence that tells you what to do when the run collected zero entries because the stream or the log store was not available.

The status record also has the shared Unified Log key set:

- `invocation`: a human-readable flattened form of the shared `log` command, including its effective fixed `--end` boundary. Kangal does not shell-quote arguments that contain spaces, so this field is not a replayable command line.
- `query_scope`: the planned source scope, `all`.
- `query_end`: the UTC whole-second query boundary. It identifies the same instant as `--end` in `invocation`.
- `source_lines_read`, `source_entries`, `source_malformed`, `source_trailers`: source items, decoded entries, malformed items, and trailer objects from the one command. For this full-log route, each source counter usually equals its routed counter.
- `routed_lines`, `routed_entries`, `routed_malformed`, `routed_trailers`: the same counts for the items offered to this module.
- `unroutable_malformed`: malformed broad-query items that cannot go to a focused route. Usually zero for this full route.
- `source_reported_count`: the `count` that `log show` reported in its trailer. This field is absent when the trailer has no integer count.
- `queue_capacity`: the fixed item capacity of this module queue.
- `backpressure_events`: the number of times the provider waited for capacity.
- `backpressure_duration_ms`: the time that the provider waited for capacity, in milliseconds.
- `stderr`: the full command stderr, without leading and trailing white space. A permission error can show here.

A failed stream phase goes to `source_errors["unified_log"]` as `<phase>: <error>` (`acquire`, `prepare`, `start`, `read`, `wait`, or `consume`). When the parsed entry count differs from `source_reported_count`, `source_issues` has an entry of kind `count_mismatch`. Entries can be lost or counted twice. A trailer count that is not an integer becomes an entry of kind `reported_count_unparsed` with the raw value and type.

## Data formatting

- **Passthrough fields**: Kangal copies every field that `log show` emits for an entry into `data`, under its original (camelCase) name. The set of fields changes with the entry type and the macOS version. The collector imposes no fixed schema.
- **Large integers**: Kangal decodes numeric fields with integer precision (`json.Number`). Thus floating-point conversion never rounds identifiers such as `traceID`, which can exceed 2⁶³.
- **Timestamps**: Kangal keeps the original `timestamp` string of the entry (for example `2026-05-25 18:59:16.270141+0200`) verbatim in `data.timestamp`. The canonical `event_time` is the same instant, normalised to UTC RFC3339Nano.
- **Nested structures**: Kangal keeps compound fields such as `backtrace` with their full nested structure (`backtrace.frames[].imageOffset`, `imageUUID`).

## Field reference

Source fields keep their camelCase names and source values, including unexpected values and null. Kangal keeps unknown source keys. The known source fields below are not a fixed inventory of possible log entries.

### `event_time`

**Source:** Derived — entry `timestamp`

The time when the log entry was recorded. Kangal parses it from the `timestamp` field of the entry and normalises it to UTC. If an entry has no parseable timestamp, `event_time` falls back to the collection time, and `event_time_desc` says so. The original string stays in `data.timestamp`.

### `event_time_desc`

**Source:** Derived

Label for `event_time`. Parsed entries use `"log entry timestamp"`. An entry with a missing or unparseable timestamp uses a `"collection time (…)"` variant. The trailer uses `"log show stream trailer (collection time)"`. A `collection_error` record uses `"collection_time (source error)"`, and the status record uses `"collection_time (status record)"`.

### `data.record_kind`

**Source:** Derived

`log_entry`, `stream_trailer`, `collection_error`, or `collection_status` (see [Record kinds](#record-kinds)).

### `data.timestamp`

**Source:** `log show` — `timestamp`

Original timestamp string for the entry, including the wall-clock offset of the host at the time (for example `+0200`). Kangal keeps it verbatim, next to the UTC-normalised `event_time`.

### `data.eventMessage`

**Source:** `log show` — `eventMessage`

The fully formatted, human-readable log message. This is the primary content of the entry.

### `data.formatString`

**Source:** `log show` — `formatString`

The `printf`-style format template of the message (for example `corerepaird has started: %s`). Use it to group semantically identical events whose `eventMessage` differs only in arguments.

### `data.eventType`

**Source:** `log show` — `eventType`

The kind of event, for example `logEvent`, `activityCreateEvent`, `signpostEvent`, `timesyncEvent`, `stateEvent`, `traceEvent`.

### `data.messageType`

**Source:** `log show` — `messageType`

Severity or level of a log event: `Default`, `Info`, `Debug`, `Error`, or `Fault`. Absent for types other than `logEvent`.

### `data.subsystem`

**Source:** `log show` — `subsystem`

The reverse-DNS subsystem that emitted the entry (for example `com.apple.corerepair`). A primary pivot to filter activity by component.

### `data.category`

**Source:** `log show` — `category`

The subsystem-defined category for the entry (for example `device`, `query`). It sub-classifies entries within a subsystem.

### `data.processID`

**Source:** `log show` — `processID`

PID of the process that logged the entry.

### `data.processImagePath`

**Source:** `log show` — `processImagePath`

On-disk path of the process executable that logged the entry. This is key attribution evidence.

### `data.processImageUUID`

**Source:** `log show` — `processImageUUID`

UUID of the Mach-O image of the process. It ties the entry to a specific binary build.

### `data.senderImagePath`

**Source:** `log show` — `senderImagePath`

Path of the image (often a library or framework) that contained the logging call site. It can differ from `processImagePath` when the log comes from a loaded dylib.

### `data.senderImageUUID`

**Source:** `log show` — `senderImageUUID`

UUID of the sender image.

### `data.senderProgramCounter`

**Source:** `log show` — `senderProgramCounter`

Offset of the logging call site within the sender image.

### `data.threadID`

**Source:** `log show` — `threadID`

Identifier of the thread that logged the entry. Kangal keeps it as an exact integer.

### `data.traceID`

**Source:** `log show` — `traceID`

Trace identifier for the entry. A large 64-bit value, which Kangal keeps with full precision.

### `data.machTimestamp`

**Source:** `log show` — `machTimestamp`

The Mach absolute (continuous) timestamp counter value for the entry. This monotonic value gives a precise relative order within a boot session.

### `data.activityIdentifier`

**Source:** `log show` — `activityIdentifier`

Identifier of the activity that the entry belongs to. Use it to correlate related entries.

### `data.parentActivityIdentifier`

**Source:** `log show` — `parentActivityIdentifier`

Identifier of the parent activity. Use it to reconstruct nested activity trees.

### `data.bootUUID`

**Source:** `log show` — `bootUUID`

UUID of the boot session in which the entry was recorded. It distinguishes entries across reboots.

### `data.backtrace`

**Source:** `log show` — `backtrace`

Optional captured backtrace, kept as a nested object (`frames[].imageOffset`, `frames[].imageUUID`). Present mainly for faults and some diagnostics.

### `data.source`

**Source:** `log show` — `source`

Source-location information for the call site, when available (frequently `null`).

### `data.timezoneName`

**Source:** `log show` — `timezoneName`

Timezone name of the entry timestamp, when `log` reports it.

### `data.userID`

**Source:** `log show` — `userID`

UID associated with the logging context, when present.

### `data.raw_line`

**Source:** Derived — captured on parse failure

Present only on a `log_entry` whose newline-delimited JSON (NDJSON) line Kangal could not parse. Holds a best-effort string form of the raw line. JSON serialisation can replace invalid UTF-8. For the exact raw bytes, see `data.raw_line_b64`. The record also has `data.parse_error`.

### `data.raw_line_b64`

**Source:** Derived — captured on parse failure

Base64 encoding of all the raw bytes of an unparseable NDJSON line. It is
lossless.

### `data.parse_error`

**Source:** Derived

The reason that the source line could not become a decoded item. This is the JSON decode
error for invalid NDJSON. It pairs with `raw_line` and `raw_line_b64`.

### `data.finished`

**Source:** `log show` — `finished`

Flag from the end-of-stream summary. It shows that the log query completed.

### `data.count`

**Source:** `log show` — `count`

The number of entries that `log show` reports that it emitted. Kangal compares it with the parsed entry count.

## Retention period

The unified log is a fixed-size ring buffer. Entries leave the store as it fills, so retention depends on activity. Retention is commonly several days to a few weeks on a busy host, and longer on an idle one. There is no guaranteed retention window. Kangal collects the retained entries that `log show` exposes.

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
