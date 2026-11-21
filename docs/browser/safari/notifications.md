---
alpha: true
---
# Safari Notifications

**Category**: Browser<br>
**Evidence type**: Plist + SQLite<br>
**Default paths**: `~/Library/Safari/PushNotifications.plist`, `~/Library/Safari/PerSitePreferences.db`<br>
**Source code**: `internal/modules/browser/safari/notifications.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

Safari has website notification controls.[^apple] The collected source values do not prove when a website permission changed.

### What Kangal collects

Kangal reads `PushNotifications.plist` and selected rows from `PerSitePreferences.db`.[^parser] Schema heuristics limit which database rows it collects.

## Artifacts used

- `PushNotifications.plist`: dictionaries or arrays.
- `PerSitePreferences.db`: tables selected by column names.

## Record kinds

### Plist record

One flattened aggregate or source array item. The record has no `record_kind`.

### Preference record

One matching database row selected by the schema heuristic.

### File metadata record

Metadata only after a plist open or decode failure, or for a root that is not an array or a dictionary.

### `collection_error`

One record for each failed source. The run continues with the next source. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path. The status record uses the same key in `source_errors`.
- `path`: the source path.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `stat`, `open`, `decode`, `stage`, `query`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `collection_status`

The module ends with one standard status record. See [Status record](../../status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `artifacts_excluded`: the number of `PushNotifications.plist` and `PerSitePreferences.db` files that do not exist.
- `push_notifications_emitted`: the number of plist records.
- `metadata_emitted`: the number of file metadata records.
- `preferences_emitted`: the number of preference records.
- `row_scan_errors`: the number of database rows that Kangal could not scan. Each row also gives a `row_scan` issue.

A plist root that is not an array or a dictionary gives an `unsupported_schema` issue.

## Data formatting

A plist dictionary produces one flattened aggregate record. Arrays under `PushNotifications`, `Notifications` and `Sites` also produce per-item records. Thus the same source values can occur in multiple records. A top-level array produces per-item records. An unsupported scalar root produces file metadata and an `unsupported_schema` issue.

An open or decode failure after `Stat` produces a `collection_error` record and file metadata. A failed `Stat` produces a `collection_error` record, except for an absent file.

For each database table, the parser selects the first available column in each list:

- Key: `preference`, `key`, `name`.
- Value: `value`, `setting`, `permission`.
- Domain: `domain`, `host`, `origin`, `website`.

All three columns are required. The parser keeps rows only when the key contains `notification` or `push`, without case sensitivity. It does not collect other columns or unmatched tables. A staging, open, table list, column list or query failure produces a `collection_error` record. Records from earlier tables of the same database stay in the output. A row scan failure gives a `row_scan` issue.

Empty output with `partial: false` does not prove that no permissions exist. Source reads can follow symbolic links. Database staging copies the database and attempts `-wal`, `-shm` and `-journal` sidecars separately. This is not an atomic snapshot.

Plist dictionaries become dot-separated leaf keys under `data`. Array indexes use decimal numbers. Dates become time strings; byte arrays become base64 strings.

Other leaves keep their JSON type: string, number, boolean or null. Empty containers have no leaf keys. Source keys can replace `plist_index` or `container`, including their types.

Dots in source keys can collide with generated paths. These fields do not guarantee a unique source location.

The parser tests date-key substrings in this order: `dateadded`, `start`, `added`, `lastupdated`, `timestamp`, `time`, `date`. It selects a plist date from the first matching group. Selection within a group is unspecified because Go map order is unspecified. If no key matches, it selects any plist date before the fallback.

The plist fallback is file modification time. The label stays `notification permission time`, including that fallback. Metadata-only records use `artifact file mtime`. Database rows use current time for each row and `collection time`. None shows a permission-change time.

SQLite `value` keeps its scanned type. Byte arrays become base64 strings; SQL NULL becomes null. Numbers stay numbers.

## Field reference

### `module`

**Source:** Kangal record construction

Kangal module name and `browser` category.

### `category`

**Source:** Kangal record construction

Kangal module name and `browser` category.

### `collection_id`

**Source:** Kangal record construction

Collection identifier; empty before collection assigns it.

### `hostname`

**Source:** Kangal record construction

Host name from Kangal.

### `username`

**Source:** Kangal record construction

Base name of the source home directory. This does not verify account ownership.

### `collected`

**Source:** Kangal record construction

UTC time when Kangal builds the record.

### `event_time`

**Source:** Kangal record construction

UTC time selected as described in Data formatting.

### `event_time_desc`

**Source:** Kangal record construction

Exact label for the selected time.

### `source_path`

**Source:** Kangal record construction

Source artifact path.

### `tool`

**Source:** Kangal record construction

`kangal` and its build version.

### `tool_version`

**Source:** Kangal record construction

`kangal` and its build version.

### `data`

**Source:** Kangal record construction

Source fields or file metadata.

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

The database field meanings depend on the source schema. A plist can contain the same names with different types. The example shows source plist leaves, not database normalisation.

### `data.plist_index`

**Source:** Kangal record construction

Zero-based source array index; missing from aggregate records.

### `data.container`

**Source:** Kangal record construction

Source array key; missing from top-level arrays and aggregate records.

### `data.<dot path>`

**Source:** Kangal record construction

Any plist leaf; see Data formatting. No source leaf has a fixed type enforced by Kangal.

### `data.path`

**Source:** Kangal record construction

Artifact path; metadata-only records.

### `data.size_bytes`

**Source:** Kangal record construction

File size from `Stat`; metadata-only records.

### `data.mod_time`

**Source:** Kangal record construction

File modification time in UTC RFC3339Nano; metadata-only records.

### `data.table`

**Source:** Kangal record construction

Database table name; database records only.

### `data.domain`

**Source:** Kangal record construction

Selected domain column; database records only.

### `data.preference`

**Source:** Kangal record construction

Selected key column; database records only.

### `data.value`

**Source:** Kangal record construction

Selected value column; bytes become base64 strings. Database records only.

## Example output

**Example provenance:** Existing examples for illustration. No live or fixture provenance is available. These examples are not collection results. Real examples from collection are not available.

```json
{
  "module": "safari_notifications",
  "category": "browser",
  "hostname": "host",
  "username": "user",
  "collected": "2025-10-31T12:12:06Z",
  "event_time": "2025-10-31T12:00:00Z",
  "event_time_desc": "notification permission time",
  "source_path": "/Users/user/Library/Safari/PushNotifications.plist",
  "data": {
    "plist_index": 2,
    "container": "Notifications",
    "domain": "example.com",
    "preference": "permission",
    "value": "granted"
  },
  "collection_id": "",
  "tool": "kangal",
  "tool_version": "dev"
}
```

**Status example provenance:** Built from a test fixture run, with the host name, paths and times replaced. It is not a collection result from a live host.

A status record for a home without `PushNotifications.plist` and without `PerSitePreferences.db`:

```json
{
  "module": "safari_notifications",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-20T17:15:05.69311Z",
  "event_time": "2026-11-20T17:15:05.69311Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "artifacts_excluded": 2,
    "evidence_partial_emitted": 0,
    "homes_count": 1,
    "metadata_emitted": 0,
    "partial": false,
    "preferences_emitted": 0,
    "push_notifications_emitted": 0,
    "record_kind": "collection_status",
    "records_emitted": 0,
    "row_scan_errors": 0,
    "source_issue_count": 0,
    "termination": "completed"
  }
}
```

## References

[^parser]: [Kangal notifications parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/notifications.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
[^apple]: [Apple, Customise website notifications in Safari](https://support.apple.com/guide/safari/customize-website-notifications-sfri40734/mac) — user controls, not the on-disk schema.
