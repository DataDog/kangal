# Safari Notifications

**Category**: Browser<br>
**Evidence type**: Plist + SQLite<br>
**Default paths**: `~/Library/Safari/PushNotifications.plist`, `~/Library/Safari/PerSitePreferences.db`<br>
**Source code**: `internal/modules/browser/safari/notifications.go`<br>
**Last updated**: 2026-11-25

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

File metadata after a plist open or read failure, after a decode failure, or for a root that is not an array or a dictionary. A file that is larger than the read limit also gives this record. After a decode failure, the record keeps all the file bytes and the decode error. For a root of another type, it keeps the file bytes.

### `excluded_entry`

One record for each artifact path that is a symbolic link: `~/Library/Safari/PushNotifications.plist`, `~/Library/Safari/PerSitePreferences.db` and the database sidecars. Kangal does not follow a symbolic link, by design, also when its target does not exist. Fields:

- `record_kind`: `excluded_entry`.
- `path`: the path of the link.
- `reason`: `symlink not followed`.
- `file`: the [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat`, not of its target. Its `symlink_target` is the link target; when Kangal cannot read the target, `symlink_target` is `null` and `symlink_target_error` gives the error.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (excluded entry)`. `username` is the account of the home directory. The record does not set `partial`, and it counts in `symlinks_excluded`.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The `lstat` of `~/Library/Safari/PushNotifications.plist` and of `~/Library/Safari/PerSitePreferences.db`. `data.read_error` is `stat: <error>`.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. It is `null` when Kangal could not read the file flags, and `data.uf_datavault_error` then gives the cause. `username` is the user of the home, as on the other records of the module. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags.

### `collection_error`

One record for each failed source. The run continues with the next source. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path. The status record uses the same key in `source_errors`.
- `path`: the source path.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `stat`, `open`, `read`, `stage`, `query`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `collection_status`

The module ends with one standard status record. See [Status record](../../output/status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `artifacts_excluded`: the number of `PushNotifications.plist` and `PerSitePreferences.db` files that do not exist.
- `symlinks_excluded`: the number of artifact paths that are symbolic links. Each one has an `excluded_entry` record. This count does not set `partial`.
- `push_notifications_emitted`: the number of plist records.
- `metadata_emitted`: the number of file metadata records.
- `preferences_emitted`: the number of preference records.
- `plist_unparsed_count`: the number of `PushNotifications.plist` files that did not decode. The metadata record keeps their bytes, so this count does not set `partial`.
- `row_scan_errors`: the number of database rows that Kangal could not scan. Each row also gives a `row_scan` issue.
- `table_errors`: the number of database tables whose column list or rows Kangal could not read. Each table also adds text to `source_errors`.
- `sidecar_copy_errors`: the number of database sidecar files that exist but did not copy. Each file also gives a `sidecar_copy` issue.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

A plist root that is not an array or a dictionary gives an `unsupported_schema` issue.

## Data formatting

A plist dictionary produces one flattened aggregate record. Arrays under `PushNotifications`, `Notifications` and `Sites` also produce per-item records. Thus the same source values can occur in multiple records. A top-level array produces per-item records. An unsupported scalar root produces file metadata and an `unsupported_schema` issue.

An open or read failure after `Stat` produces a `collection_error` record and file metadata. A decode failure produces file metadata that keeps the file bytes. A failed `Stat` produces a `collection_error` record, except for an absent file.

For each database table, the parser selects the first available column in each list:

- Key: `preference`, `key`, `name`.
- Value: `value`, `setting`, `permission`.
- Domain: `domain`, `host`, `origin`, `website`.

All three columns are required. The parser keeps rows only when the key contains `notification` or `push`, without case sensitivity. It does not collect other columns or unmatched tables. A staging, open or table list failure produces a `collection_error` record.

A column list or row query failure stops only that table. It adds to `table_errors`, and `source_errors` gets the text `table <name>: <error>` under the database path. The parser then continues with the next table. A row scan failure gives a `row_scan` issue.

Empty output with `partial: false` does not prove that no permissions exist.

Kangal does not follow a symbolic link at `PushNotifications.plist`, by design. The link gives an `excluded_entry` record, also when its target does not exist. It is not an absent file, and it does not set `partial`. Kangal opens the file without following a symbolic link, and the open file must be a regular file. A FIFO or another file type gives an `open` failure, and Kangal does not read it. A file that becomes a symbolic link or another file after the `Lstat` also gives an `open` failure. Its error text starts with `opened_file_mismatch`, and the failure sets `partial`. A symbolic link that changes after the `Lstat`, before Kangal reads its target, is not excluded: it gives a `stat` failure whose error text has `opened_file_mismatch`, and the failure sets `partial`.

Kangal reads at most 8 MiB of `PushNotifications.plist`. A larger file gives a file metadata record that keeps the bytes read. That record has `plist_truncated: true` and `evidence_partial: true`, so the status record has `partial: true`.

Database staging copies the database and its `-wal`, `-shm` and `-journal` sidecars one after another. This is not an atomic snapshot. Kangal opens each source file without following a symbolic link, and creates each copy as a new file. A symbolic link at the database path or at a sidecar is excluded by design, also when its target does not exist. It gives an `excluded_entry` record and does not set `partial`. Kangal does not copy a sidecar link, and reads the database without it. A database or a sidecar that becomes a symbolic link or another file after the `Lstat` is not excluded: the database gives a `stage` failure whose error text has `opened_file_mismatch`, and the sidecar gives a `sidecar_copy` issue. A symbolic link that changes after the `Lstat`, before Kangal reads its target, is not excluded either. At the database path, it gives a `stat` failure whose error text has `opened_file_mismatch`. At a sidecar, it gives a `sidecar_copy` issue. A sidecar that exists, is not a symbolic link, but does not copy adds to `sidecar_copy_errors` and gives a `sidecar_copy` issue. Both set `partial`, because the copy can then miss rows.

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

### `data.file`

**Source:** `lstat` of the plist

The [file metadata object](../../output/record-schema.md#file-metadata-object) of `PushNotifications.plist`, from the `lstat` that Kangal runs before the read; metadata-only records. Its `modified_time` is the `event_time`.

### `data.plist_base64`

**Source:** `PushNotifications.plist` file bytes

All the file bytes that Kangal read, base64-encoded. Kangal adds it to the metadata record after a decode failure, for a root of another type, or for a file above the read limit.

### `data.plist_sha1`

**Source:** Derived from the file bytes

SHA-1 of the file bytes, as lower-case hex. It is on the same records as `plist_base64`.

### `data.plist_original_length`

**Source:** Derived from the file bytes

The number of file bytes that Kangal read. It is on the same records as `plist_base64`.

### `data.plist_file_size`

**Source:** `PushNotifications.plist` file metadata

The size of the file in bytes. It is on the metadata record of a file that is larger than the read limit only. It is a read-limit diagnostic beside the [file metadata object](../../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object.

### `data.plist_truncated`

**Source:** Derived

Always `true`. The file is larger than the read limit of 8 MiB, and Kangal did not read the rest of the file. It is on the metadata record of a file that is larger than the read limit only. `plist_base64` then has the bytes that Kangal read.

### `data.skip_reason`

**Source:** Derived

The reason that Kangal did not read the rest of the file. It is on the same records as `plist_truncated`.

### `data.evidence_partial`

**Source:** Derived

Always `true`. It is on the same records as `plist_truncated`. The status record counts these records in `evidence_partial_emitted`.

### `data.parse_error`

**Source:** Plist decoder

The decode error text. It is on the metadata record after a decode failure only.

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
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "homes_count": 1,
    "metadata_emitted": 0,
    "partial": false,
    "plist_unparsed_count": 0,
    "preferences_emitted": 0,
    "protected_by_macos_excluded": 0,
    "push_notifications_emitted": 0,
    "record_kind": "collection_status",
    "records_emitted": 0,
    "row_scan_errors": 0,
    "sidecar_copy_errors": 0,
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "table_errors": 0,
    "termination": "completed"
  }
}
```

## References

[^parser]: [Kangal notifications parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/notifications.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
[^apple]: [Apple, Customise website notifications in Safari](https://support.apple.com/guide/safari/customize-website-notifications-sfri40734/mac) — user controls, not the on-disk schema.
