# Safari History 

**Category**: Browser<br>
**Evidence type**: SQLite<br>
**Default paths**: `~/Library/Safari/History.db`<br>
**Source code**: `internal/modules/browser/safari/history.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Safari history contains URL and visit rows.[^parser] A joined row contains a URL and a visit. Unmatched rows are outside this collection.

### What Kangal collects

Kangal reads joined rows from `history_items` and `history_visits` in `History.db`. It discovers columns from the source schema.

## Tables used

- `history_items`: discovered columns with the `hi_` prefix.
- `history_visits`: discovered columns with the `hv_` prefix.

## Record kinds

### Joined visit record

One visit joined to its URL row. The record has no `record_kind`.

### `excluded_entry`

One record for each artifact path that is a symbolic link: `~/Library/Safari/History.db` and its `-wal`, `-shm` and `-journal` sidecars. Kangal does not follow a symbolic link, by design, also when its target does not exist. Fields:

- `record_kind`: `excluded_entry`.
- `path`: the path of the link.
- `reason`: `symlink not followed`.
- `file`: the [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat`, not of its target. Its `symlink_target` is the link target. When Kangal cannot read the target, `symlink_target` is `null` and `symlink_target_error` gives the error.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (excluded entry)`. `username` is the account of the home directory. The record does not set `partial`. It counts in `symlinks_excluded`.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The `lstat` of `~/Library/Safari/History.db`. `data.read_error` is `stat: <error>`.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. When Kangal could not read the file flags, it is `null`, and `data.uf_datavault_error` gives the cause. `username` is the user of the home, as on the other records of the module. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags.

### `collection_error`

One record for each failed source. The run continues with the next source. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path. The status record uses the same key in `source_errors`.
- `path`: the source path.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `stat`, `stage`, `open`, `query`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `collection_status`

The module ends with one standard status record. See [Status record](../../output/status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `artifacts_excluded`: the number of `History.db` files that do not exist.
- `symlinks_excluded`: the number of artifact paths that are symbolic links. Each one has an `excluded_entry` record. This count does not set `partial`.
- `visits_emitted`: the number of joined visit records.
- `row_scan_errors`: the number of rows that Kangal could not scan. Each row also gives a `row_scan` issue.
- `sidecar_copy_errors`: the number of database sidecar files that exist but did not copy. Each file also gives a `sidecar_copy` issue.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

A `History.db` without the `history_items` or `history_visits` table gives an `unsupported_schema` issue and no visit records.

## Data formatting

Kangal emits one record for each inner-joined row. The join is `history_visits.history_item = history_items.id`. Unmatched visit rows and unmatched URL rows are missing. These failures give a `collection_error` record and a `source_errors` entry: a stat failure other than an absent file, and a staging, open or query failure. A scan failure gives a `row_scan` issue. Empty output with `partial: false` does not prove that there is no browsing history.

Database staging copies the database and its `-wal`, `-shm` and `-journal` sidecars one after another. The result is not an atomic snapshot. Kangal opens each source file without following a symbolic link, and creates each copy as a new file.

Kangal excludes a symbolic link at the database path or at a sidecar by design, also when its target does not exist. The link gives an `excluded_entry` record and does not set `partial`. Kangal does not copy a sidecar link, and reads the database without it.

Kangal does not exclude these cases:

- A database or a sidecar that becomes a symbolic link or another file after the `Lstat`. The database gives a `stage` failure whose error text has `opened_file_mismatch`. The sidecar gives a `sidecar_copy` issue.
- A symbolic link that changes after the `Lstat`, before Kangal reads its target. At the database path, it gives a `stat` failure whose error text has `opened_file_mismatch`. At a sidecar, it gives a `sidecar_copy` issue.

A sidecar that exists, is not a symbolic link, but does not copy adds to `sidecar_copy_errors` and gives a `sidecar_copy` issue. Both set `partial`, because the copy can then miss rows.

Each discovered visit column becomes `data.hv_<column>`. Each item column becomes `data.hi_<column>`.[^parser] Columns missing from the schema have no output key. SQL NULL stays null except for a declared `BLOB`.

Declared `BLOB` columns use an object with `value`, `hex`, `base64` and `length`. For SQL NULL, the first three members are null and `length` is zero. Empty bytes use empty strings and zero length. Other byte values become strings unless the declared type is exactly `BLOB`.

Only a nonzero `float64` visit time becomes `{value, formatted}`. Kangal adds the seconds to 2001-01-01 UTC with nanosecond conversion. The same result supplies `event_time`. Zero, integer, null and other types keep their generic output form. In these cases, `event_time` stays at the Apple epoch. This fallback value does not show a visit in 2001. The label stays `browser visit time`.

Only integer `hv_attributes` becomes `{value, hex, bits}`. Other types keep their generic output form. Kangal does not decode the meanings of the bits.

## Field reference

### `module`

**Source:** Kangal record construction

Kangal module name and `browser` category.

### `category`

**Source:** Kangal record construction

Kangal module name and `browser` category.

### `collection_id`

**Source:** Kangal record construction

Collection identifier. Empty before collection assigns it.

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

The source column meanings are not verified for every Safari version. Kangal source code shows parser behaviour only.

### `data.hi_url`

**Source:** Kangal record construction

`history_items.url`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_visit_count`

**Source:** Kangal record construction

`history_items.visit_count`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_visit_count_score`

**Source:** Kangal record construction

`history_items.visit_count_score`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_status_code`

**Source:** Kangal record construction

`history_items.status_code`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_id`

**Source:** Kangal record construction

`history_items.id`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_domain_expansion`

**Source:** Kangal record construction

`history_items.domain_expansion`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_daily_visit_counts`

**Source:** Kangal record construction

`history_items.daily_visit_counts`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_weekly_visit_counts`

**Source:** Kangal record construction

`history_items.weekly_visit_counts`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_autocomplete_triggers`

**Source:** Kangal record construction

`history_items.autocomplete_triggers`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_should_recompute_derived_visit_counts`

**Source:** Kangal record construction

`history_items.should_recompute_derived_visit_counts`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_id`

**Source:** Kangal record construction

`history_visits.id`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_history_item`

**Source:** Kangal record construction

`history_visits.history_item`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_title`

**Source:** Kangal record construction

`history_visits.title`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_visit_time`

**Source:** Kangal record construction

`history_visits.visit_time`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_http_non_get`

**Source:** Kangal record construction

`history_visits.http_non_get`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_synthesized`

**Source:** Kangal record construction

`history_visits.synthesized`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_redirect_source`

**Source:** Kangal record construction

`history_visits.redirect_source`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_redirect_destination`

**Source:** Kangal record construction

`history_visits.redirect_destination`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_origin`

**Source:** Kangal record construction

`history_visits.origin`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_load_successful`

**Source:** Kangal record construction

`history_visits.load_successful`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_generation`

**Source:** Kangal record construction

`history_visits.generation`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_attributes`

**Source:** Kangal record construction

`history_visits.attributes`. Source value. Artifact meaning needs source-version confirmation.

### `data.hv_score`

**Source:** Kangal record construction

`history_visits.score`. Source value. Artifact meaning needs source-version confirmation.

### `data.hi_<column>`

**Source:** Kangal record construction

Any additional discovered column. The same generic formatting rules apply.

### `data.hv_<column>`

**Source:** Kangal record construction

Any additional discovered column. The same generic formatting rules apply.

### `data.hv_visit_time.value`

**Source:** Kangal record construction

Nonzero float64 seconds from `history_visits.visit_time`.

### `data.hv_visit_time.formatted`

**Source:** Kangal record construction

Converted UTC RFC3339Nano time.

### `data.hv_attributes.value`

**Source:** Kangal record construction

Source integer attributes.

### `data.hv_attributes.hex`

**Source:** Kangal record construction

Source integer as hexadecimal.

### `data.hv_attributes.bits`

**Source:** Kangal record construction

Zero-based set-bit positions. Empty for zero.

### `data.<BLOB column>.value`

**Source:** Declared BLOB source column

Raw bytes as text, hex and base64. Null only for SQL NULL.

### `data.<BLOB column>.hex`

**Source:** Declared BLOB source column

Raw bytes as text, hex and base64. Null only for SQL NULL.

### `data.<BLOB column>.base64`

**Source:** Declared BLOB source column

Raw bytes as text, hex and base64. Null only for SQL NULL.

### `data.<BLOB column>.length`

**Source:** Declared BLOB source column

Byte count. Zero for NULL or empty bytes.

## Example output

**Example provenance:** Existing examples for illustration. No live or fixture provenance is available. These examples are not collection results.

```json
{
  "module": "safari_history",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2025-11-04T22:38:26.114944Z",
  "event_time": "2025-01-08T14:49:30.855196032Z",
  "event_time_desc": "browser visit time",
  "source_path": "/Users/john.doe/Library/Safari/History.db",
  "data": {
    "hi_autocomplete_triggers": {
      "base64": null,
      "hex": null,
      "length": 0,
      "value": null
    },
    "hi_daily_visit_counts": {
      "base64": "ZAAAAA==",
      "hex": "64000000",
      "length": 4,
      "value": "d\u0000\u0000\u0000"
    },
    "hi_domain_expansion": "github",
    "hi_id": 26,
    "hi_should_recompute_derived_visit_counts": 0,
    "hi_status_code": 0,
    "hi_url": "https://github.com/tinyspeck",
    "hi_visit_count": 4,
    "hi_visit_count_score": 100,
    "hi_weekly_visit_counts": {
      "base64": null,
      "hex": null,
      "length": 0,
      "value": null
    },
    "hv_attributes": {
      "bits": [],
      "hex": "0x0",
      "value": 0
    },
    "hv_generation": 0,
    "hv_history_item": 26,
    "hv_http_non_get": 0,
    "hv_id": 40,
    "hv_load_successful": 1,
    "hv_origin": 0,
    "hv_redirect_destination": null,
    "hv_redirect_source": null,
    "hv_score": 100,
    "hv_synthesized": 0,
    "hv_title": "Tiny Speck · GitHub",
    "hv_visit_time": {
      "formatted": "2025-01-08T14:49:30.855196032Z",
      "value": 758040570.855196
    }
  },
  "collection_id": "",
  "tool": "kangal",
  "tool_version": "dev"
}
```

**Status example provenance:** Built from a test fixture run, with the host name, paths and times replaced. It is not a collection result from a live host.

A status record after one joined visit:

```json
{
  "module": "safari_history",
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
    "artifacts_excluded": 0,
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "homes_count": 1,
    "partial": false,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 1,
    "row_scan_errors": 0,
    "sidecar_copy_errors": 0,
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "termination": "completed",
    "visits_emitted": 1
  }
}
```

## References

[^parser]: [Kangal history parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/history.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
