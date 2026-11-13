---
new: true
---
# Safari History 

**Category**: Browser<br>
**Evidence type**: SQLite<br>
**Default paths**: `~/Library/Safari/History.db`<br>
**Source code**: `internal/modules/browser/safari/history.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Safari history contains URL and visit rows.[^parser] A joined row contains a URL and a visit, but unmatched rows are outside this collection.

### What Kangal collects

Kangal reads joined rows from `history_items` and `history_visits` in `History.db`. It discovers columns from the source schema.

## Tables used

- `history_items`: discovered columns with the `hi_` prefix.
- `history_visits`: discovered columns with the `hv_` prefix.

## Record kinds

### Joined visit record

One visit joined to its URL row. The module emits no record-kind discriminator or terminal status.

## Data formatting

Each inner-joined row produces one record. The join is `history_visits.history_item = history_items.id`. Unmatched visit rows and unmatched URL rows are missing. Stat, staging, open, query and scan failures can leave gaps or no records. This module adds no `record_kind`, `collection_status`, `collection_error` or `evidence_chunk`. Empty output does not prove missing browsing history.

Every discovered visit column becomes `data.hv_<column>`; every item column becomes `data.hi_<column>`.[^parser] Columns missing from the schema have no output key. SQL NULL stays null except for a declared `BLOB`.

Declared `BLOB` columns use an object with `value`, `hex`, `base64` and `length`. For SQL NULL, the first three members are null and `length` is zero. Empty bytes use empty strings and zero length. Other byte values become strings unless the declared type is exactly `BLOB`.

Only a nonzero `float64` visit time becomes `{value, formatted}`. Kangal adds seconds to 2001-01-01 UTC with nanosecond conversion. The same result supplies `event_time`. Zero, integer, null and other types keep their generic output form. These cases leave `event_time` at the Apple epoch. This fallback does not show a visit in 2001. The label stays `browser visit time`.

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

The source column meanings are not verified for every Safari version. Kangal source code shows parser behaviour only.

### `data.hi_url`

**Source:** Kangal record construction

`history_items.url`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_visit_count`

**Source:** Kangal record construction

`history_items.visit_count`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_visit_count_score`

**Source:** Kangal record construction

`history_items.visit_count_score`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_status_code`

**Source:** Kangal record construction

`history_items.status_code`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_id`

**Source:** Kangal record construction

`history_items.id`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_domain_expansion`

**Source:** Kangal record construction

`history_items.domain_expansion`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_daily_visit_counts`

**Source:** Kangal record construction

`history_items.daily_visit_counts`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_weekly_visit_counts`

**Source:** Kangal record construction

`history_items.weekly_visit_counts`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_autocomplete_triggers`

**Source:** Kangal record construction

`history_items.autocomplete_triggers`; source value. Artifact meaning needs source-version confirmation.

### `data.hi_should_recompute_derived_visit_counts`

**Source:** Kangal record construction

`history_items.should_recompute_derived_visit_counts`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_id`

**Source:** Kangal record construction

`history_visits.id`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_history_item`

**Source:** Kangal record construction

`history_visits.history_item`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_title`

**Source:** Kangal record construction

`history_visits.title`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_visit_time`

**Source:** Kangal record construction

`history_visits.visit_time`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_http_non_get`

**Source:** Kangal record construction

`history_visits.http_non_get`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_synthesized`

**Source:** Kangal record construction

`history_visits.synthesized`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_redirect_source`

**Source:** Kangal record construction

`history_visits.redirect_source`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_redirect_destination`

**Source:** Kangal record construction

`history_visits.redirect_destination`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_origin`

**Source:** Kangal record construction

`history_visits.origin`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_load_successful`

**Source:** Kangal record construction

`history_visits.load_successful`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_generation`

**Source:** Kangal record construction

`history_visits.generation`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_attributes`

**Source:** Kangal record construction

`history_visits.attributes`; source value. Artifact meaning needs source-version confirmation.

### `data.hv_score`

**Source:** Kangal record construction

`history_visits.score`; source value. Artifact meaning needs source-version confirmation.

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

Zero-based set-bit positions; empty for zero.

### `data.<BLOB column>.value`

**Source:** Declared BLOB source column

Raw bytes as text, hex and base64; null only for SQL NULL.

### `data.<BLOB column>.hex`

**Source:** Declared BLOB source column

Raw bytes as text, hex and base64; null only for SQL NULL.

### `data.<BLOB column>.base64`

**Source:** Declared BLOB source column

Raw bytes as text, hex and base64; null only for SQL NULL.

### `data.<BLOB column>.length`

**Source:** Declared BLOB source column

Byte count; zero for NULL or empty bytes.

## Example output

**Example provenance:** Existing examples for illustration. No live or fixture provenance is available. These examples are not collection results. Real examples from collection are not available.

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

## References

[^parser]: [Kangal history parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/history.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
