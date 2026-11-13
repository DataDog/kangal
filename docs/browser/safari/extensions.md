---
alpha: true
---
# Safari Extensions 

**Category**: Browser<br>
**Evidence type**: Plist + filesystem<br>
**Default paths**: `~/Library/Safari/Extensions/Extensions.plist`, `~/Library/Safari/Extensions/`<br>
**Source code**: `internal/modules/browser/safari/extensions.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Safari extension metadata can identify source entries and directory paths. Directory entries do not prove installation, and their timestamps do not show installation or update events.

### What Kangal collects

Kangal reads `Installed Extensions` from `Extensions.plist` and lists readable entries in the Extensions directory.[^parser]

## Artifacts used

- `Extensions.plist`: the parser reads `Installed Extensions`.
- `~/Library/Safari/Extensions/`: the parser lists directory entries.

## Record kinds

### Plist entry

One item from `Installed Extensions`. The module emits no record-kind discriminator.

### Directory entry

One readable entry in the Extensions directory, including other files and directories.

## Data formatting

A dictionary root with an `Installed Extensions` array produces one record per item. Other roots, missing arrays and decode failures produce no plist records. The directory listing produces one record per readable entry, including other files and directories.

Unreadable sources or entries can produce no records. Some failures have debug logs; others have no log. Empty output does not prove that no extensions exist. This module adds no `record_kind`, `collection_status`, `collection_error` or `evidence_chunk`. Plist reads use `Open`, which can follow symbolic links.

Plist dictionaries become dot-separated leaf keys under `data`. Array indexes use decimal numbers. Dates become time strings; byte arrays become base64 strings.

Other leaves keep their JSON type: string, number, boolean or null. Empty containers have no leaf keys. Source keys can replace `plist_index` or `container`, including their types.

Dots in source keys can collide with generated paths. These fields do not guarantee a unique source location.

The parser tests date-key substrings in this order: `dateadded`, `start`, `added`, `lastupdated`, `timestamp`, `time`, `date`. It selects a plist date from the first matching group. Selection within a group is unspecified because Go map order is unspecified. If no key matches, it selects any plist date before the fallback.

For plist records, the fallback is current collection time, not file modification time. The label stays `extension metadata time`. Directory records use the entry modification time with `artifact file mtime`.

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

Base name of the source home directory. This does not prove account ownership.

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

**Source:** Module output

Fields for the indicated record kind.

### `data.plist_index`

**Source:** Kangal record construction

Zero-based source array index; missing from aggregate records.

### `data.container`

**Source:** Kangal record construction

Source array key; missing from top-level arrays and aggregate records.

### `data.<dot path>`

**Source:** Kangal record construction

Any plist leaf; see Data formatting. No source leaf has a fixed type enforced by Kangal.

### `data.name`

**Source:** Kangal record construction

Directory entry name; directory records only.

### `data.is_dir`

**Source:** Kangal record construction

Directory-entry type; directory records only.

### `data.size_bytes`

**Source:** Kangal record construction

Entry size from filesystem metadata; directory records only.

### `data.mod_time`

**Source:** Kangal record construction

Entry modification time in UTC RFC3339Nano; directory records only.

### `data.BundleIdentifier`

**Source:** Kangal record construction

Same-named plist leaf; proposed extension identifier. The source meaning is not known.

### `data.UpdateURL`

**Source:** Kangal record construction

Same-named plist leaf; proposed update URL. The source meaning is not known.

### `data.manifest`

**Source:** Module output

Source fields or file metadata.

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

## Example output

**Example provenance:** Existing examples for illustration. No live or fixture provenance is available. These examples are not collection results. Real examples from collection are not available.

```json
{
  "module": "safari_extensions",
  "category": "browser",
  "hostname": "host",
  "username": "user",
  "collected": "2025-10-31T12:12:06Z",
  "event_time": "2025-10-31T12:12:06Z",
  "event_time_desc": "extension metadata time",
  "source_path": "/Users/user/Library/Safari/Extensions/Extensions.plist",
  "data": {
    "plist_index": 0,
    "BundleIdentifier": "com.example.safari.extension",
    "UpdateURL": "https://example.com/update.xml",
    "container": "Installed Extensions"
  },
  "collection_id": "",
  "tool": "kangal",
  "tool_version": "dev"
}
```

## References

[^parser]: [Kangal extensions parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/extensions.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
