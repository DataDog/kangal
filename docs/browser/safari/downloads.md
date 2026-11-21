---
new: true
---
# Safari Downloads 

**Category**: Browser<br>
**Evidence type**: Plist (Downloads.plist)<br>
**Default paths**: `~/Library/Safari/Downloads.plist`<br>
**Source code**: `internal/modules/browser/safari/downloads.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

Safari download records can help find download artifacts. They do not prove that a transfer finished or that a user started it.

### What Kangal collects

Kangal reads entries from `Downloads.plist`.[^parser] Some source shapes and read failures produce file metadata only.

## Artifacts used

- `Downloads.plist`: top-level array or dictionary.

## Record kinds

### Download entry

One source item or flattened aggregate. The record has no `record_kind`.

### File metadata record

Metadata only after an open or decode failure, or for a root that is not an array or a dictionary.

### `collection_error`

One record for each failed source. The run continues with the next source. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path. The status record uses the same key in `source_errors`.
- `path`: the source path.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `stat`, `open`, `decode`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `collection_status`

The module ends with one standard status record. See [Status record](../../status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `artifacts_excluded`: the number of `Downloads.plist` files that do not exist.
- `downloads_emitted`: the number of download entry records.
- `metadata_emitted`: the number of file metadata records.

A root that is not an array or a dictionary, and a container key whose value is not an array, give an `unsupported_schema` issue.

## Data formatting

Top-level arrays produce one record per item. For dictionaries, Kangal checks `DownloadHistory`, `History`, then `Root`. The first present key stops the search. An array produces one record per item. A dictionary without these keys produces one flattened aggregate record. When the value of the first present key is not an array, Kangal also produces one flattened aggregate record and an `unsupported_schema` issue.

An open or decode failure after a successful `Stat` produces a `collection_error` record and a file metadata record. An unsupported scalar root produces file metadata and an `unsupported_schema` issue. A failed `Stat` produces a `collection_error` record, except for an absent file. Empty output with `partial: false` does not prove that no downloads exist. Source reads use `Stat` and `Open`, which can follow symbolic links.

Plist dictionaries become dot-separated leaf keys under `data`. Array indexes use decimal numbers. Dates become time strings; byte arrays become base64 strings.

Other leaves keep their JSON type: string, number, boolean or null. Empty containers have no leaf keys. Source keys can replace `plist_index` or `container`, including their types.

Dots in source keys can collide with generated paths. These fields do not guarantee a unique source location.

Finished plist dates take priority over added dates. An error-key suffix plus a finished date selects `download interrupted time`. The error code need not be nonzero. Without that key, the finished date selects `download finished time`. An added date selects `download added time`. These labels do not prove completion or cancellation.

The parser tests date-key substrings in this order: `dateadded`, `start`, `added`, `lastupdated`, `timestamp`, `time`, `date`. It selects a plist date from the first matching group. Selection within a group is unspecified because Go map order is unspecified. If no key matches, it selects any plist date before the fallback.

The fallback is file modification time, with `download time`. Metadata-only records use `artifact file mtime`.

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

These names occur in the existing page. The meanings below need verification against the Safari schema. Kangal does not require these keys. Each key is missing if the source has no corresponding leaf.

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

### `data.DownloadEntryURL`

**Source:** Kangal record construction

Request URL from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryPath`

**Source:** Kangal record construction

Download path from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryIdentifier`

**Source:** Kangal record construction

Download identifier from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryDateAddedKey`

**Source:** Kangal record construction

Added date from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryDateFinishedKey`

**Source:** Kangal record construction

Finished date from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryProgressBytesSoFar`

**Source:** Kangal record construction

Transferred byte count from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryProgressTotalToLoad`

**Source:** Kangal record construction

Expected byte count from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryRemoveWhenDoneKey`

**Source:** Kangal record construction

List-removal flag from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryProfileUUIDStringKey`

**Source:** Kangal record construction

Profile identifier from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntrySandboxIdentifier`

**Source:** Kangal record construction

Sandbox identifier from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryShouldUseRequestURLAsOriginURLIfNecessaryKey`

**Source:** Kangal record construction

Origin-URL flag from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryBookmarkBlob`

**Source:** Kangal record construction

Bookmark bytes from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryErrorDomainDictionaryKey`

**Source:** Kangal record construction

Error domain from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryErrorCodeDictionaryKey`

**Source:** Kangal record construction

Error code from the same-named plist leaf. Source types are not enforced.

### `data.DownloadEntryWK2ResumeInformation`

**Source:** Kangal record construction

Resume bytes from the same-named plist leaf. Source types are not enforced.

## Example output

**Example provenance:** Existing examples for illustration. No live or fixture provenance is available. These examples are not collection results. Real examples from collection are not available.

Bookmark and resume fields contain synthetic bytes, not macOS bookmark or resume data.

```json
{
  "module": "safari_downloads",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2025-10-31T12:12:06Z",
  "event_time": "2025-10-31T09:55:44.014003992Z",
  "event_time_desc": "download finished time",
  "source_path": "/Users/john.doe/Library/Safari/Downloads.plist",
  "data": {
    "plist_index": 0,
    "container": "DownloadHistory",
    "DownloadEntryURL": "https://example.org/downloads/example.dmg",
    "DownloadEntryPath": "/Users/john.doe/Downloads/example.dmg",
    "DownloadEntryIdentifier": "00000000-0000-4000-8000-000000000101",
    "DownloadEntryDateAddedKey": "2025-10-31T09:55:39.519798994Z",
    "DownloadEntryDateFinishedKey": "2025-10-31T09:55:44.014003992Z",
    "DownloadEntryProgressBytesSoFar": 1048576,
    "DownloadEntryProgressTotalToLoad": 1048576,
    "DownloadEntryRemoveWhenDoneKey": false,
    "DownloadEntryProfileUUIDStringKey": "DefaultProfile",
    "DownloadEntrySandboxIdentifier": "00000000-0000-4000-8000-000000000102",
    "DownloadEntryShouldUseRequestURLAsOriginURLIfNecessaryKey": false,
    "DownloadEntryBookmarkBlob": "c3ludGhldGljIGJvb2ttYXJrIGJ5dGVz"
  },
  "collection_id": "",
  "tool": "kangal",
  "tool_version": "dev"
}
```

```json
{
  "module": "safari_downloads",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2025-10-31T14:03:50.801521Z",
  "event_time": "2025-10-31T14:03:32.599791049Z",
  "event_time_desc": "download interrupted time",
  "source_path": "/Users/john.doe/Library/Safari/Downloads.plist",
  "data": {
    "container": "DownloadHistory",
    "plist_index": 0,
    "DownloadEntryURL": "https://example.org/downloads/example.dmg",
    "DownloadEntryPath": "/Users/john.doe/Downloads/example.dmg.download/example.dmg",
    "DownloadEntryIdentifier": "00000000-0000-4000-8000-000000000103",
    "DownloadEntryDateAddedKey": "2025-10-31T14:03:30.543119907Z",
    "DownloadEntryDateFinishedKey": "2025-10-31T14:03:32.599791049Z",
    "DownloadEntryProgressBytesSoFar": 524288,
    "DownloadEntryProgressTotalToLoad": 1048576,
    "DownloadEntryRemoveWhenDoneKey": false,
    "DownloadEntryProfileUUIDStringKey": "DefaultProfile",
    "DownloadEntrySandboxIdentifier": "00000000-0000-4000-8000-000000000104",
    "DownloadEntryShouldUseRequestURLAsOriginURLIfNecessaryKey": false,
    "DownloadEntryErrorDomainDictionaryKey": "NSURLErrorDomain",
    "DownloadEntryErrorCodeDictionaryKey": -999,
    "DownloadEntryWK2ResumeInformation": "c3ludGhldGljIHJlc3VtZSBieXRlcw=="
  },
  "collection_id": "",
  "tool": "kangal",
  "tool_version": "dev"
}
```

**Status example provenance:** Built from a test fixture run, with the host name, paths and times replaced. It is not a collection result from a live host.

A `collection_error` record for a `Downloads.plist` that Kangal cannot decode:

```json
{
  "module": "safari_downloads",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-20T17:15:05.69311Z",
  "event_time": "2026-11-20T17:15:05.69311Z",
  "event_time_desc": "collection_time (source error)",
  "source_path": "/Users/john.doe/Library/Safari/Downloads.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "error": "decode: plist: error parsing text property list: missing = in dictionary at line 0 character 5",
    "path": "/Users/john.doe/Library/Safari/Downloads.plist",
    "record_kind": "collection_error",
    "source": "/Users/john.doe/Library/Safari/Downloads.plist"
  }
}
```

The status record of the same run. `records_emitted` counts the `collection_error` record and the file metadata record:

```json
{
  "module": "safari_downloads",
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
    "evidence_partial_emitted": 0,
    "downloads_emitted": 0,
    "homes_count": 1,
    "metadata_emitted": 1,
    "partial": true,
    "record_kind": "collection_status",
    "records_emitted": 2,
    "source_errors": {
      "/Users/john.doe/Library/Safari/Downloads.plist": "decode: plist: error parsing text property list: missing = in dictionary at line 0 character 5"
    },
    "source_issue_count": 0,
    "termination": "completed"
  }
}
```

## References

[^parser]: [Kangal downloads parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/downloads.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
