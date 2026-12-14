# Safari Downloads 

**Category**: Browser<br>
**Evidence type**: Plist (Downloads.plist)<br>
**Default paths**: `~/Library/Safari/Downloads.plist`<br>
**Source code**: `internal/modules/browser/safari/downloads.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Safari download records can help find download artifacts. They do not prove that a transfer finished or that a user started it.

### What Kangal collects

Kangal reads entries from `Downloads.plist`.[^parser] For some source shapes and read failures, Kangal emits file metadata only.

## Artifacts used

- `Downloads.plist`: top-level array or dictionary.

## Record kinds

### Download entry

One source item or flattened aggregate. The record has no `record_kind`.

### File metadata record

File metadata after an open or read failure, after a decode failure, or for a root that is not an array or a dictionary. After a decode failure, the record keeps all the file bytes and the decode error. After a read that stops with an error after some bytes, it keeps the bytes read and has `evidence_partial: true`. For a root of another type, it keeps the file bytes.

### `excluded_entry`

One record for each artifact path that is a symbolic link: `~/Library/Safari/Downloads.plist`. Kangal does not follow a symbolic link, by design, also when its target does not exist. Fields:

- `record_kind`: `excluded_entry`.
- `path`: the path of the link.
- `reason`: `symlink not followed`.
- `file`: the [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat`, not of its target. Its `symlink_target` is the link target. When Kangal cannot read the target, `symlink_target` is `null` and `symlink_target_error` gives the error.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (excluded entry)`. `username` is the account of the home directory. The record does not set `partial`. It counts in `symlinks_excluded`.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The `lstat` of `~/Library/Safari/Downloads.plist`. `data.read_error` is `stat: <error>`.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. When Kangal could not read the file flags, it is `null`, and `data.uf_datavault_error` gives the cause. `username` is the user of the home, as on the other records of the module. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags.

### `collection_error`

One record for each failed source. The run continues with the next source. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path. The status record uses the same key in `source_errors`.
- `path`: the source path.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `stat`, `open`, `read`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `collection_status`

The module ends with one standard status record. See [Status record](../../output/status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `artifacts_excluded`: the number of `Downloads.plist` files that do not exist.
- `symlinks_excluded`: the number of artifact paths that are symbolic links. Each one has an `excluded_entry` record. This count does not set `partial`.
- `downloads_emitted`: the number of download entry records.
- `metadata_emitted`: the number of file metadata records.
- `plist_unparsed_count`: the number of `Downloads.plist` files that did not decode. The metadata record keeps their bytes, so this count does not set `partial`.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

A root that is not an array or a dictionary, and a container key whose value is not an array, give an `unsupported_schema` issue.

## Data formatting

For a top-level array, Kangal emits one record for each item. For a dictionary, Kangal checks `DownloadHistory`, `History`, then `Root`. The first present key stops the search. When the value of that key is an array, Kangal emits one record for each item. When the value is not an array, Kangal emits one flattened aggregate record and an `unsupported_schema` issue. A dictionary without these keys gives one flattened aggregate record.

Failures give these records:

- An open or read failure after a successful `Stat`: a `collection_error` record and a file metadata record.
- A decode failure: a file metadata record that keeps the file bytes.
- An unsupported scalar root: file metadata and an `unsupported_schema` issue.
- A failed `Stat`: a `collection_error` record, except for an absent file.

Empty output with `partial: false` does not prove that no downloads exist.

Kangal does not follow a symbolic link at `Downloads.plist`, by design. The link gives an `excluded_entry` record, also when its target does not exist. Kangal does not count the link as an absent file, and the link does not set `partial`.

Kangal opens the file without following a symbolic link, and the open file must be a regular file. A FIFO or another file type gives an `open` failure, and Kangal does not read it. A file that becomes a symbolic link or another file after the `Lstat` also gives an `open` failure. Its error text starts with `opened_file_mismatch`, and the failure sets `partial`.

A symbolic link can change after the `Lstat`, before Kangal reads its target. Kangal does not exclude such a link. It gives a `stat` failure whose error text has `opened_file_mismatch`, and the failure sets `partial`.

Plist dictionaries become dot-separated leaf keys under `data`. Array indexes use decimal numbers. Dates become time strings. Byte arrays become base64 strings.

Other leaves keep their JSON type: string, number, boolean or null. Empty containers have no leaf keys. Source keys can replace `plist_index` or `container`, including their types.

Dots in source keys can collide with generated paths. These fields do not guarantee a unique source location.

Finished plist dates take priority over added dates. An error-key suffix and a finished date select `download interrupted time`. The error code can be zero. Without that key, the finished date selects `download finished time`. An added date selects `download added time`. These labels do not prove completion or cancellation.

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

These names occur in the existing page. The meanings below need verification against the Safari schema. Kangal does not require these keys. Each key is missing if the source has no corresponding leaf.

### `data.plist_index`

**Source:** Kangal record construction

Zero-based source array index. Missing from aggregate records.

### `data.container`

**Source:** Kangal record construction

Source array key. Missing from top-level arrays and aggregate records.

### `data.<dot path>`

**Source:** Kangal record construction

Any plist leaf. See Data formatting. Kangal does not enforce a fixed type on any source leaf.

### `data.path`

**Source:** Kangal record construction

Artifact path. On metadata-only records.

### `data.file`

**Source:** `lstat` of the plist

The [file metadata object](../../output/record-schema.md#file-metadata-object) of `Downloads.plist`, from the `lstat` that Kangal runs before the read. On metadata-only records. Its `modified_time` is the `event_time`.

### `data.plist_base64`

**Source:** `Downloads.plist` file bytes

All the file bytes that Kangal read, base64-encoded. Kangal adds it to the metadata record after a decode failure or for a root of another type.

### `data.plist_sha1`

**Source:** Derived from the file bytes

SHA-1 of the file bytes, as lower-case hex. It is on the same records as `plist_base64`.

### `data.plist_original_length`

**Source:** Derived from the file bytes

The number of file bytes that Kangal read. It is on the same records as `plist_base64`.

### `data.parse_error`

**Source:** Plist decoder

The decode error text. It is only on the metadata record after a decode failure.

### `data.DownloadEntryURL`

**Source:** Kangal record construction

Request URL from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryPath`

**Source:** Kangal record construction

Download path from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryIdentifier`

**Source:** Kangal record construction

Download identifier from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryDateAddedKey`

**Source:** Kangal record construction

Added date from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryDateFinishedKey`

**Source:** Kangal record construction

Finished date from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryProgressBytesSoFar`

**Source:** Kangal record construction

Transferred byte count from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryProgressTotalToLoad`

**Source:** Kangal record construction

Expected byte count from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryRemoveWhenDoneKey`

**Source:** Kangal record construction

List-removal flag from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryProfileUUIDStringKey`

**Source:** Kangal record construction

Profile identifier from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntrySandboxIdentifier`

**Source:** Kangal record construction

Sandbox identifier from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryShouldUseRequestURLAsOriginURLIfNecessaryKey`

**Source:** Kangal record construction

Origin-URL flag from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryBookmarkBlob`

**Source:** Kangal record construction

Bookmark bytes from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryErrorDomainDictionaryKey`

**Source:** Kangal record construction

Error domain from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryErrorCodeDictionaryKey`

**Source:** Kangal record construction

Error code from the same-named plist leaf. Kangal does not enforce source types.

### `data.DownloadEntryWK2ResumeInformation`

**Source:** Kangal record construction

Resume bytes from the same-named plist leaf. Kangal does not enforce source types.

## Example output

**Example provenance:** Existing examples for illustration. No live or fixture provenance is available. These examples are not collection results.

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

**Status example provenance:** Built from a test fixture run, with the host name and paths replaced. It is not a collection result from a live host.

A file metadata record for a `Downloads.plist` that Kangal cannot decode. It comes from a test fixture run, with the host name, the account, the uid and the paths replaced:

```json
{
  "module": "safari_downloads",
  "category": "browser",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-24T11:54:18.853357Z",
  "event_time": "2026-11-24T11:54:18.851584184Z",
  "event_time_desc": "artifact file mtime",
  "source_path": "/Users/john.doe/Library/Safari/Downloads.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "file": {
      "access_mask": 384,
      "accessed_time": "2026-11-24T11:54:18.851523309Z",
      "accessed_time_raw": "1795521258.851523309",
      "birth_time": "2026-11-24T11:54:18.851523309Z",
      "birth_time_raw": "1795521258.851523309",
      "changed_time": "2026-11-24T11:54:18.851584184Z",
      "changed_time_raw": "1795521258.851584184",
      "device": 16777231,
      "flags": 0,
      "gid": 20,
      "inode": 239125737,
      "link_count": 1,
      "logical_size": 11,
      "mode": 33152,
      "modified_time": "2026-11-24T11:54:18.851584184Z",
      "modified_time_raw": "1795521258.851584184",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "john.doe",
      "path": "/Users/john.doe/Library/Safari/Downloads.plist",
      "source": "lstat",
      "stat_generation": 0,
      "uid": 501,
      "write_generation": null
    },
    "parse_error": "plist: error parsing text property list: missing = in dictionary at line 0 character 5",
    "path": "/Users/john.doe/Library/Safari/Downloads.plist",
    "plist_base64": "bm90IGEgcGxpc3Q=",
    "plist_original_length": 11,
    "plist_sha1": "b25a2c2cc5eb58190e86879dda7f07f7f519c6d6"
  }
}
```

The status record of an earlier run of the same fixture. The record keeps the file bytes, so `partial` is `false`:

```json
{
  "module": "safari_downloads",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-21T10:20:59.826774Z",
  "event_time": "2026-11-21T10:20:59.826774Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "artifacts_excluded": 0,
    "data_vaults_excluded": 0,
    "downloads_emitted": 0,
    "evidence_partial_emitted": 0,
    "homes_count": 1,
    "metadata_emitted": 1,
    "partial": false,
    "plist_unparsed_count": 1,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 1,
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "termination": "completed"
  }
}
```

## References

[^parser]: [Kangal downloads parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/downloads.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
