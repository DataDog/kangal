# Safari Extensions 

**Category**: Browser<br>
**Evidence type**: Plist + filesystem<br>
**Default paths**: `~/Library/Safari/Extensions/Extensions.plist`, `~/Library/Safari/Extensions/`<br>
**Source code**: `internal/modules/browser/safari/extensions.go`<br>
**Last updated**: 2026-11-25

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

One item from `Installed Extensions`. The record has no `record_kind`.

### Directory entry

One entry in the Extensions directory, including other files and directories. The record has `name`, `is_dir` and `file`. When Kangal cannot read the entry metadata, `file` is a `not_observed` object, and the record also has `stat_error` and `evidence_partial: true`. It then uses the collection time with `collection time`.

### File metadata record

One record for an `Extensions.plist` that did not decode, that is larger than the read limit, or whose root is not a dictionary. It has `path`, `file` and all the file bytes that Kangal read. After a decode failure, it also has `parse_error`. It uses the file modification time with `artifact file mtime`.

### `excluded_entry`

One record for each artifact path that is a symbolic link: `~/Library/Safari/Extensions` and `~/Library/Safari/Extensions/Extensions.plist`. When the Extensions directory is a link, Kangal reads neither the plist below it nor the directory listing. Kangal does not follow a symbolic link, by design, also when its target does not exist. Fields:

- `record_kind`: `excluded_entry`.
- `path`: the path of the link.
- `reason`: `symlink not followed`.
- `file`: the [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat` (`source: fstatat` for `Extensions.plist`, an entry of the open `Extensions` directory), not of its target. Its `symlink_target` is the link target; when Kangal cannot read the target, `symlink_target` is `null` and `symlink_target_error` gives the error.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (excluded entry)`. `username` is the account of the home directory. The record does not set `partial`, and it counts in `symlinks_excluded`.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The `lstat` of the `~/Library/Safari/Extensions` directory. `data.read_error` is `stat: <error>`.
- The open of that directory. `data.read_error` is `read_dir: <error>`.
- The `lstat` of `Extensions.plist` in that directory. `data.read_error` is `stat: <error>`.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. It is `null` when Kangal could not read the file flags, and `data.uf_datavault_error` then gives the cause. `username` is the user of the home, as on the other records of the module. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags. A listing that fails after the open also stays a `collection_error` record.

### `collection_error`

One record for each failed source. The run continues with the next source. Fields:

- `record_kind`: `collection_error`.
- `source`: the source path. The status record uses the same key in `source_errors`.
- `path`: the source path.
- `error`: the step that failed and the error text, as `<step>: <error>`. The step is one of `stat`, `open`, `read`, `read_dir`.

The record uses the time at which the run starts as `event_time` and `collected`, with `collection_time (source error)`. `username` is empty.

### `collection_status`

The module ends with one standard status record. See [Status record](../../output/status-record.md) for the standard fields. This module adds:

- `homes_count`: the number of candidate home directories.
- `artifacts_excluded`: the number of `Extensions.plist` files and Extensions directories that do not exist.
- `symlinks_excluded`: the number of artifact paths that are symbolic links. Each one has an `excluded_entry` record. This count does not set `partial`.
- `extensions_emitted`: the number of plist entry records.
- `directory_entries_emitted`: the number of directory entry records.
- `metadata_emitted`: the number of file metadata records.
- `plist_unparsed_count`: the number of `Extensions.plist` files that did not decode. The metadata record keeps their bytes, so this count does not set `partial`.
- `entry_stat_errors`: the number of directory entries whose metadata Kangal could not read. Each entry also gives a `stat` issue.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

A plist root that is not a dictionary gives an `unsupported_schema` issue.

## Data formatting

A dictionary root with an `Installed Extensions` array produces one record per item. Other roots, missing arrays and decode failures produce no plist entry records. A decode failure and a root that is not a dictionary produce one file metadata record. The directory listing produces one record per entry, including other files and directories.

A source that Kangal cannot read produces a `collection_error` record, except for an absent file or directory. A root that is not a dictionary gives an `unsupported_schema` issue. Empty output with `partial: false` does not prove that no extensions exist.

Kangal does not follow a symbolic link at `Extensions.plist`, by design. The link gives an `excluded_entry` record, also when its target does not exist. It is not an absent file, and it does not set `partial`. Kangal opens the file without following a symbolic link, and the open file must be a regular file. A FIFO or another file type gives an `open` failure, and Kangal does not read it. A file that becomes a symbolic link or another file after the `Lstat` also gives an `open` failure. Its error text starts with `opened_file_mismatch`, and the failure sets `partial`. A symbolic link that changes after the `Lstat`, before Kangal reads its target, is not excluded: it gives a `stat` failure whose error text has `opened_file_mismatch`, and the failure sets `partial`.

Kangal opens the Extensions directory once, with `O_NOFOLLOW` and `O_DIRECTORY`. The open directory must be the directory of the `Lstat` before it. Kangal reads `Extensions.plist`, the listing and the metadata of each entry relative to the open directory, so a later change of the path has no effect. A directory that becomes a symbolic link or another directory after the `Lstat` is not followed: it gives one `read_dir` failure whose error text starts with `opened_file_mismatch`, and the failure sets `partial`. Kangal then reads neither `Extensions.plist` nor the listing. A path that Kangal cannot `Lstat` gives one `stat` failure for the directory. A path that is not a directory gives one `read_dir` failure. An absent directory counts twice in `artifacts_excluded`: once for `Extensions.plist` and once for the directory.

Kangal reads at most 8 MiB of `Extensions.plist`. A larger file gives a file metadata record that keeps the bytes read. That record has `plist_truncated: true` and `evidence_partial: true`, so the status record has `partial: true`.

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

### `data.file`

**Source:** `fstatat` of the entry, relative to the open Extensions directory

The [file metadata object](../../output/record-schema.md#file-metadata-object) of the directory entry on directory records, or of `Extensions.plist` on file metadata records. On a directory record whose entry metadata Kangal cannot read, it is a `not_observed` object. Its `modified_time` is the `event_time` of the record.

### `data.stat_error`

**Source:** Kangal record construction

Error of the entry `fstatat`; directory records only, when Kangal cannot read the entry metadata.

### `data.path`

**Source:** Kangal record construction

Path of `Extensions.plist`; file metadata records only.

### `data.plist_base64`

**Source:** `Extensions.plist` file bytes

All the file bytes that Kangal read, base64-encoded; file metadata records only.

### `data.plist_sha1`

**Source:** Derived from the file bytes

SHA-1 of the file bytes, as lower-case hex; file metadata records only.

### `data.plist_original_length`

**Source:** Derived from the file bytes

The number of file bytes that Kangal read; file metadata records only.

### `data.plist_file_size`

**Source:** `Extensions.plist` file metadata

The size of the file in bytes. It is on the metadata record of a file that is larger than the read limit only. It is a read-limit diagnostic beside the [file metadata object](../../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object.

### `data.plist_truncated`

**Source:** Derived

Always `true`. The file is larger than the read limit of 8 MiB, and Kangal did not read the rest of the file. It is on the metadata record of a file that is larger than the read limit only. `plist_base64` then has the bytes that Kangal read.

### `data.skip_reason`

**Source:** Derived

The reason that Kangal did not read the rest of the file. It is on the same records as `plist_truncated`.

### `data.evidence_partial`

**Source:** Derived

Always `true`. It is on the metadata record of a file that is larger than the read limit. It is also on a directory entry record when Kangal cannot read the entry metadata. The status record counts these records in `evidence_partial_emitted`.

### `data.parse_error`

**Source:** Plist decoder

The decode error text; file metadata records after a decode failure only.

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

**Status example provenance:** Built from a test fixture run, with the host name, paths and times replaced. It is not a collection result from a live host.

A status record for a home without `Extensions.plist` and without an Extensions directory:

```json
{
  "module": "safari_extensions",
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
    "directory_entries_emitted": 0,
    "entry_stat_errors": 0,
    "extensions_emitted": 0,
    "homes_count": 1,
    "metadata_emitted": 0,
    "partial": false,
    "plist_unparsed_count": 0,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 0,
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "termination": "completed"
  }
}
```

## References

[^parser]: [Kangal extensions parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/extensions.go) and [shared plist helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/safari/common.go) — parser behaviour, not independent artifact semantics.
