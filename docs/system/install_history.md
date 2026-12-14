# Install History

**Category**: System<br>
**Evidence type**: plist + filesystem<br>
**Default paths**: `/Library/Receipts/InstallHistory.plist`, `/private/var/db/receipts`, `/Library/Apple/System/Library/Receipts`<br>
**Source code**: `internal/modules/system/install_history.go`<br>
**Last updated**: 2026-11-24

## Description

### Evidence context

macOS keeps a list of the installs that it recorded in `InstallHistory.plist`. Each entry has a date, a display name, a version, the installing process and, for most installs, the package IDs.[^1][^2] The list includes macOS updates and background security data, such as XProtect and MRT updates. An investigator can use the list for these tasks (MITRE ATT&CK T1546.016, T1204.002, T1195.002):[^3][^8][^9]

- Build a timeline of installs.
- See which security data was in place at a given time.
- Find software that was installed with a package.

Each installed package also leaves a receipt: a `.plist` file with the package ID, version, file name and install date, and a `.bom` file that lists the installed paths.[^4] The `pkgutil --forget` command deletes a receipt and leaves the installed files.[^7] A package ID in one source and not in the other can be a lead, but ordinary uninstallers remove receipts too.

### What Kangal collects

Kangal reads the history file and emits one record for the file and one record for each entry, in file order. Kangal reads the receipt plists from the two receipt directories and emits one record for each receipt name that has a regular `.plist` or `.bom` file. A receipt record also has the size and modification time of the `.bom` file. Kangal does not read the contents of a `.bom` file, so the module does not list installed paths.

Kangal opens each source and does not follow symbolic links. A symbolic link, a directory or another non-regular file in a receipt directory gets an `excluded_entry` record. Kangal keeps every entry and every key of every plist as the source has them.

### What the data can and cannot prove

- The history file is `root:admin` with mode octal 0664. An administrator or root can add, change or remove entries and can change the modification time. Use `file` (its `access_mask` and `modified_time`) and `install_history_sha1` to see the state of the file at collection time.
- Since macOS Catalina, macOS updates have no package IDs and no receipt. A missing receipt for an update is normal.[^5]
- A missing entry does not prove that no package ran. A package can run code from its installation check and then not complete the install. In that case, macOS writes no entry.[^6]
- A missing receipt does not prove that no install happened. `pkgutil --forget` and other tools remove receipts. They are also part of normal uninstall.[^7]
- The package author sets package names, IDs and file names. A package ID that starts with `com.apple.` is not proof of an Apple package.
- `processName` is the installing process. It does not name the person who started the install.
- The module does not join the history entries and the receipts. Compare `packageIdentifiers` and `PackageIdentifier` during analysis.
- The module does not list the files that a package installed. The `.bom` file has them, and the module collects only its metadata.

## Record kinds

### `install_history_file`

One record for `InstallHistory.plist`, when the file exists. It holds the file metadata, the SHA-1 and length of the bytes that Kangal read, and the number of entries. When Kangal cannot decode the file, the record keeps the whole file as base64.

### `install_history_entry`

One record for each element of the root array, in file order. The `entry` field holds the element with all its keys. Kangal also emits an element that is not a dictionary.

### `package_receipt`

One record for each receipt name in a receipt directory, in sorted name order. A receipt name is a file name without `.plist` or `.bom`. A name that has only a `.plist` file or only a `.bom` file still gets a record. A name whose files are all `excluded_entry` records gets no `package_receipt` record. The same package ID in both directories gives two records. `source_type` tells them apart.

### `collection_error`

One source that Kangal could not open, read or list: the history file, or one receipt directory. The record has the standard shape of the [status record](../output/status-record.md). When the path or one of its parent folders is a symbolic link, the record also has `symlink_target`. Each record has an entry in `source_errors`, and the run is partial. Kangal collects the other sources.

### `evidence_chunk`

The output writer makes this record, not the module. It holds one part of a record that is larger than 920 KiB.

### `excluded_entry`

One entry in a receipt directory that Kangal does not collect by design. `reason` is `symbolic link; not followed`, `not a regular file`, or `not a .plist or .bom receipt file`. The record has the standard shape of the [status record](../output/status-record.md). The exclusion does not set `partial`.

A symbolic link record has `symlink_target` when Kangal could read the link. When Kangal could not read the link, the record has no `symlink_target`. Kangal then counts the link in `receipt_entry_errors`, and that count makes the run partial.

When an excluded `.plist` has a `.bom` file with the same name, the `package_receipt` record of the `.bom` file gives the reason in `event_time_desc`. When an excluded `.bom` has a `.plist` file with the same name, the `package_receipt` record of the `.plist` file gives the reason in `bom_excluded`.

### `collection_status`

The last record of the module. It uses the standard fields of the [status record](../output/status-record.md).

This module adds: [`data.history_files_emitted`](#datahistory_files_emitted), [`data.history_entries_emitted`](#datahistory_entries_emitted), [`data.package_receipts_emitted`](#datapackage_receipts_emitted), [`data.history_unparsed_count`](#datahistory_unparsed_count), [`data.receipts_unparsed_count`](#datareceipts_unparsed_count), [`data.receipt_errors`](#datareceipt_errors), [`data.receipt_entry_errors`](#datareceipt_entry_errors), [`data.receipt_entries_excluded`](#datareceipt_entries_excluded) and [`data.artifacts_excluded`](#dataartifacts_excluded).

The module adds three issue kinds to `source_issues`. Each one sets `partial`.

- `read`: a receipt plist or a symbolic link that Kangal could not read.
- `integrity`: a receipt plist that was not the file that Kangal listed, or that changed during the read.
- `stat`: a listed name that Kangal could not examine.

## Data formatting

- **Timestamps**: `_time` fields are UTC, as RFC 3339 with nanoseconds and no trailing zero digits.
    - Plist dates are XML ISO 8601 text or binary Cocoa seconds (since 2001-01-01). The decoder gives the date, and Kangal writes it as UTC.
    - File times are in the file metadata objects `file`, `receipt_file` and `bom_file`: `modified_time` and `modified_time_raw` (`"<seconds>.<nanoseconds>"`).
    - A plist date outside the years 0 to 9999 has `_raw` with the RFC 3339 text and `_error` with the value `out of range`, and no `_time` field.
    - Kangal writes every plist date inside `entry` and `receipt` as UTC RFC 3339 text. Only a date outside the range gets an `entry_values` or `receipt_values` item.
    - A binary plist stores a date as a 64-bit float of seconds. For the year 2026, the float is exact to about 0.12 microseconds, so the last digits of a nanosecond value are noise.
- **Permission bits**: in a file metadata object, `mode` is the full `st_mode` and `access_mask` is the permission bits without the file type, as decimal numbers. Decimal 436 is octal 0664.
- **Source containers**: `entry` and `receipt` keep the source keys at the source depth. Kangal adds no key inside them. A leaf that JSON cannot carry becomes a stand-in at the same place:
    - `<data>` bytes become a base64 string.
    - A NaN or infinite real becomes `NaN`, `+Inf` or `-Inf`.
    - A date outside years 0 to 9999 becomes its RFC 3339 text.

    The `entry_values` and `receipt_values` fields hold the details of each stand-in, keyed by JSON Pointer (RFC 6901).
- **Whole files**: Kangal reads and decodes the whole history file and each whole receipt plist, with no size limit. A large file cannot hide its entries, and a large valid file is not partial.
- **Raw bytes**: when Kangal cannot decode a plist, the record keeps the whole file as base64, with `parse_error`, the SHA-1 and the length. Kangal also keeps the bytes when it decoded the plist only after a repair of the XML header (`plist_normalized`). A record with kept bytes is not partial.
- **Large records**: the module does not cut or split a record. The output writer splits a record that is larger than 920 KiB into `evidence_chunk` records.

## Field reference

### `event_time`

**Source:** Derived — depends on the record kind.

The most useful time that the source offers. The next section gives the choice for each kind.

A history entry with no valid date uses the collection time. `event_time_desc` starts with `collection_time` for these records. A receipt with no valid `InstallDate` uses a file modification time. `event_time_desc` names the file and starts with `BOM modification time` or `receipt plist modification time`. A file modification time is not a proven install time.

### `event_time_desc`

**Source:** Derived

Names the source of `event_time`:

| Record kind | `event_time` | `event_time_desc` |
|---|---|---|
| `install_history_file` | `file.modified_time` | `InstallHistory.plist modification time; usually the last recorded install, not proven` |
| `install_history_entry` | `date_time` | `InstallHistory entry date: when macOS recorded this install (UTC)` |
| `install_history_entry`, no valid date | Collection time | `collection_time (InstallHistory entry has no valid date)` |
| `package_receipt` | `install_date_time` | `receipt InstallDate: when the installer wrote this package receipt (UTC)` |
| `package_receipt`, no plist | `bom_file.modified_time` | `BOM modification time; receipt plist absent; not proven install time` |
| `package_receipt`, plist is an `excluded_entry` | `bom_file.modified_time` | `BOM modification time; receipt plist not collected (<reason>); not proven install time`. `<reason>` is the `reason` of the `excluded_entry` record of the plist. |
| `package_receipt`, plist has no valid `InstallDate`, regular `.bom` | `bom_file.modified_time` | `BOM modification time; receipt has no valid InstallDate; not proven install time` |
| `package_receipt`, plist has no valid `InstallDate`, no regular `.bom` | `receipt_file.modified_time` | `receipt plist modification time; receipt has no valid InstallDate; not proven install time` |

A receipt has no valid `InstallDate` in these cases:

- The plist has no `InstallDate` key.
- The value is not a date.
- The date is outside years 0 to 9999 (`install_date_error`).
- Kangal could not decode the plist (`parse_error`).
- Kangal could not read the plist (`read_error`).

When both files are regular files, Kangal uses the `.bom` time. A `package_receipt` record always has a regular `.plist` or `.bom` file, so it never uses the collection time.

An administrator or root can change the history file and the receipt files. Treat all of these times as claims of the files.

### `data.record_kind`

**Source:** Derived

One of `install_history_file`, `install_history_entry`, `package_receipt`, `collection_error`, `excluded_entry` or `collection_status`.

### `data.install_history_sha1`

**Source:** Derived — SHA-1 of the bytes that Kangal read from `InstallHistory.plist`.

The identity of the file at collection time. Use it to find out if two collections read the same file.

### `data.install_history_original_length`

**Source:** Derived — the number of bytes that Kangal read.

The length of the file in bytes.

### `data.file`

**Source:** `fstat` of the descriptor that Kangal read `InstallHistory.plist` from.

The [file metadata object](../output/record-schema.md#file-metadata-object) of the history file. On a default macOS the file is `root:admin` with `access_mask` octal 0664 (decimal 436). This means that any administrator can change the file. The modification time is usually the time of the last install that macOS recorded. An administrator can change it. `sha1` in the object is the SHA-1 of the whole file that Kangal read.

### `data.entry_count`

**Source:** Derived — the length of the root array.

The number of entries in the file. The field is absent when Kangal could not decode the file, or when the root is not an array.

### `data.parse_error`

**Source:** Derived — the decode error, or `root is <type>, not an array`.

Present only on failure. It occurs on `install_history_file` and on `package_receipt`. The record has the whole file in `install_history_base64` or `receipt_base64`. The failure does not set `partial`.

### `data.install_history_base64`

**Source:** Derived — the bytes that Kangal read.

The whole file, base64-encoded. Present when Kangal could not decode the file, when the root is not an array, or when `plist_normalized` is `true`.

### `data.plist_normalized`

**Source:** Derived

`true` when the plist decoded only after Kangal repaired the XML header. Kangal keeps the original bytes in `install_history_base64` or `receipt_base64`.

### `data.entry_index`

**Source:** Derived — the 0-based position in the root array.

The position of the entry in the file. On macOS the file lists the oldest entry first. Kangal does not check the order.

### `data.entry`

**Source:** The element of the root array of `InstallHistory.plist`.

The element with all its keys. The keys on a default macOS are `date`, `displayName`, `displayVersion`, `packageIdentifiers` (an array that can hold several package IDs), `processName` (the installing process) and `contentType` (`config-data` for background security data). Kangal keeps all other keys as they are. Some entries have no `packageIdentifiers`, for example macOS updates. The package author sets the display name and the package IDs, so anyone can claim `com.apple.*`.

### `data.date_time`, `data.date_raw`, `data.date_error`

**Source:** `date` in the entry.

The time that macOS recorded the install. `date_raw` is the decoded date as an RFC 3339 string, because the plist library does not give the source text. Kangal omits the fields when `date` is missing or is not a date. A date outside the years 0 to 9999 has `date_raw` with the RFC 3339 text and `date_error` with the value `out of range`, and no `date_time`. A binary plist stores a date as a 64-bit float, so the last digits of a nanosecond value are noise.

### `data.entry_values`, `data.receipt_values`

**Source:** Derived

Present only when `entry` or `receipt` has a stand-in. The map has a JSON Pointer for each stand-in leaf. Each value has `value_type` (`bytes`, `float` or `date`). For bytes it also has `sha1` and `original_length`. For a float or date it has `error` with the value `out of range`.

### `data.source_type`

**Source:** Derived — the receipt directory.

`var_db_receipts` for `/private/var/db/receipts` (third-party and App Store packages), or `library_apple_receipts` for `/Library/Apple/System/Library/Receipts` (Apple packages, such as XProtect, MRT and Command Line Tools). Kangal does not merge the two stores.

### `data.receipt_stem`

**Source:** The file name without `.plist` or `.bom`.

The package ID as the file name gives it. It can differ from `PackageIdentifier` inside the receipt.

### `data.receipt_file`

**Source:** `fstat` of the file that Kangal opened at the receipt plist path (source `fstat`). When the read gave no descriptor information, the `lstat` of the plist entry in the open receipt folder (source `fstatat`).

The [file metadata object](../output/record-schema.md#file-metadata-object) of the receipt plist. A receipt that an installer wrote usually has the time of the install. Absent when the name has only a `.bom` file. `sha1` in the object is the SHA-1 of the whole receipt plist, only after a read of the same file.

### `data.receipt_sha1`, `data.receipt_original_length`

**Source:** Derived — the bytes that Kangal read from the receipt plist.

The identity and length of the receipt file. When Kangal cannot decode the receipt, these fields are part of the raw bytes evidence.

### `data.receipt`

**Source:** The decoded receipt plist.

The plist with all its keys. The keys on a default macOS are `PackageIdentifier`, `PackageVersion`, `PackageFileName` (absent from some Apple receipts), `InstallDate`, `InstallPrefixPath`, `InstallProcessName`, `PackageGroups` and `PathACLs`. Kangal keeps all other keys as they are. `PathACLs` can hold a user name, a user ID and GUIDs, and Kangal keeps it whole. The package author sets the names and IDs.

### `data.install_date_time`, `data.install_date_raw`, `data.install_date_error`

**Source:** `InstallDate` in the receipt.

The time that the installer wrote the receipt. The fields follow the same rules as `date_time`, `date_raw` and `date_error`. They are absent when the receipt has no `InstallDate`, or when Kangal could not decode the receipt.

### `data.receipt_base64`

**Source:** Derived — the bytes that Kangal read from the receipt plist.

The whole receipt file, base64-encoded. Present when Kangal could not decode the receipt (with `parse_error`) and when `plist_normalized` is `true`.

### `data.read_error`

**Source:** Derived — the text of the error.

Present when Kangal could not read the receipt plist, or when the file that it read was not the file that it listed. The record then has `evidence_partial: true`. The record keeps `bom_file`. The run is partial.

### `data.bom_file`

**Source:** `lstat` of the `.bom` entry in the open receipt folder (source `fstatat`).

The [file metadata object](../output/record-schema.md#file-metadata-object) of the `.bom` file. Present when the name has a regular `.bom` file. Kangal does not read the contents. A `.bom` file with no receipt plist can show that someone removed the receipt.

### `data.bom_excluded`

**Source:** Derived — the `reason` of the `excluded_entry` record of the `.bom` file.

Present when the `.bom` file of the name is a symbolic link or another non-regular file. The value is `symbolic link; not followed` or `not a regular file`. The record then has no `bom_file`. It does not set `partial`.

### `data.evidence_partial`

**Source:** Derived

`true` only on a `package_receipt` record with `read_error`.

### `data.symlink_target`

**Source:** The target of the symbolic link, read without following it.

On a `collection_error` record: the target of the symbolic link in the path of the source. On an `excluded_entry` record: the target of the excluded link. The field is absent when Kangal could not read the link. This link text of a path component stays a plain key beside the file object, as the [shared section](../output/record-schema.md#file-metadata-object) says.

### `data.history_files_emitted`

**Source:** Derived

The number of `install_history_file` records. It does not set `partial`.

### `data.history_entries_emitted`

**Source:** Derived

The number of `install_history_entry` records. It does not set `partial`.

### `data.package_receipts_emitted`

**Source:** Derived

The number of `package_receipt` records. It does not set `partial`.

### `data.history_unparsed_count`

**Source:** Derived

The number of times that Kangal could not decode `InstallHistory.plist`, or that the root was not an array. The record keeps the raw bytes. It does not set `partial`.

### `data.receipts_unparsed_count`

**Source:** Derived

The number of receipt plists that Kangal could not decode. The record keeps the raw bytes. It does not set `partial`.

### `data.receipt_errors`

**Source:** Derived

The number of receipt plists that Kangal could not read, with `read_error` on the record and an issue of kind `read` or `integrity`. It sets `partial`.

### `data.receipt_entry_errors`

**Source:** Derived

The number of listed names that Kangal could not examine, and of symbolic links whose target Kangal could not read. A name that Kangal could not examine has no record, because its type is not known. Each one has an issue. It sets `partial`.

### `data.receipt_entries_excluded`

**Source:** Derived

The number of `excluded_entry` records. It does not set `partial`.

### `data.artifacts_excluded`

**Source:** Derived

The number of sources that do not exist: the history file or a receipt directory. Kangal counts the source and writes no record. It does not set `partial`.

## Retention period

Further research needed. No source describes pruning of `InstallHistory.plist` or of receipts. A host that is in use for some years can still have entries from the first install.

## Example output

Live records from one macOS host. The host name is anonymised. Other fields are as Kangal wrote them. The `install_history_file` and `package_receipt` records are from a later run (2026-11-24) than the other two, and their collection ID is replaced.

The `install_history_file` record:

```json
{
  "module": "install_history",
  "category": "system",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-host",
  "username": "",
  "collected": "2026-11-24T11:52:00.553653Z",
  "event_time": "2026-11-20T22:26:53.240848268Z",
  "event_time_desc": "InstallHistory.plist modification time; usually the last recorded install, not proven",
  "source_path": "/Library/Receipts/InstallHistory.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "entry_count": 518,
    "file": {
      "access_mask": 436,
      "accessed_time": "2026-11-20T22:26:53.272263802Z",
      "accessed_time_raw": "1795213613.272263802",
      "birth_time": "2026-11-20T22:26:53.240778393Z",
      "birth_time_raw": "1795213613.240778393",
      "changed_time": "2026-11-20T22:26:53.243115267Z",
      "changed_time_raw": "1795213613.243115267",
      "device": 16777231,
      "flags": 0,
      "gid": 80,
      "inode": 222305169,
      "link_count": 1,
      "logical_size": 188607,
      "mode": 33204,
      "modified_time": "2026-11-20T22:26:53.240848268Z",
      "modified_time_raw": "1795213613.240848268",
      "object_type": "regular",
      "owner_group": "admin",
      "owner_user": "root",
      "path": "/Library/Receipts/InstallHistory.plist",
      "sha1": "b98722b0028078b1a93ac963d480d7b74c71369a",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "install_history_original_length": 188607,
    "install_history_sha1": "b98722b0028078b1a93ac963d480d7b74c71369a",
    "record_kind": "install_history_file"
  }
}
```

An `install_history_entry` record, an XProtect data update:

```json
{
  "module": "install_history",
  "category": "system",
  "collection_id": "6f41b92d-2886-48f3-b41e-394007b0975c",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-23T20:07:42.621717Z",
  "event_time": "2024-09-23T14:22:39Z",
  "event_time_desc": "InstallHistory entry date: when macOS recorded this install (UTC)",
  "source_path": "/Library/Receipts/InstallHistory.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "date_raw": "2024-09-23T14:22:39Z",
    "date_time": "2024-09-23T14:22:39Z",
    "entry": {
      "contentType": "config-data",
      "date": "2024-09-23T14:22:39Z",
      "displayName": "XProtectPlistConfigData",
      "displayVersion": "5274",
      "packageIdentifiers": [
        "com.apple.pkg.XProtectPlistConfigData_10_15.16U4337"
      ],
      "processName": "softwareupdated"
    },
    "entry_index": 86,
    "record_kind": "install_history_entry"
  }
}
```

A `package_receipt` record, an Apple package:

```json
{
  "module": "install_history",
  "category": "system",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-host",
  "username": "",
  "collected": "2026-11-24T11:52:00.553653Z",
  "event_time": "2026-09-17T22:31:36.909199953Z",
  "event_time_desc": "receipt InstallDate: when the installer wrote this package receipt (UTC)",
  "source_path": "/Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_SDK_macOS14.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bom_file": {
      "access_mask": 420,
      "accessed_time": "2026-03-02T09:30:35.494288397Z",
      "accessed_time_raw": "1772443835.494288397",
      "birth_time": "2026-03-02T09:30:35.494288397Z",
      "birth_time_raw": "1772443835.494288397",
      "changed_time": "2026-11-05T17:26:56.075604728Z",
      "changed_time_raw": "1793899616.075604728",
      "device": 16777231,
      "flags": 524288,
      "gid": 0,
      "inode": 87114698,
      "link_count": 1,
      "logical_size": 35288,
      "mode": 33188,
      "modified_time": "2026-09-17T22:31:36.909979412Z",
      "modified_time_raw": "1789684296.909979412",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_SDK_macOS14.bom",
      "source": "fstatat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "install_date_raw": "2026-09-17T22:31:36.909199953Z",
    "install_date_time": "2026-09-17T22:31:36.909199953Z",
    "receipt": {
      "InstallDate": "2026-09-17T22:31:36.909199953Z",
      "InstallPrefixPath": "/",
      "InstallProcessName": "softwareupdated",
      "PackageFileName": "CLTools_macOS_DevSDK_Remove_macOS14.pkg",
      "PackageGroups": [
        "com.apple.FindSystemFiles.pkg-group"
      ],
      "PackageIdentifier": "com.apple.pkg.CLTools_SDK_macOS14",
      "PackageVersion": "27.0.0.0.1788430630"
    },
    "receipt_file": {
      "access_mask": 420,
      "accessed_time": "2026-03-02T09:30:35.494875933Z",
      "accessed_time_raw": "1772443835.494875933",
      "birth_time": "2026-03-02T09:30:35.494875933Z",
      "birth_time_raw": "1772443835.494875933",
      "changed_time": "2026-11-05T17:26:56.075234816Z",
      "changed_time_raw": "1793899616.075234816",
      "device": 16777231,
      "flags": 524288,
      "gid": 0,
      "inode": 87114699,
      "link_count": 1,
      "logical_size": 376,
      "mode": 33188,
      "modified_time": "2026-09-17T22:31:36.910110745Z",
      "modified_time_raw": "1789684296.910110745",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_SDK_macOS14.plist",
      "sha1": "67831e40864bf5d89d21f13a73d3b1d49d9ee1e4",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "receipt_original_length": 376,
    "receipt_sha1": "67831e40864bf5d89d21f13a73d3b1d49d9ee1e4",
    "receipt_stem": "com.apple.pkg.CLTools_SDK_macOS14",
    "record_kind": "package_receipt",
    "source_type": "library_apple_receipts"
  }
}
```

The `collection_status` record of the same run:

```json
{
  "module": "install_history",
  "category": "system",
  "collection_id": "6f41b92d-2886-48f3-b41e-394007b0975c",
  "hostname": "john-mac",
  "username": "",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "data": {
    "artifacts_excluded": 0,
    "evidence_partial_emitted": 0,
    "history_entries_emitted": 518,
    "history_files_emitted": 1,
    "history_unparsed_count": 0,
    "package_receipts_emitted": 158,
    "partial": false,
    "receipt_entries_excluded": 0,
    "receipt_entry_errors": 0,
    "receipt_errors": 0,
    "receipts_unparsed_count": 0,
    "record_kind": "collection_status",
    "records_emitted": 677,
    "source_issue_count": 0,
    "termination": "completed"
  }
}
```

The status example is an excerpt: it omits the `collected`, `event_time`, `tool_version` and `source_path` fields.

## References

[^1]: [osquery, `packages.mm`](https://github.com/osquery/osquery/blob/master/osquery/tables/system/darwin/packages.mm) — the path and the keys of `InstallHistory.plist`, and that `packageIdentifiers` is optional.
[^2]: [mac_apt, INSTALLHISTORY wiki](https://github.com/ydkhatri/mac_apt/wiki/INSTALLHISTORY) — the keys of an entry and the value `config-data` of `contentType`.
[^3]: [MITRE ATT&CK, T1546.016 Installer Packages](https://attack.mitre.org/techniques/T1546/016/) — package scripts as persistence and the `installer` process as a detection source.
[^4]: [osquery, `packages.mm`](https://github.com/osquery/osquery/blob/master/osquery/tables/system/darwin/packages.mm) — the receipt directories and the receipt plist keys.
[^5]: [Eclectic Light, The silence of the BoMs](https://eclecticlight.co/2021/09/24/the-silence-of-the-boms-why-you-dont-know-what-macos-updates/) — that macOS updates have no package receipts and no BOM.
[^6]: [Zscaler, Clipping Silver Sparrow's wings](https://www.zscaler.com/blogs/cybersecurity-best-practices/clipping-silver-sparrows-wings) — code that runs from a package before the install, with no completed install.
[^7]: Apple, `man pkgutil(1)`, which ships with macOS — that `--forget` deletes a receipt, and that the receipt storage can change.
[^8]: [MITRE ATT&CK, T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) — a user who opens a malicious file, such as an installer package, to run code.
[^9]: [MITRE ATT&CK, T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/) — an attacker who changes software or its updates before the user receives it.
