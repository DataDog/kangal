# TAL Apps Relaunch

**Category**: System<br>
**Evidence type**: plist<br>
**Default paths**: `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist` (per user)<br>
**Source code**: `internal/modules/system/tal_apps_relaunch.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

The ByHost login-window plist can list applications to reopen after logout or restart. An attacker can also write this list. An entry does not prove that an application ran, reopened, or is malicious.[^1][^2][^3]

### What Kangal collects

Kangal reads matching ByHost plists in discovered user homes. It emits the source file and each list member. It keeps unknown source keys and malformed members. It does not read or execute the listed application paths. Kangal does not compare the filename suffix with the host UUID. When Kangal cannot list a ByHost directory, it reports a failed source. It does not report zero matches.[^source]

User homes come from [shared home discovery](../output/coverage.md#home-discovery). When a discovery source fails, Kangal continues with the available homes. The status record gives the other home-discovery issues.

## Record kinds

The discriminator is `data.record_kind`.

### `file`

One source plist, including a failed read or malformed relaunch array. Kangal reads each plist whole, at any size. A plist that does not decode keeps all of its bytes in `data.plist_raw_base64`. A record that lost evidence has `data.evidence_partial`.

### `entry`

One array member, including a malformed member with its source value.

### `collection_error`

A source failed. Kangal emits one record for each failed source. `data.source` is `dscl`, `/Users`, or the ByHost directory of a home that Kangal cannot list. `data.error` gives the failure text as `<stage>: <error>`. Records other than `dscl` also have `data.path`.

The record uses the collection time as `event_time`. It has the shape of the shared [`collection_error` record](../output/status-record.md): its `data` has only `record_kind`, `source`, `error` and an optional `path`. A ByHost directory record also has `data.uf_datavault_error` when the listing gave EPERM and Kangal could not read the file flags.

### `excluded_entry`

One record for each home without a `Library/Preferences/ByHost` directory. No evidence is missing. `data.path` gives the directory, and `data.reason` is `absent`. The record uses the collection time as `event_time`. Its `data` has only `record_kind`, `path` and `reason`.

A home that macOS protects also gets an `excluded_entry` record. When the no-follow `lstat` of a home in home discovery gives EPERM, Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects). A home with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. When Kangal runs as root with Full Disk Access, a home with no flag is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record has `data.path` (the home), `data.read_error` (`lstat: <error>`) and `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. `username` is the account of the home, when the directory service gives one. Such a home does not set `partial`. It has no `home_unreadable` issue and no `source_errors` entry. In all other cases, EPERM on a home stays a `home_unreadable` issue and sets `partial`.

A ByHost directory that macOS protects also gets an `excluded_entry` record. Kangal uses the same rules when the listing of the directory gives EPERM. `data.path` is the directory, and `data.read_error` is `list: <error>`. When Kangal cannot read the file flags of the directory and the home has the `UF_DATAVAULT` flag, `data.path` is the home. `username` is the account of the home. Such a directory does not set `partial`. It has no `collection_error` record and no `source_errors` entry. In all other cases, EPERM on the directory stays a `collection_error` record and sets `partial`.

### `collection_status`

The last record of the run. It uses the [standard status record](../output/status-record.md). This module adds:

- `homes_count`: the number of discovered homes.
- `byhost_directories_excluded`: homes without a `Library/Preferences/ByHost` directory. Each one is also an `excluded_entry` record.
- `files_emitted`: `file` records.
- `entries_emitted`: `entry` records, malformed members included.
- `malformed_entries_emitted`: `entry` records for a member that is not a dictionary. The record keeps the source value, so this counter does not set `partial`.
- `plist_errors`: `file` records with `plist_error` and `evidence_partial`. Each one is also a `plist` issue in `source_issues`.
- `plist_unparsed_count`: `file` records for a plist that does not decode, or whose `TALAppsToRelaunchAtLogin` value is not an array. The record keeps all bytes of the plist in `plist_raw_base64`, so this counter does not set `partial`.
- `symlinks_excluded`: `file` records for a symbolic link. Kangal does not follow a symbolic link, by design. The `file` record has `plist_error`. This counter does not set `partial`.
- `accounts_excluded` and `homes_excluded`: accounts and homes that home discovery left out by design.
- `data_vaults_excluded` and `protected_by_macos_excluded`: homes and ByHost directories that macOS protects. Each one is also an `excluded_entry` record. They are present also when they are 0. They do not set `partial`.

In the field reference, "Always" means on every `file` and `entry` record.

## Data formatting

`data.file` is the [file metadata object](../output/record-schema.md#file-metadata-object).
`data.entry` and `data.other_top_level` keep unknown source keys. So does
`data.entries_value` when the value is a dictionary.
In `entry`, `entry_raw`, `other_top_level` and `entries_value`, bytes become
base64 text. A date becomes its RFC 3339 text. A NaN or infinite real becomes
its text. Thus the record always encodes as JSON. The `<field>_values` map has
the details of bytes, NaN or infinite reals and dates outside the years
0–9999.[^source]

## Field reference

### `event_time`

**Source:** Source plist `Lstat` modification time

Source plist modification time after a successful `Lstat`. It is a file-change time. It is not a verified logout time. After a failed `Lstat`, the value is `0001-01-01T00:00:00Z`. A `collection_error` or `excluded_entry` record uses the collection time.

### `event_time_desc`

**Source:** Derived — plist metadata result

`file modification time`, or `unknown (lstat failed)`. `collection_time (source error)` on `collection_error` records. `collection_time (excluded entry)` on `excluded_entry` records. `collection_time (status record)` on the `collection_status` record.

### `source_path`

**Source:** Source ByHost plist path

Source ByHost plist path. Always. A `collection_error` record has the path of the failed source, or is empty for `dscl`. An `excluded_entry` record has its `data.path`.

### `username`

**Source:** Directory service

The directory-service account name of the home. It is empty for a home that only the file system gives.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`), also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

A `file` record after a failed `Lstat` also has this name. Kangal does not use the file owner. The owner is in `data.file`. Empty on `collection_error`, `excluded_entry` and `collection_status` records. One exception: the `excluded_entry` record of a home or a ByHost directory that macOS protects has the account of the home.

### `data.record_kind`

**Source:** ByHost login-window plist or its collection result

`file`, `entry`, `collection_error`, `excluded_entry`, or `collection_status`. Always, on every record.

### `data.source`

**Source:** Kangal derivation

The failed source: `dscl` (the directory service), `/Users` (the listing of `/Users`), or the path of a ByHost directory that Kangal cannot list. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation

The failure text of the failed source, as `<stage>: <error>`. For `dscl`, the stage is `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). For `/Users` and a ByHost directory, the stage is `list`. For a `dscl` failure, the text can include the `dscl` standard error. Included only on `collection_error` records.

The text keeps all of the standard error. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64.

### `data.source_type`

**Source:** ByHost login-window plist or its collection result

`byhost_loginwindow_prefs`. Always.

### `data.uuid`

**Source:** ByHost plist filename suffix

Filename suffix. Always, possibly empty. Kangal does not validate the host UUID.

### `data.key_name`

**Source:** ByHost login-window plist or its collection result

`TALAppsToRelaunchAtLogin`. On file records, only when the key exists. Always on entries.

### `data.file`

**Source:** ByHost login-window plist or its collection result

The [file metadata object](../output/record-schema.md#file-metadata-object) of the source plist. Always. When the `lstat` fails, the object has source `not_observed`.

### `data.entry_count`

**Source:** `TALAppsToRelaunchAtLogin` array length

Array member count. Always on file records. Zero can also mean a missing key or a failure. Check `plist_error`.

### `data.plist_error`

**Source:** ByHost login-window plist or its collection result

Stat, integrity, read, decode, or array-type diagnostic. Only on failure.

### `data.plist_raw_base64`

**Source:** ByHost login-window plist bytes

All bytes of a plist that does not decode, or whose relaunch value is not an array, in base64. A `file` record with a decode error has this field, so no evidence is missing. A read that stops after some bytes also has this field. The field then holds those bytes, and Kangal does not decode them.

### `data.plist_raw_prefix_sha1`, `data.plist_raw_original_length` and `data.plist_raw_truncated`

**Source:** Kangal derivation

Only on a `file` record of a read that stops after some bytes. `plist_raw_prefix_sha1` is the SHA-1 of the bytes in `plist_raw_base64`, not of the full file. `plist_raw_original_length` is the file size from `fstat`. `plist_raw_truncated` is `true`. The record also has `evidence_partial: true`, and `plist_error` gives the read error.

### `data.evidence_partial`

**Source:** Kangal derivation

`true` when the `file` record lost evidence. The cause is a failed `Lstat`, a non-regular file, a file that changed between `Lstat` and open, or a failed read. A relaunch value that is not an array does not set it, because the record keeps the value in `entries_value` and all bytes in `plist_raw_base64`. A decode error with `plist_raw_base64` does not set it. A symbolic link does not set it. Only `file` records include this field.

### `data.integrity_issues`

**Source:** ByHost login-window plist or its collection result

`symbolic_link`, `non_regular_file` or `opened_file_mismatch`. Only when the integrity gate rejects the path.

Kangal reads a plist in the same way that `btm_login_items` reads a store. It opens the file with `O_NOFOLLOW` and `O_NONBLOCK`, and checks the open file with `Fstat`. Before Kangal reads a byte, the path must still be the file of the first `Lstat`. Thus a prefix kept after a read error comes from that file.

A replacement after the first `Lstat` gives `opened_file_mismatch`, because the `file` metadata is of the earlier file. These are replacements:

- A plist that becomes a symbolic link or another file.
- A symbolic link that another symbolic link replaces, also while Kangal reads the link target.

After a replacement, the record keeps no bytes.

### `data.other_top_level`

**Source:** Source plist outside `TALAppsToRelaunchAtLogin`

Decoded top-level dictionary without the TAL array. Only when other keys exist. Kangal keeps unknown keys.

### `data.other_top_level_values`

**Source:** Kangal derivation from `other_top_level`

A map from a JSON Pointer in `other_top_level` to the details of a value that JSON cannot carry as is. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.entries_value`

**Source:** Source plist `TALAppsToRelaunchAtLogin`

The relaunch value as found, when it is not an array. Only on `file` records. The record also has `plist_error`, and `entry_count` is 0.

### `data.entries_value_values`

**Source:** Kangal derivation from `entries_value`

A map from a JSON Pointer in `entries_value` to the details of a value that JSON cannot carry as is. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.bundle_identifier`

**Source:** Source entry — `BundleID`

Source `BundleID`. Only when it is a nonempty string.

### `data.path`

**Source:** Source entry — `Path`

Source `Path`. Only when it is a nonempty string. It does not prove execution. On a `collection_error` record for `/Users` or a ByHost directory, the path of the failed source. On an `excluded_entry` record, the ByHost directory that does not exist, or the home or ByHost directory that macOS protects.

### `data.reason`

**Source:** Kangal derivation

Why Kangal excluded the path. It is `absent` when the ByHost directory does not exist. Otherwise, it is one of the two reasons of a home that macOS protects (see [`excluded_entry`](#excluded_entry)). Included only on `excluded_entry` records.

### `data.read_error`

**Source:** Derived

The EPERM error of a path that macOS protects, as `<stage>: <error>`. The stage is `lstat` for a home and `list` for a ByHost directory. Included only on `excluded_entry` records of such a path. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).

### `data.uf_datavault`

**Source:** Filesystem — file flags from the listing of the parent directory

`true` when the protected path has the `UF_DATAVAULT` flag. `false` when it has no flag. `null` when Kangal could not read the file flags. Included only on `excluded_entry` records of a path that macOS protects.

### `data.uf_datavault_error`

**Source:** Derived

Why Kangal could not read the file flags of the path after EPERM. Included only when the flags lookup failed. It is on the `excluded_entry` record of a protected path, and on a ByHost directory `collection_error` record after EPERM.

### `data.hide`

**Source:** Source entry — `Hide`

Source `Hide`. Only when it is a Boolean.

### `data.hide_parse_error`

**Source:** ByHost login-window plist or its collection result

Non-Boolean `Hide` diagnostic. Only for that error. Kangal keeps the raw value in `entry.Hide`.

### `data.background_state`

**Source:** Source entry — `BackgroundState`

Integer-like source `BackgroundState`. Only when Kangal accepts the value. This is the raw state. It is not `LSBackgroundOnly`.

The following state labels come from historical inspection of
`/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow` on
macOS 26.4.1 build 25E253. This page update does not repeat that inspection.
The labels are not a public Apple contract. Use the raw integer for comparison.

| Value | Historical inferred label |
|---:|---|
| `0` | `No Data` |
| `1` | `IsBackgroundTerminated` |
| `2` | `BackgroundTermination NOT possible` |
| `3` | `BackgroundTermination IS possible` |
| Other values | `Unknown background state` |

### `data.background_state_parse_error`

**Source:** ByHost login-window plist or its collection result

Non-integer state diagnostic. Only for that error. Kangal keeps the raw value in `entry.BackgroundState`.

### `data.entry_index`

**Source:** Source relaunch-array position

Zero-based array index. Always on entries.

### `data.plist_path`

**Source:** ByHost login-window plist or its collection result

Source plist path. Always on entries.

### `data.entry`

**Source:** Source relaunch-array member

Full decoded member dictionary, with unknown keys. Only on dictionary members.

### `data.entry_values`

**Source:** Kangal derivation from `entry`

A map from a JSON Pointer in `entry` to the details of a value that JSON cannot carry as is. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.entry_parse_error`

**Source:** ByHost login-window plist or its collection result

Non-dictionary member diagnostic. Only on malformed members.

### `data.entry_raw`

**Source:** ByHost login-window plist or its collection result

Decoded non-dictionary member, with the stand-ins above. Only on malformed members.

### `data.entry_raw_values`

**Source:** Kangal derivation from `entry_raw`

A map from a JSON Pointer in `entry_raw` to the details of a value that JSON cannot carry as is. The pointer of a scalar member is the empty string. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.file.symlink_target` and `data.file.symlink_target_error`

**Source:** Plist-path `Lstat` and owner lookup

Only for a plist path that is a symbolic link (`object_type` is `symlink`). `symlink_target` is the link target from `Readlink`. When `Readlink` fails, `symlink_target_error` gives the error. When the path is not the same symbolic link after `Readlink`, `symlink_target` is `null`, `symlink_target_error` is `"changed after lstat"` and the record has `integrity_issues: ["opened_file_mismatch"]`. The module does not read symlink content.

## Retention period

Usual logout processing can replace the relaunch list. Manual changes can also
change it. A collected plist records the disk contents at collection. It does
not prove the time or contents of the last logout.[^1]
On a live system, the disk file can be older than the in-memory `cfprefsd` cache.
A disk image keeps the acquired file state.

## Example output

These are illustrative selected-field excerpts. No collection evidence is available for these examples.
The excerpts do not show `collection_id` and some other fields. The hidden application
path needs investigation. It does not show maliciousness.

### File record

```json
{
  "module": "tal_apps_relaunch",
  "category": "system",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-06-04T11:30:00.000000000Z",
  "event_time": "2026-06-03T22:15:42.123456789Z",
  "event_time_desc": "file modification time",
  "source_path": "/Users/john.doe/Library/Preferences/ByHost/com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "source_type": "byhost_loginwindow_prefs",
    "record_kind": "file",
    "uuid": "AABBCCDD-1234-5678-ABCD-AABBCCDDEE00",
    "key_name": "TALAppsToRelaunchAtLogin",
    "entry_count": 2,
    "file": {
      "path": "/Users/john.doe/Library/Preferences/ByHost/com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist",
      "source": "lstat",
      "object_type": "regular",
      "mode": 33152,
      "access_mask": 384,
      "uid": 501,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "device": 16777231,
      "inode": 147646321,
      "link_count": 1,
      "logical_size": 512,
      "flags": 0,
      "stat_generation": 0,
      "write_generation": null,
      "modified_time": "2026-06-03T22:15:42.123456789Z",
      "modified_time_raw": "1780524942.123456789",
      "changed_time": "2026-06-03T22:15:42.123456789Z",
      "changed_time_raw": "1780524942.123456789",
      "accessed_time": "2026-06-03T22:15:42.123456789Z",
      "accessed_time_raw": "1780524942.123456789",
      "birth_time": "2026-06-03T22:15:42.123456789Z",
      "birth_time_raw": "1780524942.123456789"
    }
  }
}
```

### Entry record with a hidden path

```json
{
  "module": "tal_apps_relaunch",
  "category": "system",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-06-04T11:30:00.000000000Z",
  "event_time": "2026-06-03T22:15:42.123456789Z",
  "event_time_desc": "file modification time",
  "source_path": "/Users/john.doe/Library/Preferences/ByHost/com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "source_type": "byhost_loginwindow_prefs",
    "record_kind": "entry",
    "uuid": "AABBCCDD-1234-5678-ABCD-AABBCCDDEE00",
    "plist_path": "/Users/john.doe/Library/Preferences/ByHost/com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist",
    "key_name": "TALAppsToRelaunchAtLogin",
    "entry_index": 0,
    "bundle_identifier": "com.example.backdoor",
    "path": "/Users/john.doe/Library/Application Support/.hidden/backdoor.app",
    "hide": false,
    "background_state": 3,
    "entry": {
      "BundleID": "com.example.backdoor",
      "Path": "/Users/john.doe/Library/Application Support/.hidden/backdoor.app",
      "Hide": false,
      "BackgroundState": 3
    },
    "file": {
      "path": "/Users/john.doe/Library/Preferences/ByHost/com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist",
      "source": "lstat",
      "object_type": "regular",
      "mode": 33152,
      "access_mask": 384,
      "uid": 501,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "device": 16777231,
      "inode": 147646321,
      "link_count": 1,
      "logical_size": 512,
      "flags": 0,
      "stat_generation": 0,
      "write_generation": null,
      "modified_time": "2026-06-03T22:15:42.123456789Z",
      "modified_time_raw": "1780524942.123456789",
      "changed_time": "2026-06-03T22:15:42.123456789Z",
      "changed_time_raw": "1780524942.123456789",
      "accessed_time": "2026-06-03T22:15:42.123456789Z",
      "accessed_time_raw": "1780524942.123456789",
      "birth_time": "2026-06-03T22:15:42.123456789Z",
      "birth_time_raw": "1780524942.123456789"
    }
  }
}
```

### Status record

```json
{
  "module": "tal_apps_relaunch",
  "category": "system",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-06-04T11:30:00.000000000Z",
  "event_time": "2026-06-04T11:30:00.000000000Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": false,
    "records_emitted": 4,
    "homes_count": 2,
    "byhost_directories_excluded": 1,
    "files_emitted": 1,
    "entries_emitted": 2,
    "malformed_entries_emitted": 0,
    "plist_errors": 0,
    "plist_unparsed_count": 0,
    "accounts_excluded": 0,
    "homes_excluded": 0,
    "data_vaults_excluded": 0,
    "protected_by_macos_excluded": 0,
    "evidence_partial_emitted": 0,
    "source_issue_count": 0
  }
}
```

## References

[^source]: [Kangal TAL collector](https://github.com/DataDog/kangal/blob/main/internal/modules/system/tal_apps_relaunch.go) and [file metadata helper](https://github.com/DataDog/kangal/blob/main/internal/modules/system/shared.go) — collected fields, timestamp rules, and access limits.
[^1]: [Beyond the good ol' LaunchAgents — 21 (TALAppsToRelaunchAtLogin) — theevilbit / Csaba Fitzl](https://theevilbit.github.io/beyond/beyond_0021/) — documents the `defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin` output and its `BundleID` / `Path` / `Hide` / `BackgroundState` entry keys.
[^2]: [MacOS malware persistence 7: Re-opened applications — cocomelonc (2026)](https://cocomelonc.github.io/macos/2026/03/29/mac-malware-persistence-7.html) — proof-of-concept that injects a `TALAppsToRelaunchAtLogin` entry for persistence.
[^3]: [Methods of Malware Persistence on Mac OS X — Patrick Wardle, Virus Bulletin 2014](https://www.virusbulletin.com/uploads/pdf/conference/vb2014/VB2014-Wardle.pdf) — early documentation of the ByHost loginwindow relaunch list as a persistence surface.
