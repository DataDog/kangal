---
alpha: true
---
# TAL Apps Relaunch

**Category**: System<br>
**Evidence type**: plist<br>
**Default paths**: `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist` (per user)<br>
**Source code**: `internal/modules/system/tal_apps_relaunch.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

The ByHost login-window plist can list applications to reopen after logout or restart. An attacker can also write this list. An entry does not prove that an application ran, reopened, or is malicious.[^1][^2][^3]

### What Kangal collects

Kangal reads matching ByHost plists in discovered user homes and emits the source file and each list member. It keeps unknown source keys and malformed members. It does not read or execute the listed application paths. Kangal does not compare the filename suffix with the host UUID. A ByHost directory that Kangal cannot list is a failed source, not zero matches.[^source]

User homes come from [shared home discovery](../ARCHITECTURE.md#home-discovery). Kangal continues with available homes when a discovery source fails. The status record gives the other home-discovery issues.

## Record kinds

The discriminator is `data.record_kind`.

### `file`

One source plist, including a failed read or malformed relaunch array. A plist that does not decode keeps all of its bytes in `data.plist_raw_base64`. A plist larger than 4 MiB keeps its first 4 MiB there. A record that lost evidence has `data.evidence_partial`.

### `entry`

One array member, including a malformed member with its source value.

### `collection_error`

A source failed. Kangal emits one record for each failed source. `data.source` is `dscl`, `/Users`, or the ByHost directory of a home that Kangal cannot list. `data.error` gives the failure text as `<stage>: <error>`. Records other than `dscl` also have `data.path`.

The record uses the collection time as `event_time`. It has the shape of the shared [`collection_error` record](../ARCHITECTURE.md#status-record): its `data` has only `record_kind`, `source`, `error` and an optional `path`.

### `excluded_entry`

One record for each home without a `Library/Preferences/ByHost` directory. No evidence is missing. `data.path` gives the directory, and `data.reason` is `absent`. The record uses the collection time as `event_time`. Its `data` has only `record_kind`, `path` and `reason`.

### `collection_status`

The last record of the run. It uses the [standard status record](../ARCHITECTURE.md#status-record). This module adds:

- `homes_count`: the number of discovered homes.
- `byhost_directories_excluded`: homes without a `Library/Preferences/ByHost` directory. Each one is also an `excluded_entry` record.
- `files_emitted`: `file` records.
- `entries_emitted`: `entry` records, malformed members included.
- `malformed_entries_emitted`: `entry` records for a member that is not a dictionary. The record keeps the source value, so this counter does not set `partial`.
- `plist_errors`: `file` records with `plist_error` and `evidence_partial`. Each one is also a `plist` issue in `source_issues`.
- `plist_unparsed_count`: `file` records for a plist that does not decode. The record keeps all bytes of the plist in `plist_raw_base64`, so this counter does not set `partial`.
- `symlinks_excluded`: `file` records for a symbolic link. Kangal does not follow a symbolic link, by design. The `file` record has `plist_error`. This counter does not set `partial`.
- `accounts_excluded` and `homes_excluded`: accounts and homes that home discovery left out by design.

In the field reference, "Always" means on every `file` and `entry` record.

## Data formatting

File times are UTC RFC3339Nano strings. `mode` is an octal permission string.
`data.entry` and `data.other_top_level` keep unknown source keys. Nested plist
bytes become bare base64 strings. Dates become bare RFC3339 strings. The output
has no source-type tag for these values. Ordinary text can look like base64 or
a date. Do not identify bytes or dates from their appearance alone.[^source]

## Field reference

### `event_time`

**Source:** Source plist `Lstat` modification time

Source plist modification time after successful `Lstat`. It is a file-change time, not a verified logout time. Failed `Lstat` emits `0001-01-01T00:00:00Z`. A `collection_error` or `excluded_entry` record uses the collection time.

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

A `file` record after a failed `Lstat` also has this name. Kangal does not use the file owner. The owner is in `data.file`. Empty on `collection_error`, `excluded_entry` and `collection_status` records.

### `data.record_kind`

**Source:** ByHost login-window plist or its collection result

`file`, `entry`, `collection_error`, `excluded_entry`, or `collection_status`. Always, on every record.

### `data.source`

**Source:** Kangal derivation

The failed source: `dscl` (the directory service), `/Users` (the listing of `/Users`), or the path of a ByHost directory that Kangal cannot list. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation

The failure text of the failed source, as `<stage>: <error>`. For `dscl`, the stage is `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). For `/Users` and a ByHost directory, the stage is `list`. For a `dscl` failure, the text can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

### `data.source_type`

**Source:** ByHost login-window plist or its collection result

`byhost_loginwindow_prefs`. Always.

### `data.uuid`

**Source:** ByHost plist filename suffix

Filename suffix. Always, possibly empty. No host-UUID validation.

### `data.key_name`

**Source:** ByHost login-window plist or its collection result

`TALAppsToRelaunchAtLogin`. On file records only when the key exists, and always on entries.

### `data.file`

**Source:** ByHost login-window plist or its collection result

Source file metadata. Always. Failed stat has only path and hostname.

### `data.entry_count`

**Source:** `TALAppsToRelaunchAtLogin` array length

Array member count. Always on file records. Zero also covers a missing key or a failure. Check `plist_error`.

### `data.plist_error`

**Source:** ByHost login-window plist or its collection result

Stat, integrity, size, read, decode, or array-type diagnostic. Only on failure.

### `data.plist_raw_base64`

**Source:** ByHost login-window plist bytes

All bytes of a plist that does not decode, in base64. A `file` record with a decode error has this field. Then no evidence is missing. A plist larger than the read limit of 4 MiB also has this field: it then holds the first 4 MiB of the plist, which Kangal does not decode. A read that stops after some bytes also has this field: it then holds these bytes, which Kangal does not decode.

### `data.plist_raw_sha1`, `data.plist_raw_original_length`, `data.plist_raw_file_size` and `data.plist_raw_truncated`

**Source:** Kangal derivation

Only on a `file` record of a plist larger than the read limit of 4 MiB, or of a read that stops after some bytes. `plist_raw_sha1` is the SHA-1 of the bytes in `plist_raw_base64`, not of the full file. `plist_raw_original_length` is the number of these bytes. `plist_raw_truncated` is `true`. The record also has `evidence_partial: true`. Only a plist above the read limit has `plist_raw_file_size`, which is the file size, and `skip_reason`.

### `data.skip_reason`

**Source:** Kangal derivation

Why Kangal kept only a prefix of the plist. It gives the read limit of 4 MiB. Only on a `file` record of a plist larger than the read limit. A read that stops after some bytes also sets `plist_raw_truncated`, but it does not set `skip_reason`: `plist_error` then gives the read error.

### `data.evidence_partial`

**Source:** Kangal derivation

`true` when the `file` record lost evidence. The cause is a failed `Lstat`, a non-regular file, a file that changed between `Lstat` and open, a plist above the size limit, or a failed read. A relaunch value that is not an array also sets it. A decode error with `plist_raw_base64` does not set it, and a symbolic link does not set it. Only `file` records include this field.

### `data.integrity_issues`

**Source:** ByHost login-window plist or its collection result

`symbolic_link`, `non_regular_file` or `opened_file_mismatch`. Only when the integrity gate rejects the path. Kangal reads a plist as `btm_login_items` reads a store: it opens the file with `O_NOFOLLOW` and `O_NONBLOCK`, and checks the open file with `Fstat`. Before Kangal reads a byte, the path must still be the file of the first `Lstat`, so a prefix kept after a read error comes from that file. A replacement after the first `Lstat` gives `opened_file_mismatch`, because the `file` metadata is of the earlier file. A replacement is a plist that becomes a symbolic link or another file, or a symbolic link that another symbolic link replaces, also while Kangal reads the link target. Then the record keeps no bytes.

### `data.other_top_level`

**Source:** Source plist outside `TALAppsToRelaunchAtLogin`

Decoded top-level dictionary without the TAL array. Only when other keys exist. Kangal keeps unknown keys.

### `data.bundle_identifier`

**Source:** Source entry — `BundleID`

Source `BundleID`. Only when a nonempty string.

### `data.path`

**Source:** Source entry — `Path`

Source `Path`. Only when a nonempty string. Does not prove execution. On a `collection_error` record for `/Users` or a ByHost directory, the path of the failed source. On an `excluded_entry` record, the ByHost directory that does not exist.

### `data.reason`

**Source:** Kangal derivation

Why Kangal excluded the path: `absent` (the ByHost directory does not exist). Included only on `excluded_entry` records.

### `data.hide`

**Source:** Source entry — `Hide`

Source `Hide`. Only when Boolean.

### `data.hide_parse_error`

**Source:** ByHost login-window plist or its collection result

Non-Boolean `Hide` diagnostic. Only for that error. Kangal keeps the raw value in `entry.Hide`.

### `data.background_state`

**Source:** Source entry — `BackgroundState`

Integer-like source `BackgroundState`. Only when accepted. Raw state, not `LSBackgroundOnly`.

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

Full decoded member dictionary, with unknown keys. Only dictionary members.

### `data.entry_parse_error`

**Source:** ByHost login-window plist or its collection result

Non-dictionary member diagnostic. Only malformed members.

### `data.entry_raw`

**Source:** ByHost login-window plist or its collection result

Decoded non-dictionary member, with bytes/dates encoded as above. Only malformed members.

### `data.file.path`

**Source:** Plist-path metadata

Path of the observed file. Included even when stat fails.

### `data.file.hostname`

**Source:** Plist-path metadata

Host name for the metadata observation. Included even when stat fails.

### `data.file.mode`

**Source:** Plist-path `Lstat` and owner lookup

Octal permission bits. After successful stat. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.size`

**Source:** Plist-path `Lstat` and owner lookup

File size in bytes. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.uid`

**Source:** Plist-path `Lstat` and owner lookup

Numeric file-owner user ID. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.gid`

**Source:** Plist-path `Lstat` and owner lookup

Numeric file-owner group ID. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.owner_user`

**Source:** Plist-path `Lstat` and owner lookup

Resolved file-owner account name. Empty when lookup fails. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.owner_group`

**Source:** Plist-path `Lstat` and owner lookup

Resolved file-owner group name. Empty when lookup fails. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.mod_time`

**Source:** Plist-path `Lstat` and owner lookup

UTC RFC3339Nano modification time. After successful stat. Included when `stat` returns no error. A failed stat supplies only path and hostname.

### `data.file.birth_time`

**Source:** Plist-path `Lstat` and owner lookup

UTC creation time. Only when available.

### `data.file.sha1`

**Source:** Plist-path `Lstat` and owner lookup

SHA-1 of raw plist bytes. Only when Kangal read the bytes: after a successful decode, a decode error, or a later TAL-array type error.

### `data.file.symlink_target` and `data.file.symlink_target_error`

**Source:** Plist-path `Lstat` and owner lookup

Only for a plist path that is a symbolic link. `symlink_target` is the link target from `Readlink`. When `Readlink` fails, `symlink_target_error` gives the error. When the path is not the same symbolic link after `Readlink`, the record has neither field and has `integrity_issues: ["opened_file_mismatch"]`. The module does not read symlink content.

## Retention period

Usual logout processing can replace the relaunch list. Manual changes can also
alter it. A collected plist records the disk contents at collection. It does
not prove the time or contents of the last logout.[^1]
On a live system, the disk file can lag the in-memory `cfprefsd` cache.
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
      "mode": "0600",
      "size": 512,
      "mod_time": "2026-06-03T22:15:42.123456789Z",
      "birth_time": "2026-06-03T22:15:42.123456789Z",
      "uid": 501,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "hostname": "john-mac"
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
      "mode": "0600",
      "size": 512,
      "mod_time": "2026-06-03T22:15:42.123456789Z",
      "birth_time": "2026-06-03T22:15:42.123456789Z",
      "uid": 501,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "hostname": "john-mac"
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
