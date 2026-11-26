# utmpx

**Category**: Activity<br>
**Evidence type**: Binary file (fixed-size records)<br>
**Default paths**: `/private/var/run/utmpx` (`/var/run/utmpx`)<br>
**Source code**: `internal/modules/activity/utmpx.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

The macOS utmpx file is a table of login, session and boot entries.[^1] The `login` process, `sshd`, the login window and terminal applications write an entry when a session starts or stops. `who` reads the same table.[^1] Other tools for macOS files use the same layout.[^2] Use the file to find the sessions that are open at collection time and the last boot time. You can also find sessions that stopped, if no other session used their slot after that.

The file shows only the condition at collection time. When a session stops, its entry changes to `DEAD_PROCESS`. A different session can use the same slot after that. Kangal then cannot find the previous entry.

The file does not keep all login entries.[^3] Other macOS sources, for example system logs, keep more login entries.[^4] On the macOS 26 test system, `last` showed no previous logins. If the file has no entry for a session, this does not show that the session did not occur.

### What Kangal collects

Kangal reads the file without root and does not follow a symbolic link. It writes one record for each 628-byte slot. This includes empty slots, the signature slot and slots of sessions that stopped. Each record contains the decoded fields, all bytes of the slot, and the file identity. Kangal also keeps bytes that must be zero when they are not zero, because they can show previous or changed data.

## Record kinds

### `utmpx_entry`

One 628-byte slot of the file, in the sequence of the file. Kangal also writes one record with a `parse_error` for less than 628 bytes after the last full slot.

### `collection_error`

Kangal could not open, examine or read the file, or the path is a symbolic link or not a regular file. The record contains the path and the error.

### `collection_status`

The last record of the collection. The [status record](../output/status-record.md) section gives the standard fields. This module adds `artifacts_excluded`, `entries_unparsed_count`, `entries_skipped`, `signature_valid` and `file_truncated`.

## Data formatting

- **Text fields** (`user`, `line`, `host`): the text before the first NUL byte of the field. When the text is not correct UTF-8, Kangal writes `<name>_base64` and does not write `<name>`. If a byte after the first NUL byte is not zero, Kangal writes the bytes from the first NUL byte to the end of the field, including that NUL byte, in `<name>_residue_base64`.
- **Bytes of the slot**: `entry_base64` holds all 628 bytes of the slot. `entry_sha1` is the SHA-1 of these bytes, and `entry_original_length` is their number. `user_base64`, `user_residue_base64`, `id_base64`, `line_base64`, `line_residue_base64`, `host_base64`, `host_residue_base64`, `alignment_padding_base64` and `reserved_base64` are parts of the same slot. These fields have no `_sha1` or `_original_length` field. Use `entry_sha1` and `entry_original_length` to identify all of their bytes.
- **Time values**: `entry_time` is UTC RFC 3339 from `ut_tv`. `ut_tv` contains Unix seconds as a signed 32-bit value, and microseconds. `entry_time_raw` and `entry_time_usec_raw` keep the source values. The seconds value has 32 bits. Thus a value after 2038 can show as a date before 1970.
- **Type codes**: `ut_type` keeps the code and `ut_type_label` gives the `<utmpx.h>` name.[^1]

## Field reference

### `event_time`

**Source:** Derived — `ut_tv`

The time when the program wrote the slot. For `USER_PROCESS` it is the login time. For `DEAD_PROCESS` it is the logout time. For `BOOT_TIME` it is the boot time. It is the collection time when `ut_tv` is zero or not correct, and for a slot that is not full. It is also the collection time on error and status records. The collection time is the collection start time, the same as `collected`.

### `event_time_desc`

**Source:** Derived

`utmpx ut_tv: …` for a source time. A value that starts with `collection_time` gives the cause when Kangal used the collection time.

### `data.record_kind`

**Source:** Derived

`utmpx_entry`, `collection_error` or `collection_status`.

### `data.source_path`

**Source:** Derived

The path that Kangal read.

### `data.entry_index`

**Source:** Derived — slot position

The slot number, from 0. Slot 0 is the signature slot.

### `data.entry_offset`

**Source:** Derived — byte offset

The start of the slot in the file. Use it to find the slot in a copy of the file.

### `data.entry_base64`

**Source:** utmpx slot bytes

All bytes of the slot, as base64. Use this field to examine the slot again with other tools.

### `data.entry_sha1`

**Source:** Derived — SHA-1 of the slot bytes

The identity of the slot bytes.

### `data.entry_original_length`

**Source:** Derived

The number of bytes in the slot: 628, or less for the bytes at the end of the file.

### `data.user`

**Source:** `ut_user`

The login name only. The file does not record a user ID, and Kangal does not look up the name in the account database. An account that has a new name, or an account that was removed, can have the same name as a different account. To identify the person, use authentication records from other sources, for example `loginwindow` or `sshd` entries in the unified log. The signature slot contains `utmpx-1.00`.

### `data.user_base64`

**Source:** `ut_user`

The `ut_user` text before the first NUL byte, as base64, when that text is not correct UTF-8. Kangal then does not write `user`.

### `data.user_residue_base64`

**Source:** `ut_user`

The bytes of `ut_user` from the first NUL byte to the end of the field, including that NUL byte, as base64. Kangal writes this field only when one or more of these bytes is not zero. The bytes can contain a part of a previous value, or changed data.

### `data.id`

**Source:** `ut_id`

The text of the slot identifier before the first NUL byte, when it is correct UTF-8. Examples are `s001` for `ttys001`, and `/` for the console.

### `data.id_base64`

**Source:** `ut_id`

All 4 bytes of the slot identifier.

### `data.line`

**Source:** `ut_line`

The terminal name, for example `console` or `ttys001`.

### `data.line_base64`

**Source:** `ut_line`

The `ut_line` text before the first NUL byte, as base64, when that text is not correct UTF-8. Kangal then does not write `line`.

### `data.line_residue_base64`

**Source:** `ut_line`

The bytes of `ut_line` from the first NUL byte to the end of the field, including that NUL byte, as base64. Kangal writes this field only when one or more of these bytes is not zero. The bytes can contain a part of a previous value, or changed data.

### `data.host`

**Source:** `ut_host`

The host text for a remote session, or for a session of a terminal program. The program that writes the slot supplies this text. The remote computer can control the text. Do not use it as an indication of the remote address.

### `data.host_base64`

**Source:** `ut_host`

The `ut_host` text before the first NUL byte, as base64, when that text is not correct UTF-8. Kangal then does not write `host`.

### `data.host_residue_base64`

**Source:** `ut_host`

The bytes of `ut_host` from the first NUL byte to the end of the field, including that NUL byte, as base64. Kangal writes this field only when one or more of these bytes is not zero. The bytes can contain a part of a previous value, or changed data.

### `data.pid`

**Source:** `ut_pid`

The ID of the process that wrote the slot. macOS can use the same process ID again for a different process.

### `data.ut_type`

**Source:** `ut_type`

The entry type code, as a number.

### `data.ut_type_label`

**Source:** Derived — `<utmpx.h>` name of `ut_type`

The name of the `ut_type` code.[^1] A code that is not in the table has the name `unknown`.

| code | name | slot type |
|---|---|---|
| 0 | `EMPTY` | Empty slot |
| 1 | `RUN_LVL` | Change of the run level |
| 2 | `BOOT_TIME` | System boot |
| 3, 4 | `OLD_TIME`, `NEW_TIME` | Change of the system clock |
| 5 | `INIT_PROCESS` | Process that `init` started |
| 6 | `LOGIN_PROCESS` | Login process |
| 7 | `USER_PROCESS` | Open user session |
| 8 | `DEAD_PROCESS` | Stopped session |
| 9 | `ACCOUNTING` | Accounting |
| 10 | `SIGNATURE` | File signature |
| 11 | `SHUTDOWN_TIME` | Shutdown |

### `data.entry_time`

**Source:** `ut_tv`

The slot time in UTC (refer to `event_time`). Kangal does not write it when the 2 source values are zero, or when the microseconds value is out of range.

### `data.entry_time_raw`

**Source:** `ut_tv.tv_sec`

The source seconds value, Unix time as a signed 32-bit number.

### `data.entry_time_usec_raw`

**Source:** `ut_tv.tv_usec`

The source microseconds value.

### `data.entry_time_error`

**Source:** Derived

`out of range` when the microseconds value is not between 0 and 999999. Kangal keeps the source values.

### `data.alignment_padding_base64`

**Source:** the 2 padding bytes after `ut_type`

These bytes are usually zero. Kangal writes them as base64 only when one or more bytes is not zero.

### `data.reserved_base64`

**Source:** `ut_pad` (64 bytes)

These bytes are usually zero. Kangal writes them as base64 only when one or more bytes is not zero.

### `data.parse_error`

**Source:** Derived

The cause when Kangal could not decode all of the slot. The slot has less than 628 bytes, or slot 0 is not the `utmpx-1.00` signature. If the file has no signature, the file can have a different layout, and the decoded fields can be incorrect. `entry_base64` keeps the bytes.

### `data.file_original_length`

**Source:** Derived — the number of bytes read, or the `fstat` size

The file length at collection time. Usually it is the number of bytes that Kangal read. If Kangal could not read all of the file, it is the higher of 2 values. These values are the number of bytes that Kangal read, and `st_size` from `fstat`. Kangal counts the slots that it did not read in `entries_skipped`.

### `data.file`

**Source:** `fstat` of the descriptor that Kangal read, and the SHA-1 of all file bytes

The [file metadata object](../output/record-schema.md#file-metadata-object) of the utmpx file. `source` is `fstat`. `sha1` is the SHA-1 of all the bytes that Kangal read. Kangal does not write `sha1` when Kangal could not read all of the file. On a usual system, `mode` is `33188` (octal `0100644`), `uid` is `0` (`root`) and `gid` is `1` (`daemon`). A different `mode`, owner or `inode` in a subsequent collection can show that a person or program changed the file, or put a different file at the path. Each `utmpx_entry` record has a copy of the same object.

### `data.file_truncated`

**Source:** Derived

`true` when the file has more than 8 MiB. Kangal decodes only the bytes before the 8 MiB limit. `file.sha1` and `file_original_length` include all of the file. Kangal writes this field on each `utmpx_entry` record and on `collection_status`.

### `data.source`

**Source:** Derived

On `collection_error`: the file path. The status `source_errors` map has an entry with the same key.

### `data.path`

**Source:** Derived

On `collection_error`: the path that Kangal tried to read.

### `data.error`

**Source:** Derived

On `collection_error`: the stage and the error text, for example `open: …` or `read: …`. When the path is a symbolic link, the text ends with the link target, for example `open: too many levels of symbolic links (symbolic link to "/tmp/x")`. Kangal does not follow the symbolic link.

### `data.artifacts_excluded`

**Source:** Derived

On `collection_status`: `1` when the file is not there. `0` when Kangal found the file. This counter does not set `partial`.

### `data.entries_unparsed_count`

**Source:** Derived

On `collection_status`: the number of slots with a `parse_error`. `entry_base64` keeps all bytes of these slots, so this count does not set `partial`.

### `data.entries_skipped`

**Source:** Derived

On `collection_status`: the number of file slots that Kangal did not write. This includes slots after slot 4,095, slots after the 8 MiB limit, and slots that Kangal could not read. A value above 0 sets `partial`.

### `data.signature_valid`

**Source:** Derived

On `collection_status`: `true` when slot 0 is the `utmpx-1.00` signature. `false` for an empty file, or when slot 0 is a different entry. An empty file can show that a person or program removed the entries.

## Retention period

The file shows only the condition at collection time. A slot stays in the file until a different session uses it. Kangal found 20 slots on a test system.

## Example output

A full `utmpx_entry` record for a console login. Kangal collected it without root on macOS 26.6.2. The user name, host name, inode, file SHA-1 and collection ID are changed. The `file` object has the keys and value types of a live run of this version. `entry_base64` and `entry_sha1` are calculated again with the changed user name.

```json
{
  "module": "utmpx",
  "category": "activity",
  "collection_id": "0b6f1c2e-5d4a-4e8f-9a37-2c1d8e6f4b90",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-02T10:02:41.553129Z",
  "event_time": "2026-10-27T13:08:59.777785Z",
  "event_time_desc": "utmpx ut_tv: the last time when a program wrote this slot (login for USER_PROCESS, logout for DEAD_PROCESS, boot for BOOT_TIME)",
  "source_path": "/private/var/run/utmpx",
  "tool": "kangal",
  "tool_version": "e9ef09",
  "data": {
    "entry_base64": "am9obi5kb2UAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC8AAQFjb25zb2xlAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALMBAAAHAAAAa6LgajneCwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    "entry_index": 2,
    "entry_offset": 1256,
    "entry_original_length": 628,
    "entry_sha1": "7aa31adceee7860b8af55f4e790144e8245052be",
    "entry_time": "2026-10-27T13:08:59.777785Z",
    "entry_time_raw": 1793106539,
    "entry_time_usec_raw": 777785,
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-11-02T09:58:39.68005913Z",
      "accessed_time_raw": "1793613519.680059130",
      "birth_time": "2026-10-27T13:08:31.120443871Z",
      "birth_time_raw": "1793106511.120443871",
      "changed_time": "2026-11-02T09:58:39.68005913Z",
      "changed_time_raw": "1793613519.680059130",
      "device": 16777230,
      "flags": 0,
      "gid": 1,
      "inode": 81234567,
      "link_count": 1,
      "logical_size": 12560,
      "mode": 33188,
      "modified_time": "2026-11-02T09:58:39.68005913Z",
      "modified_time_raw": "1793613519.680059130",
      "object_type": "regular",
      "owner_group": "daemon",
      "owner_user": "root",
      "path": "/private/var/run/utmpx",
      "sha1": "3f2a9c41d0b7e85a6c19f4e2b8d07a5c9e1f3b26",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "file_original_length": 12560,
    "host": "",
    "id": "/",
    "id_base64": "LwABAQ==",
    "line": "console",
    "pid": 435,
    "record_kind": "utmpx_entry",
    "source_path": "/private/var/run/utmpx",
    "user": "john.doe",
    "ut_type": 7,
    "ut_type_label": "USER_PROCESS"
  }
}
```

## References

[^1]: [Apple, Libc `include/NetBSD/utmpx.h`](https://github.com/apple-oss-distributions/Libc/blob/main/include/NetBSD/utmpx.h) and [`gen/utmpx-darwin.h`](https://github.com/apple-oss-distributions/Libc/blob/main/gen/utmpx-darwin.h) — `struct utmpx`, `ut_type` values, `/var/run/utmpx`, and the on-disk `struct utmpx32` with a 32-bit `ut_tv`
[^2]: [Joaquín Moreno Garijo, `utmpx.py`](https://github.com/jjarava/mac-osx-forensics/blob/master/utmpx.py) — on-disk record layout and signature (macOS 10.9)
[^3]: [Joaquín Moreno Garijo, Mac OS X Forensics (RHUL-MA-2015-8)](https://papers.put.as/papers/macosx/2015/RHUL-MA-2015-8.pdf) — utmpx as current session state, and session history in ASL
[^4]: [Elite Digital Forensics, Mac Login History Forensics](https://elitedigitalforensics.com/mac-login-history-forensics/) — other macOS login history sources
