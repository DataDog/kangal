# Launch Items

**Category**: System<br>
**Evidence type**: launchd plist + filesystem + codesign/notarization<br>
**Default paths**: `/System/Library/LaunchDaemons`, `/System/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/Library/LaunchAgents`, `~/Library/LaunchAgents`<br>
**Source code**: `internal/modules/system/launchd.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

LaunchAgents and LaunchDaemons configure launchd jobs.[^launchd] File timestamps and current status do not prove historical execution. Path and label tags do not prove publisher identity or trust.

### What Kangal collects

Kangal collects launchd plists from system and user paths and queries current status with `launchctl`.[^launchctl] It enriches referenced executables only for items tagged `custom`. A source that Kangal cannot read has no item records. The status record names each such source.

User homes come from [shared home discovery](../output/coverage.md#home-discovery). When a discovery source fails, Kangal continues with the available homes. The status record gives the other home-discovery issues.

## Record kinds

### Item records

Each item record represents one plist item. Item records have no `record_kind`.

### `collection_error`

One record for each failed source. Collection continues with the other sources. A failed source is one of these:

- A home-discovery source: `dscl` or `/Users`.
- A scan directory that exists but that Kangal cannot list.
- A plist that the directory lists but that Kangal cannot `Lstat`.
- An override source under `/private/var/db/launchd.db` that Kangal cannot read or decode. In that case, `data.autorun` can be wrong for a job that an override disables.

`data.source` names the source. `data.error` gives the failure text as `<stage>: <error>`, for example `list: open /var/root/Library/LaunchAgents: permission denied`. The record uses the collection time as `event_time`. The record has the shape of the shared [`collection_error` record](../output/status-record.md).

### `excluded_entry`

One record for each scan directory that does not exist. Most homes have no `Library/LaunchAgents` directory. No evidence is missing. `data.path` gives the directory, and `data.reason` is `absent`. The record uses the collection time as `event_time`.

A path that macOS protects also gets an `excluded_entry` record. Kangal applies the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects) when one of these steps gives EPERM:

- The no-follow `lstat` of a home in home discovery. `data.path` is the home, and `data.read_error` is `lstat: <error>`.
- The listing of a scan directory. `data.path` is the directory, and `data.read_error` is `list: <error>`. When Kangal cannot read the file flags of the directory and the home has the `UF_DATAVAULT` flag, `data.path` is the home.

A path with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. When Kangal runs as root with Full Disk Access, a path with no flag is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record also has `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. `username` is the account of the home, when the directory service gives one. Such a path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no `home_unreadable` issue.

In all other cases, EPERM stays a failure and sets `partial`. A home stays a `home_unreadable` issue. A scan directory stays a `collection_error` record, which also has `data.uf_datavault_error` when Kangal could not read the file flags.

### `collection_status`

The last record of the run. It uses the [standard status record](../output/status-record.md). This module adds:

- `directories_count`: the scan directories, system and per-user.
- `directories_excluded`: scan directories that do not exist. Each one is also an `excluded_entry` record.
- `items_emitted`: item records.
- `plist_errors`: item records with `evidence_partial` because Kangal cannot read the whole plist. Each one is also a `plist` issue in `source_issues`.
- `plist_unparsed_count`: item records for a plist that does not decode. The record keeps all bytes of the plist in `plist_raw_base64`, so no evidence is missing. This counter does not set `partial`.
- `accounts_excluded` and `homes_excluded`: accounts and homes that home discovery left out by design.
- `data_vaults_excluded` and `protected_by_macos_excluded`: homes and scan directories that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, even when they are 0. They do not set `partial`.

`source_errors` has one entry for each failed source, keyed by its `data.source`.

## Data formatting

File times use RFC3339Nano UTC. The decoder keeps all source plist keys. On parse failure, if Kangal read some bytes, `plist_raw_base64` contains the full bytes.[^implementation]

The collector:

- Scans system targets (`/System/Library/Launch{Agents,Daemons}`, `/Library/Launch{Agents,Daemons}`) and per-user LaunchAgents under `~/Library/LaunchAgents` for every discovered user home.
- Deduplicates entries by canonical path, so an entry does not repeat across domains or symlinks.
- Parses `overrides.plist` under `/private/var/db/launchd.db/com.apple.launchd.*` to find disabled jobs (current UID or global only).
- If the read succeeds but the parse fails, keeps the full raw plist as base64. A read failure can supply only `plist_error`.
- Classifies each item as `system_builtin`, `apple_builtin`, or `custom`. Hashes and signature-checks binaries only for `custom` items, to reduce noise and cost.
- Uses the collection-scoped SHA-1, code-signing, and notarisation services for custom executables. SHA-1 and executable signing share file-keyed work with other modules. Bundle notarisation uses the shared bounded command service. Bundle calls run independently, because directory identity cannot safely represent all bundle contents.
- Resolves LaunchDaemons in the `system` domain. Resolves global LaunchAgents in the current console user's `gui/<uid>` domain and per-user LaunchAgents in that user's `gui/<uid>` domain.
- Resolves status with `/bin/launchctl print <domain>/<label>`, with a 3-second timeout. If a service is absent, the collector verifies that the GUI domain exists before it reports `loaded: false`. If no valid GUI or user domain is available, the status is `not_checked` and `loaded` is absent.

Tags use paths and labels. They do not prove publisher identity or trust. A matching Apple path or label prevents binary enrichment.

An unreadable directory or a plist with a failed `Lstat` call has no item record. It has a `collection_error` record instead. File times and current status do not prove past execution.[^implementation]

Kangal reads only regular plist files and follows symlinks that point to regular files.
It reads each plist whole, at any size.
Devices and FIFOs cause a read error without a content read.

A read that stops after some bytes keeps these bytes as a prefix, with `evidence_partial`.
A failed parse keeps all bytes of the file. No evidence is missing, so the record has no `evidence_partial`.
In `plist`, values that JSON cannot carry get a text stand-in (see `data.plist_values`).
The output writer splits a large record into [linked chunk events](../guide/output.md#large-output-records).

## Field reference

### `event_time`

**Source:** Filesystem timestamps

File creation time, or modification time if creation time is unavailable. A `collection_error` or `excluded_entry` record uses the collection time.

### `event_time_desc`

**Source:** Derived

`file creation time` or `file modification time`. `collection_time (source error)` on `collection_error` records. `collection_time (excluded entry)` on `excluded_entry` records. `collection_time (status record)` on the `collection_status` record.

### `username`

**Source:** Directory service, or file ownership for a file outside a home

For a per-user LaunchAgent, the directory-service account name of the home. It is empty for a home that only the file system gives.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`), even when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

For a file outside any home, the file owner (`data.file.owner_user`). Empty on `collection_error`, `excluded_entry` and `collection_status` records. One exception: the `excluded_entry` record of a home or per-user directory that macOS protects has the account of the home.

### `data.record_kind`

**Source:** Derived

`collection_error`, `excluded_entry` or `collection_status`. Item records have no `record_kind`.

### `data.source`

**Source:** Derived

The failed source: `dscl` (the directory service), `/Users` (the listing of `/Users`), or the path of a directory, plist or override source. Included only on `collection_error` records.

### `data.error`

**Source:** Derived

The failure text of the failed source, as `<stage>: <error>`. Included only on `collection_error` records. The stage depends on the source:

- `dscl`: `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). For a `dscl` failure, the text can include the `dscl` standard error.
- `/Users` and a scan directory: `list`.
- A plist: `lstat`.
- An override source: `list`, `stat`, `read` or `decode`.

The text keeps all of the standard error. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64.

### `data.label`

**Source:** Plist Label

Job label, with the filename stem as fallback.

### `data.type`

**Source:** Scan target

`agent` or `daemon`.

### `data.domain`

**Source:** Scan target

Status query domain: `system` or `gui/<uid>`. Empty for a global agent without a console GUI user.

### `data.tag`

**Source:** Path, label and program

`system_builtin` for `/System/Library/Launch*`; `apple_builtin` for a `com.apple.` label or program under `/System/Library` or `/usr/libexec`; otherwise `custom`.

### `data.path`

**Source:** Filesystem

Plist path. On a `collection_error` record other than `dscl`, the path of the failed source. On an `excluded_entry` record, the scan directory that does not exist, or the home or scan directory that macOS protects.

### `data.reason`

**Source:** Derived

Why Kangal excluded the path. It is `absent` when the scan directory does not exist. Otherwise, it is one of the two reasons of a path that macOS protects (see [`excluded_entry`](#excluded_entry)). Included only on `excluded_entry` records.

### `data.read_error`

**Source:** Derived

The EPERM error of a path that macOS protects, as `<stage>: <error>`. Included only on `excluded_entry` records of such a path. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).

### `data.uf_datavault`

**Source:** Filesystem — file flags from the listing of the parent directory

`true` when the protected path has the `UF_DATAVAULT` flag, `false` when it has no flag. `null` when Kangal could not read the file flags. Included only on `excluded_entry` records of a path that macOS protects.

### `data.uf_datavault_error`

**Source:** Derived

Why Kangal could not read the file flags of the path after EPERM. Included on the `excluded_entry` record of a protected path, and on a `collection_error` record after EPERM, only when the flags lookup failed.

### `data.autorun`

**Source:** Plist and overrides

Kangal heuristic, not proof of execution. Kangal sets the value with these rules:

- A disabled override or a true Disabled value makes the value false.
- Otherwise, a true RunAtLoad or KeepAlive makes the value true. A non-null StartInterval or StartCalendarInterval also makes it true.
- OnDemand:false applies only when RunAtLoad and KeepAlive both have unknown Boolean states. An explicit false value prevents that fallback. A KeepAlive map has an unknown state.

Thus, autorun:false does not prove that launchd cannot start the job.

### `data.disabled`

**Source:** Plist Disabled

Boolean conversion. Missing or unrecognised values become false.

### `data.run_at_load`

**Source:** Plist RunAtLoad

Boolean conversion. Missing or unrecognised values become false.

### `data.keep_alive`

**Source:** Plist KeepAlive

Original decoded value. Null when missing. Malformed values are not restricted to Boolean or object types. A value that JSON cannot carry gets the same text stand-in as in `data.plist`.

### `data.program`

**Source:** Plist Program

Executable path, or an empty string.

### `data.program_arguments`

**Source:** Plist ProgramArguments

Arguments converted to strings. Null when no argument array is available.

### `data.file`

**Source:** Filesystem

The [file metadata object](../output/record-schema.md#file-metadata-object) of the plist, from its `lstat`. `sha1` is present only for a custom-tag plist that is a regular file, when the file that Kangal read is the same file (device, inode, and size) as the `lstat`. For a plist that is a symbolic link, the object describes the link and has no `sha1`. The SHA-1 of the target content is in `data.plist_raw_sha1`. For a plist that another file replaced between the `lstat` and the read, the object has no `sha1`. The SHA-1 of the bytes read is in `data.plist_raw_sha1`.

### `data.status`

**Source:** launchctl

Current status query result. Not a history of execution.

### `data.binary`

**Source:** Referenced executable

Only for a custom item with a resolved executable path. See the full tables below.

### `data.binary_file`

**Source:** Referenced executable, `fstat` of the descriptor that the shared SHA-1 service opened

The [file metadata object](../output/record-schema.md#file-metadata-object) of the executable. `sha1` in the object is the SHA-1 of the executable, only after a successful digest. When the observation fails, the object has `source: not_observed` and `data.binary.stat_error` has the error. Present when `data.binary` is present.

### `data.plist`

**Source:** Decoded plist

Only after successful decoding. Known keys include Label, Program, ProgramArguments, KeepAlive, Disabled, RunAtLoad, StartInterval and StartCalendarInterval. Kangal also keeps other source keys. Bytes become base64 text. A date becomes its RFC 3339 text. A NaN or infinite real becomes its text, for example `NaN` or `+Inf`. As a result, the record always encodes as JSON. `plist_values` has the details of bytes, NaN or infinite reals and dates outside the years 0–9999.

### `data.plist_values`

**Source:** Decoded plist

A map from a JSON Pointer in `plist` (for example `/KeepAlive`) to the details of a value that JSON cannot carry as is. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.plist_error`

**Source:** Read or decoder error

Only when plist reading or decoding fails.

### `data.status.checked`

**Source:** Launchd plist, source metadata or Kangal derivation

Kangal includes this field when check_status is non-empty. True for a completed, determinate query.

### `data.status.check_status`

**Source:** Launchd plist, source metadata or Kangal derivation

Only when non-empty: checked, not_checked, or indeterminate.

### `data.status.loaded`

**Source:** Launchd plist, source metadata or Kangal derivation

Kangal includes this field when checked is true or the internal check status is empty.

### `data.status.pid`

**Source:** Launchd plist, source metadata or Kangal derivation

Process ID, only when positive.

### `data.status.last_exit_status`

**Source:** Launchd plist, source metadata or Kangal derivation

Exit status, only when available.

### `data.status.state`

**Source:** Launchd plist, source metadata or Kangal derivation

Current state, only when non-empty.

### `data.status.source`

**Source:** Launchd plist, source metadata or Kangal derivation

Query command or reason for no check, only when non-empty.

### `data.status.error`

**Source:** Launchd plist, source metadata or Kangal derivation

Query error, only when non-empty.

### `data.binary.path`

**Source:** Launchd plist, source metadata or Kangal derivation

Executable path.

### `data.binary.stat_error`

**Source:** Launchd plist, source metadata or Kangal derivation

Observation error, only on failure.

### `data.binary.checksum_error`

**Source:** Launchd plist, source metadata or Kangal derivation

Digest error, only on failure.

### `data.binary.signing`

**Source:** Launchd plist, source metadata or Kangal derivation

Code-signing result.

### `data.binary.signing.signed`

**Source:** Launchd plist, source metadata or Kangal derivation

Code-signing result, or false if the check could not run.

### `data.binary.signing.authorities`

**Source:** Launchd plist, source metadata or Kangal derivation

Certificate authorities. Only when non-empty.

### `data.binary.signing.identifier`

**Source:** Launchd plist, source metadata or Kangal derivation

Code identifier. Only when non-empty.

### `data.binary.signing.team_id`

**Source:** Launchd plist, source metadata or Kangal derivation

Developer team ID. Only when non-empty.

### `data.binary.signing.source`

**Source:** Launchd plist, source metadata or Kangal derivation

Check command. Only when non-empty.

### `data.binary.signing.error`

**Source:** Launchd plist, source metadata or Kangal derivation

Check error. Only when non-empty.

### `data.binary.notarization`

**Source:** Launchd plist, source metadata or Kangal derivation

Notarisation result.

### `data.binary.notarization.notarized`

**Source:** Launchd plist, source metadata or Kangal derivation

Kangal includes this field for an empty assessment status, notarized, or not_notarized. Read the errors before you use this field.

### `data.binary.notarization.assessment_status`

**Source:** Launchd plist, source metadata or Kangal derivation

Only when non-empty: notarized, not_notarized, unsupported_target, assessment_error, or indeterminate.

### `data.binary.notarization.assessment_target`

**Source:** Launchd plist, source metadata or Kangal derivation

Path assessed. It can be a containing bundle. Only when non-empty.

### `data.binary.notarization.source`

**Source:** Launchd plist, source metadata or Kangal derivation

Check command. Only when non-empty.

### `data.binary.notarization.error`

**Source:** Launchd plist, source metadata or Kangal derivation

Assessment error. Only when non-empty.

### `data`

**Source:** Module output

`not_checked` and `indeterminate` do not prove that a job is missing.

Parse errors appear on the item as `plist_error`. Cancellation, service errors, and output errors can stop collection. An empty result does not prove that all source paths were readable.[^implementation]

### `data.plist_raw_base64`

**Source:** Plist file read

File bytes in base64, present on a failed read or a failed parse.
A read that stops after some bytes keeps these bytes. Otherwise, the field holds the whole file.

### `data.plist_raw_sha1`

**Source:** Full plist file bytes

SHA-1 of the full bytes read. Absent for a partial read.

### `data.plist_raw_prefix_sha1`

**Source:** Plist prefix that Kangal kept

SHA-1 of the prefix that Kangal kept. It is not a hash of the full file.

### `data.plist_raw_original_length`

**Source:** `Fstat` for a partial read, or the full byte count for a finished read

File size in bytes. A concurrent change can make the initial `Fstat` size stale.

### `data.plist_raw_truncated`

**Source:** Plist read that stops after some bytes

`true` when the bytes are only a prefix of the file, because the read failed after these bytes.

### `data.evidence_partial`

**Source:** Plist read or parse error

`true` when Kangal cannot read the full plist: the read stops after some bytes or keeps no bytes. Absent when the plist does not decode but `plist_raw_base64` keeps all of its bytes.
The output writer does not set this field when it splits a full record into chunks.

Source: [`plist.go`](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plist.go).

## Example output

This example shows the record structure. Live-test notes for this example are not available. The collection identifier is an example value.

### Item record

```json
{
  "module": "launch_items",
  "category": "system",
  "collection_id": "illustrative-collection",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2025-12-23T17:36:18.924487Z",
  "event_time": "2025-11-22T08:17:57Z",
  "event_time_desc": "file creation time",
  "source_path": "/System/Library/LaunchDaemons/tftp.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "autorun": false,
    "disabled": true,
    "domain": "system",
    "file": {
      "access_mask": 420,
      "accessed_time": "2025-11-22T08:17:57Z",
      "accessed_time_raw": "1763799477.000000000",
      "birth_time": "2025-11-22T08:17:57Z",
      "birth_time_raw": "1763799477.000000000",
      "changed_time": "2025-11-22T08:17:57Z",
      "changed_time_raw": "1763799477.000000000",
      "device": 16777234,
      "flags": 0,
      "gid": 0,
      "inode": 9562324,
      "link_count": 1,
      "logical_size": 715,
      "mode": 33188,
      "modified_time": "2025-11-22T08:17:57Z",
      "modified_time_raw": "1763799477.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/LaunchDaemons/tftp.plist",
      "source": "lstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "keep_alive": null,
    "label": "com.apple.tftpd",
    "path": "/System/Library/LaunchDaemons/tftp.plist",
    "plist": {
      "Disabled": true,
      "InitGroups": true,
      "Label": "com.apple.tftpd",
      "ProgramArguments": [
        "/usr/libexec/tftpd",
        "-i",
        "/private/tftpboot"
      ],
      "Sockets": {
        "Listeners": {
          "SockServiceName": "tftp",
          "SockType": "dgram"
        }
      },
      "inetdCompatibility": {
        "Wait": true
      }
    },
    "program": "",
    "program_arguments": [
      "/usr/libexec/tftpd",
      "-i",
      "/private/tftpboot"
    ],
    "run_at_load": false,
    "status": {
      "checked": false,
      "check_status": "not_checked",
      "source": "skipped: autorun false"
    },
    "tag": "system_builtin",
    "type": "daemon"
  }
}
```

### Status record

```json
{
  "module": "launch_items",
  "category": "system",
  "collection_id": "illustrative-collection",
  "hostname": "john-mac",
  "username": "",
  "collected": "2025-12-23T17:36:18.924487Z",
  "event_time": "2025-12-23T17:36:18.924487Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": true,
    "records_emitted": 953,
    "directories_count": 6,
    "directories_excluded": 1,
    "items_emitted": 951,
    "plist_errors": 0,
    "plist_unparsed_count": 0,
    "accounts_excluded": 0,
    "homes_excluded": 0,
    "data_vaults_excluded": 0,
    "protected_by_macos_excluded": 0,
    "evidence_partial_emitted": 0,
    "source_issue_count": 0,
    "source_errors": {
      "/var/root/Library/LaunchAgents": "list: open /var/root/Library/LaunchAgents: permission denied"
    }
  }
}
```

## References

[^launchd]: [Apple, launchd.plist manual](https://github.com/apple-oss-distributions/launchd/blob/main/man/launchd.plist.5).
[^launchctl]: [Apple, launchctl manual](https://github.com/apple-oss-distributions/launchd/blob/main/man/launchctl.1). This historical manual describes the control tool.
[^implementation]: [Kangal launch item implementation](https://github.com/DataDog/kangal/blob/main/internal/modules/system/launchd.go), [plist decoder](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plist.go), and [enrichment helpers](https://github.com/DataDog/kangal/blob/main/internal/modules/system/enrichment.go).
