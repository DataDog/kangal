# Launch Items

**Category**: System<br>
**Evidence type**: launchd plist + filesystem + codesign/notarization<br>
**Default paths**: `/System/Library/LaunchDaemons`, `/System/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/Library/LaunchAgents`, `~/Library/LaunchAgents`<br>
**Source code**: `internal/modules/system/launchd.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

LaunchAgents and LaunchDaemons configure launchd jobs.[^launchd] File timestamps and current status do not prove historical execution. Path and label tags do not prove publisher identity or trust.

### What Kangal collects

Kangal collects launchd plists from system and user paths and queries current status with `launchctl`.[^launchctl] It enriches referenced executables only for items tagged `custom`. An unreadable source has no item records. The status record names each one.

User homes come from [shared home discovery](../ARCHITECTURE.md#home-discovery). Kangal continues with available homes when a discovery source fails. The status record gives the other home-discovery issues.

## Record kinds

### Item records

Each item record represents one plist item. Item records have no `record_kind`.

### `collection_error`

One record for each failed source. Collection continues with the other sources. A failed source is one of these:

- A home-discovery source: `dscl` or `/Users`.
- A scan directory that exists but that Kangal cannot list.
- A plist that the directory lists but that Kangal cannot `Lstat`.
- An override source under `/private/var/db/launchd.db` that Kangal cannot read or decode. Then `data.autorun` can be wrong for a job that an override disables.

`data.source` names the source. `data.error` gives the failure text as `<stage>: <error>`, for example `list: open /var/root/Library/LaunchAgents: permission denied`. The record uses the collection time as `event_time`. The record has the shape of the shared [`collection_error` record](../ARCHITECTURE.md#status-record).

### `excluded_entry`

One record for each scan directory that does not exist. Most homes have no `Library/LaunchAgents` directory. No evidence is missing. `data.path` gives the directory, and `data.reason` is `absent`. The record uses the collection time as `event_time`.

### `collection_status`

The last record of the run. It uses the [standard status record](../ARCHITECTURE.md#status-record). This module adds:

- `directories_count`: the scan directories, system and per-user.
- `directories_excluded`: scan directories that do not exist. Each one is also an `excluded_entry` record.
- `items_emitted`: item records.
- `plist_errors`: item records with `evidence_partial` because Kangal cannot read the plist. Each one is also a `plist` issue in `source_issues`.
- `plist_unparsed_count`: item records for a plist that does not decode. The record keeps all bytes of the plist in `plist_raw_base64`, so no evidence is missing. This counter does not set `partial`.
- `plist_truncated_skipped`: item records with `evidence_partial` for a plist that is cut at 8 MiB. Each one is also a `file_truncated` issue in `source_issues`.
- `accounts_excluded` and `homes_excluded`: accounts and homes that home discovery left out by design.

`source_errors` has one entry for each failed source, keyed by its `data.source`.

## Data formatting

File times use RFC3339Nano UTC. The decoder keeps all source plist keys. On parse failure, `plist_raw_base64` contains the full bytes, if non-empty bytes were read. There is no raw-plist truncation field.[^implementation]

The collector:

- Scans system targets (`/System/Library/Launch{Agents,Daemons}`, `/Library/Launch{Agents,Daemons}`) and per-user LaunchAgents under `~/Library/LaunchAgents` for every discovered user home.
- Deduplicates entries by canonical path to avoid repeats across domains or symlinks.
- Parses `overrides.plist` under `/private/var/db/launchd.db/com.apple.launchd.*` to respect disabled jobs (current UID or global only).
- Keeps the full raw plist as base64 if reading succeeds but parsing fails. A read failure can supply only `plist_error`.
- Classifies each item as `system_builtin`, `apple_builtin`, or `custom`, and only hashes/signature-checks binaries for `custom` items to reduce noise and cost.
- Uses the collection-scoped SHA-1, code-signing, and notarization services for
  custom executables. SHA-1 and executable signing share file-keyed work with
  other modules. Bundle notarization uses the shared bounded command service;
  bundle calls run independently because directory identity cannot represent
  all bundle contents safely.
- Resolves LaunchDaemons in the `system` domain. Resolves global LaunchAgents in the current console user's `gui/<uid>` domain and per-user LaunchAgents in that user's `gui/<uid>` domain.
- Resolves status with `launchctl print <domain>/<label>`, with a 3-second timeout. If a service is absent, the collector verifies that the GUI domain exists before it reports `loaded: false`. If no valid GUI or user domain is available, the status is `not_checked` and `loaded` is absent.

Tags use paths and labels. They do not prove publisher identity or trust. A matching Apple path or label prevents binary enrichment. An unreadable directory or a plist with a failed `Lstat` call has no item record. It has a `collection_error` record. File times and current status do not prove past execution.[^implementation]

Kangal reads only regular plist files and follows symlinks that point to regular files.
It keeps at most 8 MiB. Kangal does not parse a larger plist.
Devices and FIFOs cause a read error without a content read.

Failed reads keep the available prefix. Failed parses keep all bytes read.
When the decoded plist makes the record too large, Kangal sets `plist` to `null`
and keeps the file bytes instead. Large records use
[linked chunk events](../ARCHITECTURE.md#large-output-records).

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
account database (`user.Current`), also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

For a file outside any home, the file owner (`data.file.owner_user`). Empty on `collection_error`, `excluded_entry` and `collection_status` records.

### `data.record_kind`

**Source:** Derived

`collection_error`, `excluded_entry` or `collection_status`. Item records have no `record_kind`.

### `data.source`

**Source:** Derived

The failed source: `dscl` (the directory service), `/Users` (the listing of `/Users`), or the path of a directory, plist or override source. Included only on `collection_error` records.

### `data.error`

**Source:** Derived

The failure text of the failed source, as `<stage>: <error>`. For `dscl`, the stage is `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). For `/Users` and a scan directory, the stage is `list`. For a plist, the stage is `lstat`. For an override source, the stage is `list`, `stat`, `read` or `decode`. For a `dscl` failure, the text can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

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

Plist path. On a `collection_error` record other than `dscl`, the path of the failed source. On an `excluded_entry` record, the scan directory that does not exist.

### `data.reason`

**Source:** Derived

Why Kangal excluded the path: `absent` (the scan directory does not exist). Included only on `excluded_entry` records.

### `data.autorun`

**Source:** Plist and overrides

Kangal heuristic, not proof of execution. Disabled overrides or a true Disabled value make this false. Otherwise, true RunAtLoad or KeepAlive makes this true. Non-null StartInterval or StartCalendarInterval also makes this true. OnDemand:false applies only when RunAtLoad and KeepAlive both have unknown Boolean states. An explicit false value prevents that fallback. A KeepAlive map has an unknown state. Thus autorun:false does not prove that launchd cannot start the job.

### `data.disabled`

**Source:** Plist Disabled

Boolean conversion; missing or unrecognised values become false.

### `data.run_at_load`

**Source:** Plist RunAtLoad

Boolean conversion; missing or unrecognised values become false.

### `data.keep_alive`

**Source:** Plist KeepAlive

Original decoded value. Null when missing. Malformed values are not restricted to Boolean or object types.

### `data.program`

**Source:** Plist Program

Executable path, or an empty string.

### `data.program_arguments`

**Source:** Plist ProgramArguments

Arguments converted to strings; null when no argument array is available.

### `data.file`

**Source:** Filesystem

Plist metadata. See the full table below.

### `data.status`

**Source:** launchctl

Current status query result. Not a history of execution.

### `data.binary`

**Source:** Referenced executable

Only for a custom item with a resolved executable path. See the full tables below.

### `data.plist`

**Source:** Decoded plist

Only after successful decoding. Known keys include Label, Program, ProgramArguments, KeepAlive, Disabled, RunAtLoad, StartInterval and StartCalendarInterval. Other source keys are kept unchanged.

### `data.plist_error`

**Source:** Read or decoder error

Only when plist reading or decoding fails.

### `data.file.path`

**Source:** Launchd plist, source metadata or Kangal derivation

Filesystem path.

### `data.file.mode`

**Source:** Launchd plist, source metadata or Kangal derivation

File permission bits in octal.

### `data.file.size`

**Source:** Launchd plist, source metadata or Kangal derivation

File size in bytes.

### `data.file.uid`

**Source:** Launchd plist, source metadata or Kangal derivation

Owner user ID.

### `data.file.gid`

**Source:** Launchd plist, source metadata or Kangal derivation

Owner group ID.

### `data.file.owner_user`

**Source:** Launchd plist, source metadata or Kangal derivation

Owner name; empty if name lookup fails.

### `data.file.owner_group`

**Source:** Launchd plist, source metadata or Kangal derivation

Group name; empty if name lookup fails.

### `data.file.hostname`

**Source:** Launchd plist, source metadata or Kangal derivation

Host name at collection.

### `data.file.mod_time`

**Source:** Launchd plist, source metadata or Kangal derivation

Filesystem modification time, RFC3339Nano UTC.

### `data.file.birth_time`

**Source:** Launchd plist, source metadata or Kangal derivation

Filesystem creation time, only when available.

### `data.file.symlink_target`

**Source:** Launchd plist, source metadata or Kangal derivation

Link text, only when available.

### `data.file.sha1`

**Source:** Launchd plist, source metadata or Kangal derivation

SHA-1 of source plist bytes; only for custom items with non-empty bytes.

### `data.status.checked`

**Source:** Launchd plist, source metadata or Kangal derivation

Kangal includes this field when check_status is non-empty; true for a completed, determinate query.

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

### `data.binary.size`

**Source:** Launchd plist, source metadata or Kangal derivation

Observed size, only when positive.

### `data.binary.sha1`

**Source:** Launchd plist, source metadata or Kangal derivation

Executable SHA-1, only after a successful digest.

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

Certificate authorities; only when non-empty.

### `data.binary.signing.identifier`

**Source:** Launchd plist, source metadata or Kangal derivation

Code identifier; only when non-empty.

### `data.binary.signing.team_id`

**Source:** Launchd plist, source metadata or Kangal derivation

Developer team ID; only when non-empty.

### `data.binary.signing.source`

**Source:** Launchd plist, source metadata or Kangal derivation

Check command; only when non-empty.

### `data.binary.signing.error`

**Source:** Launchd plist, source metadata or Kangal derivation

Check error; only when non-empty.

### `data.binary.notarization`

**Source:** Launchd plist, source metadata or Kangal derivation

Notarisation result.

### `data.binary.notarization.notarized`

**Source:** Launchd plist, source metadata or Kangal derivation

Kangal includes this field for an empty assessment status, notarized, or not_notarized. Read the errors before use.

### `data.binary.notarization.assessment_status`

**Source:** Launchd plist, source metadata or Kangal derivation

Only when non-empty: notarized, not_notarized, unsupported_target, assessment_error, or indeterminate.

### `data.binary.notarization.assessment_target`

**Source:** Launchd plist, source metadata or Kangal derivation

Path assessed; can be a containing bundle. Only when non-empty.

### `data.binary.notarization.source`

**Source:** Launchd plist, source metadata or Kangal derivation

Check command; only when non-empty.

### `data.binary.notarization.error`

**Source:** Launchd plist, source metadata or Kangal derivation

Assessment error; only when non-empty.

### `data`

**Source:** Module output

`not_checked` and `indeterminate` do not prove that a job is missing.

Parse errors appear on the item as `plist_error`. Cancellation, service errors, and output errors can stop collection. An empty result does not prove that all source paths were readable.[^implementation]

### `data.plist_raw_base64`

**Source:** Plist file read

File bytes in base64, present on a failed read, a failed parse or a record above the size limit.
A partial read keeps at most 8 MiB.

### `data.plist_raw_sha1`

**Source:** Full plist file bytes

SHA-1 of the full bytes read. Absent for a partial read.

### `data.plist_raw_prefix_sha1`

**Source:** Plist prefix that Kangal kept

SHA-1 of the prefix that Kangal kept. This is not a hash of the full file.

### `data.plist_raw_original_length`

**Source:** `Fstat` for a partial read, or the full byte count for a finished read

File size in bytes. A concurrent change can make the initial `Fstat` size stale.

### `data.plist_raw_truncated`

**Source:** Bounded plist read

`true` when the bytes are only a prefix of the file.

### `data.evidence_partial`

**Source:** Plist read or parse error

`true` when Kangal cannot read the full plist. Absent when the plist does not decode but `plist_raw_base64` keeps all of its bytes.
Splitting a full record into chunks does not set this field.

### `data.plist_truncated`

**Source:** Encoded record size check

`true` when Kangal omits the decoded plist and keeps its file bytes instead.

### `data.plist_encoded_length`

**Source:** JSON encoding of the decoded plist

Byte count of the decoded plist field that Kangal omitted for size.

### `data.parse_error`

**Source:** JSON encoding of the record

Error text when Kangal cannot encode the record with the decoded plist.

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
      "birth_time": "2025-11-22T08:17:57Z",
      "gid": 0,
      "hostname": "john-mac",
      "mod_time": "2025-11-22T08:17:57Z",
      "mode": "0644",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/LaunchDaemons/tftp.plist",
      "size": 715,
      "uid": 0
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
    "plist_truncated_skipped": 0,
    "accounts_excluded": 0,
    "homes_excluded": 0,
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
