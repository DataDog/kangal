# Filesystem Timeline

**Category**: Filesystem<br>
**Evidence type**: Live Darwin filesystem metadata enumeration<br>
**Default paths**: Startup-disk namespace rooted at `/`<br>
**Source code**: `internal/modules/filesystem/filesystem_timeline.go`<br>
**Last updated**: 2026-11-25

!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.

    `filesystem_timeline` is in the `filesystem` and `all` groups. A startup
    disk can contain millions of paths, so this module can create multiple
    gigabytes of JSONL and can take a long time. Use an output target with
    enough free space. A slow output target applies back-pressure and slows the
    shared walk.

    One root run with the original recursive walker on 2026-09-22 took
    3 minutes 52 seconds. It wrote
    16,777,918,172 bytes (about 15.6 GiB) for 11,479,150 entry records, 76
    coverage-error records, and one status record. Sampled resident memory was
    about 33 MiB. This measurement is the result from one host. It is not a
    size, time, or memory limit. It does not measure the current parallel
    walker, which still needs a privileged full-disk performance run.

    The final status was partial and kept all 76 coverage gaps: 74 walk
    failures and two stat failures. Its capacity-64 queue recorded 32,839
    back-pressure events with 959 ms of total wait time. It also counted five
    mount boundaries and 17 duplicate firmlink boundaries.

## Description

### Evidence context

Filesystem metadata can connect paths with identity, ownership, size and timestamps.[^getattrlistbulk][^getattrlist] This live scan does not reconstruct historical events, identify an actor, or recover deleted files. Timestamps can change.

### What Kangal collects

Kangal collects metadata from the mounted startup-disk namespace. It does not read file content. It reports coverage gaps. The scan is not atomic and can give millions of records, so the output target must have sufficient storage.

## Collection scope

The timeline route starts at `/`. Before the walk, the provider reads a small
mount snapshot and `/usr/share/firmlinks` once. This control data defines which
directory boundaries the timeline route can enter. It does not add metadata to
entry records.

![Filesystem timeline startup-disk scope](../assets/filesystem-timeline-scope.svg)

The route follows these rules:

- It can enter local APFS mounts from the same disk family as the `/` mount.
- It records another mount point as an entry, but it does not enter that mount.
  This excludes network filesystems, removable disks, disk images, `devfs`, and
  similar unrelated mounts.
- It validates each firmlink mapping by comparing the logical directory with
  its Data-side directory. If they identify the same directory, it records the
  Data-side boundary but does not enter the duplicate subtree.
- It still enters unique paths below `/System/Volumes/Data` when no validated
  firmlink mapping covers them.
- If the mount snapshot fails, it records the failure, records `/`, and does
  not start an uncontrolled walk into mounted filesystems.
- If a firmlink mapping cannot be read or validated, it records the failure and
  does not suppress that Data-side path. This can give duplicate path evidence.
  It prevents silent loss of a unique path.
- A firmlink mapping can be missing on this Mac. One side does not exist,
  and the other side is a directory or also does not exist. Examples are
  `/AppleInternal`, where both sides do not exist, and the logical side of
  `/pkg`. Then it records an issue of kind `firmlink_not_present` in
  `source_issues`. This issue does not write a `coverage_error` record and
  does not set `partial`. The walk still enters a side that exists. Any other
  error on a side is a coverage error.
- macOS does not let Kangal open some directories. Only its Apple service can
  read a data vault. Root with Full Disk Access also cannot read some other
  directories. Such a directory keeps its `filesystem_entry` record and gets
  an `excluded_entry` record. The walk does not enter it. See
  [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).
- The timeline has no records for the content of such a directory. Do not
  use the absence of records below it as proof that it is empty. Check the
  `excluded_entry` records before you make a conclusion about a path.

The walker does not follow directory symlinks. The entry record keeps the
metadata of the symlink itself and best-effort link text. Apple specifies that
`getattrlistbulk(2)` returns metadata for the link and not its target.[^getattrlistbulk]
The target can still appear through a separate normal path.

When other modules add home or npm scan roots, the provider uses
`getattrlist(2)` to request the stored path spelling of each root. It does this
before it registers the partitions. This prevents case aliases on
case-insensitive filesystems from bypassing mount exclusions. It does not
lowercase paths or follow a final symlink.[^getattrlist] The query runs only
for selected roots, not for every entry or excluded mount. If the query fails,
the provider emits a timeline coverage error and omits that partition from the
timeline route. Other modules keep their existing scope.

## Collection and record flow

The provider uses four directory readers, each with a reused 64 KiB buffer.
One coordinator applies scope rules and sends observations through a queue
that holds at most 64 pending items.
The module emits each record as soon as it receives the item. It does not wait
for the full walk and does not keep a complete path catalog or disk spool.

![Filesystem timeline streaming and record flow](../assets/filesystem-timeline-stream.svg)

The walker calls `fstat` once for each opened directory to check its identity.
For firmlinks and mount points, bulk metadata describes the underlying entry,
not the target. Native bulk flags select one extra, parent-relative no-follow
`fstatat` at discovery only if an active consumer permits descent. Boundaries
excluded by every active interest do not cause this target query. The walker
checks the opened target against this saved
target device/inode. It keeps the original bulk metadata in the record.
Failed target reads or changed targets give coverage errors. Like other
filesystem calls, this target query can delay cancellation if the filesystem
does not return.

Normal file metadata comes from `getattrlistbulk(2)`, without per-file `fstat`.
The root observation comes from its descriptor, because the bulk call
returns children and not the root itself. For a child whose bulk result has no
usable object type, the walker can use one parent-relative, non-following
`fstatat` call to decide if it is a directory. The status record counts these
fallback observations.

The walker retains at most 16 parent directory handles and uses at most 25
directory descriptors. Its result queues are bounded. Its pending-directory
list is not bounded, so a wide tree can increase memory use. There is no depth,
entry-count, or execution-time limit. Cancellation stops new work and joins the
readers. A filesystem call blocked in the kernel can still delay their return.

## Record kinds

The module emits these record kinds:

### `filesystem_entry`

One observed namespace path with its full shared-walker observation.

### `coverage_error`

One source failure that reduced coverage or made an observation partial. It can include the affected entry observation.

### `excluded_entry`

One directory that macOS protects: a data vault, or a directory that root with Full Disk Access cannot open. Kangal cannot read its content on a live system. The `filesystem_entry` record of the directory is also in the output. The record has `path`, `reason`, `read_error`, `uf_datavault` and, when the walker observed the entry, `filesystem_observation`. `read_error` is the error of the open or the `fstat` of the directory. `uf_datavault_error` is present when the walker did not observe the file flags. It does not set `partial`. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).

### `collection_error`

One failed stage of the shared filesystem source that has no `coverage_error` record. `data.source` is `filesystem`. `data.error` starts with the stage. The stage is `acquire:` when the module cannot get its filesystem stream. It is `consume:` when the stream stops with an unexpected error. The same text is in `source_errors["filesystem"]` of the status record.

### `collection_status`

The module writes the standard [status record](../output/status-record.md) as its last record.

This module adds:

- The shared walker fields: `source_roots`, `source_entries`, `source_directories`, `routed_candidates`, `pruned_directories`, `symlinks_excluded`, `mount_boundaries_not_descended`, `firmlink_duplicates_not_descended`, `queue_capacity`, `backpressure_events` and `backpressure_duration_ms`. The source counters describe the one shared walk. The route counters describe this module.
- `entries_emitted`: `filesystem_entry` records written.
- `coverage_errors`: `coverage_error` records written. This count excludes expected symlink non-traversal, paths that macOS protects and `firmlink_not_present` issues.
- `data_vaults_excluded`: `excluded_entry` records for data vaults. Each path counts one time.
- `protected_by_macos_excluded`: `excluded_entry` records for other directories that macOS protects. Each path counts one time.
- `observation_errors`: entry records whose observation contains an error.
- `symlinks_emitted`: entry records whose observed type is a symlink.
- `getattrlistbulk_fstatat_emitted`: entry records that needed the object-type fallback.
- `object_type_unavailable_emitted`: entry records that still have no object type.
- `event_time_fallback_emitted`: entry records that use collection time because the modification time is not available.

`source_errors["filesystem"]` holds the failed stages of the shared source: `acquire`, `consume`, `prepare` or `walk`. A prepare or walk failure also has a `coverage_error` record. Expected no-follow symlinks alone do not make the status partial.

## Data formatting

- Every supported metadata key is present on a `filesystem_entry` record.
  `null` means that the source did not return that value. Numeric zero stays
  a valid returned value.
- Each available timestamp is a pair: `<name>_time` (UTC RFC 3339 with
  nanoseconds) and `<name>_time_raw` (`"<seconds>.<nanoseconds>"`). See the
  [file metadata object](../output/record-schema.md#file-metadata-object).
- `event_time` uses the filesystem modification time when that field is
  available. It uses collection time only when modification time is
  unavailable.
- `event_time` on `coverage_error`, `excluded_entry` and `collection_error` is diagnostic collection time.
- Entry order is unspecified. `getattrlistbulk(2)` does not define a stable
  directory-entry order.[^getattrlistbulk]

The module does not calculate hashes, inspect signing, parse bundles, or request ACLs, extended attributes, allocated size or alternate forks. `logical_size` is not physical allocation.

## Field reference

### `module`

**Source:** Module

Module name, `filesystem_timeline`.

### `category`

**Source:** Module

Module category, `filesystem`.

### `collection_id`

**Source:** Collection context

Collection identifier. An empty value is a string.

### `hostname`

**Source:** Collection context

Host name.

### `username`

**Source:** Module

Empty string for this module.

### `collected`

**Source:** Module clock

Record collection time in UTC RFC3339Nano.

### `tool`

**Source:** Kangal

Tool name, `kangal`.

### `tool_version`

**Source:** Kangal

Tool version.

### `data`

**Source:** Module

Record fields for the indicated kind.

All record kinds have the envelope fields, except where stated.

### `data.filesystem_observation`

**Source:** Shared walker

Full observation. Entry records have this object. Coverage records and `excluded_entry` records have it when an observation is available.

The table uses the `data.filesystem_observation` prefix. Every
`filesystem_entry` has this object. A `coverage_error` also has this object
when the provider recorded the affected entry.

### `data.coverage_issue`

**Source:** Shared walker

Issue details. Only coverage records have this object.

The table uses the `data.coverage_issue` prefix. Only `coverage_error` records
have this object.

A symbolic link that Kangal does not follow is not an issue. It counts in
`symlinks_excluded`. It does not create a `coverage_error` and does not make
the status partial.

### `event_time`

**Source:** Derived

Modification time for `filesystem_entry`. Collection time when modification time is unavailable. Collection time for diagnostic records.

### `event_time_desc`

**Source:** Derived

Exact source used for `event_time`: `filesystem modification time`, `collection time (filesystem modification time unavailable)`, `collection time (coverage error)`, `collection_time (excluded entry)`, `collection_time (source error)`, or the standard status value.

### `source_path`

**Source:** Live namespace

The observed or affected absolute path. A terminal provider failure can have no path. `collection_status` has no artifact path. Kangal omits the JSON key when the path is empty.

### `data.record_kind`

**Source:** Derived

`filesystem_entry`, `coverage_error`, `excluded_entry`, `collection_error`, or `collection_status`.

**coverage_error conditions**

Expected symlink non-traversal does not create this record.

**collection_status conditions**

A cancelled run still writes the status record. An output failure stops collection without a status record. Without that record, an analyst cannot know if coverage is full. Records emitted before the failure
contain evidence.

An entry metadata problem can give two records. The `filesystem_entry`
keeps the partial metadata that was available. The related
`coverage_error` keeps the failure. These records describe different facts.
They are not duplicate findings.

### `data.filesystem_observation.root`

**Source:** Shared walker

Top-level scan root that discovered the path.

### `data.filesystem_observation.path`

**Source:** Live namespace

Absolute unresolved discovery path.

### `data.filesystem_observation.name`

**Source:** Live namespace

Final path component.

### `data.filesystem_observation.entry_type`

**Source:** Darwin directory entry

Go file-type string for the observed entry. It is separate from the full POSIX mode.

### `data.filesystem_observation.entry_type_raw`

**Source:** Darwin directory entry

Numeric Go file-type bit mask.

### `data.filesystem_observation.interests`

**Source:** Derived

Shared-walker routes that matched this observation. This module receives the `timeline` interest.

### `data.filesystem_observation.symlink_target`

**Source:** `readlink(2)`

Link text for a symlink, or `null`. The provider does not follow the target. An empty string can mean that link text was unavailable. Check `observation_error`.

### `data.filesystem_observation.observation_error`

**Source:** Shared walker

Combined entry-observation problem, or `null`. The related failure also appears as a `coverage_error`.

### `data.filesystem_observation.metadata_source`

**Source:** Shared walker

The walker mechanism that observed the metadata: usually `fstat` for the root record and `getattrlistbulk` for child records. A rare object-type fallback gives `getattrlistbulk+fstatat`. `null` when the walker has no metadata.

### `data.filesystem_observation.metadata`

**Source:** Shared walker

The [file metadata object](../output/record-schema.md#file-metadata-object) of the entry, with source `walker`. `data.filesystem_observation.metadata_source` names the walker mechanism. The module uses `modified_time` for entry `event_time` when it is available.

Notes for walker values:

- Bulk child records request `FSOPT_RETURN_REALDEV`, so `device` identifies the physical backing volume. A root `fstat` record or a later `stat` command can show the logical APFS volume-group device. Check `metadata_source` before you treat this difference as an identity change.[^getattrlist]
- `stat_generation` is usually `null` for a bulk child entry.
- `write_generation` is the Darwin write generation. Zero is not valid and becomes `null`.[^getattrlist]
- `object_type` comes from the Darwin vnode type. A no-follow `fstatat` can recover an unavailable type.
- `mode` is `null` when the walker does not have the object type or the permission bits. `access_mask` can still have a value then. Every key of the object is always present (see the [shared rule](../output/record-schema.md#file-metadata-object)).
- `link_count` is the source-native count. APFS directory bulk counts exclude `.` and `..`, so do not compare them directly with `stat.st_nlink`.[^attr-header]
- `changed_time` is the metadata-change time, not a creation time.

## Forensic interpretation

Useful pivots include:

- `source_path` for path and directory grouping.
- `device` and `inode` for possible hard-link or alias correlation.
- `uid`, `gid`, `mode`, and `flags` for ownership and access context.
- All four timestamps for sequence and anomaly review.
- `coverage_error` and the final status, before a conclusion about absence.

Do not treat an absent path as proof that the path did not exist. Check
`partial`, coverage records, source issue counts, and permissions. The output
describes different observation times during one walk. It does not describe one
atomic host state.

## Example output

This example shows the output structure. No live provenance record is available for it.
No live `collection_status` record from the same run is available, so this page has no status example.

```json
{
  "module": "filesystem_timeline",
  "category": "filesystem",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-mac",
  "username": "",
  "collected": "2026-09-22T12:26:19.810165Z",
  "event_time": "2026-09-03T06:29:42Z",
  "event_time_desc": "filesystem modification time",
  "source_path": "/System/Library/CoreServices/SystemVersion.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "filesystem_entry",
    "filesystem_observation": {
      "root": "/",
      "path": "/System/Library/CoreServices/SystemVersion.plist",
      "name": "SystemVersion.plist",
      "entry_type": "----------",
      "entry_type_raw": 0,
      "interests": [
        "timeline"
      ],
      "symlink_target": null,
      "observation_error": null,
      "metadata_source": "getattrlistbulk",
      "metadata": {
        "path": "/System/Library/CoreServices/SystemVersion.plist",
        "source": "walker",
        "object_type": "regular",
        "mode": 33060,
        "access_mask": 292,
        "uid": 0,
        "gid": 0,
        "owner_user": "root",
        "owner_group": "wheel",
        "device": 16777235,
        "inode": 1152921500312103454,
        "link_count": 1,
        "logical_size": 600,
        "flags": 524288,
        "stat_generation": null,
        "write_generation": 1,
        "modified_time": "2026-09-03T06:29:42Z",
        "modified_time_raw": "1788416982.000000000",
        "changed_time": "2026-09-03T06:29:42Z",
        "changed_time_raw": "1788416982.000000000",
        "accessed_time": "2026-09-03T06:29:42Z",
        "accessed_time_raw": "1788416982.000000000",
        "birth_time": "2026-09-03T06:29:42Z",
        "birth_time_raw": "1788416982.000000000"
      }
    }
  }
}
```

## References

[^getattrlistbulk]: [Apple XNU, `getattrlistbulk(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2) — batched directory enumeration, unspecified ordering, per-entry errors, mount points, and symlink/firmlink behavior.
[^getattrlist]: [Apple XNU, `getattrlist(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2) — returned-attribute availability and common attribute meanings.
[^attr-header]: [Apple XNU, `sys/attr.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/attr.h) — directory/file attribute constants and native link-count semantics.

- [Apple Platform Security, Role of Apple File System](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web) — APFS system and data volume roles.
- [Apple Developer, Accessing files from the macOS App Sandbox](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox) — Full Disk Access is a user-granted control for access across the filesystem.
