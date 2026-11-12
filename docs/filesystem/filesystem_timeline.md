---
new: true
---
# Filesystem Timeline

**Category**: Filesystem<br>
**Evidence type**: Live Darwin filesystem metadata enumeration<br>
**Default paths**: Startup-disk namespace rooted at `/`<br>
**Source code**: `internal/modules/filesystem/filesystem_timeline.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Filesystem metadata can connect paths with identity, ownership, size and timestamps.[^getattrlistbulk][^getattrlist] This live scan does not reconstruct historical events, identify an actor, or recover deleted files. Timestamps can change.

### What Kangal collects

Kangal collects metadata from the mounted startup-disk namespace without reading file content. It reports coverage gaps. The scan is non-atomic and can produce millions of records, so sufficient output storage is necessary.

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
  does not suppress that Data-side path. This can cause duplicate path evidence,
  but it avoids silent loss of a unique path.

Directory symlinks are not followed. The entry record keeps the symlink's own
metadata and best-effort link text. Apple specifies that
`getattrlistbulk(2)` returns metadata for the link and not its target.[^getattrlistbulk]
The target can still appear through a separate normal path.

When other modules add home or npm scan roots, the provider requests each
root's stored path spelling with `getattrlist(2)` before it registers the
partitions. This keeps case aliases on case-insensitive filesystems from
bypassing mount exclusions. It does not lowercase paths or follow a final
symlink.[^getattrlist] The query runs only for selected roots, not for every entry or excluded
mount. If it fails, the provider emits a timeline coverage error and omits that
partition from the timeline route; other modules retain their existing scope.

!!! warning "Large output and the `all` group"
    `filesystem_timeline` is in the `filesystem` and `all` groups. A startup
    disk can contain millions of paths, so this module can create multiple
    gigabytes of JSONL and can take a long time. Use an output target with
    enough free space. A slow output target applies back-pressure and slows the
    shared walk.

    One root run with the original recursive walker on 2026-09-22 took
    3 minutes 52 seconds. It wrote
    16,777,918,172 bytes (about 15.6 GiB) for 11,479,150 entry records, 76
    coverage-error records, and one status record. Sampled resident memory was
    about 33 MiB. This measurement is one host result, not a size, time, or
    memory limit. It does not measure the current parallel walker, which still
    needs a privileged full-disk performance run.

    The final status was partial and kept all 76 coverage gaps: 74 walk
    failures and two stat failures. Its capacity-64 queue recorded 32,839
    back-pressure events with 959 ms of total wait time. It also counted five
    mount boundaries and 17 duplicate firmlink boundaries.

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
Failed target reads or changed targets produce coverage errors. Like other
filesystem calls, this target query can delay cancellation if the filesystem
does not return.
Normal file metadata comes from `getattrlistbulk(2)`, without per-file `fstat`.
The root observation also comes from its descriptor because the bulk call
returns children, not the root itself. For a child whose bulk result has no
usable object type, the walker can use one parent-relative, non-following
`fstatat` call to decide if it is a directory. The status record counts these
fallback observations.

The walker retains at most 16 parent directory handles and uses at most 25
directory descriptors. Its result queues are bounded, but its pending-directory
list is not: a wide tree can increase memory use. There is no depth, entry-count,
or execution-time limit. Cancellation stops new work and joins the readers;
a filesystem call blocked in the kernel can still delay their return.

## Record kinds

The module emits these record kinds:

### `filesystem_entry`

One observed namespace path with its full shared-walker observation.

### `coverage_error`

One source failure that reduced coverage or made an observation partial. It can include the affected entry observation.

### `collection_status`

One terminal summary after collection or a reported provider failure. It contains source, route, pressure, error, fallback, and completeness counters.

## Data formatting

- Every supported metadata key is present on a `filesystem_entry` record.
  `null` means that the source did not return that value. Numeric zero remains
  a valid returned value.
- Each available timestamp has raw Unix seconds, raw nanoseconds, and a UTC
  RFC3339Nano string.
- `event_time` uses the filesystem modification time when that field is
  available. It uses collection time only when modification time is
  unavailable.
- `event_time` on `coverage_error` is diagnostic collection time.
- `event_time` on `collection_status` is collection completion time.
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

These fields use the `data` prefix and occur only on status records.
Each `source_issues` object has string keys `kind`, `path`, and `error`.
Their sources and meanings match the coverage-issue table above.

All record kinds have the envelope fields, except where stated.

### `data.filesystem_observation`

**Source:** Shared walker

Full observation. Entry records have this object. Coverage records have it when an observation is available.

The table uses the `data.filesystem_observation` prefix. Every
`filesystem_entry` has this object. A `coverage_error` also has this object
when the provider recorded the affected entry.

### `data.coverage_issue`

**Source:** Shared walker

Issue details. Only coverage records have this object.

The table uses the `data.coverage_issue` prefix. Only `coverage_error` records
have this object.

`symlink_not_followed` can appear in the bounded status issue sample, but it
does not create a `coverage_error`. It records the expected no-follow policy
and does not make the status partial by itself.

### `event_time`

**Source:** Derived

Modification time for `filesystem_entry`. Collection time when modification time is unavailable. Observation or completion time for diagnostic records.

### `event_time_desc`

**Source:** Derived

Exact source used for `event_time`: `filesystem modification time`, `collection time (filesystem modification time unavailable)`, `collection time (coverage error)`, or `collection completion time`.

### `source_path`

**Source:** Live namespace

The observed or affected absolute path. A terminal provider failure can have no path. `collection_status` has no artifact path. The JSON key is omitted when the path is empty.

### `data.record_kind`

**Source:** Derived

`filesystem_entry`, `coverage_error`, or `collection_status`.

**coverage_error conditions**

Expected symlink non-traversal does not create this record.

**collection_status conditions**

Cancellation or output failure can stop collection without a terminal status. Without that status, full coverage is not known. Previously emitted records
contain evidence. An entry metadata problem can produce two records. The `filesystem_entry`
preserves the partial metadata that was available. The related
`coverage_error` preserves the failure. These records describe different facts
and are not duplicate findings.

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

### `data.filesystem_observation.metadata`

**Source:** Darwin metadata source

Complete normalized metadata map described below.

The table uses the `data.filesystem_observation.metadata` prefix.
The object has all keys. Values that are not available are `null`. Numeric zero stays valid.

The root record normally has source `fstat`. Child records normally have
source `getattrlistbulk`. A rare object-type fallback has source
`getattrlistbulk+fstatat`.

### `data.filesystem_observation.metadata.source`

**Source:** Derived

Metadata acquisition method: normally `fstat`, `getattrlistbulk`, or `getattrlistbulk+fstatat`.

### `data.filesystem_observation.metadata.device`

**Source:** `ATTR_CMN_DEVID` or `stat.st_dev`

Device identity. Use it with `inode`. An inode is not globally unique. Bulk child records request `FSOPT_RETURN_REALDEV`, so this value identifies the physical backing volume. A root `fstat` record or a later `stat` command can instead show the logical APFS volume-group device. Check `source` before you treat this difference as an identity change.[^getattrlist]

### `data.filesystem_observation.metadata.inode`

**Source:** `ATTR_CMN_FILEID` or `stat.st_ino`

Object identifier on the device. Two paths with the same device and inode can be hard links or namespace aliases to one object.

### `data.filesystem_observation.metadata.stat_generation`

**Source:** `stat.st_gen`

Stat generation when available. It is normally `null` for a bulk child entry.

### `data.filesystem_observation.metadata.write_generation`

**Source:** `ATTR_CMN_GEN_COUNT`

Darwin write generation when available. Zero is invalid and becomes `null`. This value is not `stat_generation`.[^getattrlist]

### `data.filesystem_observation.metadata.object_type`

**Source:** `ATTR_CMN_OBJTYPE` or fallback stat type

Raw Darwin vnode type. A no-follow `fstatat` can recover an unavailable type. Separate transition-target checks do not replace this bulk field.

### `data.filesystem_observation.metadata.access_mask`

**Source:** `ATTR_CMN_ACCESSMASK` or stat mode

Permission bits without the object-type bits.

### `data.filesystem_observation.metadata.mode`

**Source:** Derived from returned type and access bits, or stat mode

Combined POSIX object type and permission bits when both parts are available.

### `data.filesystem_observation.metadata.link_count`

**Source:** `ATTR_FILE_LINKCOUNT`, `ATTR_DIR_LINKCOUNT`, or `stat.st_nlink`

Source-native link count. APFS directory bulk counts exclude `.` and `..`, so do not compare them directly with `stat.st_nlink`.[^attr-header]

### `data.filesystem_observation.metadata.uid`

**Source:** `ATTR_CMN_OWNERID` or `stat.st_uid`

Numeric owner ID. The module does not resolve an account name.

### `data.filesystem_observation.metadata.gid`

**Source:** `ATTR_CMN_GRPID` or `stat.st_gid`

Numeric group ID. The module does not resolve a group name.

### `data.filesystem_observation.metadata.logical_size`

**Source:** `ATTR_FILE_DATALENGTH`, `ATTR_DIR_DATALENGTH`, or `stat.st_size`

Logical byte size. This is not physical allocation.

### `data.filesystem_observation.metadata.flags`

**Source:** `ATTR_CMN_FLAGS` or `stat.st_flags`

Numeric Darwin file flags.

### `data.filesystem_observation.metadata.atime_sec`

**Source:** `ATTR_CMN_ACCTIME` or `stat.st_atimespec`

Access time as Unix seconds.

### `data.filesystem_observation.metadata.atime_nsec`

**Source:** `ATTR_CMN_ACCTIME` or `stat.st_atimespec`

Access time as nanoseconds.

### `data.filesystem_observation.metadata.atime_formatted`

**Source:** `ATTR_CMN_ACCTIME` or `stat.st_atimespec`

Access time as UTC RFC3339Nano text.

### `data.filesystem_observation.metadata.mtime_sec`

**Source:** `ATTR_CMN_MODTIME` or `stat.st_mtimespec`

Content-modification time as Unix seconds. The module uses this time for entry `event_time` when available.

### `data.filesystem_observation.metadata.mtime_nsec`

**Source:** `ATTR_CMN_MODTIME` or `stat.st_mtimespec`

Content-modification time as nanoseconds. The module uses this time for entry `event_time` when available.

### `data.filesystem_observation.metadata.mtime_formatted`

**Source:** `ATTR_CMN_MODTIME` or `stat.st_mtimespec`

Content-modification time as UTC RFC3339Nano text. The module uses this time for entry `event_time` when available.

### `data.filesystem_observation.metadata.ctime_sec`

**Source:** `ATTR_CMN_CHGTIME` or `stat.st_ctimespec`

Metadata-change time as Unix seconds. This is not creation time.

### `data.filesystem_observation.metadata.ctime_nsec`

**Source:** `ATTR_CMN_CHGTIME` or `stat.st_ctimespec`

Metadata-change time as nanoseconds. This is not creation time.

### `data.filesystem_observation.metadata.ctime_formatted`

**Source:** `ATTR_CMN_CHGTIME` or `stat.st_ctimespec`

Metadata-change time as UTC RFC3339Nano text. This is not creation time.

### `data.filesystem_observation.metadata.btime_sec`

**Source:** `ATTR_CMN_CRTIME` or `stat.st_birthtimespec`

Filesystem birth time as Unix seconds.

### `data.filesystem_observation.metadata.btime_nsec`

**Source:** `ATTR_CMN_CRTIME` or `stat.st_birthtimespec`

Filesystem birth time as nanoseconds.

### `data.filesystem_observation.metadata.btime_formatted`

**Source:** `ATTR_CMN_CRTIME` or `stat.st_birthtimespec`

Filesystem birth time as UTC RFC3339Nano text.

### `data.coverage_issue.kind`

**Source:** Shared walker

Failure class: `root_discovery`, `walk`, `stat`, or `readlink`.

### `data.coverage_issue.path`

**Source:** Shared walker

Affected path. It can be empty for a provider-wide terminal failure.

### `data.coverage_issue.error`

**Source:** Shared walker

Source error text. Use it to distinguish permission, I/O, decode, and validation failures.

### `data.source_roots`

**Source:** Shared provider

Sorted top-level partitions used by the one shared walk. A failure with no summary can produce `null`.

### `data.source_entries`

**Source:** Shared provider

Entries observed across the shared source.

### `data.source_directories`

**Source:** Shared provider

Observed directories across the shared source.

### `data.routed_candidates`

**Source:** Timeline route

Entry observations sent to this module.

### `data.pruned_directories`

**Source:** Timeline route

Directory boundaries that this route recorded but did not enter.

### `data.symlinks_not_followed`

**Source:** Timeline route

Reachable symlinks whose targets were not traversed.

### `data.mount_boundaries_not_descended`

**Source:** Timeline route

Unrelated mount-point entries recorded without descending into the mounted filesystem.

### `data.firmlink_duplicates_not_descended`

**Source:** Timeline route

Validated Data-side firmlink boundary entries recorded without repeating the logical subtree.

### `data.source_issue_count`

**Source:** Timeline route

Exact issue total, including expected symlink non-traversal.

### `data.source_issues`

**Source:** Timeline route

Bounded sample of at most 256 issue maps. Each map has `kind`, `path`, and `error`. Non-symlink failures take priority when the sample is full.

### `data.source_issues_truncated`

**Source:** Derived

`true` when `source_issue_count` is larger than the retained sample. Streamed non-symlink `coverage_error` records are not limited by this sample.

### `data.queue_capacity`

**Source:** Shared provider

Maximum pending timeline deliveries. Production capacity is 64.

### `data.backpressure_events`

**Source:** Timeline route

Number of times this route's full queue had to wait.

### `data.backpressure_duration_ms`

**Source:** Timeline route

Total measured wait time caused by this route, in milliseconds.

### `data.prepare_error`

**Source:** Shared provider

Provider preparation failure, or an empty string.

### `data.walk_error`

**Source:** Shared provider

Fatal walk failure, or an empty string.

### `data.acquisition_error`

**Source:** Module

Shared-handle acquisition failure, or an empty string.

### `data.consume_error`

**Source:** Module

Unexpected stream-consumption failure, or an empty string. Provider-owned preparation and walk failures stay in their dedicated fields.

### `data.filesystem_entry_records`

**Source:** Module

Successfully emitted `filesystem_entry` records.

### `data.coverage_error_records`

**Source:** Module

Successfully emitted `coverage_error` records. This excludes expected symlink non-traversal.

### `data.observation_error_records`

**Source:** Module

Entry records whose complete observation contains an error.

### `data.symlink_records`

**Source:** Module

Entry records whose observed type is a symlink.

### `data.getattrlistbulk_fstatat_records`

**Source:** Module

Entry records that needed the child object-type classification fallback.

### `data.object_type_unavailable_records`

**Source:** Module

Entry records whose metadata still has no object type.

### `data.event_time_fallback_records`

**Source:** Module

Entry records that used collection time because modification time was unavailable.

### `data.partial`

**Source:** Derived

`true` when acquisition, stream consumption, preparation, walking, streamed coverage, or entry observation errors reduced completeness. Expected no-follow symlinks alone do not set it.

### `data.source_issues[].kind`

**Source:** Shared walker

Failure class.

### `data.source_issues[].path`

**Source:** Shared walker

Affected path; empty when no path is available.

### `data.source_issues[].error`

**Source:** Shared walker

Source error text.

## Forensic interpretation

Useful pivots include:

- `source_path` for path and directory grouping;
- `device` plus `inode` for possible hard-link or alias correlation;
- `uid`, `gid`, `mode`, and `flags` for ownership and access context;
- all four timestamps for sequence and anomaly review. And
- `coverage_error` plus the final status before a conclusion about absence.

Do not treat an absent path as proof that the path did not exist. Check
`partial`, coverage records, source issue counts, and permissions. Also remember
that the output describes different observation times during one walk, not one
atomic host state.

## Example output

This example shows the output structure. No live provenance record is available for this example.
A live `collection_status` record from the same run is not available.
The status example is missing.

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
      "metadata": {
        "source": "getattrlistbulk",
        "device": 16777235,
        "inode": 1152921500312103454,
        "stat_generation": null,
        "write_generation": 1,
        "object_type": 1,
        "access_mask": 292,
        "mode": 33060,
        "link_count": 1,
        "uid": 0,
        "gid": 0,
        "logical_size": 600,
        "flags": 524288,
        "atime_sec": 1788416982,
        "atime_nsec": 0,
        "atime_formatted": "2026-09-03T06:29:42Z",
        "mtime_sec": 1788416982,
        "mtime_nsec": 0,
        "mtime_formatted": "2026-09-03T06:29:42Z",
        "ctime_sec": 1788416982,
        "ctime_nsec": 0,
        "ctime_formatted": "2026-09-03T06:29:42Z",
        "btime_sec": 1788416982,
        "btime_nsec": 0,
        "btime_formatted": "2026-09-03T06:29:42Z"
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
