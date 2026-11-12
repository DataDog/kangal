---
alpha: true
---
# IDE Hooks Collection

**Category**: Apps<br>
**Evidence type**: Shared filesystem candidates + JSON/JSONC files<br>
**Default paths**: User home directories, with bounded IDE-interest pruning<br>
**Source code**: `internal/modules/apps/ide/ide_automation.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

IDE hook and task files can contain commands for lifecycle hooks and automated tasks.[^cursor-hooks][^claude-hooks][^vscode-tasks] Their contents can show possible execution paths, but do not prove execution or malicious intent.

### What Kangal collects

Kangal collects `hooks.json` and `tasks.json` candidates from user homes within its search scope. It keeps file content, metadata, parse results and collection limits; matching symlinks and non-regular entries produce metadata only.

## Record kinds

### Candidate evidence

Each candidate record describes one discovered `hooks.json` or `tasks.json` entry. Readable files include the content that Kangal keeps.

### `collection_status`

After collection completes, the module emits one record with `record_kind` and `source_type` set to `collection_status`. If it cannot acquire the filesystem handle, it tries to emit status before it returns the error.

## Data formatting

The module processes each candidate inline. For a regular file, it:

1. opens the path read-only with `O_NOFOLLOW`;
2. compares the available fields in its stable comparison set with the open
   file descriptor;
3. reads through a 64 KiB buffer and computes SHA-1 across the complete stream;
4. retains at most the first 8 MiB for output and parsing; and
5. checks the open descriptor identity again after the read.

Steps 2 and 5 are integrity checks. They detect a file that changed or was
replaced between discovery, open, and read. The shared walker does not perform
these checks because the module owns the content read and its meaning.

An observation error does not always prevent content collection. If the walker
returned the device and inode for a regular candidate, the module keeps the
error, marks the record as partial, and continues with its safe open and checks.
It uses the open descriptor for standard fields such as UID, GID, mode, and
size. It does not replace values in `filesystem_observation`. If device or inode
is not available, it emits a metadata-only placeholder.

For a file of 8 MiB or less, the module first parses standard JSON. If that
fails, it parses JSONC comments and trailing commas. `content_raw` always keeps
the original retained text, including for valid JSON and JSONC. A successful
JSONC parse sets `content_format` to `jsonc`.

For a file larger than 8 MiB, the module still reads the complete stream and
computes its whole-file SHA-1. It emits the retained prefix, exact bytes read,
original length, and truncation fields. It does not parse the incomplete JSON
prefix.

Observation, symlink, non-regular, open, read, close, and integrity failures
emit evidence records. They do not silently remove a discovered candidate.

**Discovery boundaries**

The IDE interest prunes:

- hidden directories except `.vscode`, `.cursor`, `.windsurf`, `.claude`, and
  `.config`;
- `Library`, `Applications`, `System`, `Volumes`, and `cores`; and
- `node_modules`.

The five named configuration directories are exceptions to hidden-directory
pruning. They are not an allow-list for findings. A `hooks.json` or `tasks.json`
entry in any other reachable, non-pruned directory also matches. Matching
directories and other non-regular entry types are emitted as evidence.

Root discovery does not follow a final symlink. Directory symlinks are not followed. Unreadable directories and failed observations contribute to status issues.

## Field reference

### `event_time`

**Source:** File modification time or collection time

If `data.modified` exists, the record uses that modification time, including a valid zero source value.
Otherwise it uses collection time. Status records use collection time at emission.

### `event_time_desc`

**Source:** Derived from timestamp selection

Candidate descriptions are `file modification time` or `collection time (file modification time unavailable)`.
Status uses `collection time (status record)`.

### `data.file_type`

**Source:** Derived from file processing

Candidate basename: `hooks.json` or `tasks.json`.

### `data.file_path`

**Source:** Derived from file processing

Absolute unresolved discovery path.

### `data.filesystem_observation`

**Source:** Shared filesystem walker

Full walker observation. See the nested fields below.

Every candidate record has `data.filesystem_observation`. The module does not
remove fields from this map.

Every supported metadata key is present. Its value is `null` when the field is
unavailable. A numeric zero is a valid returned value and is not the same as
`null`.

The `metadata` key is an object. Its field names below use that prefix.

### `data.file_size`

**Source:** Discovery metadata or opened descriptor

Size from the observed or opened Darwin identity, when identity observation succeeds.

### `data.file_mode`

**Source:** Discovery metadata or opened descriptor

Go file-mode string, when identity observation succeeds.

### `data.uid`

**Source:** Discovery metadata or opened descriptor

Numeric file owner and group, when identity observation succeeds.

Owner ID.

### `data.gid`

**Source:** Discovery metadata or opened descriptor

Numeric file owner and group, when identity observation succeeds.

Group ID.

### `data.owner_user`

**Source:** Discovery metadata or opened descriptor

File-owner account name, when file identity and name resolution are available.

### `data.owner_group`

**Source:** Discovery metadata or opened descriptor

File-owner group name, when file identity and name resolution are available.

### `data.created`

**Source:** Discovery metadata or opened descriptor

macOS birth time in UTC RFC3339Nano form, when identity observation succeeds.

### `data.modified`

**Source:** Discovery metadata or opened descriptor

Modification time in UTC RFC3339Nano form, when identity observation succeeds. This is the usual `event_time`.

### `data.identity_unavailable`

**Source:** Derived from file processing

Kangal includes this field with `true` when discovery has no metadata fields, or when the opened identity is zero without discovery metadata. Missing device/inode alone does not set it.

### `data.evidence_partial`

**Source:** Derived from file processing

Kangal includes this field with `true` when the record cannot contain the usual full file evidence.

### `data.filesystem_observation.root`

**Source:** Shared filesystem walker

Absolute walk root.

### `data.filesystem_observation.path`

**Source:** Shared filesystem walker

Absolute unresolved entry path and basename.

### `data.filesystem_observation.name`

**Source:** Shared filesystem walker

Absolute unresolved entry path and basename.

### `data.filesystem_observation.entry_type`

**Source:** Shared filesystem walker

Go entry-type form and its numeric value.

### `data.filesystem_observation.entry_type_raw`

**Source:** Shared filesystem walker

Go entry-type form and its numeric value.

### `data.filesystem_observation.interests`

**Source:** Shared filesystem walker

Shared-walker interests that matched this entry.

### `data.filesystem_observation.symlink_target`

**Source:** Shared filesystem walker

Link text for a matching symlink, or `null`. The target is not read.

### `data.filesystem_observation.observation_error`

**Source:** Shared filesystem walker

Entry observation problem, or `null`.

### `data.filesystem_observation.metadata`

**Source:** Shared filesystem walker

Metadata object on every candidate observation. All supported keys are included; unavailable values are `null`. An available zero is not the same as `null`.

### `data.filesystem_observation.metadata.source`

**Source:** Shared filesystem walker

Observation method. This is normally `getattrlistbulk`, or `getattrlistbulk+fstatat` when the provider recovers an unusable object type.

### `data.filesystem_observation.metadata.device`

**Source:** Shared filesystem walker

Filesystem device and object identity, when available.

### `data.filesystem_observation.metadata.inode`

**Source:** Shared filesystem walker

Filesystem device and object identity, when available.

### `data.filesystem_observation.metadata.stat_generation`

**Source:** Shared filesystem walker

`stat.st_gen`, when available. Bulk entries normally report this as unavailable.

### `data.filesystem_observation.metadata.write_generation`

**Source:** Shared filesystem walker

Nonzero Darwin write-generation count, when available. Zero is invalid and is reported as unavailable. This is not `stat.st_gen`.

### `data.filesystem_observation.metadata.object_type`

**Source:** Shared filesystem walker

Darwin vnode type returned by `getattrlistbulk`, or recovered by `fstatat` when the bulk type is unavailable or unusable.

### `data.filesystem_observation.metadata.access_mask`

**Source:** Shared filesystem walker

POSIX permission bits returned by Darwin. They can be available when the object type is not.

### `data.filesystem_observation.metadata.mode`

**Source:** Shared filesystem walker

Combined POSIX type and access bits. After type recovery, the provider constructs it only when the bulk access mask is available.

### `data.filesystem_observation.metadata.link_count`

**Source:** Shared filesystem walker

Source-native link count. For an APFS directory, this excludes the `.` and `..` entries and can differ from `stat.st_nlink`.

### `data.filesystem_observation.metadata.uid`

**Source:** Shared filesystem walker

Numeric owner and group.

### `data.filesystem_observation.metadata.gid`

**Source:** Shared filesystem walker

Numeric owner and group.

### `data.filesystem_observation.metadata.logical_size`

**Source:** Shared filesystem walker

Logical byte size.

### `data.filesystem_observation.metadata.flags`

**Source:** Shared filesystem walker

Darwin file flags.

### `data.filesystem_observation.metadata.atime_sec`

**Source:** Shared filesystem walker

Access time as Unix seconds, nanoseconds, and RFC3339Nano UTC text.

### `data.filesystem_observation.metadata.atime_nsec`

**Source:** Shared filesystem walker

Access time as Unix seconds, nanoseconds, and RFC3339Nano UTC text.

### `data.filesystem_observation.metadata.atime_formatted`

**Source:** Shared filesystem walker

Access time as Unix seconds, nanoseconds, and RFC3339Nano UTC text.

### `data.filesystem_observation.metadata.mtime_sec`

**Source:** Shared filesystem walker

Modification time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.mtime_nsec`

**Source:** Shared filesystem walker

Modification time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.mtime_formatted`

**Source:** Shared filesystem walker

Modification time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.ctime_sec`

**Source:** Shared filesystem walker

Metadata-change time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.ctime_nsec`

**Source:** Shared filesystem walker

Metadata-change time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.ctime_formatted`

**Source:** Shared filesystem walker

Metadata-change time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.btime_sec`

**Source:** Shared filesystem walker

Birth time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.btime_nsec`

**Source:** Shared filesystem walker

Birth time in the same raw and formatted forms.

### `data.filesystem_observation.metadata.btime_formatted`

**Source:** Shared filesystem walker

Birth time in the same raw and formatted forms.

### `data.sha1`

**Source:** Derived from file processing

Lowercase SHA-1 over the full file stream. It is correlation evidence, not proof of authenticity.

### `data.bytes_read`

**Source:** Derived from file processing

Exact bytes read from the open file descriptor.

### `data.content_raw`

**Source:** Derived from file processing

Original content that Kangal keeps. Kangal includes this field for valid JSON, JSONC, and malformed content.

### `data.content`

**Source:** Full source JSON or JSONC

Full decoded JSON or JSONC value when parsing succeeds. Kangal keeps source keys and other decoded values unchanged; no IDE schema validation occurs.

The decoded `data.content` can be any JSON value, including `null`.
Known source keys depend on the file format:

- Cursor hooks use `version` and `hooks`; hook entries can contain `command`, `type`, and `matcher`.[^cursor-hooks]
- VS Code tasks use `version` and `tasks`; task entries can contain `label`, `type`, `command`, `args`, `options`, and `problemMatcher`.[^vscode-tasks]
- Claude plugin hooks use `hooks`, an optional `description`, and nested `matcher`, `type`, and `command` keys.[^claude-hooks]

Kangal keeps other source keys unchanged. Kangal keeps comments and whitespace in `content_raw`, but not in decoded `content`.
These formats are separate contracts. This module does not collect all hooks from Claude `settings.json` files.

### `data.content_format`

**Source:** Derived from file processing

`jsonc` when JSONC handling was needed. Omitted for standard JSON.

### `data.content_error`

**Source:** Derived from file processing

Standard JSON parse error when neither JSON nor JSONC parsing succeeds.

### `data.content_truncated`

**Source:** Derived from file processing

`true` when the full file is larger than the 8 MiB prefix that Kangal keeps.

### `data.content_retained_length`

**Source:** Derived from file processing

Bytes kept in `content_raw` for a truncated file.

### `data.content_original_length`

**Source:** Derived from file processing

Exact full stream length for a truncated file.

### `data.content_parse_skipped`

**Source:** Derived from file processing

Reason parsing did not run on a truncated prefix.

### `data`

**Source:** Module output

Fields for the indicated record kind.

### `data.observation_error`

**Source:** File processing

Walker observation diagnostic.

### `data.open_error`

**Source:** File processing

File open failed.

### `data.stat_error`

**Source:** File processing

Initial descriptor metadata failed.

### `data.read_error`

**Source:** File processing

Content read failed.

### `data.post_read_stat_error`

**Source:** File processing

Final descriptor metadata failed.

### `data.close_error`

**Source:** File processing

Descriptor close failed.

### `data.integrity_error`

**Source:** File processing

Pre-read identity comparison failed.

### `data.non_regular_reason`

**Source:** File processing

Reason the candidate cannot be read as a regular file.

### `data.symlink_target`

**Source:** File processing

Link text; the target was not read.

### `data.symlink`

**Source:** File processing

Link or file-type result described above.

### `data.symlink_not_followed`

**Source:** File processing

Link or file-type result described above.

### `data.target_followed`

**Source:** File processing

Link or file-type result described above.

### `data.non_regular`

**Source:** File processing

Link or file-type result described above.

### `data.integrity_issues`

**Source:** Identity comparisons

Exact difference names described above.

Depending on the failure, a candidate record can contain
`observation_error`, `open_error`, `stat_error`, `read_error`,
`post_read_stat_error`, `close_error`, or `integrity_error`. Identity changes
use `integrity_issues` and can also include `discovery_identity`,
`opened_identity`, and `post_read_identity`.

`discovery_identity` repeats the walker metadata map when an integrity problem
occurs. `opened_identity` is the descriptor state before the read, and
`post_read_identity` is the descriptor state after the read. The descriptor
maps contain `device`, `inode`, `generation`, `mode`, `link_count`, `uid`,
`gid`, `size`, `flags`, and the four timestamp second/nanosecond pairs.

`integrity_issues` uses `discovery_<field>_changed` when an available field in
the stable comparison set differs from the opened descriptor. It uses
`read_<field>_changed` when the descriptor identity changes during the read.
The field can be device, inode, generation, access mask, mode, link count, UID,
GID, size, flags, modification time, change time, or birth time. `post_read_stat_failed`
means that final descriptor metadata was not available. `read_length_mismatch`
means that a complete read returned a byte count that differs from the
pre-read size. The identity maps include access time, but the module does not
compare it because the read can change it.

A matching symlink record contains `symlink`, `symlink_target`,
`symlink_not_followed`, and `target_followed: false`. A non-regular candidate
contains `non_regular` and `non_regular_reason`.



`discovery_identity` uses the walker `metadata` shape above.

These fields are directly under `data` in a status record.
Kangal includes all these fields. Error strings are empty when no error was recorded.

### `data.discovery_identity`

**Source:** Identity observation

Observation at the stage named above.

### `data.opened_identity`

**Source:** Identity observation

Observation at the stage named above.

### `data.post_read_identity`

**Source:** Identity observation

Observation at the stage named above.

### `data.record_kind`

**Source:** Derived

Always `collection_status`.

**Candidate evidence conditions**

Links, non-regular files, and failed reads keep metadata and diagnostics. Candidate records have no `record_kind` field.

**Collection status conditions**

Cancellation, a deadline, a callback error, or another `Consume` error can stop output without status. A provider diagnostic returned in the summary can be in status. Without terminal status, collection completeness is unconfirmed. The source counters describe the shared walk. Route and parser counters describe this module. A `partial: false` status with zero evidence records means no matching evidence within the stated scope. `partial: true` means discovery or processing has a gap. An expected `symlink_not_followed` policy event alone does not make status partial. The matching link record still has `evidence_partial: true`.

### `data.source_type`

**Source:** Derived

Always `collection_status`.

### `data.source_roots`

**Source:** Provider summary

Selected roots; null if no summary roots exist.

### `data.source_entries`

**Source:** Provider summary

Entries observed in the shared walk.

### `data.source_directories`

**Source:** Provider summary

Directories processed in the shared walk.

### `data.routed_candidates`

**Source:** Provider summary

Candidates routed to this module.

### `data.pruned_directories`

**Source:** Provider summary

Directories excluded by the route policy.

### `data.symlinks_not_followed`

**Source:** Provider summary

Links that the walker did not follow.

### `data.source_issue_count`

**Source:** Provider summary

Total source issues, including those beyond the detail limit.

### `data.source_issues`

**Source:** Provider summary

Issue details that Kangal keeps; each has string keys `kind`, `path`, and `error`.

### `data.source_issues_truncated`

**Source:** Provider summary

Some issue details exceed the retention limit.

### `data.queue_capacity`

**Source:** Provider summary

Maximum route queue entries.

### `data.backpressure_events`

**Source:** Provider summary

Events when queue pressure delayed the provider.

### `data.backpressure_duration_ms`

**Source:** Provider summary

Total queue-pressure delay in milliseconds.

### `data.prepare_error`

**Source:** Provider summary

Source preparation error.

### `data.walk_error`

**Source:** Provider summary

Source walk error.

### `data.acquisition_error`

**Source:** Handle acquisition

Filesystem handle error.

### `data.candidates_processed`

**Source:** Module processing

Candidate callbacks started.

### `data.evidence_records`

**Source:** Module processing

Candidate records accepted by the output callback.

### `data.observation_errors`

**Source:** Module processing

Candidates with an observation error.

### `data.symlink_records`

**Source:** Module processing

Link outcomes.

### `data.non_regular_records`

**Source:** Module processing

Non-regular outcomes.

### `data.read_errors`

**Source:** Module processing

Candidate read-path failures, including open, initial stat, pre-read identity, read, and close failures.

### `data.parse_errors`

**Source:** Module processing

Candidates that failed JSON and JSONC parsing.

### `data.truncated_files`

**Source:** Module processing

Files beyond the limit for the prefix that Kangal keeps.

### `data.integrity_issue_count`

**Source:** Module processing

Total identity and read-length issues.

### `data.partial`

**Source:** Derived

Source or processing gaps described under Record kinds.

### `data.opened_identity.device`

**Source:** Descriptor stat

Filesystem device.

### `data.post_read_identity.device`

**Source:** Descriptor stat

Filesystem device.

### `data.opened_identity.inode`

**Source:** Descriptor stat

Object identity.

### `data.post_read_identity.inode`

**Source:** Descriptor stat

Object identity.

### `data.opened_identity.generation`

**Source:** Descriptor stat

Stat generation.

### `data.post_read_identity.generation`

**Source:** Descriptor stat

Stat generation.

### `data.opened_identity.mode`

**Source:** Descriptor stat

Unix type and permission bits.

### `data.post_read_identity.mode`

**Source:** Descriptor stat

Unix type and permission bits.

### `data.opened_identity.link_count`

**Source:** Descriptor stat

Stat link count.

### `data.post_read_identity.link_count`

**Source:** Descriptor stat

Stat link count.

### `data.opened_identity.size`

**Source:** Descriptor stat

Byte size.

### `data.post_read_identity.size`

**Source:** Descriptor stat

Byte size.

### `data.opened_identity.flags`

**Source:** Descriptor stat

File flags.

### `data.post_read_identity.flags`

**Source:** Descriptor stat

File flags.

### `data.opened_identity.atime_sec`

**Source:** Descriptor stat

Access time, Unix seconds.

### `data.post_read_identity.atime_sec`

**Source:** Descriptor stat

Access time, Unix seconds.

### `data.opened_identity.atime_nsec`

**Source:** Descriptor stat

Access time, nanoseconds.

### `data.post_read_identity.atime_nsec`

**Source:** Descriptor stat

Access time, nanoseconds.

### `data.opened_identity.mtime_sec`

**Source:** Descriptor stat

Modification time, Unix seconds.

### `data.post_read_identity.mtime_sec`

**Source:** Descriptor stat

Modification time, Unix seconds.

### `data.opened_identity.mtime_nsec`

**Source:** Descriptor stat

Modification time, nanoseconds.

### `data.post_read_identity.mtime_nsec`

**Source:** Descriptor stat

Modification time, nanoseconds.

### `data.opened_identity.ctime_sec`

**Source:** Descriptor stat

Metadata change time, Unix seconds.

### `data.post_read_identity.ctime_sec`

**Source:** Descriptor stat

Metadata change time, Unix seconds.

### `data.opened_identity.ctime_nsec`

**Source:** Descriptor stat

Metadata change time, nanoseconds.

### `data.post_read_identity.ctime_nsec`

**Source:** Descriptor stat

Metadata change time, nanoseconds.

### `data.opened_identity.btime_sec`

**Source:** Descriptor stat

Birth time, Unix seconds.

### `data.post_read_identity.btime_sec`

**Source:** Descriptor stat

Birth time, Unix seconds.

### `data.opened_identity.btime_nsec`

**Source:** Descriptor stat

Birth time, nanoseconds.

### `data.post_read_identity.btime_nsec`

**Source:** Descriptor stat

Birth time, nanoseconds.

### `data.discovery_identity.source`

**Source:** Shared filesystem walker

Observation method. This is normally `getattrlistbulk`, or `getattrlistbulk+fstatat` when the provider recovers an unusable object type.

### `data.discovery_identity.device`

**Source:** Shared filesystem walker

Filesystem device and object identity, when available.

### `data.discovery_identity.inode`

**Source:** Shared filesystem walker

Filesystem device and object identity, when available.

### `data.discovery_identity.stat_generation`

**Source:** Shared filesystem walker

`stat.st_gen`, when available. Bulk entries normally report this as unavailable.

### `data.discovery_identity.write_generation`

**Source:** Shared filesystem walker

Nonzero Darwin write-generation count, when available. Zero is invalid and is reported as unavailable. This is not `stat.st_gen`.

### `data.discovery_identity.object_type`

**Source:** Shared filesystem walker

Darwin vnode type returned by `getattrlistbulk`, or recovered by `fstatat` when the bulk type is unavailable or unusable.

### `data.discovery_identity.access_mask`

**Source:** Shared filesystem walker

POSIX permission bits returned by Darwin. They can be available when the object type is not.

### `data.discovery_identity.mode`

**Source:** Shared filesystem walker

Combined POSIX type and access bits. After type recovery, the provider constructs it only when the bulk access mask is available.

### `data.discovery_identity.link_count`

**Source:** Shared filesystem walker

Source-native link count. For an APFS directory, this excludes the `.` and `..` entries and can differ from `stat.st_nlink`.

### `data.discovery_identity.uid`

**Source:** Shared filesystem walker

Numeric owner and group.

### `data.discovery_identity.gid`

**Source:** Shared filesystem walker

Numeric owner and group.

### `data.discovery_identity.logical_size`

**Source:** Shared filesystem walker

Logical byte size.

### `data.discovery_identity.flags`

**Source:** Shared filesystem walker

Darwin file flags.

### `data.discovery_identity.atime_sec`

**Source:** Shared filesystem walker

Access time as Unix seconds, nanoseconds, and RFC3339Nano UTC text.

### `data.discovery_identity.atime_nsec`

**Source:** Shared filesystem walker

Access time as Unix seconds, nanoseconds, and RFC3339Nano UTC text.

### `data.discovery_identity.atime_formatted`

**Source:** Shared filesystem walker

Access time as Unix seconds, nanoseconds, and RFC3339Nano UTC text.

### `data.discovery_identity.mtime_sec`

**Source:** Shared filesystem walker

Modification time in the same raw and formatted forms.

### `data.discovery_identity.mtime_nsec`

**Source:** Shared filesystem walker

Modification time in the same raw and formatted forms.

### `data.discovery_identity.mtime_formatted`

**Source:** Shared filesystem walker

Modification time in the same raw and formatted forms.

### `data.discovery_identity.ctime_sec`

**Source:** Shared filesystem walker

Metadata-change time in the same raw and formatted forms.

### `data.discovery_identity.ctime_nsec`

**Source:** Shared filesystem walker

Metadata-change time in the same raw and formatted forms.

### `data.discovery_identity.ctime_formatted`

**Source:** Shared filesystem walker

Metadata-change time in the same raw and formatted forms.

### `data.discovery_identity.btime_sec`

**Source:** Shared filesystem walker

Birth time in the same raw and formatted forms.

### `data.discovery_identity.btime_nsec`

**Source:** Shared filesystem walker

Birth time in the same raw and formatted forms.

### `data.discovery_identity.btime_formatted`

**Source:** Shared filesystem walker

Birth time in the same raw and formatted forms.

### `data.source_issues[].kind`

**Source:** Shared walker

Failure class for one sampled source issue.

### `data.source_issues[].path`

**Source:** Shared walker

Affected path for one sampled source issue.

### `data.source_issues[].error`

**Source:** Shared walker

Error text for one sampled source issue.

## Example output

This illustrative record has unverified live provenance. No matching live status record is available.

```json
{
  "module": "ide_automation",
  "category": "apps",
  "hostname": "macbook-pro",
  "username": "alice",
  "collected": "2026-08-28T12:30:15.123456Z",
  "event_time": "2026-08-20T14:22:31Z",
  "event_time_desc": "file modification time",
  "source_path": "/Users/alice/.cursor/hooks.json",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "file_type": "hooks.json",
    "file_path": "/Users/alice/.cursor/hooks.json",
    "file_size": 24,
    "file_mode": "-rw-r--r--",
    "filesystem_observation": {
      "root": "/Users/alice",
      "path": "/Users/alice/.cursor/hooks.json",
      "name": "hooks.json",
      "entry_type": "----------",
      "entry_type_raw": 0,
      "interests": [
        "ide_artifacts"
      ],
      "symlink_target": null,
      "observation_error": null,
      "metadata": {
        "source": "getattrlistbulk",
        "device": 16777234,
        "inode": 48151623,
        "stat_generation": null,
        "write_generation": 7,
        "object_type": 1,
        "access_mask": 420,
        "mode": 33188,
        "link_count": 1,
        "uid": 501,
        "gid": 20,
        "logical_size": 24,
        "flags": 0,
        "atime_sec": 1787235751,
        "atime_nsec": 0,
        "atime_formatted": "2026-08-20T14:22:31Z",
        "mtime_sec": 1787235751,
        "mtime_nsec": 0,
        "mtime_formatted": "2026-08-20T14:22:31Z",
        "ctime_sec": 1787235751,
        "ctime_nsec": 0,
        "ctime_formatted": "2026-08-20T14:22:31Z",
        "btime_sec": 1787235751,
        "btime_nsec": 0,
        "btime_formatted": "2026-08-20T14:22:31Z"
      }
    },
    "sha1": "4466b2a4c1b5da1db8e6fbecd5b3e28a3ab58579",
    "bytes_read": 24,
    "uid": 501,
    "gid": 20,
    "owner_user": "alice",
    "owner_group": "staff",
    "created": "2026-08-20T14:22:31Z",
    "modified": "2026-08-20T14:22:31Z",
    "content_raw": "{\"on_save\":\"echo hello\"}",
    "content": {
      "on_save": "echo hello"
    }
  },
  "collection_id": "00000000-0000-4000-8000-000000000001"
}
```

## References

[^cursor-hooks]: [Cursor Docs: Hooks](https://prod.cursor.com/docs/hooks)
[^claude-hooks]: [Claude Code Docs: Hooks reference](https://code.claude.com/docs/en/hooks)
[^vscode-tasks]: [Visual Studio Code: Integrate with External Tools via Tasks](https://code.visualstudio.com/docs/debugtest/tasks)

- [Apple Developer: Accessing files from the macOS App Sandbox](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox)
- [Apple XNU: `getattrlistbulk(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2)
- [Apple XNU: `getattrlist(2)` attributes and buffer format](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2)
