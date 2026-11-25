# IDE Hooks Collection

**Category**: Apps<br>
**Evidence type**: Shared filesystem candidates + JSON/JSONC files<br>
**Default paths**: User home directories, with bounded IDE-interest pruning<br>
**Source code**: `internal/modules/apps/ide/ide_automation.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

IDE hook and task files can contain commands for lifecycle hooks and automated tasks.[^cursor-hooks][^claude-hooks][^vscode-tasks] Their contents can show possible execution paths, but do not prove execution or malicious intent.

### What Kangal collects

Kangal collects `hooks.json` and `tasks.json` candidates from user homes within its search scope. It keeps file content, metadata, parse results and collection limits; matching symlinks and non-regular entries produce metadata only.

## Record kinds

### Candidate evidence

Each candidate record describes one discovered `hooks.json` or `tasks.json` entry. Readable files include the content that Kangal keeps.

### `excluded_entry`

One directory that macOS protects. The shared walker did not enter it. `data.path` and `source_path` are its path. `data.reason` tells why. The record also has `data.uf_datavault`, `data.read_error` and `data.filesystem_observation`, the walker observation of the directory. It has `data.uf_datavault_error` only when the walker did not observe the file flags. The record uses the status envelope and `collection_time (excluded entry)`. It does not make the status partial. See [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects).

### `collection_error`

One failed stage of the filesystem stream of this module. `data.source` is `filesystem`. `data.error` starts with the stage. `acquire:` shows that the module cannot get its filesystem stream. `consume:` shows that the stream stops with an unexpected error. The same text is in `source_errors["filesystem"]` of the status record.

A prepare or walk failure of the shared walker has no `collection_error` record. The shared walker owns that failure. The status record has it in `source_errors["filesystem"]`, with the `prepare:` or `walk:` prefix, and `partial` is `true`.

### `collection_status`

The module writes the standard [status record](../../output/status-record.md) as its last record.

This module adds:

- The shared walker fields: `source_roots`, `source_entries`, `source_directories`, `routed_candidates`, `pruned_directories`, `symlinks_excluded`, `mount_boundaries_not_descended`, `firmlink_duplicates_not_descended`, `queue_capacity`, `backpressure_events` and `backpressure_duration_ms`. The source counters describe the one shared walk. The route counters describe this module.
- `data_vaults_excluded` and `protected_by_macos_excluded`: the directories that macOS protects and that the walker did not enter. Each path has one `excluded_entry` record, counts one time in its counter and in `source_issue_count`, and can be in the `source_issues` sample. They do not set `partial`. See [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects).
- `candidates_count`: candidates that the module started to process.
- `evidence_emitted`: candidate records written.
- `observation_errors`: candidates with an observation error.
- `symlinks_emitted`: symlink records. The module does not follow the link.
- `non_regular_emitted`: records for entries that are not regular files.
- `read_errors`: candidates with an open, initial stat, pre-read identity, read or close failure.
- `content_unparsed_count`: candidates that are not valid JSON or JSONC. The raw content is in `content_raw`, so this count does not make the status partial.
- `truncated_files_skipped`: files larger than the 8 MiB retained prefix. The content after the prefix is not in the output.
- `integrity_errors`: identity and read-length issues of all candidates.

A candidate record with `evidence_partial: true` makes the status partial. A symlink record has `evidence_partial: true` because the module does not follow the link. Thus a matching symlink makes the status partial, although the walker `symlinks_excluded` counter alone does not.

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

An observation error does not always prevent content collection. The walker
can return the device and inode for a regular candidate. Then the module keeps
the error and marks the record as partial. It continues with its safe open and
checks.
It uses the open descriptor for `data.file`. It does not replace values in
`filesystem_observation`. If device or inode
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

When a file modification time is available, the record uses it, including a valid zero source value. For a file that the module read, it is the `fstat` value, `data.file.modified_time`. For every other candidate record it is the walker value, `data.filesystem_observation.metadata.modified_time`. This includes an `integrity_error` placeholder and an opened entry that is not a regular file, where `data.file` is the `fstat` of the opened descriptor.
Otherwise it uses collection time. Diagnostic records use collection time.

### `event_time_desc`

**Source:** Derived from timestamp selection

Candidate descriptions are `file modification time` or `collection time (file modification time unavailable)`.
`collection_error` uses `collection_time (source error)`.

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

`metadata` is the [file metadata object](../../output/record-schema.md#file-metadata-object).

### `data.file`

**Source:** Opened descriptor or shared filesystem walker

Always. The [file metadata object](../../output/record-schema.md#file-metadata-object) of the candidate.

- After the module opens the candidate and its `fstat` succeeds, the object is that `fstat` of the descriptor, before the read (source `fstat`). This includes an `integrity_error` placeholder and an opened entry that is not a regular file. `sha1` is in the object only when the module read the whole file: the lowercase SHA-1 over the full file stream. It is correlation evidence, not proof of authenticity.
- For a candidate that the module does not open (symlink, entry that is not a regular file, observation error, open or initial stat failure), the object is the walker object, the same as `data.filesystem_observation.metadata` (source `walker`).

`username` is the owner name of the file, from the same stat as the `event_time` (an empty string when the name lookup fails).

### `data.identity_unavailable`

**Source:** Derived from file processing

Kangal includes this field with `true` when discovery has no metadata fields, or when the opened identity is zero without discovery metadata. Missing device/inode alone does not set it. All stat values of `data.file` are then `null`.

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

### `data.filesystem_observation.metadata_source`

**Source:** Shared walker

The walker mechanism that observed the metadata, for example `getattrlistbulk`, `getattrlistbulk+fstatat` or `fstat`. `null` when the walker has no metadata. See the [timeline field reference](../../filesystem/filesystem_timeline.md#datafilesystem_observationmetadata_source).

### `data.filesystem_observation.metadata`

**Source:** Shared filesystem walker

The [file metadata object](../../output/record-schema.md#file-metadata-object) of the candidate, with source `walker`. `data.filesystem_observation.metadata_source` names the walker mechanism.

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
use `integrity_issues` and can also include `post_read_file`.

The discovery state is `filesystem_observation.metadata`. The descriptor state
before the read is `data.file`, and the descriptor state after the read is
`post_read_file`. Both are file metadata objects with source `fstat`.

`integrity_issues` uses `discovery_<field>_changed` when an available field in
the stable comparison set differs from the opened descriptor. It uses
`read_<field>_changed` when the descriptor identity changes during the read.
The field can be device, inode, generation, access mask, mode, link count, UID,
GID, size, flags, modification time, change time, or birth time. `post_read_stat_failed`
means that final descriptor metadata was not available. `read_length_mismatch`
means that a complete read returned a byte count that differs from the
pre-read size. The file objects include access time, but the module does not
compare it because the read can change it.

A matching symlink record contains `symlink`, `symlink_target`,
`symlink_not_followed`, and `target_followed: false`. A non-regular candidate
contains `non_regular` and `non_regular_reason`.


These fields are directly under `data` in a status record.
Kangal includes all these fields. Error strings are empty when no error was recorded.

### `data.post_read_file`

**Source:** Descriptor stat after the read

Present only with `integrity_issues`, when the `fstat` after the read succeeds. The [file metadata object](../../output/record-schema.md#file-metadata-object) of that `fstat` (source `fstat`).

### `data.record_kind`

**Source:** Derived

`excluded_entry`, `collection_error` or `collection_status`.

**Candidate evidence conditions**

Links, non-regular files, and failed reads keep metadata and diagnostics. Candidate records have no `record_kind` field.

**Collection status conditions**

Cancellation and a failed source stage still write the status record. Only an output failure stops output without status. Without that record, collection completeness is unconfirmed. A `partial: false` status with zero evidence records means no matching evidence within the stated scope.

## Example output

This illustrative record has unverified live provenance. No matching live status record is available. Its key set matches a live run on 2026-11-24.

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
      "metadata_source": "getattrlistbulk",
      "metadata": {
        "path": "/Users/alice/.cursor/hooks.json",
        "source": "walker",
        "object_type": "regular",
        "mode": 33188,
        "access_mask": 420,
        "uid": 501,
        "gid": 20,
        "owner_user": "alice",
        "owner_group": "staff",
        "device": 16777234,
        "inode": 48151623,
        "link_count": 1,
        "logical_size": 24,
        "flags": 0,
        "stat_generation": null,
        "write_generation": 7,
        "modified_time": "2026-08-20T14:22:31Z",
        "modified_time_raw": "1787235751.000000000",
        "changed_time": "2026-08-20T14:22:31Z",
        "changed_time_raw": "1787235751.000000000",
        "accessed_time": "2026-08-20T14:22:31Z",
        "accessed_time_raw": "1787235751.000000000",
        "birth_time": "2026-08-20T14:22:31Z",
        "birth_time_raw": "1787235751.000000000"
      }
    },
    "file": {
      "path": "/Users/alice/.cursor/hooks.json",
      "source": "fstat",
      "object_type": "regular",
      "mode": 33188,
      "access_mask": 420,
      "uid": 501,
      "gid": 20,
      "owner_user": "alice",
      "owner_group": "staff",
      "device": 16777234,
      "inode": 48151623,
      "link_count": 1,
      "logical_size": 24,
      "flags": 0,
      "stat_generation": 0,
      "write_generation": null,
      "modified_time": "2026-08-20T14:22:31Z",
      "modified_time_raw": "1787235751.000000000",
      "changed_time": "2026-08-20T14:22:31Z",
      "changed_time_raw": "1787235751.000000000",
      "accessed_time": "2026-08-20T14:22:31Z",
      "accessed_time_raw": "1787235751.000000000",
      "birth_time": "2026-08-20T14:22:31Z",
      "birth_time_raw": "1787235751.000000000",
      "sha1": "4466b2a4c1b5da1db8e6fbecd5b3e28a3ab58579"
    },
    "bytes_read": 24,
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
