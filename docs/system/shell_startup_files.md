# Shell Startup Files

**Category**: System<br>
**Evidence type**: Directory enumeration + file content + source/env-directive resolution<br>
**Default paths**: per-user `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin`, `~/.zlogout` (under `$ZDOTDIR`), `~/.bash_profile`, `~/.bash_login`, `~/.bashrc`, `~/.bash_logout`, `~/.profile`, `~/.cshrc`, `~/.tcshrc`, `~/.login`, `~/.logout`; system-wide `/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`, `/etc/zlogout`, `/etc/bashrc`, `/etc/profile`, `/etc/csh.cshrc`, `/etc/csh.login`, `/etc/csh.logout`, `/etc/paths`, `/etc/paths.d/*`, `/etc/profile.d/*`, and `/etc/{zshrc,bashrc,…}_$TERM_PROGRAM` variants; plus any file reached via a `source`/`.` directive.<br>
**Source code**: `internal/modules/system/shell_startup_files.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Shell startup files can hold commands for persistence. File content does not prove shell execution. Zsh options and `ZDOTDIR`, or Bash `BASH_ENV` and POSIX-shell `ENV`, can change which files a shell reads.[^3][^7][^8]

### What Kangal collects

Kangal reads system and user startup candidates and follows selected static references without executing commands. It does not model shell conditionals or inherited environment state. Reads stop at 640 KiB per file; reference following stops at depth 8 or 512 queued targets.

The separate `ZDOTDIR` lookup reads regular files of at most 512 KiB. It follows dotfile symlinks that point to regular files. Kangal emits a `collection_error` record with the stage `zdotdir_lookup` for a device, FIFO or larger file. Kangal keeps the previous directory for that lookup and does not parse incomplete bytes.

The final-component no-follow check does not protect every ancestor path or path-change race. Links keep metadata and queue their one-hop targets for other checks. A queued path does not prove that Kangal captured its content.

## Record kinds

The discriminator is `data.record_kind`.

### `file`

One startup candidate or referenced file. Some paths have a file record although Kangal did not read them. These are a file that Kangal could not stat or read, and a queued reference past the limit of 512 targets. A directory below the depth limit of 16 levels also has one. Each of these records has `read_error` or `skip_reason`, and `evidence_partial: true`.

### `collection_error`

A whole source that Kangal could not read. The record has the standard shape of the [status record section](../output/status-record.md): `source`, `error` and an optional `path`. There are two types:

- A home-discovery source failed: `dscl` (the directory service) or `/Users` (the listing of `/Users`). Collection continues with the homes that the other sources give.
- A path source failed. The source is a home that is not searchable, a directory, a `zshenv` file for the `ZDOTDIR` lookup, or the pattern for the terminal-program variants. `source` and `path` are the path. The error text starts with the stage. See [`data.error`](#dataerror) for the stages.

The record of a home that is not searchable also has the home account as `username` and `home_user`. Its `unchecked_files` field lists the candidate paths that Kangal did not check, including the paths under `ZDOTDIR`.

Each failure also has an entry in the status `source_errors`.

### `excluded_entry`

A startup directory that is a symbolic link to a file or to no file. A shell does not read such a link as a directory, so Kangal leaves it out by design. The record has `path` and `reason`. It does not set `partial`.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects) after EPERM in these steps:

- The no-follow `lstat` of a home in home discovery. `path` is the home, and `read_error` is `lstat: <error>`.
- The no-follow `lstat` of a candidate file directly in a home that is not searchable. `path` is the home, and `read_error` is `lstat: <error>`. Kangal reads the file flags of the home. The record also has `unchecked_files` and `home_user`, as the `collection_error` record of such a home has.
- The `ZDOTDIR` lookup read of the `.zshenv` file of a home. When the home is also not searchable, Kangal writes only the record of the home. That record then has `zdotdir_lookup_error`. Otherwise `path` is the `.zshenv` file, and `read_error` is `zdotdir_lookup: <error>`. When Kangal cannot read the file flags of the file and the home has the `UF_DATAVAULT` flag, `path` is the home.

A path with the `UF_DATAVAULT` flag is a data vault. Its `reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. A path with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS. Its `reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record also has `uf_datavault`. When Kangal could not read the file flags, `uf_datavault` is `null` and the record has `uf_datavault_error`. `username` is the account of the home, when the directory service gives one. Such a path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no `home_unreadable` issue. In all other cases, EPERM stays a failure and sets `partial`. When Kangal could not read the file flags, the `collection_error` record then has `uf_datavault_error`.

### `collection_status`

The last record of each run uses the standard fields of the [status record](../output/status-record.md).

This module adds these fields. The [field reference](#field-reference) describes each field.

- Scanned sets: `homes`, `system_roots`, `shell_families`, `user_startup_files`, `system_startup_files`, `system_startup_dirs`, `follows_source_directives` and `ref_cap_reached`.
- Home discovery counters: `accounts_excluded` and `homes_excluded`.
- Counters of the paths that macOS protects: `data_vaults_excluded` and `protected_by_macos_excluded`. They are always present.
- Scan counters: `homes_scanned_count`, `system_roots_scanned_count`, `dirs_scanned_count`, `subdirs_recursed_count`, `symlinks_count`, `symlink_dirs_followed_count` and `non_regular_files_count`.
- Emission counters: `user_files_emitted`, `system_files_emitted`, `referenced_files_emitted` and `error_records_emitted`.
- Exclusion and skip counters: `referenced_files_excluded`, `unresolved_references_count`, `references_skipped`, `dirs_excluded`, `symlink_dirs_excluded`, `depth_limit_skipped`, `files_excluded` and `truncated_files_skipped`.
- Error counters: `read_errors`, `readlink_errors` and `home_read_errors`.

The `source_issues` kinds of this module are the home discovery kinds (see [Home discovery](../output/coverage.md#home-discovery)) and these kinds:

- `read`: the file record has `read_error`.
- `readlink`: the link target is unknown.
- `file_truncated`: the content stops at 640 KiB.
- `reference_cap`: a queued reference that Kangal did not collect because the limit of 512 queued targets was reached. Its file record has `skip_reason`.
- `max_depth`: a directory is too deeply nested. Its file record has `skip_reason`.

`shared_home` and `home_without_account` do not set `partial`. Every other kind sets `partial`.

## Data formatting

- **File content** (`data.content_*`): present whenever content was successfully read. `content_sha1` and `content_size` accompany the content; records where content is intentionally not read (`read_error` set) carry no `content_*` fields. UTF-8 content (the normal case) is emitted verbatim in `content_raw`; non-UTF-8 content as `content_base64` with `content_binary: true`. Over the 640 KiB cap, `content_truncated: true` and the hash/content cover only the captured prefix.
- **Timestamps**: `event_time` is RFC3339Nano UTC. `data.file` is the [file metadata object](../output/record-schema.md#file-metadata-object), with `<name>_time` and `<name>_time_raw` for each file time.

## Field reference

### `event_time`

**Source:** Derived — source timestamp selection

File records use creation time, then modification time. Status, `collection_error`, `excluded_entry`, skipped-reference and metadata-error records use collection time. File times do not prove when a command was added or executed.

### `event_time_desc`

**Source:** Derived — selected timestamp source

Names the source used for `event_time`.

### `data.source_type`

**Source:** Shell startup candidate, static reference, or collection result

Candidate source: `user_startup_file`, `system_startup_file` or `referenced_file`. The `collection_error`, `excluded_entry` and status records do not include this key.

### `data.record_kind`

**Source:** Shell startup candidate, static reference, or collection result

`file`, `collection_error`, `excluded_entry` or `collection_status`.

### `data.source`

**Source:** Kangal derivation — home discovery

The failed source: `dscl`, `/Users` or the failed path. The same name is a key in the status `source_errors` map. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation — home discovery or path access

The failure text of the failed source or path. For a `dscl` failure, it can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

For a path, the text starts with the stage:

- `lstat`: a home is not searchable, a directory disappeared during the walk, or a configured directory is not a directory.
- `read_dir`: a directory exists but cannot be read.
- `readlink` or `stat`: Kangal cannot read the target of a directory link.
- `glob`: the pattern for the terminal-program variants failed.
- `zdotdir_lookup`: the `ZDOTDIR` lookup cannot read a `zshenv` file.

### `data.scope`

**Source:** Shell startup candidate, static reference, or collection result

`user` or `system`.

### `data.path`

**Source:** Shell startup candidate, static reference, or collection result

Candidate or referenced path. On a `collection_error` record, the failed path. On an `excluded_entry` record, the directory link, or the home or `.zshenv` file that macOS protects.

### `data.canonical_source_path`

**Source:** Shell startup candidate, static reference, or collection result

Path used for deduplication. May be missing on metadata errors and skipped references.

### `data.filename`

**Source:** Shell startup candidate, static reference, or collection result

Candidate basename. May be missing on metadata or home errors.

### `data.load_phase`

**Source:** Shell startup candidate, static reference, or collection result

Candidate phase: `env`, `profile`, `rc`, `login`, `logout`, `path_list`, or `sourced`. This does not prove a shell loaded the file.

### `data.shell_family`

**Source:** Shell startup candidate, static reference, or collection result

Candidate shell family: `zsh`, `bash`, `sh`, `csh`, `ksh`, or `fish`. Not included when not applicable.

### `data.home`

**Source:** Shell startup candidate, static reference, or collection result

Home path for a user candidate, when applicable.

### `data.home_user`

**Source:** Shell startup candidate, static reference, or collection result

The directory-service account name of the home, when applicable. Not included for a home that only the file system gives. The `collection_error` record of a home that is not searchable also has this field. So does the `excluded_entry` record of a home that macOS protects.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`) in `home_user`, also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

The record username uses the `home_user` name. Only a file outside any home takes the file owner as the record username.

### `data.referenced_by`

**Source:** Shell startup candidate, static reference, or collection result

Parent path on a referenced record.

### `data.reference_directive`

**Source:** Shell startup candidate, static reference, or collection result

Source directive text on a referenced record.

### `data.reference_kind`

**Source:** Shell startup candidate, static reference, or collection result

Reference kind: `source`, `bash_env`, `env`, `zdotdir`, or `symlink_target`.

### `data.ref_depth`

**Source:** Shell startup candidate, static reference, or collection result

Reference depth, starting at 1. Included with reference provenance.

### `data.term_program_variant`

**Source:** Shell startup candidate, static reference, or collection result

True for a terminal-specific candidate. Not included when false.

### `data.directives_possibly_incomplete`

**Source:** Shell startup candidate, static reference, or collection result

True when the directive scan is capped. Not included when false.

### `data.content_binary`

**Source:** Shell startup candidate, static reference, or collection result

True for non-UTF-8 content, which uses base64. Not included when false.

### `data.content_truncated`

**Source:** Shell startup candidate, static reference, or collection result

True when only a content prefix was captured. The content hash then covers the prefix, not the full file.

### `data.symlink_target_resolved`

**Source:** Shell startup candidate, static reference, or collection result

One-hop lexical target path. Set before queue, depth, existence, and read checks. It does not prove target capture.

### `data.sourced_references`

**Source:** Shell startup candidate, static reference, or collection result

Paths from source directives and environment assignments. A path does not prove target existence or capture. This field is absent when it is empty.

### `data.references_skipped`

**Source:** Kangal derivation — reference collection

Status only. Number of references that Kangal did not follow because of a limit: the reference-depth limit of 8, or the limit of 512 queued targets.
This count includes source directives, environment references and symbolic-link targets.
A value above zero sets `partial` to `true`. A file record past the depth limit keeps an `unresolved_references` entry. A reference past the target limit has its own file record with `skip_reason` and a `reference_cap` issue.

### `data.unresolved_references`

**Source:** Shell startup candidate, static reference, or collection result

On file records, directives with unknown targets; each object has `directive`, `reason`, and `kind`. The status gives the count in `unresolved_references_count`. An unresolved reference does not prove that the target exists.

### `data.content_raw`

**Source:** Shell startup candidate, static reference, or collection result

Captured UTF-8 content. Used instead of base64; not included on read failure.

### `data.content_base64`

**Source:** Shell startup candidate, static reference, or collection result

Captured non-UTF-8 bytes in base64. Used instead of raw text; not included on read failure.

### `data.content_sha1`

**Source:** Shell startup candidate, static reference, or collection result

SHA-1 of captured bytes. On a capped read, this covers only the prefix. Not included on read failure.

### `data.content_size`

**Source:** Shell startup candidate, static reference, or collection result

Captured byte count. Included after a successful read; capped files describe only the prefix.

### `data.integrity_issues`

**Source:** Shell startup candidate, static reference, or collection result

Detected integrity signals, when applicable. This is not an exhaustive assessment.

### `data.read_error`

**Source:** Shell startup candidate, static reference, or collection result

Reason content is unavailable. Included on failure. A stat failure, a read failure or a link with an unknown target also sets `evidence_partial: true`. A link or a non-regular file has metadata only by design.

### `data.skip_reason`

**Source:** Collection result

Why Kangal did not collect a path. For a queued reference, the queue reached the limit of 512 targets, and the text names the file that holds the reference. For a directory, the directory is below the depth limit of 16 levels, and Kangal does not read it. The record also has `evidence_partial: true`.

### `data.unchecked_files`

**Source:** Collection result

Only the `collection_error` record of a home that is not searchable, or the `excluded_entry` record of a home that macOS protects, has this field. The candidate startup paths of the home that Kangal did not check, including the paths under `ZDOTDIR`. List of strings.

### `data.read_error`, `data.uf_datavault`, `data.uf_datavault_error`, `data.zdotdir_lookup_error` on `excluded_entry`

**Source:** Kangal derivation — macOS protected-path rule

On the `excluded_entry` record of a path that macOS protects. `read_error` is the EPERM error as `<stage>: <error>`. `uf_datavault` is `true` for a data vault, `false` for no flag, and `null` when Kangal could not read the file flags. `uf_datavault_error` tells why Kangal could not read the flags. It is also on a `collection_error` record when EPERM stays a failure and Kangal could not read the flags. `zdotdir_lookup_error` is the EPERM of the `.zshenv` lookup read on the record of a home that is not searchable. See [`excluded_entry`](#excluded_entry).

### `data.evidence_partial`

**Source:** Collection result

`true` on a file record whose evidence is incomplete. The cause is a stat or read failure, a link with an unknown target, or content that stops at 640 KiB. A skipped reference or a directory below the depth limit also sets it. Other records do not include this field. The status counts these records in `evidence_partial_emitted`.

### `data.reason`

**Source:** Collection result

Why Kangal left a directory link out, with the link target. Only `excluded_entry` records include this field.

### `data.file`

**Source:** Shell startup candidate, static reference, or collection result

The [file metadata object](../output/record-schema.md#file-metadata-object) of the file, from its `lstat`. Home-level records and metadata failures do not have this field. `sha1` in the object is the same value as `data.content_sha1`, only when Kangal read the whole file and the opened file matched the `lstat`.

### `data.homes`

**Source:** Shell startup candidate, static reference, or collection result

Home paths in the status record. An empty result uses `[]`.

### `data.shell_families`

**Source:** Shell startup candidate, static reference, or collection result

Supported shell names in the status record.

### `data.system_roots`

**Source:** Shell startup candidate, static reference, or collection result

Status only: configured root paths. A nil source slice uses null.

### `data.user_startup_files`

**Source:** Shell startup candidate, static reference, or collection result

User candidate filenames in the status record.

### `data.system_startup_files`

**Source:** Shell startup candidate, static reference, or collection result

System candidate filenames in the status record.

### `data.system_startup_dirs`

**Source:** Shell startup candidate, static reference, or collection result

System candidate directories in the status record.

### `data.follows_source_directives`

**Source:** Shell startup candidate, static reference, or collection result

Whether reference following is enabled. Status only.

### `data.ref_cap_reached`

**Source:** Shell startup candidate, static reference, or collection result

Whether the queued-target limit was reached. Status only; queued targets can be uncollected.

### `data.homes_scanned_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of homes scanned. Status only.

### `data.home_read_errors`

**Source:** Shell startup candidate, static reference, or collection result

Number of homes that are not searchable. Each one also has a `collection_error` record and a `source_errors` entry. A home that macOS protects is not in this count: it counts in `data_vaults_excluded` or `protected_by_macos_excluded`. Status only.

### `data.accounts_excluded`

**Source:** Kangal derivation — home discovery

Status only. Included when this run discovers the homes. Count of directory-service accounts and home values that give no home. The causes are no home value, `/var/empty`, a relative path, or a path that does not exist. The home of the user that runs Kangal also counts when the account database gives an empty or relative home.

### `data.homes_excluded`

**Source:** Kangal derivation — home discovery

Status only. Included when this run discovers the homes. Count of `/Users` entries that are not homes: `/Users/Shared` and entries that are neither directories nor symlinks.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Kangal derivation — home discovery

Status only. Always present, also when the counts are 0. Counts of homes and `.zshenv` files that macOS protects. `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. They do not set `partial`. See [`excluded_entry`](#excluded_entry).

### `data.system_roots_scanned_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of system roots scanned. Status only.

### `data.user_files_emitted`

**Source:** Shell startup candidate, static reference, or collection result

Number of user file records. Status only.

### `data.system_files_emitted`

**Source:** Shell startup candidate, static reference, or collection result

Number of system file records. Status only.

### `data.referenced_files_emitted`

**Source:** Shell startup candidate, static reference, or collection result

Number of referenced file records. Status only.

### `data.referenced_files_excluded`

**Source:** Shell startup candidate, static reference, or collection result

Number of referenced targets that do not exist. Status only.

### `data.unresolved_references_count`

**Source:** Static reference parser

Number of unresolved references on the file records. Status only.

### `data.dirs_scanned_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of directories scanned. Status only.

### `data.dirs_excluded`

**Source:** Shell startup candidate, static reference, or collection result

Number of candidate directories that do not exist. Status only.

### `data.symlink_dirs_excluded`

**Source:** Collection result

Number of directory links to a file or to no file. Each one has an `excluded_entry` record. A value above 0 does not set `partial`. Status only.

### `data.depth_limit_skipped`

**Source:** Collection result

Number of directories below the depth limit. Kangal does not read them. Each one has a file record with `skip_reason` and `evidence_partial: true`, and a `max_depth` issue. Status only.

### `data.subdirs_recursed_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of subdirectories entered. Status only.

### `data.files_excluded`

**Source:** Shell startup candidate, static reference, or collection result

Number of candidate files that do not exist. Status only.

### `data.read_errors`

**Source:** Shell startup candidate, static reference, or collection result

Number of files that Kangal could not read. Each one has a file record with `read_error` and a `read` issue. Status only.

### `data.readlink_errors`

**Source:** Collection result

Number of link entries whose target Kangal cannot read. Each one has a file record with `evidence_partial: true` and a `readlink` issue. Status only.

### `data.symlinks_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of link entries. Status only.

### `data.symlink_dirs_followed_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of configured link roots followed after target-directory checks. Status only.

### `data.non_regular_files_count`

**Source:** Shell startup candidate, static reference, or collection result

Number of non-regular files. Status only.

### `data.truncated_files_skipped`

**Source:** Shell startup candidate, static reference, or collection result

Number of files with capped content. Each one also has a `file_truncated` issue and `evidence_partial: true`. A value above 0 sets `partial`. Status only.

### `data.error_records_emitted`

**Source:** Collection result

Number of path `collection_error` records. Home-discovery failure records do not count here. Status only.

### `data.unresolved_references[].directive`

**Source:** Source file directive

Directive whose target could not be resolved. File records only.

### `data.unresolved_references[].reason`

**Source:** Static reference parser

Reason the target could not be resolved. File records only.

### `data.unresolved_references[].kind`

**Source:** Static reference parser

Reference kind. File records only.

## Retention period

Shell startup files persist on disk indefinitely until removed or edited. There is no automatic expiry; their content (and modification time) is the artifact.

## Example output

**Example provenance:** Illustrative record; provenance is unverified. The content shows a referenced file. This is not evidence from a verified live run.

```json
{
    "module": "shell_startup_files",
    "category": "system",
    "collection_id": "d93b5c2d-963c-421b-b011-f9448a3d909d",
    "hostname": "john-mac",
    "username": "john.doe",
    "collected": "2026-06-10T11:16:31.808698Z",
    "event_time": "2025-10-20T12:19:04.954973298Z",
    "event_time_desc": "file creation time",
    "source_path": "/Users/john.doe/.privilegesalias",
    "tool": "kangal",
    "tool_version": "dev",
    "data": {
        "source_type": "referenced_file",
        "record_kind": "file",
        "scope": "user",
        "load_phase": "sourced",
        "path": "/Users/john.doe/.privilegesalias",
        "canonical_source_path": "/Users/john.doe/.privilegesalias",
        "filename": ".privilegesalias",
        "shell_family": "zsh",
        "home": "/Users/john.doe",
        "home_user": "john.doe",
        "referenced_by": "/Users/john.doe/.zprofile",
        "reference_directive": "$HOME/.privilegesalias",
        "reference_kind": "source",
        "ref_depth": 1,
        "content_raw": "alias privileges='/Applications/Privileges.app/Contents/MacOS/PrivilegesCLI'\n",
        "content_sha1": "6d056f8dce9029453845083414e9713088d1ef19",
        "content_size": 77,
        "file": {
            "path": "/Users/john.doe/.privilegesalias",
            "source": "lstat",
            "object_type": "regular",
            "mode": 33188,
            "access_mask": 420,
            "uid": 502,
            "gid": 20,
            "owner_user": "john.doe",
            "owner_group": "staff",
            "device": 16777231,
            "inode": 140628948,
            "link_count": 1,
            "logical_size": 77,
            "flags": 0,
            "stat_generation": 0,
            "write_generation": null,
            "modified_time": "2025-10-20T12:19:04.970973378Z",
            "modified_time_raw": "1760962744.970973378",
            "changed_time": "2025-10-20T12:19:04.970973378Z",
            "changed_time_raw": "1760962744.970973378",
            "accessed_time": "2025-10-20T12:19:04.970973378Z",
            "accessed_time_raw": "1760962744.970973378",
            "birth_time": "2025-10-20T12:19:04.954973298Z",
            "birth_time_raw": "1760962744.954973298",
            "sha1": "6d056f8dce9029453845083414e9713088d1ef19"
        }
    }
}
```

## References

[^3]: [MITRE ATT&CK, T1546.004 – Event Triggered Execution: Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/)

[^7]: [Zsh manual, Startup/Shutdown Files](https://zsh.sourceforge.io/Doc/Release/Files.html#Startup_002fShutdown-Files) — `ZDOTDIR`, `RCS`, and `GLOBAL_RCS`.
[^8]: [GNU Bash manual, Bash Startup Files](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) — `BASH_ENV` and `ENV` conditions.
