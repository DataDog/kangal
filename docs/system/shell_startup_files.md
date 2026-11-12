---
alpha: true
---
# Shell Startup Files

**Category**: System<br>
**Evidence type**: Directory enumeration + file content + source/env-directive resolution<br>
**Default paths**: per-user `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin`, `~/.zlogout` (under `$ZDOTDIR`), `~/.bash_profile`, `~/.bash_login`, `~/.bashrc`, `~/.bash_logout`, `~/.profile`, `~/.cshrc`, `~/.tcshrc`, `~/.login`, `~/.logout`; system-wide `/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`, `/etc/zlogout`, `/etc/bashrc`, `/etc/profile`, `/etc/csh.cshrc`, `/etc/csh.login`, `/etc/csh.logout`, `/etc/paths`, `/etc/paths.d/*`, `/etc/profile.d/*`, and `/etc/{zshrc,bashrc,…}_$TERM_PROGRAM` variants; plus any file reached via a `source`/`.` directive.<br>
**Source code**: `internal/modules/system/shell_startup_files.go`<br>
**Last updated**: 2026-11-09

## Description

### Evidence context

Shell startup files can hold commands for persistence. File content does not prove shell execution. Zsh options and `ZDOTDIR`, or Bash `BASH_ENV` and POSIX-shell `ENV`, can change which files a shell reads.[^3][^7][^8]

### What Kangal collects

Kangal reads system and user startup candidates and follows selected static references without executing commands. It does not model shell conditionals or inherited environment state. Reads stop at 640 KiB per file; reference following stops at depth 8 or 512 queued targets.

The separate `ZDOTDIR` lookup reads regular files of at most 512 KiB. It follows dotfile symlinks that point to regular files. Kangal adds a `file_errors` entry for a device, FIFO or larger file. Kangal keeps the previous directory for that lookup and does not parse incomplete bytes.

The final-component no-follow check does not protect every ancestor path or path-change race. Links keep metadata and queue their one-hop targets for other checks. A queued path does not prove that Kangal captured its content.

## Record kinds

The discriminator is `data.record_kind`.

### `file`

One startup candidate or referenced file. For a home that cannot be read, Kangal can emit one file record that lists candidates it could not inspect.

### `collection_error`

A home-discovery source failed. Kangal emits one record for each failed source: `dscl` (the directory service) or `/Users` (the listing of `/Users`). The record has `record_kind`, `source` and `error`. A `dscl` record also has `kind`, and a `/Users` record also has `path`. Collection continues with the homes that the other sources give.

### `status`

One summary after traversal and reference processing finish without an error. Cancellation or output failure can prevent it.

## Data formatting

- **File content** (`data.content_*`): present whenever content was successfully read. `content_sha1` and `content_size` accompany the content; records where content is intentionally not read (`read_error` set) carry no `content_*` fields. UTF-8 content (the normal case) is emitted verbatim in `content_raw`; non-UTF-8 content as `content_base64` with `content_binary: true`. Over the 640 KiB cap, `content_truncated: true` and the hash/content cover only the captured prefix.
- **Timestamps**: `event_time`, and `file.mod_time` / `file.birth_time`, are RFC3339Nano UTC.

## Field reference

### `event_time`

**Source:** Derived — source timestamp selection

File records use creation time, then modification time. Status, `collection_error`, home-error, and metadata-error records use collection time. File times do not prove when a command was added or executed.

### `event_time_desc`

**Source:** Derived — selected timestamp source

Names the source used for `event_time`.

### `data.source_type`

**Source:** Shell startup candidate, static reference, or collection result

Candidate source: `user_startup_file`, `system_startup_file`, `referenced_file`, or `collection_status`.

### `data.record_kind`

**Source:** Shell startup candidate, static reference, or collection result

`file`, `status` or `collection_error`.

### `data.source`

**Source:** Kangal derivation — home discovery

The failed source: `dscl` or `/Users`. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation — home discovery

The failure text of the failed source. For a `dscl` failure, it can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

### `data.kind`

**Source:** Kangal derivation — home discovery

How `dscl` failed: `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). Included only on `collection_error` records for `dscl`.

### `data.scope`

**Source:** Shell startup candidate, static reference, or collection result

`user` or `system`.

### `data.path`

**Source:** Shell startup candidate, static reference, or collection result

Candidate or referenced path. On a `collection_error` record for `/Users`, the path `/Users`.

### `data.canonical_source_path`

**Source:** Shell startup candidate, static reference, or collection result

Path used for deduplication. May be missing on metadata or home errors.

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

The directory-service account name of the home, when applicable. Not included for a home that only the file system gives.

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

Paths from source directives and environment assignments. A path does not prove target existence or capture. Not included when empty.

### `data.references_skipped`

**Source:** Kangal derivation — reference collection

Status only. Number of references that Kangal did not follow because of the reference-depth limit of 8.
This count includes source directives, environment references and symbolic-link targets.
A value above zero sets `partial` to `true`. Each affected file record keeps an `unresolved_references` entry.

### `data.unresolved_references`

**Source:** Shell startup candidate, static reference, or collection result

On file records, directives with unknown targets; each object has `directive`, `reason`, and `kind`. On status, the count of unresolved references. An unresolved reference does not prove that the target exists.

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

### `data.unchecked_files`

**Source:** Shell startup candidate, static reference, or collection result

Startup candidates that Kangal could not inspect after a home failure.

### `data.read_error`

**Source:** Shell startup candidate, static reference, or collection result

Reason content is unavailable. Included on failure.

### `data.file`

**Source:** Shell startup candidate, static reference, or collection result

Filesystem metadata. Not included on home-level or metadata failures.

### `data.file.path`

**Source:** Filesystem metadata

Path of the observed file. Included when `data.file` is available.

### `data.file.mode`

**Source:** Filesystem metadata

File mode bits. Included when `data.file` is available.

### `data.file.mod_time`

**Source:** Filesystem metadata

File modification time. Included when `data.file` is available.

### `data.file.owner_user`

**Source:** Filesystem metadata

Resolved file-owner account name. Included when `data.file` is available.

### `data.file.owner_group`

**Source:** Filesystem metadata

Resolved file-owner group name. Included when `data.file` is available.

### `data.file.hostname`

**Source:** Filesystem metadata

Host name for the metadata observation. Included when `data.file` is available.

### `data.file.size`

**Source:** Filesystem metadata

File size in bytes. Included when `data.file` is available.

### `data.file.uid`

**Source:** Filesystem metadata

Numeric file-owner user ID. Included when `data.file` is available.

### `data.file.gid`

**Source:** Filesystem metadata

Numeric file-owner group ID. Included when `data.file` is available.

### `data.file.birth_time`

**Source:** Filesystem metadata

File creation time, when available.

### `data.file.sha1`

**Source:** Filesystem metadata

SHA-1 of the captured content, when available.

### `data.file.symlink_target`

**Source:** Filesystem metadata

Literal link target, when available.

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

### `data.homes_scanned`

**Source:** Shell startup candidate, static reference, or collection result

Number of homes scanned. Status only.

### `data.homes_unreadable`

**Source:** Shell startup candidate, static reference, or collection result

Number of unreadable homes. Status only.

### `data.source_errors`

**Source:** Kangal derivation — home discovery

Status only. Included only when a home-discovery source fails. The map has one key for each failed source, `dscl` or `/Users`, and its value gives the failure. Kangal also emits a `collection_error` record for each failed source. Collection continues with the homes that the other sources give.

### `data.partial`

**Source:** Kangal derivation

Status only. Always included. `true` when the run surfaced a failure. These failures set it:

- `source_errors` is not empty.
- `source_issues` has a kind that sets `partial`.
- `file_errors` is not empty. An unreadable home also adds a `file_errors` entry.
- `truncated_files` is more than 0.
- `references_skipped` is more than 0.

Otherwise `false`.

### `data.accounts_skipped`

**Source:** Kangal derivation — home discovery

Status only. Always included. Count of directory-service accounts and home values that give no home. The causes are no home value, `/var/empty`, a relative path, or a path that does not exist. The home of the user that runs Kangal also counts when the account database gives an empty or relative home.

### `data.homes_skipped`

**Source:** Kangal derivation — home discovery

Status only. Always included. Count of `/Users` entries that are not homes: `/Users/Shared` and entries that are neither directories nor symlinks.

### `data.source_issues`

**Source:** Kangal derivation — home discovery

Status only. Not included when empty. List of home-discovery issues. Each issue has `kind`, `path` and `error`. `error` gives only failure text. A `shared_home` issue also has `account`.

`shared_home` and `home_without_account` do not set `partial`. The other kinds set `partial`, because Kangal did not read one or more homes.

See [Home discovery](../ARCHITECTURE.md#home-discovery) for the common issue kinds. An unnamed home has no `home_user`.

A failure to list `/Users` is not a `source_issues` entry. It is a failed source in `source_errors`.

The list keeps at most 256 issues. Kangal uses all issues for the counters and `partial`, including issues after the first 256.

### `data.source_issues_truncated`

**Source:** Kangal derivation — home discovery

Status only. Kangal sets this flag to `true` when the limit prevents it from adding an issue to `source_issues`.
This flag alone does not set `partial`.

### `data.system_roots_scanned`

**Source:** Shell startup candidate, static reference, or collection result

Number of system roots scanned. Status only.

### `data.user_files`

**Source:** Shell startup candidate, static reference, or collection result

Number of user files. Status only.

### `data.system_files`

**Source:** Shell startup candidate, static reference, or collection result

Number of system files. Status only.

### `data.referenced_files`

**Source:** Shell startup candidate, static reference, or collection result

Number of referenced files. Status only.

### `data.referenced_missing`

**Source:** Shell startup candidate, static reference, or collection result

Number of missing referenced targets. Status only.

### `data.dirs_scanned`

**Source:** Shell startup candidate, static reference, or collection result

Number of directories scanned. Status only.

### `data.dirs_absent`

**Source:** Shell startup candidate, static reference, or collection result

Number of absent directories. Status only.

### `data.subdirs_recursed`

**Source:** Shell startup candidate, static reference, or collection result

Number of subdirectories entered. Status only.

### `data.files_absent`

**Source:** Shell startup candidate, static reference, or collection result

Number of absent files. Status only.

### `data.unreadable_files`

**Source:** Shell startup candidate, static reference, or collection result

Number of unreadable files. Status only.

### `data.symlinks`

**Source:** Shell startup candidate, static reference, or collection result

Number of link entries. Status only.

### `data.symlink_dirs_followed`

**Source:** Shell startup candidate, static reference, or collection result

Number of configured link roots followed after target-directory checks. Status only.

### `data.non_regular_files`

**Source:** Shell startup candidate, static reference, or collection result

Number of non-regular files. Status only.

### `data.truncated_files`

**Source:** Shell startup candidate, static reference, or collection result

Number of files with capped content. Status only.

### `data.file_errors`

**Source:** Shell startup candidate, static reference, or collection result

Status only; not included when empty. Each object has string `path` and `error`. Directory links can be followed or rejected after checks.

### `data.unresolved_references[].directive`

**Source:** Source file directive

Directive whose target could not be resolved. File records only.

### `data.unresolved_references[].reason`

**Source:** Static reference parser

Reason the target could not be resolved. File records only.

### `data.unresolved_references[].kind`

**Source:** Static reference parser

Reference kind. File records only.

### `data.file_errors[].path`

**Source:** Collection result

Path for a status file error.

### `data.file_errors[].error`

**Source:** Collection result

Diagnostic for a status file error.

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
            "mode": "0644",
            "size": 77,
            "uid": 502,
            "gid": 20,
            "owner_user": "john.doe",
            "owner_group": "staff",
            "mod_time": "2025-10-20T12:19:04.970973378Z",
            "birth_time": "2025-10-20T12:19:04.954973298Z",
            "hostname": "john-mac"
        }
    }
}
```

## References

[^3]: [MITRE ATT&CK, T1546.004 – Event Triggered Execution: Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/)

[^7]: [Zsh manual, Startup/Shutdown Files](https://zsh.sourceforge.io/Doc/Release/Files.html#Startup_002fShutdown-Files) — `ZDOTDIR`, `RCS`, and `GLOBAL_RCS`.
[^8]: [GNU Bash manual, Bash Startup Files](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) — `BASH_ENV` and `ENV` conditions.
