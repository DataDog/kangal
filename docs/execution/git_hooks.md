---
alpha: true
---
# Git Hooks

**Category**: Execution<br>
**Evidence type**: Shared filesystem candidates, Git metadata, and hook scripts<br>
**Default paths**: `.git` candidates under `/`, selected home roots, and npm roots; then resolved Git config and hook paths<br>
**Source code**: `internal/modules/execution/git_hooks.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

Git hooks can run commands during Git operations.[^3] A hook file can show a possible execution path, but its existence does not prove execution.

### What Kangal collects

Kangal searches for repositories and collects hook files, configuration, metadata and hashes. It also reports unreadable paths and collection gaps. Bare repositories and `init.templateDir` templates are outside this search.

## Record kinds

This module uses `data.record_kind`.

### `repository`

One resolved repository, with its config model and hook counts.

### `hook`

One hook file or a placeholder for a hook path that could not be read.
Shared global and system hook directories are inventoried once by canonical path.

### `repo_resolve_error`

One `.git` candidate that could not be resolved. Its timestamp is a missing-time sentinel.

### `excluded_entry`

One `.git` candidate that work-tree deduplication left out by design. Its work tree is the same as the work tree of a repository that the module already collected. `data.path` and `source_path` are the path of the `.git` entry. `data.reason` tells why the module left it out. The record uses the status envelope and `collection_time (excluded entry)`. It does not make the status partial.

### `collection_error`

One failed source. `data.source` is `filesystem` for a failed stage of the filesystem stream of this module. `data.error` then starts with the stage: `acquire:` or `consume:`. `data.source` is `xcode-select` when the collector cannot read `/var/db/xcode_select_link` as a symlink. A "not exist" result is not a failure. `data.error` then starts with `readlink:` and `data.path` is the link path. The same text is in `source_errors` of the status record, under the same source name.

A prepare or walk failure of the shared walker has no `collection_error` record. The shared walker owns that failure. The status record has it in `source_errors["filesystem"]`, with the `prepare:` or `walk:` prefix, and `partial` is `true`.

### `collection_status`

The module writes the standard [status record](../ARCHITECTURE.md#status-record) as its last record.

This module adds:

- The shared walker fields: `source_roots`, `source_entries`, `source_directories`, `routed_candidates`, `pruned_directories`, `symlinks_excluded`, `mount_boundaries_not_descended`, `firmlink_duplicates_not_descended`, `queue_capacity`, `backpressure_events` and `backpressure_duration_ms`. In a combined filesystem run, the source counters describe the one shared walk, not only Git.
- `candidates_count`: `.git` candidates that the module started to process.
- `evidence_emitted`: `repository`, `hook` and `repo_resolve_error` records written.
- `repositories_emitted`, `hooks_emitted`: records written of each kind.
- `resolve_errors`: `repo_resolve_error` records written.
- `observation_errors`: candidates whose shared observation has an error.
- `duplicate_repositories_excluded`: `excluded_entry` records written. Each one is a candidate that work-tree deduplication left out.
- `parser_errors`: the sum of the parser counters below.
- `hook_read_errors`, `hook_directory_errors`, `modules_walk_errors`: the sums of `hooks_read_error_count`, `hooks_dir_read_error_count` and `modules_walk_error_count` of the repository records.
- `config_truncated_skipped`: repository records with `core_hooks_path_config_truncated: true`.
- `config_errors`: repository records with `core_hooks_path_config_error: true`.
- `config_file_errors`: repository records with `config_file_issues`.
- `commondir_errors`: repositories whose `commondir` the collector cannot read or validate.
- `shared_hook_read_errors`: read or not-directory failures of shared global or system `core.hooksPath` records. One placeholder adds at most one failure.
- `hook_symlink_read_errors`: hook records with content but without the symlink text.
- `default_git_install`: the Apple Git installation that the `core_hooks_path_*` fields of the run use, `apple_xcode` or `apple_clt`. See [System config per Git installation](#system-config-per-git-installation). The field is not present when the run stops before the system config read.
- Issues of kind `system_config` in `source_issues`: one for each open, read or presence-check failure of a system config file or installation path. The status record has them also when no repository record exists.

The `symlinks_excluded` counter does not make the status partial.

## Data formatting

- **Record schema**: The module emits `repository`, `hook`,
  `repo_resolve_error`, `excluded_entry`, `collection_error`, and `collection_status` record types. A resolved
  repository has one **repository** record plus one **hook** record per
  inventoried hook, including placeholder rows. Hook records correlate back to
  their repository record through **`repository_path`** (plus
  `repository_name`, `git_dir`, and `discovery_root`). The repository record's
  **`hook_count`** is the exact number of hook records emitted for it.
- **Timestamps**: A hook record's `event_time` is that hook's own logical time. It is `max(mtime, birth_time)` when macOS birth time is available, otherwise mtime. The repository record's `event_time` is the aggregate: the latest hook logical time, else the `$GIT_DIR` or work tree mtime. Nested `data.file.mod_time` / `birth_time` use UTC **RFC3339Nano**. When birth time is later than mtime, the file map can have `logical_max_time` / `logical_max_time_ns` for triage. The file map also has integer **nanoseconds** (`mod_time_ns`, `birth_time_ns`).
- **File mode**: `file.mode` is Go’s `FileMode.String()` (e.g. `-rwxr-xr-x`); `file.mode_perm` is the permission bits in octal (e.g. `0755`).
- **Hashes**: `sha1` is lowercase **hex** over the **entire** hook file. The module reads the file in a **streaming**, **uncapped** pass. Thus the digest is canonical and matches an external `sha1sum` / threat-intel IOC feed. SHA-1 gives speed and broad IOC-feed matchability. The digest is at the top level of the hook record (**`data.sha1`**), not in the nested `file` map. It is present when the module read the file. It is absent only on `read_error`.
- **Preview**: The module captures the bodies of successfully read non-binary hooks. `content_preview` is the **full hook body up to a 256 KiB read window** (`maxHookPreviewBytes`). It is omitted when empty. `shebang` is omitted when absent. `preview_truncated` is set when the body exceeds the read window or the encoded-size guard trims it. It is omitted when false. `is_binary` comes from the first-read buffer. It is set when the buffer contains a NUL byte or invalid UTF-8. Then the module suppresses textual `content_preview` / `shebang` for that hook. Each hook record is its own Datadog entry with a ~1 MiB hard limit. Thus an **encoded-size guard** (`maxHookRecordEncodedBytes`, 920 KiB) trims or drops `content_preview` after JSON escaping, so that the record fits. Then `content_preview_size_capped` is set with `preview_truncated`. The `sha1` is always the full-file digest, also when the guard trims the preview.
- **Errors**: The module inventories every regular file in a hook directory, regardless of the execute bit. This includes `*.sample` templates, marked `is_sample: true` and `active_by_git: false`. Non-executable rows carry `executable: false` and `active_by_git: false`. A hook file can fail to read after `stat`. Then its hook record includes `read_error` and omits `sha1` and the content-derived fields of the nested `file` map. Also, **`data.hooks_read_error_count`** on the repository record increases. If the module cannot stat an entry, the hook record also carries **`executable_unknown: true`** and uncertainty reasons. A whole hooks **directory** can be unreadable, fail `stat`, or be present but not a directory. Then the module emits a placeholder `hook` record and increments **`data.hooks_dir_read_error_count`**. The placeholder carries `hook_dir`, `hook_source`, `active_by_git`, and either `read_error` or `not_directory`. During submodule hook discovery, a path under `$GIT_DIR/modules/` can fail the walk or the validation. Then the module emits a placeholder `hook` record and increments **`data.modules_walk_error_count`**. This placeholder carries `hook_dir`, `hook_source`, `active_by_git`, and `walk_error` or `not_directory`. `hooks_executable_count` does not count placeholder kinds. Shared-walker coverage and pressure appear in the **`collection_status`** record. A repository whose `$GIT_DIR` could not be resolved is reported as a **placeholder record** (`data.record_kind` = `repo_resolve_error`). It carries `resolve_stage`, `resolve_error`, and the complete candidate observation. Git-owned parsing and validation failures are logged at **`Debug`**. Provider failures remain durable status evidence, but this module does not always log them.

**Relative hook paths**

The collector resolves every relative `core.hooksPath` against the work tree.
Git instead uses the hook execution directory: usually the work tree, or `$GIT_DIR` for a bare repository.[^3][^4]
Git also uses `$GIT_DIR` for `pre-receive`, `update`, `post-receive`, `post-update`, and `push-to-checkout`.[^3]
For these hooks, a relative value can make `core_hooks_path_resolved` and `active_by_git` be different from Git's path and behaviour.
The collector does not emit a separate uncertainty reason for this difference.

## Field reference

### `module`

**Source:** Derived — module registration

Always `git_hooks`.

### `category`

**Source:** Derived — module registration

Always `execution`.

### `collection_id`

**Source:** Derived — collection run

Populated by the collector runtime when present; ties records from one `kangal collect` invocation.

### `hostname`

**Source:** Derived — `os.Hostname()`

Host where collection ran. Empty string if hostname lookup fails.

### `username`

**Source:** Derived — file/work-tree ownership

On a **repository** record, the owner of the **working tree** root directory (resolved from its UID via the system user database). On a **hook** record, the owner of the **hook file** itself, falling back to the work-tree owner when the hook's owner cannot be determined. Used for attribution on multi-user systems.

### `collected`

**Source:** Derived — wall clock

UTC time when the record was built.

### `event_time`

**Source:** Derived — varies by `record_kind`

UTC timestamp for timeline correlation. On a **hook** record it is that hook's **own** logical time. For a real hook, it is `max(mtime, birth_time)` when macOS birth time is available, otherwise mtime. For placeholder rows, it is the best-effort time that **`event_time_desc`** describes, for example hook directory mtime or hook entry `lstat` time. On a **repository** record it is the **aggregate**. This is the latest hook logical time among the hook records of that repository. Else it is the `git_dir` stat mtime, then the work tree root mtime. `repo_resolve_error` records use the zero-time sentinel `0001-01-01T00:00:00Z`. Do not include this value in artifact timelines. A `collection_status` or `collection_error` record uses collection time.

### `event_time_desc`

**Source:** Derived — varies by `record_kind` / row kind

Human-readable description of how **`event_time`** was derived. On a **repository** record it is fixed: `"latest hook logical time (max of mtime and birth time), else git directory or work tree mtime"`. On a **hook** record it varies by row kind, taking exactly one of:

- real hook — `"hook logical time (max of mtime and birth time)"`
- directory-unreadable placeholder — `"hook directory mtime (hook directory unreadable; no per-file time available)"`
- read-error entry placeholder — `"best-effort lstat time of hook entry (file unreadable)"`
- non-regular entry — `"hook entry logical time (non-regular entry; max of mtime and birth time)"`
- submodule walk-error placeholder — `"hook directory or entry mtime (submodule hook tree walk failed; no per-file time available)"`

### `source_path`

**Source:** Filesystem — record-specific path

On a **repository** record, the absolute path to the checkout directory (the **working tree** root, parent of the `.git` entry). On a **hook** record, the path the hook is keyed on: **`hook_path`** for a real hook, or **`hook_dir`** for a directory/walk placeholder. A `collection_status` record has no artifact source path. A `collection_error` record has the failed path when one is known.

### `tool`

**Source:** Derived

Always `kangal`.

### `tool_version`

**Source:** Derived — build metadata

Kangal binary version string.

The `data` fields below are grouped by record type. **Correlation fields** (**`repository_name`**, **`repository_path`**, **`git_dir`**, **`discovery_root`**) appear on **both** the repository record and every hook record. Thus a hook record joins back to its repository record on **`repository_path`**. These fields are documented one time, under the repository record.

### `data.record_kind`

**Source:** Derived — record discriminator

`"repository"` on a repository summary record. The full set of values the module emits is `repository`, `hook`, `repo_resolve_error`, `excluded_entry`, `collection_error`, and `collection_status`.

**hook record (`record_kind: hook`)**

`"hook"` on a per-hook record (real hooks and placeholder rows alike).

**collection_status conditions**

Check `partial`, `source_errors`, and the parser counters before you interpret zero hook records. Cancellation and a failed source still write the status record. Only an output failure stops the module without it.

### `data.repository_name`

**Source:** Derived — `filepath.Base(repository_path)`

Short label for the repo (directory name of the work tree). Also present on every hook record for correlation.

### `data.repository_path`

**Source:** Filesystem — work tree root

Absolute, cleaned path to the working tree. Also present on every hook record, and is the **join key** between a hook record and its repository record.

### `data.hook_count`

**Source:** Derived — count of emitted hook records

Exact number of **`hook`** records emitted for this repository, **including** placeholder rows (read-error entries, directory placeholders, non-regular entries, and submodule walk-error placeholders). A consumer can use it to confirm it received every hook record for the repo. `0` when the repository has no hooks (only the repository record is emitted).

These counters live on the **repository** record and summarize the hook records emitted for that repository. Each is omitted when zero (except `hooks_executable_count`, which is always present).

<span id="git-directory-resolution"></span>

### `data.git_dir`

**Source:** Filesystem — resolved Git directory

Absolute path to `$GIT_DIR` after resolving a `.git` file pointer, with **`filepath.EvalSymlinks`** applied when possible so the value matches the canonical filesystem location. Linked worktrees pointing at `.git/worktrees/...` are normalized to the parent `.git` so submodule `modules/*/hooks` and main `hooks` align with a real Git layout. Also present on every hook record for correlation.

### `data.hooks_base_dir`

**Source:** Filesystem — effective hook search root

Directory used to resolve `hooks/` and `modules/` (after **`commondir`** when that layout points at a shared Git directory). May differ from `git_dir` when `commondir` redirects to `$GIT_COMMON_DIR`. Symlinks are resolved when possible for stable paths.

### `data.commondir_error`

**Source:** Derived — `commondir` resolution failure

The collector writes this field when a **`commondir`** file exists but the collector cannot use its target. The collector then does **not** fall back to the local `.git` without a sign.
There are two cases:

- The `commondir` file is unreadable, empty, a symlink, a FIFO or another non-regular file. Then `hooks_base_dir` stays the local `git_dir`.
- The collector cannot validate the expected layout (`hooks/`, `modules/` or `config`) of the target, for example because the common directory is unreadable (EACCES). Then `hooks_base_dir` is the target, and **`commondir_common_path`** names it.

The collector reads at most **`maxCommondirBytes`** (4 KiB) of the `commondir` file. A `commondir` file holds one path, and 4 KiB is much more than `PATH_MAX`.
An oversized `commondir` file gives this field, and `hooks_base_dir` stays the local `git_dir`. The collector does not use a truncated path.
The value is the Go error text. The field is not present when `commondir` does not exist or its target is valid.
The collector also writes a **`Debug`** log, because hooks under the common directory can be missing from the results.

### `data.commondir_common_path`

**Source:** Derived — parsed `commondir` target

Present only with **`commondir_error`**, when the `commondir` file parsed to a target directory that the module could not validate. It is the **`filepath.EvalSymlinks`**-resolved path that the module used as **`hooks_base_dir`** anyway. The redirect was explicitly requested, so the module honours it and does not drop it. Omitted otherwise.

### `data.core_hooks_path_raw`

**Source:** Filesystem — parsed config value

The effective `hooksPath` assignment in `[core]` from the **winning** scope (see **`core_hooks_path_scope`** / **`core_hooks_path_config_origin`**) after the repo-local > global > system merge. The parser has decoded the value. The field is not present when no usable non-empty value wins.
A lower-scope value can remain with an error flag from a higher scope.

### `data.core_hooks_path_resolved`

**Source:** Derived — absolute hooks directory

Absolute path after the collector resolves a relative `core.hooksPath` against the **work tree**. Then the collector applies **`filepath.EvalSymlinks`** when possible. Thus the path matches the canonical directory that **`default_hooks`** deduplication uses. A `hooksPath` symlink that points at `$GIT_DIR/hooks` does not emit duplicate hook rows. The path can name a missing, unreadable, or non-directory target. The module shows those explicit configured candidates as `core_hooks_path` placeholder rows. Not present when unset, empty, or disabled with `/dev/null`.

### `data.core_hooks_path_config_truncated`

**Source:** Derived — boolean

`true` when the module **could not read completely** a consulted `config` file while it looked for `core.hooksPath`. This applies to all scopes: system, global, or repository-local. These cases set the flag:

- the file exceeded the **256 MiB** total-bytes DoS backstop;
- a physical or continued logical config line exceeded **1 MiB** (`bufio.ErrTooLong` for physical lines);
- the file **exists but could not be opened** (for example, `EACCES` on a mode-000 `config`); or
- a **mid-scan read error** stopped the scan before EOF.

Git config is **last-value-wins**, and higher-precedence scopes override lower ones. Thus a truncated scan makes the **effective** `core.hooksPath` unknown. A value can be past the cut, anywhere in an unreadable file, or in a truncated higher-precedence scope. Such a value is invisible. A later value can also override any `hooksPath` in the read portion. The module sets the flag conservatively when the truncated file is at or above the precedence of the winning scope. Thus the flag warns that the **absence** of `core_hooks_path_*` fields is **not** definitive. Any present value is also **not** definitive. When this flag is `true`, recognised and executable `default_hooks` and `core_hooks_path` hook rows also have **`active_by_git_uncertain`** (see that field). In particular, a present **`hooks_disabled_by_core_hooks_path`** is itself **non-definitive**. A hidden later value past the cut can override the disable, for example an early `core.hooksPath = /dev/null`. Omitted when the module read the config completely, the normal case for real, small config files.

### `data.core_hooks_path_config_error`

**Source:** Derived — boolean

The value is `true` when the winning or a higher config scope has a `hooksPath` error.
An error is a malformed `hooksPath` value, or a config path whose target is a FIFO, directory or other non-regular file.
The collector follows a symlinked config path, as Git does.
The collector does not read a non-regular target, so the value that Git reads stays unknown.
For a usable repo-local winner, this flag does not include lower-scope errors.
A failed check of a Git installation path, other than "not exist", is also an error.
See `config_file_issues` for the path and error text of each issue.
A usable system or global value can remain in `core_hooks_path_raw` and `core_hooks_path_resolved` with a higher-scope error.
An error in one file does not remove a value from a different file of the same scope.
For example, a FIFO at `$GIT_DIR/config` does not remove the `$GIT_COMMON_DIR/config` value.
The collector keeps that value, sets this flag, and lists the directory.
Recognised executable rows then carry `active_by_git_uncertain` with reason `core_hooks_path_config_error`.

This is collector behaviour, not proof that Git accepts the same configuration.
The field is not present when no applicable parse error exists.

### `data.core_hooks_path_defined`

**Source:** Derived — boolean

`true` when a usable non-empty value wins from system, global, or repo-local config.
The value can disable hooks with `/dev/null`. The collector treats an empty value as undefined.

### `data.core_hooks_path_config_origin`

**Source:** Filesystem — path string

The value is the absolute path to the `config` file that supplied the winning `core.hooksPath` value.
A repo-local value wins over a global value, and a global value wins over a system value.
For **`repo_local`**, the path is `$GIT_DIR/config` or `$GIT_COMMON_DIR/config`.
For **`global`**, the path is `<owner-home>/.config/git/config` or `<owner-home>/.gitconfig`.
For **`system`**, the path is a system file of Apple Git, the default `git` on macOS.
See [System config per Git installation](#system-config-per-git-installation).
The field is not present when `core.hooksPath` is not defined in any consulted scope.
Use the directory join described in [Shared global/system hook records](#shared-globalsystem-corehookspath-hook-records).

<span id="system-config-per-git-installation"></span>

**System config per Git installation**

Each Git installation on macOS reads its own system config files.
The collector evaluates the files of each installation separately, so one installation's value does not hide the value of another installation.
In each installation, the last file that sets `core.hooksPath` wins, as in Git.

| Installation | System config files, in read order |
|---|---|
| `apple_xcode` | `/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig`, then `/etc/gitconfig` |
| `apple_clt` | `/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig`, then `/etc/gitconfig` |
| `homebrew_arm64` | `/opt/homebrew/etc/gitconfig` |
| `homebrew_x86_64` | `/usr/local/etc/gitconfig` |

Git shows the scope of the `usr/share/git-core/gitconfig` file as `unknown`.
The collector reports this file with scope `system`, because Git reads it before `/etc/gitconfig`.
The collector lists an Apple installation only when its developer directory exists, or when it is the default installation.
The collector always evaluates the two Homebrew installations.
A Homebrew installation is present when its `git` binary or its `gitconfig` path exists.
A failed check other than "not exist" also counts as present, with an entry in `config_file_issues`.
The binaries are `/opt/homebrew/bin/git` for `homebrew_arm64` and `/usr/local/bin/git` for `homebrew_x86_64`.
The collector checks the binary with `lstat` only. It never runs the binary.

The `core_hooks_path_*` fields use the default Apple Git installation.
The collector selects the default installation from the selected developer directory:

1. If the symlink `/var/db/xcode_select_link` exists, the collector uses its target. It reads the link and does not follow it further.
2. Otherwise, the collector uses Xcode if `/Applications/Xcode.app/Contents/Developer` exists.
3. Otherwise, the collector uses the Command Line Tools.

A link target that is not the Command Line Tools developer directory is an Xcode developer directory, with installation name `apple_xcode`.
The collector then reads `<target>/usr/share/git-core/gitconfig`, then `/etc/gitconfig`, in read order.
If this target is not `/Applications/Xcode.app/Contents/Developer`, the collector adds it as one more `apple_xcode` entry.
When the value comes from the `usr/share/git-core/gitconfig` file, `config_origin` identifies each `apple_xcode` entry.
When the value comes from `/etc/gitconfig`, the two entries are identical, because both read the same file.
Then the array order identifies them: the selected Xcode entry is the last Apple entry.
The `default_git_install` field of the `collection_status` record names the default installation.
The values of all installations are in `core_hooks_path_system_candidates`.
When no repo-local or global value wins, a truncated or invalid system file of a different installation also sets the repository flags.
These flags are `core_hooks_path_config_truncated` and `core_hooks_path_config_error`.
This file does not change the winning value.
The affected hook rows carry the uncertainty reason `system_config_differs_by_git_install` in two cases.
In the first case, the present installations have different system values.
In the second case, the system file of one installation is truncated or invalid.
Environment variables, for example `GIT_CONFIG_SYSTEM` or `DEVELOPER_DIR`, do not change which files the collector reads.

### `data.core_hooks_path_system_candidates`

**Source:** Filesystem — parsed system config values

The field is an array with one object for each Git installation whose system config sets `core.hooksPath`.
The array also has an object for each installation with a truncated or invalid system file, or with an entry in `config_file_issues`.
This is also true when that installation sets no value.
For example, a failed `readlink` or a dangling symlink alone adds an object.
The order is `apple_xcode`, `apple_clt`, the selected Xcode if it is a different developer directory, `homebrew_arm64`, then `homebrew_x86_64`.
Each object has these keys:

- `git_install`: the installation name, from the table in [System config per Git installation](#system-config-per-git-installation).
- `config_origin`: the absolute path to the file that supplied the value. The key is not present when the installation sets no value.
- `config_symlink_target`: the link text of `config_origin`, when `config_origin` is a symlink. The collector reads one level and does not validate it again.
- `raw`: the decoded value, at full length. The key is not present when the installation sets no value.
- `resolved`: the absolute directory, with relative values resolved against the work tree. The key is not present when the value is empty or `/dev/null`.
- `config_truncated`: `true` when a system file of this installation was not read completely. The key is present only when it is `true`.
- `config_error`: `true` when a system file of this installation has a `hooksPath` error, or when a check of an installation path failed. The key is present only when it is `true`.
- `config_file_issues`: the issues of the system files and installation paths of this installation, with the same shape as the repository `config_file_issues` field.

The winning scope does not change whether the field is present.
A repo-local or global value overrides every candidate for that repository.
The field is not present when no installation sets `core.hooksPath`, is truncated or invalid, or has an issue.

### `data.config_file_issues`

**Source:** Filesystem — config open and read errors

The field is an array with one object for each issue with a consulted config file.
The collector includes files from every scope and every Git installation.
The winning scope does not change which files the field includes.
An issue is a FIFO, a directory or another non-regular target, a failed open or read, a failed `readlink`, or a dangling symlink.
A malformed `core.hooksPath` line is also an issue.
A scan that stops at the byte limit or the line limit is also an issue.
A failed check of a Git installation path, other than "not exist", is also an issue.
The collector then counts that installation as present, with a config error.
For every issue of a symlinked config file, the error text includes the symlink target.
Each object has these keys:

- `path`: the config path that the collector opened, or the Git installation path that it checked.
- `error`: the Go error text.

A missing file is not an issue, unless the path is a dangling symlink.
The field is not present when no consulted file or installation path has an issue.

### `data.core_hooks_path_config_symlink_target`

**Source:** Filesystem — `readlink` on the config origin

The value is the link text of `core_hooks_path_config_origin`, when that path is a symlink.
The collector follows the link to read the config, as Git does.
The collector reads the link text one level and does not validate it again.
Shared hook records carry this field next to their `core_hooks_path_config_origin`.
The field is not present when the config origin is not a symlink.

### `data.core_hooks_path_scope`

**Source:** Derived — winning config scope

The config scope whose `[core] hooksPath` value **won** the repo-local > global > system precedence merge: one of **`repo_local`**, **`global`**, or **`system`**. Emitted **only when `core.hooksPath` is actually defined** in at least one consulted scope. It is absent when no scope sets the key. The other `core_hooks_path_*` fields (**`core_hooks_path_raw`**, **`core_hooks_path_resolved`**, **`core_hooks_path_config_origin`**) reflect that winning scope. To know which scopes were *consulted* (vs. which one won), see **`core_hooks_path_scopes_searched`**. Use this field with the **`active_by_git_uncertain_reasons`** reason **`config_includes_env_not_evaluated`**. Together they show whether Git will definitely execute a reported hook path on that host. The module does not read environment, `include`/`includeIf`, and per-worktree config.

### `data.core_hooks_path_scopes_searched`

**Source:** Derived — string array

The config scopes the module actually consulted while it resolved the effective `core.hooksPath`, in precedence order (lowest to highest), for example `["system","global","repo_local"]`. **Always present** on repository records, whether or not `core.hooksPath` is defined. **`global`** is **omitted** when the module could not resolve the home directory of the work-tree owner. Then the array is `["system","repo_local"]`. The **`Debug`** log in [Git directory resolution](#git-directory-resolution) makes that gap auditable. This field is an honest record of what the module examined.

### `data.hooks_disabled_by_core_hooks_path`

**Source:** Derived — boolean

`true` when the effective `core.hooksPath` is `/dev/null` (or the platform `os.DevNull`), meaning Git does not run hooks from the default `$GIT_DIR/hooks` path.

### `data.discovery_root`

**Source:** Derived — walk configuration

The search root directory whose walk produced this repository (useful when overlapping roots are scanned). Also present on every hook record for correlation.

### `data.discovery_root_canonical`

**Source:** Derived — `filepath.EvalSymlinks` on the scan root

Present only when it differs from the absolute **`discovery_root`** string: the **`filepath.EvalSymlinks`**-resolved form of the scan root (e.g. the scan root was itself a symlink).

### `data.filesystem_observation`

**Source:** Shared Darwin filesystem provider — routed `.git` seed

The complete immutable observation for the `.git` candidate that produced this
repository. It includes the discovery root, unresolved candidate path, name,
entry type, matched interests, best-effort link text, and observation error.
Its nested `metadata` map contains the metadata source and every standard key.
An unavailable metadata value is `null`; a returned zero remains `0`. The same field is present on a
`repo_resolve_error` record. It is not copied to derived hook records because
their evidence is the hook path and their own `file` metadata, not the `.git`
seed.

**repository record (`record_kind: repository`)**

All metadata keys exist. An unavailable value is `null`; an available zero stays `0`.
`stat_generation` and `write_generation` describe different counters. Do not substitute one for the other.

### `data.filesystem_observation.root`

**Source:** Kangal record construction

Shared provider: configured discovery root

### `data.filesystem_observation.path`

**Source:** Kangal record construction

Shared provider: absolute candidate path without target resolution

### `data.filesystem_observation.name`

**Source:** Kangal record construction

Shared provider: final path component

### `data.filesystem_observation.entry_type`

**Source:** Kangal record construction

Shared provider: Go file-mode type string

### `data.filesystem_observation.entry_type_raw`

**Source:** Kangal record construction

Shared provider: Go file-mode type bits; not a native stat mode

### `data.filesystem_observation.interests`

**Source:** Kangal record construction

Shared provider: matching module interests

### `data.filesystem_observation.symlink_target`

**Source:** Kangal record construction

Shared provider: link text; null for a non-link, empty string if link text was not read

### `data.filesystem_observation.observation_error`

**Source:** Kangal record construction

Shared provider: error text, or null when no error was recorded

### `data.filesystem_observation.metadata`

**Source:** Kangal record construction

Shared provider: fixed metadata map described below

### `data.filesystem_observation.metadata.source`

**Source:** Kangal record construction

Metadata provider name

### `data.filesystem_observation.metadata.device`

**Source:** Kangal record construction

Source device ID; bulk reads use the physical backing device, which can have a different ID from logical APFS stat devices

### `data.filesystem_observation.metadata.inode`

**Source:** Kangal record construction

Source inode number

### `data.filesystem_observation.metadata.stat_generation`

**Source:** Kangal record construction

Native stat generation; not the bulk write generation

### `data.filesystem_observation.metadata.write_generation`

**Source:** Kangal record construction

Bulk ATTR_CMN_GEN_COUNT; zero from that attribute is unavailable

### `data.filesystem_observation.metadata.object_type`

**Source:** Kangal record construction

Darwin vnode type

### `data.filesystem_observation.metadata.access_mask`

**Source:** Kangal record construction

Source permissions without type bits

### `data.filesystem_observation.metadata.mode`

**Source:** Kangal record construction

Native stat mode with type and permission bits; not Go FileMode bits

### `data.filesystem_observation.metadata.link_count`

**Source:** Kangal record construction

Source link count; bulk directory link counts can be different from stat.st_nlink

### `data.filesystem_observation.metadata.uid`

**Source:** Kangal record construction

Source owner UID

### `data.filesystem_observation.metadata.gid`

**Source:** Kangal record construction

Source group GID

### `data.filesystem_observation.metadata.logical_size`

**Source:** Kangal record construction

Source logical byte size

### `data.filesystem_observation.metadata.flags`

**Source:** Kangal record construction

Source file flags

### `data.filesystem_observation.metadata.atime_sec`

**Source:** Kangal record construction

Access time: Unix seconds

### `data.filesystem_observation.metadata.atime_nsec`

**Source:** Kangal record construction

Access time: nanosecond component

### `data.filesystem_observation.metadata.atime_formatted`

**Source:** Kangal record construction

Access time: UTC RFC3339Nano

### `data.filesystem_observation.metadata.mtime_sec`

**Source:** Kangal record construction

Modification time: Unix seconds

### `data.filesystem_observation.metadata.mtime_nsec`

**Source:** Kangal record construction

Modification time: nanosecond component

### `data.filesystem_observation.metadata.mtime_formatted`

**Source:** Kangal record construction

Modification time: UTC RFC3339Nano

### `data.filesystem_observation.metadata.ctime_sec`

**Source:** Kangal record construction

Metadata change time: Unix seconds

### `data.filesystem_observation.metadata.ctime_nsec`

**Source:** Kangal record construction

Metadata change time: nanosecond component

### `data.filesystem_observation.metadata.ctime_formatted`

**Source:** Kangal record construction

Metadata change time: UTC RFC3339Nano

### `data.filesystem_observation.metadata.btime_sec`

**Source:** Kangal record construction

Birth time: Unix seconds

### `data.filesystem_observation.metadata.btime_nsec`

**Source:** Kangal record construction

Birth time: nanosecond component

### `data.filesystem_observation.metadata.btime_formatted`

**Source:** Kangal record construction

Birth time: UTC RFC3339Nano

### `data.hook_name`

**Source:** Filesystem — hook basename

e.g. `pre-commit`, `post-checkout`.

### `data.hook_entry_path`

**Source:** Filesystem — enumerated hook directory entry

Absolute path to the hook directory entry before resolving the hook entry itself as a symlink. The parent Git directory path is still canonicalized consistently with `git_dir` / `hooks_base_dir`. Present on per-hook rows and non-regular/stat-error hook-entry placeholders; omitted on whole-directory placeholders that have only `hook_dir`.

### `data.hook_path`

**Source:** Filesystem — absolute path to the hook file

Canonical path (`filepath.EvalSymlinks` when possible). For a symlinked hook, this is the resolved target path, while **`hook_entry_path`** keeps the symlink entry path Git dispatches on.

<span id="shared-globalsystem-corehookspath-hook-records"></span>

### `data.hook_source`

**Source:** Derived — enumeration bucket

One of `default_hooks` (repository `hooks/` under **`hooks_base_dir`**), `core_hooks_path` (resolved **`core.hooksPath`** directory), or `submodule_hooks` (under `modules/**/hooks`).

Each hook is emitted as its own top-level JSONL record. Real-hook records carry the fields and a nested **`file`** map. Placeholder records carry a subset of the fields. [Diagnostic and placeholder records](#diagnostic-and-placeholder-records) describes them. They are read-error entries, unreadable, missing or non-directory hook directories, non-regular entries, and unwalkable submodule hook trees. Hooks come from **`$GIT_DIR/hooks`** (or `$GIT_COMMON_DIR/hooks` after commondir), **`core.hooksPath`** when configured, and **`modules/**/hooks`**. The module inventories **every regular file** (or symlink to one), regardless of the execute bit. Thus a hooks directory of staged payloads is never silently empty. Each real-hook record carries **`executable`** (`true`/`false`). The module also inventories `*.sample` template files. It marks them **`is_sample: true`** / **`active_by_git: false`**, because Git never runs them. The repository record counts them in **`hooks_sample_count`**. Use **`active_by_git`** with **`hook_source`** to find persistence under a superseded default `hooks/` directory. Use **`executable`** to tell a runnable hook from an inert staged file. Most hook records also carry the correlation fields **`repository_name`**, **`repository_path`**, **`git_dir`**, and **`discovery_root`** (documented above). Thus they join back to a repository record on **`repository_path`**. The exception is a hook from a **shared global/system `core.hooksPath`** directory. Many repositories share that one directory. Thus those records **omit** `repository_path` / `repository_name` / `git_dir`. They carry **`core_hooks_path_scope`** and **`core_hooks_path_config_origin`** instead. Repositories join to them by resolved-path equality on **`core_hooks_path_resolved`**. See [Shared global/system `core.hooksPath` hook records](#shared-globalsystem-corehookspath-hook-records).

A `core.hooksPath` set in **global** or **system** config points at a directory that **every repository** of that scope shares. An example is a fleet-wide `/usr/local/dd/global_hooks`. Thus the module uses an **"inventory once, repositories reference it"** model. It does not scan and hash that directory again for each affected repository:

- The shared directory is **scanned and inventoried exactly once per run**, deduplicated by resolved path. Its hooks are emitted as ordinary **`record_kind: "hook"`** records.
- Each shared hook record carries these fields: **`hook_source: "core_hooks_path"`**, **`core_hooks_path_scope`** (`global` / `system`), **`core_hooks_path_config_origin`** (the config file that set the path) and **`discovery_root`**. It also carries the usual `hook_name` / `hook_path` / `sha1` / `executable` / `active_by_git` / `active_by_git_uncertain` (`["config_includes_env_not_evaluated"]`) fields, and the nested **`file`** map.
- They **omit** the per-repository correlation fields **`repository_path`** / **`repository_name`** / **`git_dir`**, because one such record applies to many repositories. Their envelope **`source_path`** is the `hook_path`, **`event_time`** is that hook's own logical time, and **`username`** is the hook **file's** owner.

When no repo-local or global value wins, the collector lists the directory of each entry in `core_hooks_path_system_candidates`.
So the system hooks directory of each Git installation gets shared hook records.
The `core_hooks_path_config_origin` of such a record is the file of that installation.
Its `active_by_git` value is for the Git installation that reads that file.

Join a repository's `core_hooks_path_resolved` to the parent directory of a shared hook's `hook_entry_path`.
To find the hooks of a different installation, join each candidate `resolved` value the same way.
For a whole-directory placeholder, join to `hook_dir`. Do not use the parent of `hook_path`: a symlink target can be elsewhere.

The shared record's scope and config origin identify the first inventory trigger.
They can be different from those of another repository that references the same canonical directory. Do not require scope or origin equality for this join.
A repo-local `core.hooksPath` remains inventoried per repository with its repository fields.

A shared hooksPath directory can be **missing, unreadable, or not a directory**. Then the module emits **one deduped placeholder `hook` record** for it and logs the failure at **`Debug`**. The placeholder carries `read_error` / `not_directory`, `hook_source: core_hooks_path`, `core_hooks_path_scope`, and `core_hooks_path_config_origin`. Thus the shared path is auditable when the module cannot read it. There is no placeholder for each referencing repository.

### `data.active_by_git`

**Source:** Derived — Git effective-path model

`true` when Git would execute a hook at this path under the **config model** of the module. That model merges system, global and repository-local `core.hooksPath` in Git precedence order: repo-local > global > system, last-wins. All of these conditions must hold:

- The file is **executable**.
- The **directory** of the hook is active. Default `hooks/` files are inactive if the effective **`core.hooksPath`** (from any scope) redirects to another directory or to **`/dev/null`**. For triage, files under the resolved **`core.hooksPath`** directory and under **`modules/**/hooks`** are active. Submodule hook paths remain an execution surface per the Git layout.
- The **basename of the hook is one of the defined Git hook names** ([githooks(5)](https://git-scm.com/docs/githooks)).

An executable with a non-standard name (for example, `backdoor`) still has its own hook record with its `hook_source`. But `active_by_git` is `false`, because Git never invokes that name. Name matching is case-insensitive, to stay correct on case-insensitive APFS volumes. This field does **not** include worktree-specific config (`config.worktree`). It also does not include environment-provided config (`GIT_CONFIG_*`, `-c core.hooksPath=`) or `include` / `includeIf` config. The **`config_includes_env_not_evaluated`** uncertainty reason shows that residual gap. See **`core_hooks_path_scope`**, **`core_hooks_path_scopes_searched`**, and **`active_by_git_uncertain_reasons`**.

### `data.active_by_git_uncertain`

**Source:** Derived — boolean (execution-model caveat)

The value is `true` when the **`active_by_git`** value is not certain. Use such rows with care.
The collector computes **`active_by_git`** from on-disk config only. It cannot see environment overrides, `include`/`includeIf`, or a per-worktree `config.worktree` (reason `config_includes_env_not_evaluated`).
The collector sets the flag for these rows:

- Recognised executable rows.
- Whole-directory placeholders. Their directory-active result has the same limit.
- Recognised executable `default_hooks` and `core_hooks_path` rows when a scanned `config` was truncated (see **`core_hooks_path_config_truncated`**) or had a config error (see **`core_hooks_path_config_error`**). A config error is a malformed `core.hooksPath` value, a non-regular config target, or a failed check of a Git installation path.
- Recognised executable rows when the present Git installations have different system values, or the system file of an installation is truncated or invalid (reason `system_config_differs_by_git_install`).
- Recognised hook names that match only when the collector ignores letter case.
- Recognised stat-failure placeholders, when the collector cannot get the execute bit.

The parent repository's `core.hooksPath` truncation or errors do not change **`submodule_hooks`** rows. Recognised executable submodule rows still carry `config_includes_env_not_evaluated`, because the parent row does not parse the submodule's own config.
The collector does not set the flag for files with names that are not hook names, or for files that are not executable.
`active_by_git` stays a plain boolean, and this flag carries the uncertainty.

### `data.active_by_git_uncertain_reasons`

**Source:** Derived — string array

The field is present with **`active_by_git_uncertain`**. These are the known values:

- **`config_includes_env_not_evaluated`**: the collector merged the on-disk system, global and repo-local config. It did not read environment overrides, `include`/`includeIf`, or a per-worktree `config.worktree`.
- **`core_hooks_path_config_truncated`**
- **`core_hooks_path_config_error`**
- **`system_config_differs_by_git_install`**
- **`hook_name_case_mismatch`**
- **`hook_stat_failed`**
- **`hook_executable_unknown`**

The reason `system_config_differs_by_git_install` means that the Git installations on the host have different system-scope `core.hooksPath` values.
The collector computes `active_by_git` for the default Apple Git.
A different `git` binary can use a different hooks directory.
The collector compares only present installations.
An installation with a truncated or invalid system file also adds this reason, because its value is unknown.
The reason applies only when no repo-local or global value wins.

### `data.sha1`

**Source:** Derived — SHA-1 over the **entire** hook file

Lowercase hex (40 chars) from an **uncapped**, streaming full-file hash, so it is canonical and matches an external `sha1sum` / threat-intel IOC feed. It lives at the hook record's top level only (not in the nested `file` map). Always present for a successfully read hook regardless of any `content_preview` trimming; omitted only when `read_error` is set.

### `data.executable`

**Source:** Derived — permission bits

`true` when the file has at least one execute bit in its resolved Unix permission bits, `false` otherwise. Non-executable files are still inventoried (a mode-0644 staged payload is evidence) but are reported `active_by_git: false` because Git will not run them. Only counted toward **`hooks_executable_count`** when `true`. Not repeated inside the nested `file` map.

### `data.is_sample`

**Source:** Derived — `*.sample` filename suffix

Present and `true` when the name of the hook file ends in `.sample`, a Git hook *template*. The module fully inventories such records (hash, metadata, body preview). But they are always **`active_by_git: false`**, because Git never executes a `*.sample` file, regardless of name or exec bit. **`hooks_executable_count`** does not count them. The flag lets a consumer filter the ~13 stock `git init` templates. A `*.sample` whose body differs from stock still shows, and so does a planted non-standard `*.sample`. Omitted (absent) for non-sample hooks. See **`hooks_sample_count`**.

### `data.read_error`

**Source:** Derived — I/O failure

Present when an inventoried hook file — executable or not — could not be fully processed (its stat, open, read, or hash step failed). Human-readable error string from Go.

On a directory placeholder, the hooks directory could not be read or inspected. The record has no hook file content.

### `data.executable_unknown`

**Source:** Derived — boolean

Present and true when a hook entry could not be stat'd, so the collector could not determine execute bits. Such rows omit `executable`, carry `read_error`, and mark `active_by_git` uncertain for recognized hook names.

### `data.non_regular_entry`

**Source:** Derived — boolean

Present and true when a non-`*.sample` hooks-directory entry exists but resolves to something other than a regular file. These rows carry `mode`, `mode_perm`, `skip_reason: non_regular_hook_entry`, `hook_entry_path`, `hook_path`, `hook_source`, and `active_by_git: false`; they omit `sha1` and `file`.

### `data.skip_reason`

**Source:** Derived — string

Present on skipped placeholder rows. Known values are **`non_regular_hook_entry`**, **`hook_dir_not_directory`**, and **`symlinked_modules_intermediate_dir`**.

### `data.not_directory`

**Source:** Derived — boolean

Present and true on hook-directory placeholders when an expected hooks directory candidate exists but is not a directory. For symlinked intermediate entries under `$GIT_DIR/modules/`, the symlink target type is intentionally not validated, so `not_directory` is not emitted based on the target.

### `data.not_descended`

**Source:** Derived — boolean

Present and true on a `modules_walk_error_count` placeholder for a symlinked intermediate entry under `$GIT_DIR/modules/` that the `modules/` walk did not descend.

### `data.file`

**Source:** Filesystem — the hook file at `hook_path`

Nested map grouping the on-disk file's stat metadata (mode, size, times, ownership) and the captured body (`content_preview` / `shebang`). It does **not** carry the digest or the path: **`sha1`** and **`hook_path`** live at the hook record's top level only. Omitted when only `read_error` is emitted.

### `data.file.mode`

**Source:** Filesystem — `FileMode.String()`

Full mode string including type bits.

### `data.file.mode_perm`

**Source:** Filesystem — permission bits only

Octal string, e.g. `0755`.

### `data.file.size`

**Source:** Filesystem — size in bytes

Size of the hook entry in bytes. Use this value to compare the entry with other observations of the same path.

### `data.file.mod_time`

**Source:** Filesystem — mtime

UTC RFC3339Nano.

### `data.file.mod_time_ns`

**Source:** Filesystem — mtime

Unix nanoseconds (integer).

### `data.file.birth_time`

**Source:** Filesystem — birthtime (macOS)

UTC RFC3339Nano when a **real** `Birthtimespec` is available; otherwise omitted. A volume without birthtime support reports a zero/epoch `Birthtimespec`, which would render as `1970-01-01T00:00:00Z`. The module treats that epoch sentinel as "unavailable" and **omits** it. It does not emit a bogus 1970 birth.

### `data.file.birth_time_ns`

**Source:** Filesystem — birthtime

Unix nanoseconds when birth time is available; otherwise omitted.

### `data.file.logical_max_time`

**Source:** Derived — max(mtime, birthtime)

Present only when birth time is later than modification time.

### `data.file.logical_max_time_ns`

**Source:** Derived — nanoseconds for `logical_max_time`

Unix nanoseconds for `logical_max_time`. Kangal includes this field only when birth time is later than modification time.

### `data.file.content_preview`

**Source:** Derived — captured hook body

The hook body captured up to a **256 KiB** read window (`maxHookPreviewBytes`); not a fixed-length snippet. Omitted when the hook is binary or the captured body is empty. The body can exceed the read window. The encoded-size guard can also trim it to keep the record under the per-entry limit. In both cases, **`preview_truncated`** is set. **`content_preview_size_capped`** is also set for the encoded-size case. Preview trimming does not change the full-file **`sha1`**.

### `data.file.shebang`

**Source:** Derived — first line

Present when the first line starts with `#!` (always evaluated; omitted when the hook is binary or has no shebang line).

### `data.file.is_binary`

**Source:** Derived — heuristics on first-chunk buffer

True when the first read chunk contains a NUL byte or invalid UTF-8; textual `content_preview` / `shebang` are not emitted for that hook.

### `data.file.preview_truncated`

**Source:** Derived — boolean

True when the hook body extends beyond the 256 KiB read window. Also true when the encoded-size guard (`maxHookRecordEncodedBytes`) trimmed `content_preview` to fit the record under the per-entry limit. In that case, **`content_preview_size_capped`** is also set. Omitted when false.

### `data.file.content_preview_size_capped`

**Source:** Derived — boolean

True when the per-hook record would have exceeded the Datadog ~1 MiB per-entry limit after JSON escaping. Then the encoded-size guard (`maxHookRecordEncodedBytes`, 920 KiB) shrank or dropped **`content_preview`** to make it fit. Set with **`preview_truncated`**. The module always keeps the full-file **`sha1`**, so evidence integrity stays when the body is capped. Omitted when false.

### `data.file.uid`

**Source:** Filesystem — owner UID

Numeric user ID of the hook entry owner. This identifies file ownership, not the account that executed the hook. Kangal does not include this field when `ownership_unknown` is `true`.

### `data.file.gid`

**Source:** Filesystem — owner GID

Numeric group ID of the hook entry owner. Use this value to compare group ownership across hook entries. Kangal does not include this field when `ownership_unknown` is `true`.

### `data.file.owner_user`

**Source:** Derived — password database lookup from `uid`

User name from the local lookup for `uid`. An empty string means that the lookup did not return a name. Kangal does not include this field when `ownership_unknown` is `true`.

### `data.file.owner_group`

**Source:** Derived — group database lookup from `gid`

Group name from the local lookup for `gid`. An empty string means that the lookup did not return a name. Kangal does not include this field when `ownership_unknown` is `true`.

### `data.file.symlink_target`

**Source:** Filesystem — `readlink` when the hook path is a symlink

Omitted when the hook is not a symlink.

### `data.file.is_symlink`

**Source:** Filesystem — `lstat` on the hook path

`true` when the hook directory entry is itself a symlink, so a symlinked hook is never reported as a plain file. Set even when the link target could not be read (see **`symlink_read_error`**). Omitted when the hook is not a symlink.

### `data.file.symlink_read_error`

**Source:** Derived — `readlink` failure

Present when the hook entry is a symlink but `os.Readlink` failed; carries the Go error string. **`symlink_target`** is then omitted while **`is_symlink`** stays `true`. Logged at **`Debug`**.

### `data.file.ownership_unknown`

**Source:** Derived — `syscall.Stat_t` unavailable

`true` when the underlying `Stat_t` could not be obtained (should not happen on Darwin). When set, **`uid`** / **`gid`** / **`owner_user`** / **`owner_group`** are omitted rather than emitting a misleading `uid:0`/`gid:0` (root) attribution.

### `data.mode`

**Source:** Kangal record construction

Entry stat: Go file mode on a non-regular placeholder

### `data.mode_perm`

**Source:** Kangal record construction

Entry stat: octal permission bits on a non-regular placeholder

### `data.symlink_target`

**Source:** Kangal record construction

readlink: link text on a directory or walk placeholder when available

### `data.hooks_executable_count`

**Source:** Derived — count of successfully read **executable** hook records

Number of **hook** records for this repository that were read successfully **and** carry an execute bit (**`executable: true`**). Thus it excludes these records:

- records with a `read_error` (per-file read failure);
- per-directory `read_error` placeholders;
- submodule `walk_error` placeholders;
- successfully read but **non-executable** records (mode-0644 staged payloads); and
- **`is_sample`** records (a `*.sample` is inert even when its exec bit is set).

It is usually **less than** **`hook_count`** when non-executable, sample, or placeholder records are present.

### `data.hooks_sample_count`

**Source:** Derived — scan counters

Exact count of `*.sample` template files inventoried in hook directories (each also emitted as a hook record with **`is_sample: true`**). Omitted when zero.

### `data.hooks_read_error_count`

**Source:** Derived — scan counters

Number of inventoried hook records — executable or not — whose stat, open, read, or hash failed (each carries a `read_error` field). Per-directory read errors are counted separately by `hooks_dir_read_error_count`. Omitted when zero.

### `data.hooks_dir_read_error_count`

**Source:** Derived — scan counters

Number of hooks **directory candidates** that could not be read, could not be stat'd, or were present but not directories. This includes explicit `core.hooksPath` targets and present-but-broken default hooks paths. Each one gives one placeholder **`hook`** record. It carries `hook_dir`, `hook_source`, `active_by_git`, and either `read_error` or `not_directory`. Thus the hooks of that directory do not silently disappear. Excluded from **`hooks_executable_count`**. Omitted when zero. Logged at **`Debug`** for read/stat failures and not-directory candidates.

### `data.modules_walk_error_count`

**Source:** Derived — scan counters

Number of paths under `$GIT_DIR/modules/` that the module could not walk or validate as a hook-directory candidate. These are examples:

- an unreadable submodule `hooks/` tree at mode `000`;
- a dangling `modules/<sub>/hooks` symlink;
- a symlinked intermediate `modules/<sub>` entry that `filepath.WalkDir` does not descend;
- a non-directory `modules` path; or
- a failing mount.

Each one gives one placeholder **`hook`** record. It carries `hook_dir`, `hook_source` (`submodule_hooks`), `active_by_git` (`false`), and `walk_error` or `not_directory`. Thus a submodule hook behind an unreadable or unwalked directory does not silently disappear. Symlinked intermediate entries always carry **`skip_reason: symlinked_modules_intermediate_dir`**, **`not_descended: true`** and best-effort **`symlink_target`**. They also carry an unresolved absolute **`hook_dir`** for the symlink entry itself. The module does not validate the target type. Excluded from **`hooks_executable_count`**. Omitted when zero. Logged at **`Debug`**.

### `data.git_entry_path`

**Source:** Kangal record construction

Derived: Candidate .git path

### `data.resolve_stage`

**Source:** Kangal record construction

Derived: Failed resolution step

### `data.resolve_error`

**Source:** Kangal record construction

Derived: Resolution error text

### `data.integrity_error`

**Source:** Kangal record construction

Derived: true on a seed integrity failure

### `data.integrity_issues`

**Source:** Kangal record construction

Derived: identity differences

### `data.observed_identity`

**Source:** Kangal record construction

Current native identity; not present when no current identity was obtained

### `data.observed_identity.device`

**Source:** Kangal record construction

Native stat: Device ID

### `data.observed_identity.inode`

**Source:** Kangal record construction

Native stat: Inode number

### `data.observed_identity.generation`

**Source:** Kangal record construction

Native stat: Native stat generation

### `data.observed_identity.mode`

**Source:** Kangal record construction

Native stat: Native stat type and permission bits

### `data.observed_identity.link_count`

**Source:** Kangal record construction

Native stat: Hard-link count

### `data.observed_identity.uid`

**Source:** Kangal record construction

Native stat: Owner UID

### `data.observed_identity.gid`

**Source:** Kangal record construction

Native stat: Group GID

### `data.observed_identity.size`

**Source:** Kangal record construction

Native stat: Byte size

### `data.observed_identity.flags`

**Source:** Kangal record construction

Native stat: File flags

### `data.observed_identity.atime_sec`

**Source:** Kangal record construction

Native stat: Access time: Unix seconds

### `data.observed_identity.atime_nsec`

**Source:** Kangal record construction

Native stat: Access time: nanosecond component

### `data.observed_identity.mtime_sec`

**Source:** Kangal record construction

Native stat: Modification time: Unix seconds

### `data.observed_identity.mtime_nsec`

**Source:** Kangal record construction

Native stat: Modification time: nanosecond component

### `data.observed_identity.ctime_sec`

**Source:** Kangal record construction

Native stat: Metadata change time: Unix seconds

### `data.observed_identity.ctime_nsec`

**Source:** Kangal record construction

Native stat: Metadata change time: nanosecond component

### `data.observed_identity.btime_sec`

**Source:** Kangal record construction

Native stat: Birth time: Unix seconds

### `data.observed_identity.btime_nsec`

**Source:** Kangal record construction

Native stat: Birth time: nanosecond component

### `data`

**Source:** Module output

A `repo_resolve_error` record is emitted instead of dropping a repository when a `.git` entry was found but the repository could not be fully resolved. `source_path` is the best-effort work tree path.

- **`data.repository_path`** — best-effort absolute work tree path (what was known at the failure point).
- **`data.git_entry_path`** — the `.git` entry (directory or pointer file) that triggered resolution.
- **`data.discovery_root`** — the search root whose walk produced this entry.
- **`data.filesystem_observation`** — complete shared-walker observation for the
  `.git` seed, including unavailable metadata as `null`.
- **`data.resolve_stage`** — where resolution failed: one of `abs_work_tree`,
  `git_entry_integrity`, `git_entry_unreadable`, `git_dir`, `looks_like_repo`,
  or `build_record`.
- **`data.resolve_error`** — the Go error string.
- **`data.integrity_error`** — `true` when the queued seed was missing a stable
  identity or changed before or during parsing.
- **`data.integrity_issues`** — stable identity issue names for an integrity
  failure.
- **`data.observed_identity`** — the current identity for an integrity failure.
  It is omitted when the current entry could not be observed. The expected
  values and their availability remain in `filesystem_observation.metadata`.

These records use `event_time: "0001-01-01T00:00:00Z"` and `event_time_desc: "git_hooks: repository resolution failed; no event time available"`.
This value marks a missing timestamp. Do not include it in artifact timelines. The failure is also logged at `Debug`.

<span id="diagnostic-and-placeholder-records"></span>

### `data.hook_dir`

**Source:** Hook-directory discovery

Hook directory path on a directory or walk placeholder. Symlinked intermediate entries use the unresolved entry path; other placeholders use the canonical directory path.

A hooks directory candidate can fail read or `stat`, or exist but not be a directory. Then the placeholder **`hook`** record has **`hook_dir`** (canonical directory path) and **`hook_source`**. It also has **`active_by_git`** (whether Git would use that directory) and **`read_error`** or **`not_directory`**. It has no `hook_name` / `hook_path` / `sha1` / `file`. A dangling symlink placeholder can also carry **`symlink_target`**. Its `source_path` is the `hook_dir` and its `event_time` is the directory mtime (see **`event_time_desc`**). See **`hooks_dir_read_error_count`**.

A path under `modules/` can fail the walk or the validation. Then the placeholder **`hook`** record has **`hook_dir`**, **`hook_source`** (`submodule_hooks`), **`active_by_git`** (`false`), and **`walk_error`** or **`not_directory`**. `hook_dir` is the canonical directory path. A symlinked intermediate entry uses the unresolved absolute symlink entry path instead. The record has no `hook_name` / `hook_path` / `sha1` / `file`. The unwalkable path can be a `hooks` entry that is a **symlink**, for example a dangling or unreadable-target `modules/<sub>/hooks` link. It can also be a symlinked intermediate entry under `modules/`. Then the placeholder also carries an optional **`symlink_target`** field with the raw link target (best-effort `os.Readlink`). Thus the analyst can see where the dropped hooks directory pointed. Symlinked intermediate entries use **`skip_reason: symlinked_modules_intermediate_dir`** and **`not_descended: true`**. The module intentionally does not stat or classify their target type. Thus target-derived **`symlinked_directory`** and **`not_directory`** fields are not emitted. Ordinary present-but-not-directory hook candidates use **`skip_reason: hook_dir_not_directory`**. See **`modules_walk_error_count`**.

To uphold **no silent evidence loss**, the module can emit records that are not
normal repository inventories. They share the standard envelope fields and are
distinguished by **`data.record_kind`**. `collection_status` has no artifact
`source_path`.

Per-hook read and validation issues appear as their own **`hook`** records,
not as array elements:

- a hook file that could not be read carries `read_error`;
- an unreadable, missing, or non-directory hook directory becomes a placeholder
  `hook` record;
- a non-regular entry carries `non_regular_entry: true`; and
- an unwalkable submodule hook tree becomes a submodule walk-error placeholder.

The records below cover source-level status and repository resolution.

## Retention period

Git hook scripts remain on disk until a user or tool removes or replaces them. macOS does not apply a separate OS-level retention policy to `.git/hooks`. Historical versions are not collected unless still present as files.

## Example output

The examples use `record_kind` in place of the earlier `record_type` field.

For a deliverable run, the module emits one **repository** record per
repository, one **hook** record per hook, and one terminal
**collection-status** record. A repository with a single `pre-commit` hook
has the following illustrative records. Their live provenance is unverified:

Repository record:

```json
{
  "module": "git_hooks",
  "category": "execution",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-06-16T16:04:42.714141Z",
  "event_time": "2026-06-16T16:03:43.19209063Z",
  "event_time_desc": "latest hook logical time (max of mtime and birth time), else git directory or work tree mtime",
  "source_path": "/Users/john.doe/src/acme-corp/api-server",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "repository",
    "repository_name": "api-server",
    "repository_path": "/Users/john.doe/src/acme-corp/api-server",
    "git_dir": "/Users/john.doe/src/acme-corp/api-server/.git",
    "hooks_base_dir": "/Users/john.doe/src/acme-corp/api-server/.git",
    "discovery_root": "/",
    "filesystem_observation": {
      "root": "/",
      "path": "/Users/john.doe/src/acme-corp/api-server/.git",
      "name": ".git",
      "entry_type": "d---------",
      "entry_type_raw": 2147483648,
      "interests": [
        "git_hooks"
      ],
      "symlink_target": null,
      "observation_error": null,
      "metadata": {
        "source": "getattrlistbulk",
        "device": 16777234,
        "inode": 28710414,
        "stat_generation": null,
        "write_generation": 12,
        "object_type": 2,
        "access_mask": 493,
        "mode": 16877,
        "link_count": 5,
        "uid": 502,
        "gid": 20,
        "logical_size": 416,
        "flags": 0,
        "atime_sec": 1781625823,
        "atime_nsec": 192036213,
        "atime_formatted": "2026-06-16T16:03:43.192036213Z",
        "mtime_sec": 1781625823,
        "mtime_nsec": 192036213,
        "mtime_formatted": "2026-06-16T16:03:43.192036213Z",
        "ctime_sec": 1781625823,
        "ctime_nsec": 192036213,
        "ctime_formatted": "2026-06-16T16:03:43.192036213Z",
        "btime_sec": 1781625823,
        "btime_nsec": 192036213,
        "btime_formatted": "2026-06-16T16:03:43.192036213Z"
      }
    },
    "core_hooks_path_scopes_searched": [
      "system",
      "global",
      "repo_local"
    ],
    "hook_count": 1,
    "hooks_executable_count": 1
  }
}
```

Hook record (the `pre-commit` hook above):

```json
{
  "module": "git_hooks",
  "category": "execution",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-06-16T16:04:42.71417Z",
  "event_time": "2026-06-16T16:03:43.19209063Z",
  "event_time_desc": "hook logical time (max of mtime and birth time)",
  "source_path": "/Users/john.doe/src/acme-corp/api-server/.git/hooks/pre-commit",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "hook",
    "hook_name": "pre-commit",
    "hook_entry_path": "/Users/john.doe/src/acme-corp/api-server/.git/hooks/pre-commit",
    "hook_path": "/Users/john.doe/src/acme-corp/api-server/.git/hooks/pre-commit",
    "sha1": "e3cf5b39bc793e8151d1893fb3992ebdad89c0d2",
    "executable": true,
    "hook_source": "default_hooks",
    "active_by_git": true,
    "active_by_git_uncertain": true,
    "active_by_git_uncertain_reasons": [
      "config_includes_env_not_evaluated"
    ],
    "repository_name": "api-server",
    "repository_path": "/Users/john.doe/src/acme-corp/api-server",
    "git_dir": "/Users/john.doe/src/acme-corp/api-server/.git",
    "discovery_root": "/",
    "file": {
      "mode": "-rwxr-xr-x",
      "mode_perm": "0755",
      "size": 20,
      "mod_time": "2026-06-16T16:03:43.19209063Z",
      "mod_time_ns": 1781625823192090630,
      "birth_time": "2026-06-16T16:03:43.192036213Z",
      "birth_time_ns": 1781625823192036213,
      "uid": 502,
      "gid": 0,
      "owner_user": "john.doe",
      "owner_group": "wheel",
      "content_preview": "#!/bin/bash\necho hi\n",
      "shebang": "#!/bin/bash"
    }
  }
}
```

The `pre-commit` body in this example is exactly `#!/bin/bash\necho hi\n` (20 bytes), and `sha1` `e3cf5b39bc793e8151d1893fb3992ebdad89c0d2` is the SHA-1 of that body — it matches `printf '#!/bin/bash\necho hi\n' | sha1sum`. Note `sha1` and `hook_path` live at the hook record's top level, not inside the nested `file` map. For real-world hook abuse patterns on macOS, see CrowdStrike’s write-ups on CVE-2025-48384 and developer supply chains[^1][^2].

This illustrative status excerpt shortens the envelope. Its `data` object
shows the status fields of a clean run with small illustrative counts:

```json
{
  "module": "git_hooks",
  "category": "execution",
  "hostname": "john-mac",
  "event_time": "2026-11-20T17:18:54.760573Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": false,
    "records_emitted": 2,
    "source_issue_count": 0,
    "source_roots": [
      "/",
      "/Users/john.doe"
    ],
    "source_entries": 1000,
    "source_directories": 200,
    "routed_candidates": 1,
    "pruned_directories": 13,
    "symlinks_excluded": 0,
    "mount_boundaries_not_descended": 0,
    "firmlink_duplicates_not_descended": 0,
    "queue_capacity": 64,
    "backpressure_events": 0,
    "backpressure_duration_ms": 0,
    "candidates_count": 1,
    "evidence_emitted": 2,
    "repositories_emitted": 1,
    "hooks_emitted": 1,
    "resolve_errors": 0,
    "observation_errors": 0,
    "duplicate_repositories_excluded": 0,
    "parser_errors": 0,
    "hook_read_errors": 0,
    "hook_directory_errors": 0,
    "modules_walk_errors": 0,
    "config_truncated_skipped": 0,
    "config_errors": 0,
    "config_file_errors": 0,
    "commondir_errors": 0,
    "shared_hook_read_errors": 0,
    "hook_symlink_read_errors": 0,
    "default_git_install": "apple_clt"
  }
}
```

### System `core.hooksPath` in two Git installations

This excerpt is illustrative, not output from a real host.
In this excerpt, `/etc/gitconfig` and `/opt/homebrew/etc/gitconfig` both set `core.hooksPath`.
The default fields use Apple Git, here the Command Line Tools.
Both directories get shared hook records.

```json
{
  "data": {
    "record_kind": "repository",
    "core_hooks_path_scope": "system",
    "core_hooks_path_raw": "/usr/local/dd/apple_hooks",
    "core_hooks_path_resolved": "/usr/local/dd/apple_hooks",
    "core_hooks_path_config_origin": "/etc/gitconfig",
    "core_hooks_path_defined": true,
    "core_hooks_path_system_candidates": [
      {
        "git_install": "apple_clt",
        "config_origin": "/etc/gitconfig",
        "raw": "/usr/local/dd/apple_hooks",
        "resolved": "/usr/local/dd/apple_hooks"
      },
      {
        "git_install": "homebrew_arm64",
        "config_origin": "/opt/homebrew/etc/gitconfig",
        "raw": "/opt/homebrew/share/brew_hooks",
        "resolved": "/opt/homebrew/share/brew_hooks"
      }
    ]
  }
}
```

### Global-scope `core.hooksPath` (shared hooks)

The effective `core.hooksPath` of a repository can come from the **global** scope (the `~/.gitconfig` of the work-tree owner). Then the repository record has the winning scope, the resolved shared path, and the originating config file:

```json
{
  "data": {
    "record_kind": "repository",
    "core_hooks_path_scope": "global",
    "core_hooks_path_raw": "/usr/local/dd/global_hooks",
    "core_hooks_path_resolved": "/usr/local/dd/global_hooks",
    "core_hooks_path_config_origin": "/Users/john.doe/.gitconfig",
    "core_hooks_path_defined": true,
    "core_hooks_path_scopes_searched": [
      "system",
      "global",
      "repo_local"
    ]
  }
}
```

The module inventories the shared hooks under `/usr/local/dd/global_hooks` **once per run**, not once per repository. Each is a `record_kind: "hook"` record that carries `core_hooks_path_scope` + `core_hooks_path_config_origin`. It **omits** `repository_path` / `repository_name` / `git_dir`. Every repository whose `core_hooks_path_resolved` equals the parent of `hook_entry_path` references the same record. These JSON objects are selected-field excerpts:

```json
{
  "data": {
    "record_kind": "hook",
    "hook_name": "pre-commit",
    "hook_path": "/usr/local/dd/global_hooks/pre-commit",
    "hook_entry_path": "/usr/local/dd/global_hooks/pre-commit",
    "sha1": "<40-hex>",
    "executable": true,
    "hook_source": "core_hooks_path",
    "active_by_git": true,
    "active_by_git_uncertain": true,
    "active_by_git_uncertain_reasons": [
      "config_includes_env_not_evaluated"
    ],
    "core_hooks_path_scope": "global",
    "core_hooks_path_config_origin": "/Users/john.doe/.gitconfig",
    "discovery_root": "/",
    "file": {
      "...": "stat metadata, content_preview/shebang for text hooks"
    }
  }
}
```

See [Shared global/system `core.hooksPath` hook records](#shared-globalsystem-corehookspath-hook-records) for the full model.

## References

[^1]: [NVD — CVE-2025-48384](https://nvd.nist.gov/vuln/detail/CVE-2025-48384), [*Git arbitrary file write (CVE-2025-48384)*](https://securitylabs.datadoghq.com/articles/git-arbitrary-file-write/), [CrowdStrike, 2025, *Falcon Defends Against Git Vulnerability CVE-2025-48384*](https://www.crowdstrike.com/en-us/blog/crowdstrike-falcon-blocks-git-vulnerability-cve-2025-48384/) — CVE-2025-48384 and Git hook exploitation.

[^2]: [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23), [CrowdStrike, 2026, *From Scanner to Stealer: Inside the trivy-action Supply Chain Compromise*](https://www.crowdstrike.com/en-us/blog/from-scanner-to-stealer-inside-the-trivy-action-supply-chain-compromise/) — Trivy Action compromise.

[^3]: [githooks(5)](https://git-scm.com/docs/githooks) — Hook names and execution conditions.

[^4]: [gitconfig(5) / git-config](https://git-scm.com/docs/git-config) — Configuration syntax and hook paths.
