# PAM Modules

**Category**: System<br>
**Evidence type**: text policy files + Mach-O module files + code signing<br>
**Default paths**: `/private/etc/pam.d/`, `/private/etc/pam.conf`, `/private/var/db/ManagedConfigurationFiles/com.apple.pam/etc/pam.d/`, `/private/var/db/ManagedConfigurationFiles/com.apple.pam/etc/pam.conf`, `/usr/local/etc/pam.d/`, `/usr/local/etc/pam.conf`, `/usr/share/pam.d/`, `/usr/lib/pam/`, `/usr/local/lib/pam/`<br>
**Source code**: `internal/modules/system/pam_modules.go`<br>
**Last updated**: 2026-11-24

## Description

### Evidence context

Pluggable Authentication Modules (PAM) decide how macOS checks a user for `sudo`, `su`, `sshd`, `login`, the screen saver and other services. A policy file lists rules for a service. Each rule names a PAM module, which is a Mach-O file that OpenPAM loads. A changed rule or a planted module can bypass authentication or steal passwords. This is MITRE ATT&CK technique T1556.003.[^1][^2]

OpenPAM looks for the policy of a service in seven places and uses the first file that has rules for the service. The managed path comes first. It can hide `/private/etc/pam.d`.[^2] Since macOS 14, the stock `sudo` file starts with `auth include sudo_local`. The file `sudo_local` is not part of the system image and survives updates, so it is a place for local changes, for example Touch ID for `sudo`.[^3]

### What Kangal collects

Kangal reads every entry of each policy directory and each `pam.conf` file that exists. It keeps the full bytes. It splits the text into logical lines the way OpenPAM does, and it emits one record for each rule. For each module name in a rule, it finds the file that OpenPAM would load. Kangal also lists every file in the module directories, also when no rule uses it. For each module file, it adds the SHA-1 and the code-signing data.

Kangal reads the files on disk. It does not show which process loaded a module. It does not compute the effective chain of a service: it does not expand `include` rules, use the `other` service, or decide which file wins. Use `policy_search_rank` and `include_target` for that. Kangal does not follow symbolic links. A module that exists only in the dyld shared cache has `module_resolution_state: not_found`. All 19 stock modules were on disk on the tested host (macOS 26.7.2).

Kangal keeps module arguments and raw lines as they are. Policy files are readable by all local users, and the stock arguments contain no secrets. A third-party module can use an argument that holds a secret. Kangal does not change or hide it.

### Sources

| Rank | Path | Style |
|---|---|---|
| 1 | `/private/var/db/ManagedConfigurationFiles/com.apple.pam/etc/pam.d/` | `pam_d` |
| 2 | `/private/var/db/ManagedConfigurationFiles/com.apple.pam/etc/pam.conf` | `pam_conf` |
| 3 | `/private/etc/pam.d/` | `pam_d` |
| 4 | `/private/etc/pam.conf` | `pam_conf` |
| 5 | `/usr/local/etc/pam.d/` | `pam_d` |
| 6 | `/usr/local/etc/pam.conf` | `pam_conf` |
| 7 | `/usr/share/pam.d/` | `pam_d` |

The rank is the order in which OpenPAM looks for a policy. Rank 1 is first. `/etc` is a symbolic link to `/private/etc`. Kangal uses the `/private` form and does not resolve links. The module directories are `/usr/lib/pam/` and `/usr/local/lib/pam/`, in the order in which OpenPAM searches them.

A `pam_d` root is a directory. Each entry is a service, and the file name is the service name. A `pam_conf` root is one file. The first column of each line is the service name.

### Requirements

Root is not necessary on the tested host. A user without privileges read `/private/etc/pam.d`, `/usr/lib/pam` and every module file, and ran the code-signing check. The managed path can need root on other hosts. When Kangal cannot open or list an existing root or module directory, the run is partial. A root or module directory with a symbolic link in its path is excluded and does not make the run partial. A path that does not exist is not an error.

Full Disk Access was not necessary on the tested host.

### How to read the output

- **Shadowing.** OpenPAM uses the file with the lowest `policy_search_rank` that has rules for the service. A file in rank 1 or 2 hides the stock file of the same service in rank 3. A file in rank 4, 5, 6 or 7 is used only when no lower rank has rules for the service. For example, OpenPAM uses `/usr/local/etc/pam.d/sudo_local` when `/private/etc/pam.d` has no `sudo_local`. On the tested host, only rank 3 has files.
- **`include`.** An `include` rule pulls in the rules of another service through the same search order. On a stock host, `sudo` includes `sudo_local`. Follow `include_target` to the `pam_policy_file` of that service. A new `include` of a service that is not part of the system is a lead.
- **`parse_error`.** OpenPAM fails the whole service when one line is not valid. Stock files have no parse error.
- **Modules outside `/usr/lib/pam`.** A rule with `module_in_standard_directory: false` loads code from a place that root can change, for example `/usr/local/lib/pam`. An absolute module path in `/usr/lib/pam` has `module_in_standard_directory: true`. The stock rules use bare names, so an absolute path is unusual but is not a lead alone.
- **Signing.** Read `signing.error` first. When it is present, the check failed, and `signing.signed` and `signing.adhoc` are absent. A referenced module with `platform_signed: false`, `signing.adhoc: true` or `signing.signed: false` is not an Apple platform module. `platform_signed` comes from `codesign --verify -R=anchor apple`, not from the authority names. A self-signed certificate can have the name `Software Signing`. `platform_signature_status` tells the two cases apart: `invalid` is a file that was changed after it was signed, and `non_apple` is a valid signature without the Apple anchor. A module with `signing.signed: false` and `signing.adhoc: false` has no signature, and it has no `platform_signed`. Apple Silicon requires a signature, so a planted module is often ad hoc signed. A signature does not stop a module from loading, because OpenPAM can clear library validation and try again.[^2]
- **`referenced: false`.** A module in a module directory that no rule uses was staged or is unused. Compare the hash with a known good host.
- **`sudo_local`.** An active `auth sufficient pam_tid.so` line enables Touch ID for `sudo`. Compare `sudo_local` with `sudo_local.template`. A different `sufficient` module in `sudo_local` that succeeds skips the password check for `sudo`.
- **Control flags that skip checks.** A rule such as `auth sufficient pam_permit.so` lets a user pass without a password. Compare each such rule with the stock files of the same macOS version. Some stock rules are of this type: `su` has `auth sufficient pam_rootok.so`, which lets root run `su` without a password.

### What the evidence can prove, suggest and not prove

| Observation | Suggests | Does not prove |
|---|---|---|
| A rule loads a module from outside `/usr/lib/pam`. | An unusual module location. | Who added it, and that a process loaded it. |
| A loaded module has `platform_signed: false` (it does not satisfy `codesign --verify -R=anchor apple`), has `signing.adhoc: true`, or has `signing.signed: false` and `signing.adhoc: false`. An ad hoc signed module and a module with no signature have no `platform_signed`. | A third-party or planted module. | That a process loaded it. |
| A module with an Apple platform leaf name has `platform_signature_status: invalid`. | An Apple module that was changed after Apple signed it. | Who changed it, and that a process loaded it. |
| A control flag that skips authentication. | A weakened service. | The intent. Kangal does not compute the effective chain. |
| `sudo_local` has `pam_tid.so`. | Touch ID for `sudo` is on. | Who enabled it. |
| A module is staged and unreferenced. | A module that is ready for use. | That a rule ever used it. |

Known limits:

- A symbolic link policy file has only its `file.symlink_target`. OpenPAM follows the link, but Kangal does not read the target.
- A module that exists only in the dyld shared cache shows as `not_found`.
- The data shows the disk state at collection time. It does not show what a process loaded. Use the Unified Log or process data for that.
- Kangal does not hard-code a list of stock rules. The stock files change between macOS versions.
- Commented-out rules are only in `content`.
- `pam_env` reads `/etc/security/pam_env.conf` and `/etc/environment`. Kangal does not collect them. A `conffile=` argument is in `arguments`.
- Collection is live. A change between two steps of the read can show as a mismatch.

## Record kinds

The discriminator is `data.record_kind`.

### `pam_policy_file`

One record for each entry of each `pam_d` directory and one for each existing `pam_conf` file. The record has all entries: hidden files, editor backups and `sudo_local.template` too. A symbolic link, a directory or another entry that is not a file has a record with its metadata and no content. Kangal does not read through the link and does not enter the directory.

### `pam_rule`

One record for each logical line of a regular policy file that has text and is not only a comment. A line that OpenPAM rejects still has a record. It has `parse_error`.

### `pam_module`

One record for each different module path. The set of paths is every `module_resolved_path` of the rules, the candidate of each `observe_error`, and every entry in the module directories. A record that a rule and a listing both find is one record.

### `excluded_entry`

One record for a policy root or a module directory with a symbolic link in the path. Kangal does not follow the link. [`data.path`](#datapath) gives the path, [`data.reason`](#datareason) gives the reason, and [`data.symlink_component`](#datasymlink_component) and [`data.symlink_target`](#datasymlink_target) give the link. The record adds to `symlinks_excluded`. A root or directory that does not exist has no record. It adds to `artifacts_excluded`.

### `collection_error`

One record for a root or a module directory that exists and that Kangal cannot open or list. [`data.source`](#datasource) and [`data.path`](#datapath) give the path. [`data.error`](#dataerror) gives the error text. The text starts with the stage: `open` or `list`. A policy file that exists but cannot be read is not a `collection_error`. It is a `pam_policy_file` record with `read_error`.

### `collection_status`

The last record of the module. It uses the standard fields of the [status record](../output/status-record.md).

This module adds: [`data.policy_roots_count`](#datapolicy_roots_count), [`data.artifacts_excluded`](#dataartifacts_excluded), [`data.symlinks_excluded`](#datasymlinks_excluded), [`data.policy_files_emitted`](#datapolicy_files_emitted), [`data.rules_emitted`](#datarules_emitted), [`data.rules_unparsed_count`](#datarules_unparsed_count), [`data.policy_symlinks_count`](#datapolicy_symlinks_count), [`data.policy_non_regular_count`](#datapolicy_non_regular_count), [`data.policy_read_errors`](#datapolicy_read_errors), [`data.modules_emitted`](#datamodules_emitted), [`data.modules_unreferenced_count`](#datamodules_unreferenced_count), [`data.modules_not_found_count`](#datamodules_not_found_count) and [`data.enrichment_failed_count`](#dataenrichment_failed_count).

## Data formatting

- Raw bytes use flat keys: `content_base64`, `content_sha1` and `content_original_length` for a file, and `raw_line_base64`, `raw_line_sha1` and `raw_line_original_length` for a line. The text key `content` or `raw_line` is present only when the bytes are valid UTF-8. When they are not, the text fields that Kangal derives from the line (`logical_line`, `module`, `arguments`) show each bad byte as U+FFFD. The base64 key has the exact bytes.
- Kangal does not cap a file or a line. The output writer splits a record larger than 920 KiB into `evidence_chunk` records without loss. Kangal does not limit the number of rules in a file or the number of references of a module.
- Times come only from `stat`. `file` is the [file metadata object](../output/record-schema.md#file-metadata-object): each time is `<name>_time` (UTC RFC 3339) and `<name>_time_raw` (`"<seconds>.<nanoseconds>"`). The policy files and the modules have no timestamp inside them.
- `file.mode` is the decimal `st_mode`. For example, 33060 is octal 100444: a regular file with mode 0444.
- `facility` and `control` are lowercase words. OpenPAM matches them without regard to case. The original case is in `raw_line`. `module` and `arguments` keep the case of the source.

## Field reference

### `event_time`

**Source:** Derived: `stat` modification time

For `pam_policy_file` and `pam_rule`: the modification time of the policy file. For a `pam_policy_file` record of a symbolic link, a directory or another entry that is not a file: the modification time of the entry from `lstat`. For `pam_module`: the modification time of the module file, or of the link for a symbolic link. When Kangal has no usable time, the value is the collection time. The `excluded_entry`, `collection_error` and `collection_status` records use the time the module started.

### `event_time_desc`

**Source:** Derived

- `pam_policy_file`: `policy file modification time (st_mtime); last content change, not when PAM read it`.
- `pam_policy_file` for a symbolic link: `symbolic link modification time (st_mtime from lstat); not the target or when PAM read it`.
- `pam_policy_file` for a directory or another entry that is not a file: `entry modification time (st_mtime from lstat); not a file that PAM reads`.
- `pam_rule`: `policy file modification time (st_mtime); the line may be older`.
- `pam_module`: `module file modification time (st_mtime); not load or install time`.
- `pam_module` for a symbolic link: `symbolic link modification time (st_mtime from lstat); not the target, load or install time`.
- With no usable time: `collection_time (policy file metadata unavailable)` or `collection_time (module file metadata unavailable)`.
- `excluded_entry`: `collection_time (excluded entry)`.
- `collection_error`: `collection_time (source error)`.
- `collection_status`: `collection_time (status record)`.

### `username`

**Source:** Record construction

Always empty. The artifact is system-wide, not per user.

### `source_path`

**Source:** Record construction

The policy file for `pam_policy_file` and `pam_rule`. The module file for `pam_module`. The root or module directory path for `excluded_entry` and `collection_error`.

### `data.record_kind`

**Source:** Derived

`pam_policy_file`, `pam_rule`, `pam_module`, `excluded_entry`, `collection_error` or `collection_status`.

### `data.path`

**Source:** Derived: root and entry name

The absolute path of the policy file (`pam_policy_file`) or of the module file (`pam_module`), in the `/private/etc/...` form. On `excluded_entry` and `collection_error`: the policy root or the module directory.

### `data.source`

**Source:** Root list

On `collection_error`: the policy root or the module directory that failed. It is the key in `source_errors`.

### `data.error`

**Source:** Open or list failure

On `collection_error`: the stage and the error text, for example `open: …` or `list: …`.

### `data.reason`

**Source:** Derived

On `excluded_entry`: `symlink in path; Kangal does not follow it`.

### `data.symlink_component`

**Source:** Open result

On `excluded_entry`: the symbolic link in the path of the policy root or the module directory. `symlink_target` gives its target.

### `data.policy_root_path`

**Source:** Root list

The root that holds the file. For a `pam_conf` root, this is the file itself.

### `data.policy_search_rank`

**Source:** Root list

The OpenPAM search order, with 1 first. A file with a lower rank hides a file with a higher rank for the same service when it has rules for it. Kangal does not decide which file wins.

### `data.policy_style`

**Source:** Root list

`pam_d` or `pam_conf`.

### `data.service`

**Source:** Entry name (`pam_d`) or first column (`pam_conf`)

The service name. A `pam_policy_file` record for a `pam_conf` file has no `service`.

### `data.symlink_target`

**Source:** Open result

On `excluded_entry`: the text of the symbolic link in [`data.symlink_component`](#datasymlink_component). Kangal reads the link text and does not follow it. On a policy file or a module record, the link text is `file.symlink_target`.

### `data.file`

**Source:** `stat`

The [file metadata object](../output/record-schema.md#file-metadata-object) of the policy file or the module file. A symbolic link has `object_type: symlink` and its link text in `symlink_target`; Kangal does not follow it or read the target. A module link whose `readlink` failed has `symlink_target: null` and `symlink_target_error` with the `readlink` error text, or `"not read"` when Kangal did not try a `readlink`. A module file with a SHA-1 has `sha1` in the object, the same value as `data.sha1`. `source` is:

- `fstatat` for a policy file: the `lstat` of the entry in the open root folder. A policy link whose `readlink` failed has `symlink_target_error` with the `readlink` error and `read_error`. A policy link that is a different link after the `lstat` has `symlink_target: null`, `symlink_target_error: "changed after lstat"`, `read_error` and `integrity_issues`.
- `fstat` for a module file: the descriptor that the shared SHA-1 service opened. This is also the source when the check of the service after the open failed.
- `fstatat` for a module that is a symbolic link, a directory or another entry that is not a file: the `lstat` that the service made before it refused the path.
- `not_observed` when Kangal has no metadata. A `pam_policy_file` record whose `lstat` failed has a `not_observed` `file` and `read_error`.

### `data.content`, `data.content_base64`, `data.content_sha1`, `data.content_original_length`

**Source:** Policy file bytes

The full text (when valid UTF-8), the full bytes in base64, their SHA-1 and their length. These keys are on regular files only. If the file grew while Kangal read it, the keys hold the bytes that Kangal read: `content` (when these bytes are valid UTF-8), `content_base64`, `content_sha1` and `content_original_length`. The record then also has [`content_truncated`](#datacontent_truncated) and [`content_file_size`](#datacontent_file_size), and it is partial.

### `data.content_truncated`

**Source:** Read result

`true` when the file grew after the `lstat` or during the read. The content keys hold only the bytes that Kangal read. The record has `evidence_partial: true` and `skip_reason`. The key is absent on a file that Kangal read whole.

### `data.content_file_size`

**Source:** Read result

On a record with `content_truncated: true`. The size of the file in bytes when Kangal stopped the read. The value is the larger of the size from the `fstat` of the open file and the number of bytes that Kangal read. It is a lower limit: the file can be larger, because the file grew during the read and Kangal stopped the read at the limit. Compare it with `content_original_length` to know the minimum number of bytes that Kangal did not read. It is a read-limit diagnostic beside the [file metadata object](../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object.

### `data.rule_count`

**Source:** Parser

The number of logical lines of the file that have a `pam_rule` record. It is present when Kangal read bytes of the file.

### `data.skip_reason`

**Source:** Read result

On a `pam_policy_file` record whose bytes Kangal read only in part. The value is `the file is larger than the read limit of <N> bytes`. `<N>` is the size from the `lstat` before the read. The file grew after the `lstat` or during the read. The record keeps the bytes that Kangal read, with `content_truncated`, `content_file_size` and `evidence_partial`, and has an issue of kind `read`.

### `data.read_error`

**Source:** Open, read or `lstat` failure

The error text. It is present when Kangal lost bytes of the entry. The record also has `evidence_partial: true`, and the run is partial.

### `data.integrity_issues`

**Source:** Identity check

A list with the text of the check that failed. Kangal found a different file or link between the `lstat` and the read. Kangal did not parse the new file.

### `data.evidence_partial`

**Source:** Acquisition checks

`true` when Kangal lost bytes of this entry. A parse error, a symbolic link that Kangal does not follow and a failed enrichment do not set it.

### `data.policy_path`

**Source:** Parent file

On `pam_rule`: the `data.path` of the `pam_policy_file` record that has the line.

### `data.line_number`, `data.physical_line_count`

**Source:** Parser

The first physical line of the rule, counted from 1, and the number of physical lines that a trailing backslash joined. A blank line or a comment line ends a joined line, as in OpenPAM.

### `data.raw_line`, `data.raw_line_base64`, `data.raw_line_sha1`, `data.raw_line_original_length`

**Source:** Policy file bytes

The physical lines of the rule exactly as read, without the last line feed. These are the original text with its case and its comments.

### `data.logical_line`

**Source:** Derived: OpenPAM line reader

The text that OpenPAM tokenizes. A `#` starts a comment anywhere in a line. Kangal removes the comment, trims the line, replaces each run of white space with one space and joins the continuation lines. White space is space, tab, line feed, vertical tab, form feed and carriage return.

### `data.nul_in_line`

**Source:** Derived: OpenPAM line reader

`true` when the logical line has a NUL byte. OpenPAM reads the line as a C string, so it ignores the text from the first NUL. Kangal parses `facility`, `control`, `module`, `include_target` and `arguments` from the text before the first NUL, as OpenPAM does. `logical_line` and `raw_line` keep the full line with the hidden text. Absent when the line has no NUL byte.

### `data.facility`

**Source:** First word (second for `pam_conf`)

`auth`, `account`, `password` or `session`, in lowercase. Absent when the word is not valid.

### `data.control`

**Source:** Next word

`required`, `requisite`, `sufficient`, `optional`, `binding` or `include`, in lowercase. Absent when the word is not valid.

### `data.module`

**Source:** Next word

The module name as written. Absent when `control` is `include` or when the line has `parse_error`.

### `data.include_target`

**Source:** Next word

The service that an `include` rule adds. Kangal does not expand it.

### `data.arguments`

**Source:** Remaining words

The module options as written, split on spaces. OpenPAM has no quoting, so an argument cannot contain a space. The list is empty when the rule has none. It is absent when the rule has `parse_error`.

### `data.parse_error`

**Source:** Parser

The reason that OpenPAM rejects the line: an invalid facility, an invalid control flag, or a missing facility, control flag, module name or include target. A missing facility occurs only in a `pam_conf` line that has only a service name. OpenPAM then fails the whole service. Linux-PAM bracket controls such as `[success=1 default=ignore]`, `@include` and `substack` are errors for OpenPAM. Kangal keeps the raw line, so a parse error does not set `partial`.

### `data.module_name_form`

**Source:** Module name

`bare` (no slash), `absolute` (starts with a slash) or `relative` (has a slash and is not absolute).

### `data.module_candidate_paths`

**Source:** OpenPAM search rules

The paths that OpenPAM tries, in order. A bare name uses the module directories in order. For each directory, it tries the name with `.2` added and then the name alone. An absolute name tries `<name>.2` and then `<name>`. Kangal removes `//` and `/./` from an absolute name first. `/etc`, `/tmp` and `/var` are symbolic links to `/private`, so an absolute name under them uses the `/private` form, for example `/private/var/tmp/pam_x.so` for `/var/tmp/pam_x.so`. `module` keeps the name as written. The key is absent for a relative name and for an absolute name with `..`.

### `data.module_resolved_path`

**Source:** First candidate that exists

The first candidate that the SHA-1 service finds. A symbolic link counts. It joins to `pam_module.path`. Absent when no candidate is found.

### `data.module_resolution_state`

**Source:** Derived

| Value | Meaning |
|---|---|
| `found` | A regular file exists at `module_resolved_path`. |
| `symlink` | A symbolic link exists at `module_resolved_path`. Kangal does not follow it. |
| `not_found` | No candidate exists on disk. A module that exists only in the dyld shared cache also shows this value. |
| `relative_unresolved` | The name has a slash and is not absolute. Kangal does not resolve it. |
| `dotdot_unresolved` | The name is absolute and has a `..` component. The kernel follows a symbolic link before `..`, so removing `..` as text can name a different file. Kangal does not resolve it. Read `module`. |
| `symlink_component` | A folder above the candidate is a symbolic link, for example a Homebrew link to a `lib/pam` folder. OpenPAM follows it. Kangal does not. See `module_symlink_component` and `module_symlink_target`. The rule has no `module_resolved_path`. |
| `observe_error` | A candidate failed with an error other than "does not exist". See `module_resolution_error`. |

### `data.module_resolution_error`

**Source:** SHA-1 service

The error text of an `observe_error`. This is enrichment, so it does not set `partial`.

### `data.module_symlink_component`

**Source:** SHA-1 service

The symbolic link in the folders above the candidate, as a path. It is present only when `module_resolution_state` is `symlink_component`. This is not an enrichment failure.

### `data.module_symlink_target`

**Source:** SHA-1 service

The target of `module_symlink_component`, as the link holds it. Kangal does not follow it.

### `data.module_in_standard_directory`

**Source:** Derived

`true` when the resolved file is in `/usr/lib/pam`. This is a data flag, not a verdict. It is present only when the module is resolved.

### `data.discovery`

**Source:** Derived

A list with `reference` (a rule resolves to the path), `directory_listing` (the file is in a module directory), or both.

### `data.referenced`

**Source:** Derived

`true` when at least one rule resolves to this path, or names it as the candidate of an `observe_error`. `false` shows a staged or unused module. On the tested host, `pam_basesystem` and `pam_env` are not referenced.

### `data.references`

**Source:** Derived

A list of `{policy_path, line_number, service}` objects, one for each rule that refers to the path. It is empty for an unreferenced module. Kangal does not limit the list.

### `data.in_standard_directory`

**Source:** Derived

`true` when the module file is in `/usr/lib/pam`.

### `data.sha1`, `data.sha1_error`

**Source:** Shared SHA-1 service

The SHA-1 of the whole module file. A symbolic link and a directory or other entry that is not a file have none. `sha1_error` has the error text of a failed lookup or hash. It does not set `partial`.

### `data.signing`

**Source:** `codesign` display through the shared code-signing service

An object with `signed`, `adhoc`, `authorities`, `identifier`, `team_id`, `source` and `error`. `authorities`, `identifier`, `team_id`, `source` and `error` are present only when they have a value. `adhoc` is `true` for an ad hoc signature, which has no certificate. `signed` and `adhoc` are absent when the check failed, because a failed check does not show that the file has no signature. A file with no signature has `signed: false` and `adhoc: false`, and has no `error`. Apple platform modules have no `team_id`. A symbolic link and a directory or other entry that is not a file have no `signing`. A failed check has `error` and does not set `partial`.

### `data.platform_signed`

**Source:** `codesign --verify` and `codesign --verify -R=anchor apple` through the shared code-signing service

`true` when the first authority is `Apple Software Signing`, `macOS Software Signing` or `Software Signing` (exact match), and the file has a valid signature that satisfies `codesign --verify -R=anchor apple`. The authority names come from `codesign --display` and the chain is not validated there, so a self-signed certificate can have one of these names. Such a file is `false`. It is present only when the check returned authorities. This is data, not a verdict. A third-party module is `false`. When the Apple anchor check failed, for example on a timeout, the key is absent and `platform_signature_status` is `unknown`. The `collection_status` record then has an issue of kind `enrichment` and counts the failure in `enrichment_failed_count`. The failure does not set `partial`. A module with an ad hoc signature or with no signature has no authorities, so the key is absent. Use `signing.signed` and `signing.adhoc` for these modules.

### `data.platform_signature_status`, `data.platform_signature_diagnostic`, `data.platform_signature_error`

**Source:** `codesign --verify` and `codesign --verify -R=anchor apple` through the shared code-signing service

The result of the Apple anchor check for a module with a platform leaf name. `platform_signature_status` is `apple` (valid signature with the Apple anchor), `non_apple` (valid signature without the Apple anchor), `invalid` (the code or the signature was changed after signing, or a sealed resource is missing or invalid) or `unsigned`. When the check failed, for example on a timeout, on `codesign` output that was too long, or on a file that changed during the check, the status is `unknown`. `platform_signature_diagnostic` is the `codesign` output for a result other than `apple`, and also the output that Kangal read before a failed check. It is present only when `codesign` gave output. `platform_signature_error` is present only when the check failed, and has the error. A failed check does not set `partial` or `evidence_partial`, and the `collection_status` record has an issue of kind `enrichment`. The keys are present only for a module with a platform leaf name. They are absent for a leaf name that is not a platform name, because Kangal does not run the check.

### `data.policy_roots_count`

**Source:** Root list

The number of policy roots. It is 7 in production.

### `data.artifacts_excluded`

**Source:** Open result

The policy roots and the module directories that do not exist. This does not set `partial`.

### `data.symlinks_excluded`

**Source:** Open result

The policy roots and the module directories with a symbolic link in the path. Each one has an `excluded_entry` record with `symlink_component` and `symlink_target`. Kangal does not follow the link, by design. This does not set `partial`.

### `data.policy_files_emitted`

**Source:** Record count

The `pam_policy_file` records.

### `data.rules_emitted`

**Source:** Record count

The `pam_rule` records.

### `data.rules_unparsed_count`

**Source:** Parser

The rules with `parse_error`. Kangal keeps their raw lines. This does not set `partial`.

### `data.policy_symlinks_count`

**Source:** `lstat`

The policy entries that are symbolic links. Kangal does not read the target, by design. This does not set `partial`.

### `data.policy_non_regular_count`

**Source:** `lstat`

The policy entries that are directories, FIFOs, sockets or other entries that are not files. Kangal does not enter them. This does not set `partial`.

### `data.policy_read_errors`

**Source:** Read result

The policy entries whose bytes Kangal lost. A value above 0 sets `partial`. Each one has a `pam_policy_file` record with `read_error` and an issue of kind `read`.

### `data.modules_emitted`

**Source:** Record count

The `pam_module` records.

### `data.modules_unreferenced_count`

**Source:** Derived

The `pam_module` records with `referenced: false`.

### `data.modules_not_found_count`

**Source:** Derived

The different module names in rules for which no candidate exists on disk.

### `data.enrichment_failed_count`

**Source:** Enrichment results

The failed lookups, hashes and code-signing checks, including each `observe_error`. Each one has an issue of kind `enrichment`. These steps add context to records that Kangal already has, so this counter does not set `partial`.

## Example output

A full `pam_rule` record for the Touch ID line of `sudo_local`, from a live run on macOS 26.7.2. The host name and the collection ID are replaced.

```json
{
  "module": "pam_modules",
  "category": "system",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-host",
  "username": "",
  "collected": "2026-11-23T20:09:14.636283Z",
  "event_time": "2025-10-20T12:19:05.052997774Z",
  "event_time_desc": "policy file modification time (st_mtime); the line may be older",
  "source_path": "/private/etc/pam.d/sudo_local",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "arguments": [],
    "control": "sufficient",
    "facility": "auth",
    "line_number": 3,
    "logical_line": "auth sufficient pam_tid.so",
    "module": "pam_tid.so",
    "module_candidate_paths": [
      "/usr/lib/pam/pam_tid.so.2",
      "/usr/lib/pam/pam_tid.so",
      "/usr/local/lib/pam/pam_tid.so.2",
      "/usr/local/lib/pam/pam_tid.so"
    ],
    "module_in_standard_directory": true,
    "module_name_form": "bare",
    "module_resolution_state": "found",
    "module_resolved_path": "/usr/lib/pam/pam_tid.so.2",
    "physical_line_count": 1,
    "policy_path": "/private/etc/pam.d/sudo_local",
    "policy_root_path": "/private/etc/pam.d",
    "policy_search_rank": 3,
    "policy_style": "pam_d",
    "raw_line": "auth       sufficient     pam_tid.so",
    "raw_line_base64": "YXV0aCAgICAgICBzdWZmaWNpZW50ICAgICBwYW1fdGlkLnNv",
    "raw_line_original_length": 36,
    "raw_line_sha1": "bcc0f3d3bf9321e1953106d5cd408c9a97aefd8e",
    "record_kind": "pam_rule",
    "service": "sudo_local"
  }
}
```

An excerpt of the `pam_module` record that the rule above resolves to, from a later live run on the same host (2026-11-24).

```json
{
  "module": "pam_modules",
  "category": "system",
  "event_time": "2026-10-22T10:38:16Z",
  "event_time_desc": "module file modification time (st_mtime); not load or install time",
  "source_path": "/usr/lib/pam/pam_tid.so.2",
  "data": {
    "discovery": [
      "reference",
      "directory_listing"
    ],
    "file": {
      "access_mask": 292,
      "accessed_time": "2026-10-22T10:38:16Z",
      "accessed_time_raw": "1792665496.000000000",
      "birth_time": "2026-10-22T10:38:16Z",
      "birth_time_raw": "1792665496.000000000",
      "changed_time": "2026-10-22T10:38:16Z",
      "changed_time_raw": "1792665496.000000000",
      "device": 16777231,
      "flags": 524320,
      "gid": 0,
      "inode": 1152921500312573319,
      "link_count": 1,
      "logical_size": 176528,
      "mode": 33060,
      "modified_time": "2026-10-22T10:38:16Z",
      "modified_time_raw": "1792665496.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/usr/lib/pam/pam_tid.so.2",
      "sha1": "a8b839a424299cb03b0d353b62da3db068691e53",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "in_standard_directory": true,
    "path": "/usr/lib/pam/pam_tid.so.2",
    "platform_signature_status": "apple",
    "platform_signed": true,
    "record_kind": "pam_module",
    "referenced": true,
    "references": [
      {
        "line_number": 3,
        "policy_path": "/private/etc/pam.d/sudo_local",
        "service": "sudo_local"
      }
    ],
    "sha1": "a8b839a424299cb03b0d353b62da3db068691e53",
    "signing": {
      "adhoc": false,
      "authorities": [
        "macOS Software Signing",
        "Apple Code Signing Certification Authority",
        "Apple Root CA"
      ],
      "identifier": "pam_tid.so.2",
      "signed": true,
      "source": "codesign --display --verbose=4"
    }
  }
}
```

The `collection_status` record of the same run, as a user without privileges. All 26 files of `/private/etc/pam.d` and all 19 modules were read. The other six roots and `/usr/local/lib/pam` do not exist on this host.

```json
{
  "artifacts_excluded": 7,
  "enrichment_failed_count": 0,
  "evidence_partial_emitted": 0,
  "modules_emitted": 19,
  "modules_not_found_count": 0,
  "modules_unreferenced_count": 2,
  "partial": false,
  "policy_files_emitted": 26,
  "policy_non_regular_count": 0,
  "policy_read_errors": 0,
  "policy_roots_count": 7,
  "policy_symlinks_count": 0,
  "record_kind": "collection_status",
  "records_emitted": 148,
  "rules_emitted": 103,
  "rules_unparsed_count": 0,
  "source_issue_count": 0,
  "symlinks_excluded": 0,
  "termination": "completed"
}
```

## References

[^1]: [MITRE ATT&CK, Modify Authentication Process: Pluggable Authentication Modules (T1556.003)](https://attack.mitre.org/techniques/T1556/003/): the technique and its macOS detection advice.
[^2]: [Apple OSS Distributions, OpenPAM](https://github.com/apple-oss-distributions/OpenPAM): `openpam_configure.c` (policy search order, line grammar, `include`), `openpam_readline.c` (line reader), `openpam_dynamic.c` (module search with `.2`, shared cache check, library validation) and `openpam_apple_chains.c` (stock chains).
[^3]: [Der Flounder, Enabling Touch ID authentication for sudo on macOS Sonoma (2023)](https://derflounder.wordpress.com/2023/10/14/enabling-touch-id-authentication-for-sudo-on-macos-sonoma/): `sudo_local` and its template, as Apple describes them for macOS 14.
