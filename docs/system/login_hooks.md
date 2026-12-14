# Login Hooks

**Category**: System<br>
**Evidence type**: plist + filesystem + `profiles` command output<br>
**Default paths**: `/private/var/root/Library/Preferences/com.apple.loginwindow.plist`, `/var/root/Library/Preferences/com.apple.loginwindow.plist`, `/Library/Preferences/com.apple.loginwindow.plist`, per-user `~/Library/Preferences/com.apple.loginwindow.plist`, `/Library/Managed Preferences/...`, `/usr/bin/profiles`<br>
**Source code**: `internal/modules/system/login_hooks.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Login and logout hooks, managed scripts and profile payloads can configure login automation.[^1][^3] A configured hook or script does not prove that it ran. Classic hooks use the root preference domain.

### What Kangal collects

Kangal reads preference plists, managed script payloads and configuration-profile output. Per-user paths use discovered homes.

User homes come from [shared home discovery](../output/coverage.md#home-discovery). Kangal continues with available homes when a discovery source fails.

When a hook value is an absolute path, Kangal reads the target file with a safe, no-follow read. Kangal never runs scripts. Output can contain credentials and script content.

## Record kinds

### `file`

One existing preference or managed plist, also when Kangal cannot read or decode it. An absent path has no record and increases `paths_excluded`.

When `Lstat` fails for a different reason, Kangal emits a placeholder `file` record and increases `path_errors`. Its `data` has `source_type`, `record_kind`, `scope`, `source_path`, `stat_error` and `evidence_partial`. It also has `shortname` when the home has an account name. It has no `file` map, and its `event_time` is the collection time.

### `hook`

One string `LoginHook` or `LogoutHook` value. For an absolute path, Kangal adds `target_file` or `target_read_error`, or both.

### `managed_script`

One managed script entry, including malformed entries. A malformed array produces a record with `malformed` and `scripts_parse_error`, without `script_index`.

### `profile_payload`

One selected `com.apple.loginwindow` or `com.apple.mcxloginscripts` payload from decoded `profiles` output. Its payload copy contains selected keys only.

### `profiles_output`

One record per run with the `profiles` command result: `profiles_command_attempted`, `profiles_command_invocation`, `profiles_command_error`, `profiles_command_stderr`, `profiles_output_raw` and `profiles_output_plist_error`. Kangal writes it after the preference and payload records. If an error or a cancellation occurs before that point, Kangal does not write the record.

### `collection_error`

A source failed. Kangal emits one record for each failed source. `data.source` is `dscl`, `/Users` or `profiles`. `data.error` gives the failure text as `<stage>: <error>`. A `/Users` record also has `data.path`. A `profiles` record has the [standard `collection_error` fields](../output/status-record.md), and `data.path` is `/usr/bin/profiles`. The status record also shows the failure in `source_errors`.

A failed `profiles` command that printed plist output is not a failed source. Kangal parses the output, and the status `source_errors["profiles"]` has the error.

### `excluded_entry`

Kangal also writes an `excluded_entry` record for a path that macOS protects. After EPERM in these steps, Kangal applies the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects):

- The no-follow `lstat` of a home in home discovery. `data.path` is the home, and `data.read_error` is `lstat: <error>`.
- The `lstat` of the `com.apple.loginwindow.plist` file in the `Library/Preferences` directory of a home. `data.path` is the plist, and `data.read_error` is `lstat: <error>`. Kangal writes no placeholder `file` record for it.
- The open of that plist. `data.path` is the plist, and `data.read_error` is `read: <error>`. The record also has `data.file`, the file object of the plist `lstat`. Kangal writes no `file` record for it. When Kangal cannot read the file flags of the path and the home has the `UF_DATAVAULT` flag, `data.path` is the home.

A path with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. When Kangal runs as root with Full Disk Access, a path with no flag is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record also has `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. `username` is the account of the home, when the directory service gives one.

A protected path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no `home_unreadable` issue.

In all other cases, EPERM stays a failure and sets `partial`. When Kangal could not read the file flags, the failure record then has `data.uf_datavault_error`.

### `collection_status`

The last record of the run. It uses the [standard status fields](../output/status-record.md).

This module adds:

- `targets_count`: preference and managed plist paths scheduled for this run, before deduplication.
- `paths_excluded`: preference or managed plist paths that do not exist. Kangal emits no record for these paths.
- `path_errors`: preference or managed plist paths where `lstat` failed for a reason other than absence, for example permission denied. Kangal emits a placeholder `file` record with `stat_error` for each of these paths. A path that macOS protects is not in this count (see [`excluded_entry`](#excluded_entry)).
- `files_count`: existing, deduplicated plist paths.
- `files_parsed_count`: plist paths that Kangal decoded.
- `hooks_emitted`: classic `LoginHook` and `LogoutHook` records.
- `managed_scripts_emitted`: `loginscripts` and `logoutscripts` entry records, malformed entries included.
- `profile_payloads_emitted`: `com.apple.loginwindow` and `com.apple.mcxloginscripts` payloads from `profiles` stdout.
- `item_errors`: emitted records that carry an item failure. An item failure is `read_error`, `target_read_error`, `stat_error` or `scripts_parse_error`. A `filedata_type_issue` is not an item failure, because the record keeps the non-byte `filedata`. Kangal looks at the top level and in the decoded script arrays of `data.plist`, `data.extracted` and `data.payload`. A source key inside `data.plist` with the same name as one of these fields also counts. Each of these records has `evidence_partial: true` and one issue in `source_issues`.
- `plist_unparsed_count`: `file` records with `plist_error`. The record keeps all of the plist bytes, so this count does not set `partial`.
- `profiles_output_unparsed_count`: 1 when the `profiles` stdout is not plist XML or does not decode, and the `profiles_output` record keeps all of it. This count does not set `partial`.
- `accounts_excluded` and `homes_excluded`: from [home discovery](../output/coverage.md#home-discovery).
- `data_vaults_excluded` and `protected_by_macos_excluded`: homes and per-user preference plists that macOS protects. Each one is also an `excluded_entry` record. They are present also when they are 0, and they do not set `partial`.

`source_errors` has one entry for each failed source: `dscl`, `/Users` or `profiles`. `source_issues` can have the home-discovery issue kinds and these kinds:

- `stderr`: the `profiles` command succeeded and wrote to stderr. This kind does not set `partial`.
- One kind for each item failure: `read`, `target_read`, `stat` or `scripts_parse`. The kind is the failure field without `_error`. `path` is the record `source_path`.

## Data formatting

- **File metadata** (`data.file`, `data.target_file`): each is a [file metadata object](../output/record-schema.md#file-metadata-object).
- **Binary blobs:** `plist_raw`, `filedata` and `target_content` keep all bytes as base64, with the size and the SHA-1 of all bytes.
  The `profiles` stdout and stderr on the `profiles_output` record are complete.
- **Managed / profile script `filedata`**: in `extracted` or `payload`, Kangal embeds it as `{ "filedata_base64", "filedata_size", "filedata_sha1" }` in place of raw bytes on the record.
- **Plist decode:** Kangal reads the whole preference plist. A decode failure keeps all of the bytes in `plist_raw_base64`.
  Successful reads include `data.plist`, with other top-level source keys unchanged. Dictionary entries in `loginscripts` and `logoutscripts` keep selected keys only.
  See the source-container rules below.

Apple’s archived documentation and [LoginWindowScripts](https://developer.apple.com/documentation/devicemanagement/loginwindowscripts) place effective classic hooks in the root preference domain (`/var/root/Library/Preferences/com.apple.loginwindow.plist`, often reached through `/private/var/root/...`). `sudo defaults write com.apple.loginwindow LoginHook …` updates that domain. MITRE T1037.002[^4][^5][^6] also cites `/Library/Preferences/com.apple.loginwindow.plist`.

The collector reads root, system-global, per-user and managed paths. Per-user `~/Library/Preferences/...` plists do **not** control hook execution. They can keep old values that are useful for a timeline.

Login hooks are deprecated (Apple TN2228[^11]; MITRE notes LaunchAgents/Daemons as the modern approach). For broader persistence collection, use the `forensic/persistence` group with [Launch Items](launch_items.md), `cron_jobs`, and `at_jobs`.

**MDM:** Supported Login Window payload identifiers[^3] are `com.apple.loginwindow`[^7][^8] (login window UI/behavior managed prefs) and `com.apple.mcxloginscripts` (login/logout scripts). macOS ignores MCX script payloads unless `EnableMCXLoginScripts` is true in the root `com.apple.loginwindow.plist` ([^2]). Apple defines `skipLoginHook` and `skipLogoutHook` at payload level, outside individual script dictionaries.[^12]
When a payload flag is true, macOS does not run the related login or logout scripts.
Kangal also copies script-item keys with the same names, when they exist. Their effect on execution is not known.

- **Disk vs. cfprefsd:** This module reads on-disk plist layers (root, system-global, managed, per-user). These are the persisted artifacts, and they are authoritative on disk images. The merged value from `cfprefsd` can differ for a short time after a `defaults write`. For forensic collection after the event, this delay is not important. To compare with the live merged state, use `sudo defaults read com.apple.loginwindow`. This command makes `cfprefsd` load and cache the domain. This change to the live system is small.
- **ByHost loginwindow plist (`TALAppsToRelaunchAtLogin`):** This module does not collect `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`, which holds the per-user "reopen windows at login" array (MITRE [T1547.007](https://attack.mitre.org/techniques/T1547/007/)). That technique is distinct from classic LoginHook/LogoutHook execution. Use the [`tal_apps_relaunch`](tal_apps_relaunch.md) module to collect those ByHost plists.
- **`profiles` scope:** Device-level configuration profiles require root (or `sudo kangal`). When `euid` is 0, the collector runs `profiles show -type configuration -output stdout-xml -all` per profiles(1)[^10]. Non-root runs query the profiles of the current user only. Kangal does not parse plain-text stdout, which is common when the user is not in the local directory service. Use the `file` records of `/Library/Managed Preferences/` instead. When `profiles` exits non-zero but writes valid plist XML to stdout, Kangal still parses the payloads. The subprocess times out after 5 seconds (`hooksCmdTimeout`). For a profile inventory only, `profiles list -output stdout-xml` is an alternative command. This module uses `show` to get the full payload content.
- **Counter semantics:** `files_count` counts deduplicated paths that exist on disk. `files_parsed_count` counts successful plist decodes.

## Field reference

### `event_time`

**Source:** Derived — preference plist file timestamps, or collection time for other records

For `file`, `hook` and `managed_script` records: the file birth time when available, otherwise the modification time (RFC3339Nano UTC). A placeholder `file` record has the collection timestamp. For `profiles_output`, `collection_error`, `collection_status` and `profile_payload` records: the collection timestamp.

### `event_time_desc`

**Source:** Derived

| Value | Records |
|---|---|
| `file creation time` or `file modification time` | `file`, `hook` and `managed_script` |
| `collection_time (lstat failed)` | Placeholder `file` |
| `collection_time (status record)` | `collection_status` |
| `collection_time (source error)` | `collection_error` |
| `profiles command collection time` | `profiles_output` and `profile_payload` |

### `data.record_kind`

**Source:** Derived

One of: `file`, `hook`, `managed_script`, `profile_payload`, `profiles_output`, `excluded_entry`, `collection_error`, `collection_status`.

**collection_status conditions**

Zero hook records alone does not prove there are no hooks. Check the status `partial`, `source_errors` and `source_issues`.

**hook conditions**

A hook record shows stored configuration. It does not prove execution.

**managed_script conditions**

A malformed array member has its zero-based index.

### `data.source_type`

**Source:** Derived

| Value | Meaning |
|---|---|
| `profiles_output` | `profiles` command result |
| `loginwindow_preferences` | `com.apple.loginwindow.plist` |
| `managed_preferences` | Managed preference plist |
| `login_hook` / `logout_hook` | Classic hook value record |
| `mcx_login_script` / `mcx_logout_script` | Managed script array entry |
| `profile_payload` | Payload from `profiles` stdout |

### `data.source`

**Source:** Derived

The failed source: `dscl` (the directory service), `/Users` (the listing of `/Users`) or `profiles` (the `profiles show` command). Included only on `collection_error` records.

### `data.error`

**Source:** Derived

The failure text of the failed source, as `<stage>: <error>`. For `dscl`, the stage is `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). For `/Users`, the stage is `list`. For `profiles`, the stage is `run`. For a `dscl` failure, the text can include the `dscl` standard error. Included only on `collection_error` records.

The text keeps all of the standard error. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64.

### `data.path`

**Source:** Derived

The path `/Users` or `/usr/bin/profiles`. Included on `collection_error` records for `/Users` and `profiles`. On an `excluded_entry` record, the home or the preference plist that macOS protects.

### `username`

**Source:** Directory service, or file ownership for a file outside a home

For `file`, `hook` and `managed_script` records from a per-user path: the directory-service account name of the home. It is empty for a home that only the file system gives.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`), also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

For a `root_user` path: the account name that home discovery gives the `/var/root` home, or empty when discovery gives no name. If discovery did not find `/var/root`, Kangal uses the file owner.

For a `system_global` or `managed_global` path: the file owner (`data.file.owner_user`). A placeholder `file` record has no file owner, so its `username` is empty for these paths.

For an `excluded_entry` record: the account of the home, when the directory service gives one. For `profiles_output`, `collection_error`, `collection_status` and `profile_payload` records: an empty string. These records cover the full host and have no single preference file owner.

---

### `data.profiles_command_attempted`

**Source:** Derived — command execution

Included on every `profiles_output` record. True when Kangal invoked the `profiles show` command; otherwise false.

### `data.profiles_command_invocation`

**Source:** Derived

The command line, for example `/usr/bin/profiles show -type configuration -output stdout-xml` (non-root). When Kangal runs as root, the command line also has `-all`.

### `data.profiles_command_error`

**Source:** Derived

The error text when `profiles` exits non-zero. Stdout can still be present. The status `source_errors["profiles"]` has the same text after `run: `.

### `data.profiles_command_stderr`, `data.profiles_command_stderr_base64`

**Source:** Derived

All of the `profiles` stderr. `profiles_command_stderr` holds valid UTF-8 text, with leading and trailing white space removed. `profiles_command_stderr_base64` holds the exact bytes in base64 when they are not valid UTF-8.

### `data.profiles_output_raw`, `data.profiles_output_raw_base64`

**Source:** Derived

All of the XML or text stdout, on the `profiles_output` record only. Payload records do not repeat it. `profiles_output_raw` holds valid UTF-8 text, with leading and trailing white space removed. `profiles_output_raw_base64` holds the exact bytes in base64 when they are not valid UTF-8.

### `data.profiles_output_plist_error`

**Source:** Derived

Why Kangal has no payloads from the `profiles` stdout. The stdout does not decode or is not plist XML. For example, `profiles` can print a plain-text error message.

### `data.scope`

**Source:** Derived — path classification

`root_user`, `system_global`, `user_preference`, `managed_global`, or `managed_user`.

### `data.source_path`

**Source:** Filesystem

Path to the preference plist for this record (duplicates top-level `source_path`).

### `data.canonical_source_path`

**Source:** Derived

Canonical path for regular files; cleaned path for symlinks (symlink identity preserved in deduplication).

### `data.shortname`

**Source:** Derived

Account name of the home on `root_user`, `user_preference` and `managed_user` file records. For `root_user` paths, it is the name that home discovery gives the `/var/root` home. Not included when the home has no account name.

### `data.file`

**Source:** Derived — `lstat`

The [file metadata object](../output/record-schema.md#file-metadata-object) of the preference plist, from its `lstat`.

### `data.plist`

**Source:** `com.apple.loginwindow.plist` or managed plist — selected script-entry conversion

Decoded plist when parsing succeeds, with every key.
Dictionary entries inside `loginscripts` and `logoutscripts` keep every key, with converted `filedata`. Non-dictionary members are unchanged.
Bytes become base64 text. A date becomes its RFC 3339 text. A NaN or infinite real becomes its text. So the record always encodes as JSON. `plist_values` has the details of bytes, NaN or infinite reals and dates outside the years 0–9999.

### `data.plist_values`

**Source:** Decoded plist

A map from a JSON Pointer in `plist` (for example `/loginscripts/0/Weight`) to the details of a value that JSON cannot carry as is. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.extracted`

**Source:** Plist — selected keys

Kangal copies these source keys when they exist: `LoginHook`, `LogoutHook`, `EnableMCXLoginScripts`, `MCXScriptTrust`, `skipLoginHook`, `skipLogoutHook`, `loginscripts`, `logoutscripts`. In script arrays, Kangal replaces the raw `filedata` bytes with their size, SHA-1 and base64.

Values that JSON cannot carry become text. Bytes become base64. A NaN or infinite real becomes its text, for example `NaN`. A date outside the years 0–9999 becomes its RFC 3339 text.

`MCXScriptTrust` is a trust or policy flag for MCX script execution. Its meaning can change between macOS versions, so treat it as an observation only.

Populated from the selected payload keys when they exist.

### `data.plist_error`

**Source:** Derived

Decode error message when `plist` is absent. Mutually exclusive with `read_error` (I/O or integrity failures set `read_error` instead).

### `data.plist_raw_base64`

**Source:** Plist file bytes

Decode-failure evidence. Kangal includes this field when a non-empty read does not decode. It holds all of the bytes. `plist_raw_size` and `plist_raw_sha1` describe the same bytes. When the read fails after some bytes, it holds those bytes, with `read_error`.

### `data.plist_raw_prefix_sha1`, `data.plist_raw_original_length`, `data.plist_raw_truncated`

**Source:** Plist file bytes and collection result

Included only when the read fails after some bytes. `plist_raw_base64` holds the bytes that Kangal read before the error, and `plist_raw_prefix_sha1` is their SHA-1. `plist_raw_original_length` is the file size from `fstat`. `plist_raw_truncated` is `true`. The record also has `evidence_partial: true`.

### `data.integrity_issues`

**Source:** Derived

Signals from the read, for example a symlink or an open/stat mismatch.

Includes `symbolic_link` when the hook target is a symlink. Kangal then does not read its content. Includes `opened_file_*` values when `lstat` and the `fstat` after open do not agree. The values compare device, inode, uid, gid and size.

---

### `data.read_error`

**Source:** Derived

Non-fatal read failure before decode (symlink, non-regular file, or open/read error). Mutually exclusive with `plist_error`.

### `data.stat_error`

**Source:** Filesystem — `lstat` result

The `lstat` failure text of a preference or managed plist path. Included only on placeholder `file` records. An absent path has no record.

### `data.evidence_partial`

**Source:** Derived

`true` when the record has an item failure (see `item_errors` in the status). Examples are a placeholder `file` record, a `read_error` or a `target_read_error`. Not included otherwise. The status counts these records in `evidence_partial_emitted`.

---

### `data.hook_key`

**Source:** Preference plist

Included on every `hook` record. `LoginHook` or `LogoutHook`: the source key for this hook.

### `data.hook_path`

**Source:** Plist — hook path string

Included on every `hook` record. The path or command stored in preferences. Kangal does not run it.

### `data.hook_path_is_absolute`

**Source:** Derived

Included on every `hook` record. Whether `hook_path` is an absolute filesystem path.

### `data.preference_source_path`

**Source:** Filesystem

Preference plist path on every `hook` and `managed_script` record.

### `data.preference_scope`

**Source:** Derived

Preference plist scope on every `hook` and `managed_script` record, such as `system_global` or `root_user`.

### `data.target_file`

**Source:** Derived — hook target `lstat`

The [file metadata object](../output/record-schema.md#file-metadata-object) of the hook script, from its `lstat`. Only when `hook_path` is absolute and the path exists. `sha1` in the object is the same value as `data.target_sha1`: it is present only when the opened descriptor matched the `lstat`.

### `data.target_content_base64`

**Source:** Hook target file

All bytes of a readable regular file. Kangal opens it with `O_NOFOLLOW`. When the read fails after some bytes, it holds those bytes, with `target_read_error`.

### `data.target_content_prefix_sha1`, `data.target_content_original_length`, `data.target_content_truncated`

**Source:** Hook target file and collection result

Included only when the read fails after some bytes. `target_content_base64` holds the bytes that Kangal read before the error, and `target_content_prefix_sha1` is their SHA-1. `target_content_original_length` is the file size from `fstat`. `target_content_truncated` is `true`. The record also has `evidence_partial: true`.

### `data.target_content_size`

**Source:** Derived — post-open `fstat` size

Size of the target file as observed when opened (`st_size` after `open`), not the pre-open `lstat` size.

### `data.target_content_sha1`

**Source:** Derived

SHA-1 of all bytes in `target_content_base64`.

### `data.target_sha1`

**Source:** Derived

SHA-1 of the full target file: the same value as `target_content_sha1`. Kangal includes it only when it found no `opened_file_*` integrity issues between `lstat` and `open`. Omitted when `integrity_issues` includes open/stat mismatches.

### `data.target_read_error`

**Source:** Derived

Missing path, symlink target, non-regular file, or read failure.

### `data.scripts_key`

**Source:** Managed script array

Source array key, `loginscripts` or `logoutscripts`. Included on every `managed_script` record.

### `data.script_index`

**Source:** Derived

Zero-based index in the scripts array. Kangal does not include this field when the array itself has an invalid shape.

### `data.PayloadIdentifier`

**Source:** Plist — payload metadata

Kangal copies this field when it exists in the script dictionary.

### `data.PayloadUUID`

**Source:** Plist — payload metadata

Kangal copies this field when it exists in the script dictionary.

### `data.PayloadDisplayName`

**Source:** Plist — payload metadata

Kangal copies this field when it exists in the script dictionary.

### `data.PayloadType`

**Source:** Plist — payload metadata

Source `PayloadType` value when included in a managed script dictionary.

Every `profile_payload` record has `com.apple.loginwindow` or `com.apple.mcxloginscripts`.

### `data.filename`

**Source:** Script item `filename`

Source filename for this managed script.

### `data.skipLoginHook`

**Source:** Plist — observed script-item keys

Kangal copies this source value when the key exists. Its effect on execution is not known. Apple defines these flags at payload level, outside script dictionaries.[^12]

### `data.skipLogoutHook`

**Source:** Plist — observed script-item keys

Kangal copies this source value when the key exists. Its effect on execution is not known. Apple defines these flags at payload level, outside script dictionaries.[^12]

### `data.filedata_base64`

**Source:** Plist — `filedata`

Base64 of all script content bytes. Included when the source `filedata` is bytes, including empty bytes.

### `data.filedata_size`

**Source:** Plist — `filedata`

Source `filedata` length in bytes. Included with `data.filedata_base64`.

### `data.filedata_sha1`

**Source:** Plist — `filedata`

SHA-1 of the source `filedata` bytes. Included with `data.filedata_base64`.

### `data.filedata_type_issue`

**Source:** Derived

Unexpected type for `filedata` in the plist.

### `data.item_other_keys`

**Source:** Plist — script item

Every key of the script item that the record does not promote, with its value. The promoted keys are `filename`, `skipLoginHook`, `skipLogoutHook`, `PayloadIdentifier`, `PayloadUUID`, `PayloadDisplayName`, `PayloadType` and the `filedata_*` fields. A non-byte `filedata` value is here too.

Values that JSON cannot carry become text. Bytes become base64. A NaN or infinite real becomes its text, for example `NaN`. A date outside the years 0–9999 becomes its RFC 3339 text. Absent when the item has no other key.

### `data.malformed`

**Source:** Derived

`true` when Kangal could not parse the scripts array or item as the expected dictionaries.

### `data.scripts_parse_error`

**Source:** Derived

Parse error detail for malformed records.

### `data.EnableMCXLoginScripts_observed`

**Source:** Plist — cross-reference

Value of `EnableMCXLoginScripts` from a related `com.apple.loginwindow.plist` seen during the same run. This value is an observation only. It does not show if the scripts are active.

### `data.EnableMCXLoginScripts_source_path`

**Source:** Filesystem

The loginwindow plist that supplied the observed value.

---

### `data.payload`

**Source:** Profile payload — copy of selected keys

Included on every `profile_payload` record. Subset of payload keys (`LoginHook`, `LogoutHook`, `EnableMCXLoginScripts`, script arrays with sanitized `filedata`, etc.). Only the `profiles_output` record has the full `profiles` stdout. Values that JSON cannot carry become text. Bytes become base64. A NaN or infinite real becomes its text, for example `NaN`. A date outside the years 0–9999 becomes its RFC 3339 text.

`data.extracted` copies only `LoginHook`, `LogoutHook`, `EnableMCXLoginScripts`, `MCXScriptTrust`, `skipLoginHook`, `skipLogoutHook`, `loginscripts`, and `logoutscripts`.
Values can be string, number, boolean, null, array, or object. Kangal includes these keys only when they exist in the source.
Kangal does not include `data.extracted` itself when none of these keys occur.

`data.payload` copies `PayloadType`, `PayloadIdentifier`, `PayloadUUID`, `PayloadDisplayName`, and the same eight preference keys.
Kangal does not include other payload keys. Invalid profile script-array shapes become an object with string `scripts_parse_error`.
Invalid preference script-array shapes are unchanged. Non-dictionary array members are unchanged in either path.

Dictionary script entries in `data.plist`, `data.extracted`, and `data.payload` keep every source key.
The values can be string, number, boolean, null, array, or object. Kangal replaces byte `filedata` with these fields in that same script object:

`filedata_size`, `filedata_sha1`, and `filedata_base64` occur together, including for an empty byte value.
A non-byte `filedata` stays, and `filedata_type_issue` is added. Other values that JSON can carry keep their source types. Values that JSON cannot carry become text stand-ins (see `data.plist_values`).

### `data.payload_walk_path`

**Source:** Derived

Path in the decoded `profiles` tree. Included on every `profile_payload` record.

### `data.profiles_invoked_at`

**Source:** Derived

UTC RFC3339Nano invocation time of the `profiles` command. Included on `profile_payload` only when the invocation time is non-zero.

### `hostname`

**Source:** Preference plist, profile payload or Kangal derivation

Collection host name

### `data.plist_raw_size`

**Source:** Preference plist, profile payload or Kangal derivation

Decode-failure evidence for non-empty input bytes. Full input byte count

### `data.plist_raw_sha1`

**Source:** Preference plist, profile payload or Kangal derivation

Decode-failure evidence for non-empty input bytes. SHA-1 of that full input

### `data.plist.<script>.filedata_base64`

**Source:** Preference plist, profile payload or Kangal derivation

All source bytes

### `data.extracted.<script>.filedata_base64`

**Source:** Preference plist, profile payload or Kangal derivation

All source bytes

### `data.payload.<script>.filedata_base64`

**Source:** Preference plist, profile payload or Kangal derivation

All source bytes

### `data.plist.<script>.filedata_size`

**Source:** Preference plist, profile payload or Kangal derivation

Full input byte count

### `data.extracted.<script>.filedata_size`

**Source:** Preference plist, profile payload or Kangal derivation

Full input byte count

### `data.payload.<script>.filedata_size`

**Source:** Preference plist, profile payload or Kangal derivation

Full input byte count

### `data.plist.<script>.filedata_sha1`

**Source:** Preference plist, profile payload or Kangal derivation

SHA-1 of full input bytes

### `data.extracted.<script>.filedata_sha1`

**Source:** Preference plist, profile payload or Kangal derivation

SHA-1 of full input bytes

### `data.payload.<script>.filedata_sha1`

**Source:** Preference plist, profile payload or Kangal derivation

SHA-1 of full input bytes

### `data.plist.<script>.filedata_type_issue`

**Source:** Preference plist, profile payload or Kangal derivation

Source type diagnostic when `filedata` exists but is not bytes

### `data.extracted.<script>.filedata_type_issue`

**Source:** Preference plist, profile payload or Kangal derivation

Source type diagnostic when `filedata` exists but is not bytes

### `data.payload.<script>.filedata_type_issue`

**Source:** Preference plist, profile payload or Kangal derivation

Source type diagnostic when `filedata` exists but is not bytes

### `data`

**Source:** Module output

The [module source](https://github.com/DataDog/kangal/blob/main/internal/modules/system/login_hooks.go) defines these fields.
No current live-test inventory is available. This reference uses source and static tests.
Optional error and source-value fields occur only under their stated conditions.

## Retention period

LoginHook/LogoutHook preferences and managed MCX script plists stay until an administrator, MDM, or a user action removes them. Configuration profiles stay until someone revokes them. The collector does not infer expiry. Use file timestamps and profile identifiers for timeline analysis.

## Example output

The `profiles_output` and status excerpts come from one live run. The file and hook excerpts are not from that run, and they have no live or fixture provenance record. All excerpts omit `collection_id`.
The hook excerpt also omits the required target result: `target_file`, `target_read_error`, or both.

**File excerpt:** a captured plist with no classic hooks.

```json
{
  "module": "login_hooks",
  "category": "system",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-05-28T13:12:56.034534Z",
  "event_time": "2026-05-27T22:26:38.227532106Z",
  "event_time_desc": "file creation time",
  "source_path": "/Library/Preferences/com.apple.loginwindow.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "file",
    "source_type": "loginwindow_preferences",
    "scope": "system_global",
    "source_path": "/Library/Preferences/com.apple.loginwindow.plist",
    "canonical_source_path": "/Library/Preferences/com.apple.loginwindow.plist",
    "file": {
      "path": "/Library/Preferences/com.apple.loginwindow.plist",
      "source": "lstat",
      "object_type": "regular",
      "mode": 33188,
      "access_mask": 420,
      "uid": 0,
      "gid": 0,
      "owner_user": "root",
      "owner_group": "wheel",
      "device": 16777231,
      "inode": 235050774,
      "link_count": 1,
      "logical_size": 380,
      "flags": 0,
      "stat_generation": 0,
      "write_generation": null,
      "modified_time": "2026-05-27T22:26:38.227891599Z",
      "modified_time_raw": "1779920798.227891599",
      "changed_time": "2026-05-27T22:26:38.227891599Z",
      "changed_time_raw": "1779920798.227891599",
      "accessed_time": "2026-05-27T22:26:38.227891599Z",
      "accessed_time_raw": "1779920798.227891599",
      "birth_time": "2026-05-27T22:26:38.227532106Z",
      "birth_time_raw": "1779920798.227532106"
    },
    "plist": {
      "GuestEnabled": false,
      "lastUser": "loggedIn",
      "lastUserName": "john.doe",
      "RecentUsers": ["john.doe"]
    }
  }
}
```

**`profiles_output` and status excerpts:** from a live run on macOS as a user that is not root, 2026-11-20. Kangal cannot `lstat` some paths, so `path_errors`, `item_errors` and `evidence_partial_emitted` set `partial`. The status example shows 3 of the 37 issues.

```json
{
  "module": "login_hooks",
  "category": "system",
  "event_time_desc": "profiles command collection time",
  "source_path": "/usr/bin/profiles",
  "data": {
    "record_kind": "profiles_output",
    "source_type": "profiles_output",
    "profiles_command_attempted": true,
    "profiles_command_invocation": "/usr/bin/profiles show -type configuration -output stdout-xml",
    "profiles_output_raw": "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict/>\n</plist>"
  }
}
```

```json
{
  "module": "login_hooks",
  "category": "system",
  "event_time_desc": "collection_time (status record)",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": true,
    "records_emitted": 41,
    "targets_count": 167,
    "paths_excluded": 127,
    "path_errors": 35,
    "files_count": 5,
    "files_parsed_count": 5,
    "hooks_emitted": 0,
    "managed_scripts_emitted": 0,
    "profile_payloads_emitted": 0,
    "item_errors": 35,
    "plist_unparsed_count": 0,
    "profiles_output_unparsed_count": 0,
    "evidence_partial_emitted": 35,
    "accounts_excluded": 81,
    "homes_excluded": 2,
    "data_vaults_excluded": 0,
    "protected_by_macos_excluded": 0,
    "source_issue_count": 37,
    "source_issues": [
      {"kind": "shared_home", "path": "/var/root", "account": "daemon", "error": "another account uses this home, so Kangal collects it once, for that account, and not again for daemon"},
      {"kind": "shared_home", "path": "/var/virusmails", "account": "_amavisd", "error": "another account uses this home, so Kangal collects it once, for that account, and not again for _amavisd"},
      {"kind": "stat", "path": "/private/var/root/Library/Preferences/com.apple.loginwindow.plist", "error": "lstat /private/var/root/Library/Preferences/com.apple.loginwindow.plist: permission denied"}
    ]
  }
}
```

**Hook excerpt:** a stored `LoginHook` value.

```json
{
  "module": "login_hooks",
  "category": "system",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-05-28T13:30:27.2046Z",
  "event_time": "2026-05-27T10:00:00Z",
  "event_time_desc": "file modification time",
  "source_path": "/var/root/Library/Preferences/com.apple.loginwindow.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "hook",
    "source_type": "login_hook",
    "hook_key": "LoginHook",
    "hook_path": "/etc/loginhook.sh",
    "hook_path_is_absolute": true,
    "preference_scope": "root_user",
    "preference_source_path": "/var/root/Library/Preferences/com.apple.loginwindow.plist"
  }
}
```

## References

[^1]: [Apple — Customizing Login and Logout](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CustomLogin.html)
[^2]: [Apple — LoginWindowScripts device management](https://developer.apple.com/documentation/devicemanagement/loginwindowscripts)
[^3]: [Apple — Platform Deployment: Login Window payload](https://support.apple.com/guide/deployment/dep2a822b29/web)
[^4]: [MITRE ATT&CK T1037.002 — Boot or Logon Initialization Scripts: Login Hook](https://attack.mitre.org/techniques/T1037/002/)
[^5]: [Security Scientist — Login Hook Q&A](https://www.securityscientist.net/blog/12-questions-and-answers-about-login-hook-t1037-002/)
[^6]: [theevilbit — LoginHook/LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
[^7]: [Apple device-management — com.apple.loginwindow payload schema](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.loginwindow.yaml)
[^8]: [Apple — LoginWindow device management payload](https://developer.apple.com/documentation/devicemanagement/loginwindow)

- [Super User — root com.apple.loginwindow.plist may be absent on fresh install](https://superuser.com/questions/718011/examine-the-var-root-library-preferences-com-apple-loginwindow-file)

[^10]: [macOS profiles(1) manual](https://keith.github.io/xcode-man-pages/profiles.1.html)
[^11]: [Apple TN2228 — Running At Login (login hook deprecated)](https://developer.apple.com/library/archive/technotes/tn2228/_index.html)

[^12]: [Apple device-management — Login Window Scripts payload schema](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.mcxloginscripts.yaml)
