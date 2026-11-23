---
alpha: true
---
# Login Hooks

**Category**: System<br>
**Evidence type**: plist + filesystem + `profiles` command output<br>
**Default paths**: `/private/var/root/Library/Preferences/com.apple.loginwindow.plist`, `/var/root/Library/Preferences/com.apple.loginwindow.plist`, `/Library/Preferences/com.apple.loginwindow.plist`, per-user `~/Library/Preferences/com.apple.loginwindow.plist`, `/Library/Managed Preferences/...`, `/usr/bin/profiles`<br>
**Source code**: `internal/modules/system/login_hooks.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

Login and logout hooks, managed scripts and profile payloads can configure login automation.[^1][^3] Their source files do not prove execution. Classic hooks use the root preference domain.

### What Kangal collects

Kangal reads preference plists, managed script payloads and configuration-profile output. Per-user paths use discovered homes.

User homes come from [shared home discovery](../ARCHITECTURE.md#home-discovery). Kangal continues with available homes when a discovery source fails.

Kangal can read absolute hook targets through safe, no-follow reads. It never executes scripts. Output can contain credentials and script content.

## Record kinds

### `file`

One existing preference or managed plist, including read/decode failures. An absent path has no record and increases `paths_excluded`.

When `Lstat` fails for a different reason, Kangal emits a placeholder `file` record and increases `path_errors`. Its `data` has `source_type`, `record_kind`, `scope`, `source_path`, `stat_error` and `evidence_partial`. It also has `shortname` when the home has an account name. It has no `file` map, and its `event_time` is the collection time.

### `hook`

One string `LoginHook` or `LogoutHook` value. For an absolute path, Kangal adds `referenced_target` or `target_read_error`, or both.

### `managed_script`

One managed script entry, including malformed entries. A malformed array produces a record with `malformed` and `scripts_parse_error`, without `script_index`.

### `profile_payload`

One selected `com.apple.loginwindow` or `com.apple.mcxloginscripts` payload from decoded `profiles` output. Its payload copy contains selected keys only.

### `profiles_output`

One record per run with the `profiles` command result: `profiles_command_attempted`, `profiles_command_invocation`, `profiles_command_error`, `profiles_command_stderr`, `profiles_command_stderr_truncated`, `profiles_output_raw`, `profiles_output_truncated` and `profiles_output_plist_error`. Kangal writes it after the preference and payload records. An error or a cancellation before that point stops the record.

### `collection_error`

A source failed. Kangal emits one record for each failed source. `data.source` is `dscl`, `/Users` or `profiles`. `data.error` gives the failure text as `<stage>: <error>`. A `/Users` record also has `data.path`. A `profiles` record has the [standard `collection_error` fields](../ARCHITECTURE.md#status-record), and `data.path` is `/usr/bin/profiles`. The status record also shows the failure in `source_errors`.

A failed `profiles` command that printed plist output is not a failed source. Kangal parses the output, and the status `source_errors["profiles"]` has the error.

### `collection_status`

The last record of the run. It uses the [standard status fields](../ARCHITECTURE.md#status-record).

This module adds:

- `targets_count`: preference and managed plist paths scheduled for this run, before deduplication.
- `paths_excluded`: preference or managed plist paths that do not exist. Kangal emits no record for these paths.
- `path_errors`: preference or managed plist paths where `lstat` failed for a reason other than absence, for example permission denied. Kangal emits a placeholder `file` record with `stat_error` for each of these paths.
- `files_count`: existing, deduplicated plist paths.
- `files_parsed_count`: plist paths that Kangal decoded.
- `hooks_emitted`: classic `LoginHook` and `LogoutHook` records.
- `managed_scripts_emitted`: `loginscripts` and `logoutscripts` entry records, malformed entries included.
- `profile_payloads_emitted`: `com.apple.loginwindow` and `com.apple.mcxloginscripts` payloads from `profiles` stdout.
- `item_errors`: emitted records that carry an item failure. An item failure is `read_error`, `target_read_error`, `stat_error`, `scripts_parse_error` or `filedata_type_issue`, or a field that ends in `_truncated` with the value `true`. Kangal looks at the top level and in the decoded script arrays of `data.plist`, `data.extracted` and `data.payload`. A source key inside `data.plist` with the same name as one of these fields also counts. Each of these records has `evidence_partial: true` and one issue in `source_issues`.
- `plist_unparsed_count`: `file` records with `plist_error` whose `plist_raw` is not cut. The record keeps the plist bytes, so this count does not set `partial`.
- `profiles_output_unparsed_count`: 1 when the `profiles` stdout is not plist XML or does not decode, and the `profiles_output` record keeps all of it. This count does not set `partial`. A cut stdout is an `output_truncated` issue.
- `accounts_excluded` and `homes_excluded`: from [home discovery](../ARCHITECTURE.md#home-discovery).

`source_errors` has one entry for each failed source: `dscl`, `/Users` or `profiles`. `source_issues` can have the home-discovery issue kinds and these kinds:

- `output_truncated`: the `profiles` stdout or stderr is larger than 256 KiB. The `profiles_output` record keeps the first 256 KiB and has `evidence_partial: true`.
- `stderr`: the `profiles` command succeeded and wrote to stderr. This kind does not set `partial`.
- One kind for each item failure: `read`, `target_read`, `stat`, `scripts_parse` or `filedata_type`. The kind is the failure field without `_error` or `_issue`. A field that ends in `_truncated` gives `field_truncated`. `path` is the record `source_path`.

## Data formatting

- **File metadata** (`data.file`, `data.referenced_target`): timestamps as RFC3339Nano UTC strings; `mode` as a permission string (e.g. `0644`).
- **Binary blobs:** `plist_raw` and `filedata` use full-input sizes and SHA-1 hashes, but their base64 can contain only the first 256 KiB.
  You cannot check those hashes from truncated base64 alone. `target_content_sha1` instead covers the captured target prefix.
  `profiles` stdout/stderr on the `profiles_output` record also have a 256 KiB cap.
- **Managed / profile script `filedata`**: in `extracted` or `payload`, embedded as `{ "filedata_base64", "filedata_size", "filedata_sha1", "filedata_truncated?" }` rather than raw bytes on the record.
- **Plist decode:** Kangal reads preference plists up to **4 MiB** for parsing. Decode-failure `plist_raw_base64` contains at most **256 KiB**.
  Successful reads include `data.plist`, with other top-level source keys unchanged. Dictionary entries in `loginscripts` and `logoutscripts` keep selected keys only.
  See the source-container rules below. Plists above the decode cap produce `read_error` and no hook extraction.

Apple’s archived documentation and [LoginWindowScripts](https://developer.apple.com/documentation/devicemanagement/loginwindowscripts) place **effective** classic hooks in the **root** preference domain (`/var/root/Library/Preferences/com.apple.loginwindow.plist`, often reached via `/private/var/root/...`). `sudo defaults write com.apple.loginwindow LoginHook …` updates that domain. MITRE T1037.002[^4][^5][^6] also cites **`/Library/Preferences/com.apple.loginwindow.plist`**. The collector reads root, system-global, per-user and managed paths. Per-user `~/Library/Preferences/...` plists do **not** control hook execution. They can keep old values that are useful for a timeline.

Login hooks are **deprecated** (Apple TN2228[^11]; MITRE notes LaunchAgents/Daemons as the modern approach). For broader persistence collection, use group **`forensic/persistence`** with [Launch Items](launch_items.md), `cron_jobs`, and `at_jobs`.

**MDM:** Supported Login Window payload identifiers[^3] are `com.apple.loginwindow`[^7][^8] (login window UI/behavior managed prefs) and `com.apple.mcxloginscripts` (login/logout scripts). MCX script payloads are ignored unless **`EnableMCXLoginScripts`** is true in the root `com.apple.loginwindow.plist` ([^2]). Apple defines **`skipLoginHook`** and **`skipLogoutHook`** at payload level, outside individual script dictionaries.[^12]
A true payload flag prevents execution of the related login or logout scripts.
Kangal can also copy identically named script-item keys. Their execution meaning is not known.



- **Disk vs. cfprefsd:** This module reads on-disk plist layers (root, system-global, managed, per-user). These are the persisted artifacts, and they are authoritative on disk images. The merged value from `cfprefsd` can differ for a short time after a `defaults write`. For forensic collection after the event, this delay is not important. To compare with the live merged state, use `sudo defaults read com.apple.loginwindow`. This command causes `cfprefsd` to load and cache the domain, which is a small footprint.
- **ByHost loginwindow plist (`TALAppsToRelaunchAtLogin`):** This module does **not** collect `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`, which holds the per-user "reopen windows at login" array (MITRE [T1547.007](https://attack.mitre.org/techniques/T1547/007/)). That technique is distinct from classic LoginHook/LogoutHook execution. Use the [`tal_apps_relaunch`](tal_apps_relaunch.md) module to collect those ByHost plists.
- **`profiles` scope:** Device-level configuration profiles require **root** (or `sudo kangal`). When `euid` is 0, the collector runs `profiles show -type configuration -output stdout-xml -all` per profiles(1)[^10]. Non-root runs query the profiles of the current user only. Kangal does not parse plain-text stdout, which is common when the user is not in the local directory service. Use the `file` records of `/Library/Managed Preferences/` instead. Non-zero exit with valid plist XML stdout still allows payload parsing. The subprocess times out after **5 seconds** (`hooksCmdTimeout`). For profile inventory only, `profiles list -output stdout-xml` is an alternative CLI (this module uses `show` for full payload content).
- **Counter semantics:** `files_count` counts deduplicated paths that exist on disk. `files_parsed_count` counts successful plist decodes.

## Field reference

### `event_time`

**Source:** Derived — preference plist file timestamps, or collection time for other records

For **file**, **hook**, and **managed_script** records: file birth time when available, otherwise modification time (RFC3339Nano UTC). A placeholder `file` record has the collection timestamp. For **profiles_output**, **collection_error**, **collection_status** and **profile_payload** records: collection timestamp.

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

One of: `file`, `hook`, `managed_script`, `profile_payload`, `profiles_output`, `collection_error`, `collection_status`.

**collection_status conditions**

Zero hook records alone does not prove there are no hooks. Check the status `partial`, `source_errors` and `source_issues`.

**hook conditions**

This is stored configuration, not proof of execution.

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

The failure text of the failed source, as `<stage>: <error>`. For `dscl`, the stage is `exec` (the command failed), `deadline` (the command did not finish in time) or `decode` (Kangal cannot decode the output). For `/Users`, the stage is `list`. For `profiles`, the stage is `run`. For a `dscl` failure, the text can include a preview of the `dscl` standard error. Included only on `collection_error` records.

The preview keeps at most 512 bytes. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64. A cut preview ends with `[truncated after 512 bytes]`.

### `data.path`

**Source:** Derived

The path `/Users` or `/usr/bin/profiles`. Included only on `collection_error` records for `/Users` and `profiles`.

### `username`

**Source:** Directory service, or file ownership for a file outside a home

For **file**, **hook**, and **managed_script** records from a per-user path: the directory-service account name of the home. It is empty for a home that only the file system gives.

One exception is the home of the user that runs Kangal. That home keeps the account name from the
account database (`user.Current`), also when `dscl` failed or Kangal cannot list `/Users`. When the
`/Users` listing gives the same home without a name, the named fallback entry gives the name.

For a `root_user` path: the account name that home discovery gives the `/var/root` home, or empty when discovery gives no name. If discovery did not find `/var/root`, Kangal uses the file owner. For a `system_global` or `managed_global` path: the file owner (`data.file.owner_user`). A placeholder `file` record has no file owner, so its `username` is empty for these paths. For **profiles_output**, **collection_error**, **collection_status** and **profile_payload** records: empty string (collection is host-wide, not tied to a single preference file owner).

---

### `data.profiles_command_attempted`

**Source:** Derived — command execution

Included on every `profiles_output` record. True when Kangal invoked the `profiles show` command; otherwise false.

### `data.profiles_command_invocation`

**Source:** Derived

Command line, e.g. `/usr/bin/profiles show -type configuration -output stdout-xml` (non-root) or the same with **`-all`** when kangal runs as root.

### `data.profiles_command_error`

**Source:** Derived

Error string when `profiles` exits non-zero (stdout may still be present). The status `source_errors["profiles"]` has the same text after `run: `.

### `data.profiles_command_stderr`

**Source:** Derived — capped stderr

Capped at 256 KiB; see `profiles_command_stderr_truncated`.

### `data.profiles_command_stderr_truncated`

**Source:** Derived

`true` when stderr was truncated at collection time.

### `data.profiles_output_raw`

**Source:** Derived — capped stdout

Full XML/text stdout on the **`profiles_output` record only** (not duplicated on payload records). Capped at 256 KiB.

### `data.profiles_output_truncated`

**Source:** Derived

`true` when stdout was truncated; payload parsing is skipped when truncated.

### `data.profiles_output_plist_error`

**Source:** Derived

Why Kangal has no payloads from the `profiles` stdout. The stdout does not decode, is cut, or is not plist XML. For example, `profiles` can print a plain-text error message.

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

**Source:** Derived — `lstat` / ownership

Map with `path`, `mode`, `size`, `uid`, `gid`, `owner_user`, `owner_group`, `hostname`, `mod_time`, optional `birth_time`, optional `symlink_target`.

The following relative paths apply to both `data.file` and `data.referenced_target`.
All occur when the metadata object exists, except the stated optional fields.

### `data.plist`

**Source:** `com.apple.loginwindow.plist` or managed plist — selected script-entry conversion

Decoded plist when parsing succeeds, with other top-level keys unchanged.
Dictionary entries inside `loginscripts` and `logoutscripts` keep only the script keys listed below, plus converted `filedata`.
Kangal does not include other script-entry keys. Non-dictionary members are unchanged.

### `data.extracted`

**Source:** Plist — selected keys

Kangal copies these source keys when they exist: `LoginHook`, `LogoutHook`, `EnableMCXLoginScripts`, `MCXScriptTrust`, `skipLoginHook`, `skipLogoutHook`, `loginscripts`, `logoutscripts`. In script arrays, Kangal changes `filedata` to its size, SHA-1 and capped base64, not raw bytes. **`MCXScriptTrust`** is a trust or policy flag for MCX script execution. Its meaning can change between macOS versions, so treat it as an observation only.

Populated from the bounded payload when relevant keys exist.

### `data.plist_error`

**Source:** Derived

Decode error message when `plist` is absent. Mutually exclusive with `read_error` (I/O or integrity failures set `read_error` instead).

### `data.plist_raw_base64`

**Source:** Plist file bytes — capped emission (256 KiB)

Decode-failure evidence for non-empty input bytes. Kangal includes this field on parse failure with a non-empty read. Kangal can read up to 4 MiB for decode. It emits only the first 256 KiB here. `plist_raw_size` and `plist_raw_sha1` describe all input bytes returned for parsing, not only the emitted prefix.
You cannot check that hash from truncated base64 alone. `plist_raw_truncated` occurs only when the input is more than the emission cap.

### `data.integrity_issues`

**Source:** Derived

e.g. symlink or open/stat mismatch signals during read.

Includes `symbolic_link` when the hook target is a symlink, and Kangal does not read its content. Includes `opened_file_*` values when `lstat` and the `fstat` after open do not agree. The values compare device, inode, uid, gid and size.

---

### `data.read_error`

**Source:** Derived

Non-fatal read failure before decode (symlink, non-regular file, size cap, or open/read error). Mutually exclusive with `plist_error`.

### `data.stat_error`

**Source:** Filesystem — `lstat` result

The `lstat` failure text of a preference or managed plist path. Included only on placeholder `file` records. An absent path has no record.

### `data.evidence_partial`

**Source:** Derived

`true` when the record has an item failure (see `item_errors` in the status). Examples are a placeholder `file` record, a `read_error`, a `target_read_error` or a cut field. It is also `true` on a `profiles_output` record whose stdout or stderr is cut. Not included otherwise. The status counts these records in `evidence_partial_emitted`.

---

### `data.hook_key`

**Source:** Preference plist

Included on every `hook` record. `LoginHook` or `LogoutHook`: the source key for this hook.

### `data.hook_path`

**Source:** Plist — hook path string

Included on every `hook` record. Path or command stored in preferences (not executed).

### `data.hook_path_is_absolute`

**Source:** Derived

Included on every `hook` record. Whether `hook_path` is an absolute filesystem path.

### `data.preference_source_path`

**Source:** Filesystem

Preference plist path on every `hook` and `managed_script` record.

### `data.preference_scope`

**Source:** Derived

Preference plist scope on every `hook` and `managed_script` record, such as `system_global` or `root_user`.

### `data.referenced_target`

**Source:** Derived — hook target `lstat`

File metadata map when `hook_path` is absolute and the path exists.

### `data.target_content_base64`

**Source:** Hook target file — capped content

Readable regular file only; uses `O_NOFOLLOW`. Up to 256 KiB.

### `data.target_content_size`

**Source:** Derived — post-open `fstat` size

Size of the target file as observed when opened (`st_size` after `open`), not the pre-open `lstat` size.

### `data.target_content_sha1`

**Source:** Derived

SHA1 of the emitted `target_content` prefix (up to 256 KiB).

### `data.target_sha1`

**Source:** Derived

SHA1 of the full target file. Kangal includes it only when it read all of the opened file and found no `opened_file_*` integrity issues between `lstat` and `open`. Then `target_content_sha1` covers the full file. Omitted when truncated or when `integrity_issues` includes open/stat mismatches.

### `data.target_content_truncated`

**Source:** Derived

`true` when the opened file size exceeds the 256 KiB read cap.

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

Kangal copies these fields when they exist in the script dictionary.

### `data.PayloadUUID`

**Source:** Plist — payload metadata

Kangal copies these fields when they exist in the script dictionary.

### `data.PayloadDisplayName`

**Source:** Plist — payload metadata

Kangal copies these fields when they exist in the script dictionary.

### `data.PayloadType`

**Source:** Plist — payload metadata

Source `PayloadType` value when included in a managed script dictionary.

Every `profile_payload` record has `com.apple.loginwindow` or `com.apple.mcxloginscripts`.

### `data.filename`

**Source:** Script item `filename`

Source filename for this managed script.

### `data.skipLoginHook`

**Source:** Plist — observed script-item keys

Kangal copies these source values when their keys exist. Their execution meaning is not known. Apple defines these flags at payload level, outside script dictionaries.[^12]

### `data.skipLogoutHook`

**Source:** Plist — observed script-item keys

Kangal copies these source values when their keys exist. Their execution meaning is not known. Apple defines these flags at payload level, outside script dictionaries.[^12]

### `data.filedata_base64`

**Source:** Plist — `filedata`

Base64 script content, with at most 256 KiB of source bytes. Included when the source `filedata` is bytes, including empty bytes.

### `data.filedata_size`

**Source:** Plist — `filedata`

Full source `filedata` length in bytes, before the base64 limit. Included with `data.filedata_base64`.

### `data.filedata_sha1`

**Source:** Plist — `filedata`

SHA-1 of the full source `filedata` bytes. Included with `data.filedata_base64`. You cannot calculate this hash from truncated base64 alone.

### `data.filedata_truncated`

**Source:** Plist — `filedata`

True when source `filedata` is more than 256 KiB. Otherwise, Kangal does not include this field.

### `data.filedata_type_issue`

**Source:** Derived

Unexpected type for `filedata` in the plist.

### `data.malformed`

**Source:** Derived

`true` when the scripts array or item could not be parsed as expected dictionaries.

### `data.scripts_parse_error`

**Source:** Derived

Parse error detail for malformed records.

### `data.EnableMCXLoginScripts_observed`

**Source:** Plist — cross-reference

Value of `EnableMCXLoginScripts` from a related `com.apple.loginwindow.plist` seen during the same run (observation only, not an active/inactive verdict).

### `data.EnableMCXLoginScripts_source_path`

**Source:** Filesystem

Which loginwindow plist supplied the observed value.

---

### `data.payload`

**Source:** Profile payload — bounded copy

Included on every `profile_payload` record. Subset of payload keys (`LoginHook`, `LogoutHook`, `EnableMCXLoginScripts`, script arrays with sanitized `filedata`, etc.). Full `profiles` stdout remains on the `profiles_output` record only.

`data.extracted` copies only `LoginHook`, `LogoutHook`, `EnableMCXLoginScripts`, `MCXScriptTrust`, `skipLoginHook`, `skipLogoutHook`, `loginscripts`, and `logoutscripts`.
Values can be string, number, boolean, null, array, or object. Kangal includes these keys only when they exist in the source.
Kangal does not include `data.extracted` itself when none of these keys occur.

`data.payload` copies `PayloadType`, `PayloadIdentifier`, `PayloadUUID`, `PayloadDisplayName`, and the same eight preference keys.
Kangal does not include other payload keys. Invalid profile script-array shapes become an object with string `scripts_parse_error`.
Invalid preference script-array shapes are unchanged. Non-dictionary array members are unchanged in either path.

Dictionary script entries in `data.plist`, `data.extracted`, and `data.payload` keep only these source keys:
`filename`, `skipLoginHook`, `skipLogoutHook`, `PayloadIdentifier`, `PayloadUUID`, `PayloadDisplayName`, and `PayloadType`.
The values can be string, number, boolean, null, array, or object. They occur only when their source key exists.
Kangal does not include unknown script-entry keys. Kangal replaces byte `filedata` with these fields in that same script object:

`filedata_size`, `filedata_sha1`, and `filedata_base64` occur together, including for an empty byte value.
For a non-byte `filedata`, only `filedata_type_issue` occurs. Other source values keep their source types.

### `data.payload_walk_path`

**Source:** Derived

Path in the decoded `profiles` tree. Included on every `profile_payload` record.

### `data.profiles_invoked_at`

**Source:** Derived

UTC RFC3339Nano invocation time of the `profiles` command. Included on `profile_payload` only when the invocation time is non-zero.

### `data.file.path`

**Source:** Preference plist, profile payload or Kangal derivation

Filesystem metadata source path

### `data.referenced_target.path`

**Source:** Preference plist, profile payload or Kangal derivation

Filesystem metadata source path

### `data.file.mode`

**Source:** Preference plist, profile payload or Kangal derivation

File permission bits in octal

### `data.referenced_target.mode`

**Source:** Preference plist, profile payload or Kangal derivation

File permission bits in octal

### `data.file.size`

**Source:** Preference plist, profile payload or Kangal derivation

File byte count

### `data.referenced_target.size`

**Source:** Preference plist, profile payload or Kangal derivation

File byte count

### `data.file.uid`

**Source:** Preference plist, profile payload or Kangal derivation

File owner UID

### `data.referenced_target.uid`

**Source:** Preference plist, profile payload or Kangal derivation

File owner UID

### `data.file.gid`

**Source:** Preference plist, profile payload or Kangal derivation

File owner GID

### `data.referenced_target.gid`

**Source:** Preference plist, profile payload or Kangal derivation

File owner GID

### `data.file.owner_user`

**Source:** Preference plist, profile payload or Kangal derivation

Resolved owner name, or empty string

### `data.referenced_target.owner_user`

**Source:** Preference plist, profile payload or Kangal derivation

Resolved owner name, or empty string

### `data.file.owner_group`

**Source:** Preference plist, profile payload or Kangal derivation

Resolved group name, or empty string

### `data.referenced_target.owner_group`

**Source:** Preference plist, profile payload or Kangal derivation

Resolved group name, or empty string

### `hostname`

**Source:** Preference plist, profile payload or Kangal derivation

Collection host name

### `data.file.mod_time`

**Source:** Preference plist, profile payload or Kangal derivation

UTC RFC3339Nano modification time

### `data.referenced_target.mod_time`

**Source:** Preference plist, profile payload or Kangal derivation

UTC RFC3339Nano modification time

### `data.file.hostname`

**Source:** Host name from the shared file-metadata service

Host name at metadata collection. Included whenever `data.file` exists.

### `data.file.birth_time`

**Source:** Preference plist, profile payload or Kangal derivation

Positive birth time in UTC RFC3339Nano, otherwise Kangal does not include this field

### `data.referenced_target.hostname`

**Source:** Host name from the shared file-metadata service

Host name at metadata collection. Included whenever `data.referenced_target` exists.

### `data.referenced_target.birth_time`

**Source:** Preference plist, profile payload or Kangal derivation

Positive birth time in UTC RFC3339Nano, otherwise Kangal does not include this field

### `data.file.symlink_target`

**Source:** Preference plist, profile payload or Kangal derivation

Readlink result when available, otherwise Kangal does not include this field

### `data.referenced_target.symlink_target`

**Source:** Preference plist, profile payload or Kangal derivation

Readlink result when available, otherwise Kangal does not include this field

### `data.plist_raw_size`

**Source:** Preference plist, profile payload or Kangal derivation

Decode-failure evidence for non-empty input bytes. Full input byte count returned for parsing, up to the decode cap

### `data.plist_raw_sha1`

**Source:** Preference plist, profile payload or Kangal derivation

Decode-failure evidence for non-empty input bytes. SHA-1 of that full input

### `data.plist_raw_truncated`

**Source:** Preference plist, profile payload or Kangal derivation

Decode-failure evidence for non-empty input bytes. True when input is more than 256 KiB, otherwise Kangal does not include this field

### `data.plist.<script>.filedata_base64`

**Source:** Preference plist, profile payload or Kangal derivation

First 256 KiB of source bytes, or all bytes when smaller

### `data.extracted.<script>.filedata_base64`

**Source:** Preference plist, profile payload or Kangal derivation

First 256 KiB of source bytes, or all bytes when smaller

### `data.payload.<script>.filedata_base64`

**Source:** Preference plist, profile payload or Kangal derivation

First 256 KiB of source bytes, or all bytes when smaller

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

### `data.plist.<script>.filedata_truncated`

**Source:** Preference plist, profile payload or Kangal derivation

True only when input is more than 256 KiB, otherwise Kangal does not include this field

### `data.extracted.<script>.filedata_truncated`

**Source:** Preference plist, profile payload or Kangal derivation

True only when input is more than 256 KiB, otherwise Kangal does not include this field

### `data.payload.<script>.filedata_truncated`

**Source:** Preference plist, profile payload or Kangal derivation

True only when input is more than 256 KiB, otherwise Kangal does not include this field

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
Optional error, truncation and source-value fields occur only under their stated conditions.

## Retention period

LoginHook/LogoutHook preferences and managed MCX script plists persist until removed by an administrator, MDM, or user action. Configuration profiles remain until revoked. The collector does not infer expiry; use file timestamps and profile identifiers for timeline analysis.

## Example output

The file and hook excerpts have no live or fixture provenance record. The `profiles_output` and status excerpts come from one live run. All excerpts omit `collection_id`.
The hook excerpt also omits the required target result: `referenced_target`, `target_read_error`, or both.
The file and hook excerpts are not from that run.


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
      "mode": "0644",
      "size": 380,
      "uid": 0,
      "gid": 0,
      "owner_user": "root",
      "owner_group": "wheel",
      "hostname": "john-mac",
      "mod_time": "2026-05-27T22:26:38.227891599Z",
      "birth_time": "2026-05-27T22:26:38.227532106Z"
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
