# Firewall (PF & Application Firewall)

**Category**: Network<br>
**Evidence type**: Text files + command output + plist<br>
**Default paths**: `/private/etc/pf.conf`, `/private/etc/pf.anchors/`, the files that a ruleset names, `/Library/Preferences/com.apple.alf.plist`, `/Library/Managed Preferences/com.apple.security.firewall.plist`; the commands `/usr/libexec/ApplicationFirewall/socketfilterfw` and `/sbin/pfctl`<br>
**Source code**: `internal/modules/network/firewall.go`, `firewall_files.go`, `firewall_commands.go`, `firewall_plist.go`<br>
**Last updated**: 2026-11-24

## Description

### Evidence context

macOS has two host firewalls. The Packet Filter (PF) is the BSD firewall. The Application Firewall (ALF) filters incoming connections for each application. An attacker can weaken the host with a new PF anchor, a `rdr` or `nat` rule, or a `block out` rule against security tools. An attacker can also add an ALF allow rule for a program in a user-writable folder.

From macOS 15, ALF settings are not in a property list. Apple does not document the new store, and the `socketfilterfw` tool is the only complete reader.[^1][^2] The old `/Library/Preferences/com.apple.alf.plist` is absent on macOS 15 and later. When the file is present, it is not the effective state. MDM sets a separate managed policy plist. The effective ALF state is the most restrictive union of the managed policy and the local settings.[^3]

A PF ruleset on disk is not the same as the runtime ruleset. The system loads `pf.conf` at start-up but does not enable PF. A process can load rules from any file at run time, and these rules leave no file under `/etc`. A "Disabled" PF status does not mean that no rules are loaded.[^4][^5]

### What Kangal collects

Kangal keeps the whole bytes of `pf.conf`, of each file in `pf.anchors`, and of each file that a ruleset names with `include`, `load anchor ... from` or `table ... file`. Kangal follows these references to a depth of 8. It never follows a symbolic link: it records the link and its target. Each file record has the stat times. The modification time is the only time evidence for a ruleset edit.

Kangal runs five `socketfilterfw` calls and keeps the whole output of each. It parses the output with tolerant patterns. It writes one `alf_app_rule` record for each entry of `--listapps`. Kangal also reads the legacy and the managed ALF plists when they exist. The text output of `socketfilterfw` is not an API, so the raw output always stays on the record.

`pfctl` needs root, because `/dev/pf` is root-only. As root, Kangal runs `pfctl` for the info, references, anchors, rules, `nat` rules and tables of the main ruleset, and for the contents of each table. On macOS, `pfctl -a '*'` does not show the rules of the sub-anchors. Thus Kangal reads each anchor name from the `-v -s Anchors` output, one name on each line. For each anchor, Kangal runs `-a <anchor> -s rules`, `-a <anchor> -s nat` and `-a <anchor> -s Tables`, and `-a <anchor> -t <table> -T show` for each table of the anchor. Each of these records has the `anchor` key. Without root, the first call (`-s info`) fails. Kangal then writes one `collection_error` record and skips the other five queries. The run is `partial` with the cause `root`. Packet logs, states and Unified Log events are out of scope.

## Record kinds

The discriminator is `data.record_kind`.

### `pf_config_file`

One PF ruleset file or one symbolic link. The module emits it for `pf.conf`, for each regular file or symbolic link in `pf.anchors`, and for each file that a ruleset references. A file in `pf.anchors` or a referenced file that Kangal cannot read has the record with a `stat_error` or `read_error`. A missing `pf.conf` gives no record. When Kangal cannot read `pf.conf`, it writes a `collection_error` record and no `pf_config_file` record.

### `pf_query`

The output of one `pfctl` run that did not fail with an empty stdout. The `query` key tells which run: `info`, `references`, `anchors`, `rules`, `nat`, `tables` or `table_addresses`. A query of one anchor has the `anchor` key.

### `alf_query`

The output of one `socketfilterfw` run, with the parsed values of that option.

### `alf_app_rule`

One entry of `socketfilterfw --listapps`. The record comes after the `alf_query` record of `--listapps`.

### `alf_plist`

One ALF property list: `legacy_alf_preferences` or `managed_firewall_policy`.

### `collection_error`

A source failed and gave no usable output. Kangal writes the standard `collection_error` record (see the [status record](../output/status-record.md)). The sources and their `source_errors` keys are:

- `socketfilterfw`: a call that failed and printed no stdout. A call that failed is a call with an exit code that is not 0, a timeout, or a start error.
- `pfctl`: a call that failed and printed no stdout. Without root, the text includes `/dev/pf: Permission denied`. A stderr line that starts with `pfctl: ` is also a source error when the exit code is 0. An example is `pfctl: DIOCGETRULES: Invalid argument`. Such a call has its `pf_query` record and no `collection_error` record.
- `/private/etc/pf.conf`: Kangal could not read the file, the path is not a regular file or a symbolic link, or an ancestor folder is a symbolic link.
- `/private/etc/pf.anchors`: Kangal could not open or list the directory.

The record also has `socketfilterfw_output` and `socketfilterfw_stderr`, or `pfctl_output` and `pfctl_stderr`, with the whole text. A command that fails but prints stdout has no `collection_error` record. Kangal parses the output and writes only the `source_errors` entry.

### `excluded_entry`

An entry in `pf.anchors` that is a directory or another type that is not a regular file or a symbolic link. The standard `excluded_entry` fields apply (see the [status record](../output/status-record.md)). PF loads only the files that a ruleset names, so Kangal does not collect such an entry.

When `/private/etc/pf.anchors` is a symbolic link, Kangal does not follow it. The `excluded_entry` record for the directory has `symlink_target` and the `lstat` metadata of the link: `device`, `inode`, `uid`, `gid`, `mode`, `mode_label`, and the [timestamps](#datamodified_time-datamodified_raw-datachanged_time-datachanged_raw-databirth_time-databirth_raw). The link adds to [`symlinks_excluded`](#datasymlinks_excluded).

### `collection_status`

The last record of the module. It uses the standard fields of the [status record](../output/status-record.md).

This module adds these counters:

- Written records: [`pf_config_files_emitted`](#datapf_config_files_emitted), [`pf_queries_emitted`](#datapf_queries_emitted), [`alf_queries_emitted`](#dataalf_queries_emitted), [`alf_app_rules_emitted`](#dataalf_app_rules_emitted), [`alf_plists_emitted`](#dataalf_plists_emitted).
- Excluded by design: [`artifacts_excluded`](#dataartifacts_excluded), [`pf_references_excluded`](#datapf_references_excluded), [`pf_anchor_entries_excluded`](#datapf_anchor_entries_excluded), [`symlinks_excluded`](#datasymlinks_excluded).
- Failed items: [`pf_config_file_errors`](#datapf_config_file_errors), [`alf_plist_errors`](#dataalf_plist_errors).
- Left out by a limit or a condition: [`pf_references_skipped`](#datapf_references_skipped), [`pf_queries_skipped`](#datapf_queries_skipped), [`pf_tables_skipped`](#datapf_tables_skipped), [`pf_anchors_skipped`](#datapf_anchors_skipped).
- Kept raw, not decoded: [`alf_queries_unparsed_count`](#dataalf_queries_unparsed_count), [`alf_app_rules_unparsed_count`](#dataalf_app_rules_unparsed_count), [`alf_plists_unparsed_count`](#dataalf_plists_unparsed_count), [`pf_queries_unparsed_count`](#datapf_queries_unparsed_count).

The `source_issues` list has these kinds. `app_count_mismatch`: the `--listapps` header count differs from the number of entries that Kangal parsed. `stat` and `read`: an item that Kangal could not stat or read. Each of these kinds sets `partial`.

## Data formatting

- **Whole values.** The module sets no byte cap on files or command output. The output writer splits a record above 920 KiB into `evidence_chunk` records. These records are not a record kind of this module. See [large output records](../guide/output.md#large-output-records).
- **Raw bytes.** `content_base64`, `content_sha1` and `content_original_length` hold the whole file bytes. `content` holds the same bytes as text, only when they are valid UTF-8. Command output is text under `<tool>_output` and `<tool>_stderr`. When the bytes are not valid UTF-8, the key has the suffix `_base64` and holds base64 text, and the text key is absent.
- **Timestamps.** `modified_time`, `changed_time` and `birth_time` come from the Unix times of the file. For a regular file that Kangal read, the source is the `fstat` of the open file. For a symbolic link, an entry that is not a regular file, or a file that Kangal could not read, the source is `lstat`. `<name>_time` is RFC 3339 in UTC. `<name>_raw` is the string `<seconds>.<nine digit nanoseconds>`. It is the raw time pair, so a time before 1970 can show a negative seconds value with positive nanoseconds. A year outside 0 to 9999 gives `<name>_error: "out of range"` and no `<name>_time`.
- **Enums.** `global_state` keeps the code from `socketfilterfw`. `global_state_label` is `off` for 0, `on` for 1 and `block_all` for 2. An unknown code has no label. `mode` is the raw `st_mode` integer, and `mode_label` is its text form.
- **Plists.** `plist` holds the decoded structure with the source key spelling. A leaf that JSON cannot carry becomes a stand-in. Bytes, such as the legacy `alias` value, become base64 text. A NaN or infinite number becomes its text form. A date outside the years 0 to 9999 becomes its RFC 3339 text. `plist_values` maps the JSON Pointer of each stand-in to `value_type` (`bytes`, `float` or `date`), plus `sha1` and `original_length` for bytes, or `error: "out of range"`.
- **Relative durations.** `pf_enabled_duration` is text such as `0 days 00:02:03`. It is a time span until now. Kangal does not compute an absolute time from it.
- **Symbolic links.** A symbolic link has `file_type: "symlink"` and `symlink_target`. Kangal reads the link and does not follow it, also for an ancestor folder. For a referenced file, an ancestor that is a symbolic link gives the reference outcome `symlink_ancestor` and no file record. For `pf.conf`, an ancestor that is a symbolic link gives a `collection_error` record. For the Application Firewall plists, an ancestor that is a symbolic link gives a `read_error`.

## Field reference

### `event_time`

**Source:** Derived — the file modification time for `pf_config_file` and `alf_plist` records; the collection start for all other records

The modification time is the last write of the file. For a symbolic link, it is the modification time of the link (`lstat`), not of its target. It does not show when PF loaded the rules or when the settings took effect. A file record with no usable modification time uses the collection time.

### `event_time_desc`

**Source:** Derived

For `pf_config_file`: `file modification time of the ruleset file; the last write, not the time pf loaded the rules`. For `alf_plist`: `plist file modification time; the last write of the settings, not when they took effect`. For a `pf_config_file` or `alf_plist` record of a symbolic link: `modification time of the symbolic link itself (lstat), not of its target`. For command records: `collection_time (pfctl output has no timestamp)` or `collection_time (socketfilterfw output has no timestamp)`. For the `references` query: `collection_time (the TIMESTAMP column of the References output stays in pfctl_output and is not parsed)`. The output of `-s References` has a `TIMESTAMP` column for each token, and one record can have many tokens. Without a usable modification time: `collection_time (file modification time unavailable)`.

### `data.path`

**Source:** Derived — the absolute path that Kangal read

On `pf_config_file` and `alf_plist` records. A reference to `/etc`, `/var` or `/tmp` shows the `/private/...` form. Kangal maps the prefix and does not resolve links. `source_path` has the same value.

### `data.discovery`

**Source:** Derived

How Kangal found a `pf_config_file`: `default_path` (`pf.conf`), `pf_anchors_listing` (an entry of `pf.anchors`) or `reference` (a file that a ruleset names).

### `data.reference_depth`

**Source:** Derived

0 for `pf.conf` and for `pf.anchors` entries. Each reference adds 1. The limit is 8.

### `data.written_path`, `data.referenced_from_path`, `data.reference_line_number`

**Source:** Derived — the referencing line

On a `pf_config_file` with `discovery: "reference"`. `written_path` is the path as the ruleset wrote it. `referenced_from_path` is the file with the reference, and `reference_line_number` is its line (first line is 1).

### `data.file_type`

**Source:** Derived — `lstat` and `fstat`

`regular` or `symlink`. Absent when the item failed or the entry is not one of these types.

### `data.symlink_target`

**Source:** Derived — `readlink`

The target of a symbolic link. Kangal does not read the target.

### `data.content`, `data.content_base64`, `data.content_sha1`, `data.content_original_length`

**Source:** The file bytes

The whole file. `content_sha1` is the SHA-1 of the bytes, and `content_original_length` is their length. On `alf_plist`, `content_sha1` and `content_original_length` are always present for a regular file. `content_base64` is present only when the plist was decoded after a retry (`plist_normalized`) or when decoding failed. On a decode failure there is no `plist` key.

### `data.file_references`

**Source:** Derived — a lexical scan of the file

One entry for each `include "path"`, `load anchor <name> from "path"` and `table <name> ... file "path"` directive. The path can be in double or in single quotes. Kangal removes a `#` comment before the scan, so a comment gives no reference. A `#` in a quoted string does not start a comment. Kangal does not expand macros or continued lines, and the raw file stays on the record. Each entry has these keys:

| Key | Meaning |
|---|---|
| `directive` | `include`, `load_anchor` or `table_file` |
| `line_number` | The line, first line is 1 |
| `line` | The whole line text |
| `reference` | The path as written |
| `resolved_path` | The `/private` form of the path. Absent when the path is not absolute |
| `outcome` | `collected`, `absent`, `symlink`, `symlink_ancestor`, `not_absolute`, `duplicate`, `depth_limit` or `read_error` |
| `symlink_ancestor_path` | The ancestor folder that is a symbolic link. Only with the outcome `symlink_ancestor` |
| `symlink_target` | The target of that ancestor link. Only with the outcome `symlink_ancestor`, and absent when Kangal cannot read the link |
| `device`, `inode`, `uid`, `gid`, `mode`, `mode_label`, `modified_*`, `changed_*`, `birth_*` | The `lstat` metadata of that ancestor link, not of the referenced path. Only when `symlink_target` is present. The times have the same format as the [file times](#datamodified_time-datamodified_raw-datachanged_time-datachanged_raw-databirth_time-databirth_raw) |

`duplicate` means that Kangal already has a record for the path. `absent` means that the path does not exist. `symlink` means that Kangal made a record of the link and did not follow it. `symlink_ancestor` means that an ancestor folder of the path is a symbolic link, for example a linked `/etc/pf.anchors`. Kangal does not follow the ancestor link and makes no record for the path. `read_error` means that Kangal made a record with a `stat_error` or `read_error`.

### `data.device`, `data.inode`, `data.uid`, `data.gid`, `data.mode`, `data.mode_label`

**Source:** `fstat` of the open file. Kangal uses `lstat` for a symbolic link, for a file that is not a regular file, and for a file that it could not read

The file identity, owner and mode. `mode` is the raw `st_mode` integer. `mode_label` is the Go form of the mode, for example `-rw-r--r--`. A setuid or sticky file has a `u` or `t` prefix, for example `urwxr-xr-x`.

### `data.modified_time`, `data.modified_raw`, `data.changed_time`, `data.changed_raw`, `data.birth_time`, `data.birth_raw`

**Source:** `st_mtimespec`, `st_ctimespec`, `st_birthtimespec`

Modification, status change and creation times. Each `_raw` is `<seconds>.<nanoseconds>`. `modified_error`, `changed_error` and `birth_error` are `out of range` when the year is outside 0 to 9999. The module does not set `evidence_partial` for this error.

### `data.stat_error`, `data.read_error`, `data.evidence_partial`

**Source:** Derived

The error text of an item that Kangal could not stat or read, and `evidence_partial: true`. The item adds to `pf_config_file_errors` or `alf_plist_errors` and has an entry in `source_issues`. For the plists, a symbolic link in an ancestor folder gives a `read_error`. For `pf.conf`, it gives a `collection_error` record. For a referenced file, it gives the reference outcome `symlink_ancestor`.

### `data.query`

**Source:** Derived

The `pfctl` query: `info` (`-s info`), `references` (`-s References`), `anchors` (`-v -s Anchors`), `rules` (`-s rules`), `nat` (`-s nat`), `tables` (`-s Tables`) or `table_addresses` (`-t <name> -T show`). A query of one anchor has `-a <anchor>` before these arguments, and the record has the `anchor` key.

### `data.anchor`

**Source:** `pfctl -v -s Anchors`

The anchor name of a `rules`, `nat`, `tables` or `table_addresses` record for one anchor, for example `com.apple/250.ApplicationFirewall`. Each line of the `anchors` output is one name. The key is absent on the records of the main ruleset.

### `data.arguments`

**Source:** Derived

The arguments that Kangal gave to `pfctl`, as a list. Each table name is one element.

### `data.table`

**Source:** `pfctl -s Tables` or `pfctl -a <anchor> -s Tables`

The table name of a `table_addresses` record. Each line of the `tables` output is one name.

### `data.option`

**Source:** Derived

The `socketfilterfw` option of an `alf_query` record, for example `--getglobalstate`.

### `data.command_line`, `data.exit_code`

**Source:** Derived

The full command as text, and its exit code. The exit code is -1 when the command did not end with an exit. `source_path` has the command line.

### `data.pfctl_output`, `data.pfctl_stderr`, `data.socketfilterfw_output`, `data.socketfilterfw_stderr`

**Source:** Command output

The whole stdout and stderr, with no cap. A value that is not valid UTF-8 is under the key with the suffix `_base64`. Messages such as `No ALTQ support in kernel` and `ALTQ related functions disabled` stay in stderr. They are not errors. A `pfctl` stderr line that starts with `pfctl: ` is a source error, and the run is `partial`.

### `data.pf_status`, `data.pf_enabled_duration`

**Source:** `pfctl -s info`

`pf_status` is the token after `Status:`, for example `Enabled` or `Disabled`. `pf_enabled_duration` is the text after `for`, for example `0 days 00:02:03`. It is absent when the output has no such text. A `Disabled` status does not mean that PF has no loaded rules.

### `data.global_state`, `data.global_state_label`

**Source:** `socketfilterfw --getglobalstate`

The code in `(State = N)`, and its label (see Data formatting).

### `data.block_all`

**Source:** `socketfilterfw --getblockall`

`true` when block-all is enabled. Kangal accepts the wordings "set to enabled" and "ENABLED".

### `data.allow_signed_builtin`, `data.allow_signed_downloaded`

**Source:** `socketfilterfw --getallowsigned`

`true` when the output line for built-in or downloaded signed software says ENABLED.

### `data.stealth_mode`

**Source:** `socketfilterfw --getstealthmode`

`true` when stealth mode is on.

### `data.reported_app_count`, `data.unparsed_lines`

**Source:** `socketfilterfw --listapps`

`reported_app_count` is the number in the header line `Total number of apps = N`. `unparsed_lines` lists the lines that match no entry pattern. It is absent when all lines match. `reported_app_count` is absent when the output has no header line. If the header count differs from the number of entries, Kangal sets `partial` (`app_count_mismatch`). The mismatch alone does not give a `parse_error`. Lines that match no entry pattern give a `parse_error`.

### `data.parse_error`

**Source:** Derived

The output of the tool or the file did not have the expected form. Kangal keeps the raw output or bytes, so the record is not `partial`. On `alf_query`, the text names the missing value. On a managed Mac, the text `Firewall settings cannot be modified from command line on managed Mac computers.` can be the output of a getter, and it gives a `parse_error`. Kangal did not see this text on the five getters of the test host. On `pf_query`, the `info` output has no `Status:` line. On `alf_app_rule`, the rule line is missing or is not Allow or Block. On `alf_plist`, the plist did not decode.

### `data.entry_index`, `data.application`, `data.rule`, `data.allowed`, `data.entry_lines`

**Source:** `socketfilterfw --listapps`

On `alf_app_rule`. `entry_index` is the `N` in `N : `. `application` is the text after `N : ` with one trailing formatting space removed. It can be a path or a bundle identifier, and it can contain spaces. `rule` is the text in the brackets of the rule line, for example `Allow incoming connections`. `allowed` is `true` for a rule that starts with Allow and `false` for Block. Kangal ignores spaces at the start and end of the bracket text for this test, and `rule` keeps the text as written. It is absent for another rule. `entry_lines` has the raw lines of the entry: the entry line and the rule line. When the rule line is missing, `entry_lines` has only the entry line. Kangal emits the entries that follow a malformed entry.

### `data.source_type`

**Source:** Derived

`legacy_alf_preferences` for `/Library/Preferences/com.apple.alf.plist`, or `managed_firewall_policy` for `/Library/Managed Preferences/com.apple.security.firewall.plist`. The legacy file is not the effective state on macOS 15 and later.

### `data.plist`, `data.plist_values`, `data.plist_normalized`

**Source:** The plist

`plist` is the decoded root. Known source keys are `globalstate`, `allowsignedenabled`, `allowdownloadsignedenabled`, `stealthenabled`, `loggingenabled`, `loggingoption`, `firewallunload`, `version`, `exceptions[]`, `applications[]` (with `bundleid`, `state` and `alias`) and `explicitauths[]` in the legacy file. The managed file has `EnableFirewall`, `EnableStealthMode`, `BlockAllIncoming`, `Applications[]`, and other keys such as `PayloadUUID`.[^3][^6] Kangal keeps all other source keys without change. `plist_values` is absent when no leaf needed a stand-in. `plist_normalized` is `true` when the plist decoded only after Kangal repaired an unquoted XML header. The record then keeps the bytes in `content_base64`.

### `data.pf_config_files_emitted`

**Source:** Derived

The number of `pf_config_file` records that the module wrote. It does not set `partial`.

### `data.pf_queries_emitted`

**Source:** Derived

The number of `pf_query` records that the module wrote. It does not set `partial`.

### `data.alf_queries_emitted`

**Source:** Derived

The number of `alf_query` records that the module wrote. It does not set `partial`.

### `data.alf_app_rules_emitted`

**Source:** Derived

The number of `alf_app_rule` records that the module wrote. It does not set `partial`.

### `data.alf_plists_emitted`

**Source:** Derived

The number of `alf_plist` records that the module wrote. It does not set `partial`.

### `data.artifacts_excluded`

**Source:** Derived

The number of known paths that do not exist: `pf.conf`, the `pf.anchors` directory, the legacy plist and the managed plist. This counter does not set `partial`. On macOS 15 and later, the legacy plist is normally absent.

### `data.pf_references_excluded`

**Source:** Derived

The references with the outcome `absent`, `symlink`, `symlink_ancestor`, `not_absolute` or `duplicate`. Each is also visible on the parent `pf_config_file`. This counter does not set `partial`.

### `data.pf_anchor_entries_excluded`

**Source:** Derived

The `pf.anchors` entries that are a directory or another special type. Each has an `excluded_entry` record.

### `data.symlinks_excluded`

**Source:** Derived

1 when `/private/etc/pf.anchors` is a symbolic link. The link has an `excluded_entry` record with `symlink_target`. Kangal does not follow the link. A reference to a file in the linked folder, such as the stock `load anchor "com.apple"` line, gets the outcome `symlink_ancestor` and adds to `pf_references_excluded`. This counter does not set `partial`.

### `data.pf_config_file_errors`

**Source:** Derived

The number of PF files that Kangal could not stat or read, except `pf.conf`. A failure on `pf.conf` is a `collection_error` record. This counter sets `partial`.

### `data.alf_plist_errors`

**Source:** Derived

The number of ALF plists that Kangal could not stat or read. This counter sets `partial`. A decode failure of a plist is not counted here.

### `data.pf_references_skipped`

**Source:** Derived

The references with the outcome `depth_limit`: the file is deeper than 8 steps from `pf.conf` or `pf.anchors`. Kangal did not read them, so this counter sets `partial`.

### `data.pf_queries_skipped`

**Source:** Derived

The `pfctl` queries that Kangal did not run because `pfctl -s info` failed. The value is 5 for a run without root. This counter sets `partial`.

### `data.pf_tables_skipped`

**Source:** Derived

The tables of the main ruleset or of an anchor for which Kangal did not run `-T show`, because Kangal runs `pfctl` at most 4096 times in one run. This counter sets `partial`.

### `data.pf_anchors_skipped`

**Source:** Derived

The anchors of the `-v -s Anchors` output that Kangal did not query, because Kangal runs `pfctl` at most 4096 times in one run. This counter sets `partial`.

### `data.alf_queries_unparsed_count`

**Source:** Derived

The `alf_query` records that have a `parse_error`. Kangal keeps the raw output, so this counter does not set `partial`.

### `data.alf_app_rules_unparsed_count`

**Source:** Derived

The `alf_app_rule` records that have a `parse_error`. Kangal keeps the raw lines, so this counter does not set `partial`.

### `data.alf_plists_unparsed_count`

**Source:** Derived

The `alf_plist` records that did not decode. Kangal keeps the file bytes, so this counter does not set `partial`.

### `data.pf_queries_unparsed_count`

**Source:** Derived

The `pf_query` records of `-s info` that have no `Status:` line. Kangal keeps the raw output, so this counter does not set `partial`.

## Example output

The first record is a full `pf_config_file` record from a macOS 26 host with the stock ruleset. The `content` and `content_base64` values are shortened. The `hostname` and `collection_id` values are replaced. The `file_references` entry has the outcome `duplicate`, because the `pf.anchors` listing already holds the file.

```json
{
  "module": "firewall",
  "category": "network",
  "collection_id": "0d9c3a52-6b5e-4f1c-9a3e-2f6c1b7e8d40",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-23T21:05:45.621406Z",
  "event_time": "2026-10-22T10:38:16Z",
  "event_time_desc": "file modification time of the ruleset file; the last write, not the time pf loaded the rules",
  "source_path": "/private/etc/pf.conf",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "pf_config_file",
    "path": "/private/etc/pf.conf",
    "discovery": "default_path",
    "reference_depth": 0,
    "file_type": "regular",
    "content": "#\n# Default PF configuration file.\n#\n...\nscrub-anchor \"com.apple/*\"\nnat-anchor \"com.apple/*\"\nrdr-anchor \"com.apple/*\"\ndummynet-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\nload anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n",
    "content_base64": "IwojIERlZmF1bHQgUEYgY29uZmlndXJhdGlvbiBmaWxlLgo...",
    "content_sha1": "bc68cfe47af719fd983296a6283c27adade53f7f",
    "content_original_length": 1027,
    "file_references": [
      {
        "directive": "load_anchor",
        "line_number": 27,
        "line": "load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"",
        "reference": "/etc/pf.anchors/com.apple",
        "resolved_path": "/private/etc/pf.anchors/com.apple",
        "outcome": "duplicate"
      }
    ],
    "device": 16777231,
    "inode": 202381020,
    "uid": 0,
    "gid": 0,
    "mode": 33188,
    "mode_label": "-rw-r--r--",
    "modified_time": "2026-10-22T10:38:16Z",
    "modified_raw": "1792665496.000000000",
    "changed_time": "2026-11-05T17:26:15.585530991Z",
    "changed_raw": "1793899575.585530991",
    "birth_time": "2026-10-22T10:38:16Z",
    "birth_raw": "1792665496.000000000"
  }
}
```

This `alf_query` record is an excerpt of the `--listapps` record from the same run. The output text is shortened to the first entry and one example entry, and an app path is replaced. The header line reports the real count of 16 entries, and `reported_app_count` has the same value.

```json
{
  "module": "firewall",
  "category": "network",
  "collection_id": "0d9c3a52-6b5e-4f1c-9a3e-2f6c1b7e8d40",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-23T21:05:45.621406Z",
  "event_time": "2026-11-23T21:05:45.621406Z",
  "event_time_desc": "collection_time (socketfilterfw output has no timestamp)",
  "source_path": "/usr/libexec/ApplicationFirewall/socketfilterfw --listapps",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "alf_query",
    "option": "--listapps",
    "command_line": "/usr/libexec/ApplicationFirewall/socketfilterfw --listapps",
    "exit_code": 0,
    "reported_app_count": 16,
    "socketfilterfw_output": "Total number of apps = 16 \n1 : /usr/libexec/audioclocksyncd \n             (Allow incoming connections)\n2 : /Applications/Example.app \n             (Allow incoming connections)\n...",
    "socketfilterfw_stderr": ""
  }
}
```

The next excerpt shows the `data` object of the `alf_app_rule` record for the first entry. It is a full `data` object. The envelope fields are as in the first example.

```json
{
  "record_kind": "alf_app_rule",
  "entry_index": 1,
  "application": "/usr/libexec/audioclocksyncd",
  "rule": "Allow incoming connections",
  "allowed": true,
  "entry_lines": [
    "1 : /usr/libexec/audioclocksyncd ",
    "             (Allow incoming connections)"
  ]
}
```

This `collection_error` record is from a run without root. It shows the failed `pfctl` call. The cause `root` is in the run summary. The same run has `pf_queries_skipped: 5` and `partial: true`. The envelope fields are as in the first example. Only the `data` object is shown.

```json
{
  "record_kind": "collection_error",
  "source": "pfctl",
  "path": "/sbin/pfctl -s info",
  "error": "run: /sbin/pfctl -s info: exit status 1; stderr: pfctl: /dev/pf: Permission denied",
  "pfctl_output": "",
  "pfctl_stderr": "pfctl: /dev/pf: Permission denied\n"
}
```

## References

[^1]: [Apple, macOS 15 release notes](https://developer.apple.com/documentation/macos-release-notes/macos-15-release-notes) — ALF settings are no longer in a property list, and `socketfilterfw` is the tool to use.
[^2]: [Apple Developer Forums, thread 760135](https://developer.apple.com/forums/thread/760135) — Apple DTS says the new ALF store is not API, and that there is no supported way to observe changes.
[^3]: [Apple, device-management `com.apple.security.firewall` payload](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.security.firewall.yaml) — the managed firewall keys, and the most restrictive union of several payloads.
[^4]: [Apple, `pf.conf(5)`](https://keith.github.io/xcode-man-pages/pf.conf.5.html) — the `include`, `load anchor ... from` and `table ... file` directives.
[^5]: [Apple, `pfctl(8)`](https://keith.github.io/xcode-man-pages/pfctl.8.html) and [Hyades, PF on Mac OS X](https://github.com/shawfdong/hyades/wiki/PF-on-Mac-OS-X) — the `-s` queries, the enable tokens, and the boot load of `pf.conf` without enabling PF.
[^6]: [osquery, `firewall.mm`](https://github.com/osquery/osquery/blob/master/osquery/tables/system/darwin/firewall.mm) and [`socketfilterfw(8)`](https://keith.github.io/xcode-man-pages/socketfilterfw.8.html) — the legacy plist keys, the `socketfilterfw` options, and the full app list through `--listapps`. For attacker use of the firewall, see also [MITRE ATT&CK T1562.004](https://attack.mitre.org/techniques/T1562/004/).
