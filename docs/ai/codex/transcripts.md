# Codex Transcripts

**Category**: AI<br>
**Evidence type**: JSONL + SQLite<br>
**Default paths**: `~/.codex/sessions/`, `~/.codex/archived_sessions/`, `~/.codex/history.jsonl`, `~/.codex/session_index.jsonl`, `~/.codex/state_<version>.sqlite`<br>
**Source code**: `internal/modules/ai/codex/transcripts.go`, `internal/modules/ai/codex/threads.go`, `internal/modules/ai/codex/homes.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

The OpenAI Codex CLI, the IDE extension and the desktop app write their agent data to `~/.codex`.[^1] Each session has one rollout file. A rollout holds one JSON object for each line. The lines show the prompts, the model output, the commands that the model proposed, and the approval and sandbox settings in each turn.[^2][^3] The prompt history file holds the prompt text with the time that Codex saved it.[^4] The session index file holds the name of each thread with the time that Codex wrote the name.[^12] The `threads` table of the state database is an index that Codex builds from the rollouts. The state database schema is in the source code of Codex.[^5]

Rollouts contain tool output and pasted text. They can contain secrets. Codex creates them with mode 0644, so other users on the host can read them.[^6] A rollout line records what Codex logged. It does not prove that a command ran or who typed a prompt.

### What Kangal collects

Kangal reads the fixed `.codex` directory in the home of each user. It emits one record for each line of each `.jsonl` file under `sessions/` and `archived_sessions/`, one record for each line of `history.jsonl` and of `session_index.jsonl`, and one record for each row of the `threads` table. It emits one `jsonl_file` record for each JSONL file, after the last line of that file. It emits one `state_database` record for each state database that it copied, after the `thread` records of that database. Kangal keeps every line and every row whole. Kangal does not cap the size of a line, and it adds no key inside a line. The output writer splits a record that is larger than 920 KiB into linked chunks without loss.

Kangal does not read other files in `.codex`. It writes an `excluded_entry` record for each of them, with the path and a reason, and it does not open them. This includes `auth.json`, `config.toml`, `hooks.json`, `rules/`, `skills/`, `AGENTS.md`, and the other SQLite databases. Kangal does not follow the `CODEX_HOME` setting, so a Codex home outside `~/.codex` is not collected. Kangal does not decode `.jsonl.zst` rollouts. Codex creates them only when an experimental setting is on.[^7] Kangal counts them, and the run is partial.

How to read the records:

- **Non-interactive use.** `session_meta.payload.source` of `exec` and `turn_context.payload.approval_policy` of `never`, with a full-access sandbox, can show a session that ran with the guardrails off. They are not proof of misuse.
- **Proposed or run.** A `function_call` line is a command that the model proposed. A hook can change the command before it runs.[^9] Use the matching output line, and other host evidence, to decide if it ran.
- **Missing threads.** When a user deletes a thread, Codex removes the rollout, the index entries, and the `threads` row.[^10] A `history_entry` with a `session_id` that has no rollout can show a deleted thread. A `session_index_entry` with an `id` that has no rollout can also show a deleted thread.
- **Wiped threads.** Look at the `state_database` record. A `row_count` of 0, with a recent `file.modified_time`, on a host where Codex was used, can show that a person or a tool removed the rows of the `threads` table. Compare it with the rollouts and with `history.jsonl`. In WAL mode, SQLite writes changes to the `-wal` file first. The modification time of the database file changes only when SQLite moves the changes into the database file.
- **Trimmed history.** `history.max_bytes` trims the oldest lines, and a setting can turn history off.[^4]

Known gaps:

- A Codex home outside `~/.codex` (the `CODEX_HOME` setting) is not collected.
- `.jsonl.zst` rollouts are counted and not decoded.
- The module does not read the other SQLite databases, the `thread_history` store, or the logs database. The desktop app files under `~/Library` are not read.
- A symbolic link at any level is not followed. This includes a `.codex` that is a link.
- A line that Codex appends during collection is not read. The SHA-1 and the length describe the bytes at the open.
- The state database copy is not atomic. A write that Codex makes during the copy can leave the copy and its `-wal` file out of step.
- Configuration, hooks, rules, skills, and credential files are out of scope for this module.

## Tables used

| Table | Use |
|---|---|
| `threads` | One `thread` record for each row, with every column. |

Kangal copies the database and its `-wal`, `-shm` and `-journal` files to a private directory, and it reads only the copy. A sidecar file that is a symbolic link is not followed and not copied. It has an `excluded_entry` record, and Kangal reads the database without it. Each `thread` record and the `state_database` record of that database then have [`data.sidecars_not_used`](#datasidecars_not_used). The copy is not an atomic snapshot. Codex can write to the database while Kangal copies it. The module does not read other tables.

## Record kinds

### `transcript_entry`

One non-blank line of a rollout file. `source_type` is `session_rollout` for a file under `sessions/`, and `archived_rollout` for a file under `archived_sessions/`. The `entry` key holds the line as Codex wrote it. A line that is not valid JSON has the raw bytes instead of `entry`.

### `history_entry`

One non-blank line of `history.jsonl`. `source_type` is `prompt_history`. The line holds the text of a prompt that a user sent.

### `session_index_entry`

One non-blank line of `session_index.jsonl`. `source_type` is `session_index`. The line holds the name that a thread has, and the time that Codex wrote the name. Codex adds a line when a thread gets a name. The `entry` key holds the line as Codex wrote it. `entry.id` is the thread UUID. It joins to `thread.id` of a `thread` record and to [`data.thread_id_from_path`](#datathread_id_from_path) of a rollout. Kangal does not copy the keys of the line to other records.

### `thread`

One row of the `threads` table. `source_type` is `state_database`. The `thread` key holds every column of the row. Kangal reads each `state_<number>.sqlite` file that it finds, because the number changes between Codex versions.

### `state_database`

One state database that Kangal copied. `source_type` is `state_database`. Kangal emits this record after the `thread` records of the database, also when the `threads` table has no rows. It has the path, the file metadata, the SHA-1 and the length of each file that Kangal copied, and [`data.row_count`](#datarow_count). A database that Kangal copied and could not read has `read_error` and `evidence_partial`, and no `row_count`.

### `jsonl_file`

One JSONL file that Kangal read, emitted after its last line. It has the file metadata, the SHA-1 of the bytes that Kangal read, and the line counts. A file that Kangal could not open or read in full has `read_error` and `evidence_partial`.

### `excluded_entry`

One path that Kangal does not collect by design. See the [status record](../../output/status-record.md) page. An `excluded_entry` record does not set `partial`. The `reason` values are:

- `not collected by this module`: an entry of `.codex` that is outside the scope of the module.
- `not a JSONL file`: a regular file under `sessions/` or `archived_sessions/` that does not end in `.jsonl`.
- `not a regular file or directory`: an entry under `sessions/` or `archived_sessions/` that is not a regular file and not a directory.
- `not a directory`: `.codex`, `sessions/` or `archived_sessions/` is not a directory.
- `not a regular file`: `history.jsonl`, `session_index.jsonl` or a state database is not a regular file.
- `state database sidecar without a state database`: a `-wal`, `-shm` or `-journal` file with no state database.
- `state database sidecar; Kangal did not collect its state database`: a sidecar file of a state database that Kangal did not copy, for example because the database is a symbolic link.
- `symbolic link; Kangal does not follow it`: the path is a symbolic link. The record has `symlink_target`.
- `protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it`: the home is a macOS data vault. See [`data.data_vaults_excluded`](#datadata_vaults_excluded-dataprotected_by_macos_excluded).
- `protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it`: macOS protects the home. See [`data.protected_by_macos_excluded`](#datadata_vaults_excluded-dataprotected_by_macos_excluded).

### `collection_error`

One source that failed as a whole. See the [status record](../../output/status-record.md) page. The source is one of these:

- A home directory that Kangal could not inspect or open.
- The `.codex` directory, or a directory under it, that Kangal could not inspect, open or list.
- A file or a directory entry that Kangal could not inspect, or a symbolic link that changed before Kangal read its target.
- A state database that Kangal could not copy. The record has the SHA-1 and the length keys of each file that Kangal copied in full, also when the copy of a different file failed. The error names each file that Kangal could not copy. See [`data.database_sha1`](#datadatabase_sha1-datadatabase_original_length-datawal_sha1-datawal_original_length-datashm_sha1-datashm_original_length-datajournal_sha1-datajournal_original_length).
- The `dscl` or the `/Users` discovery step.

`source` is the path, `dscl`, or `/Users`.

### `collection_status`

The last record of the module. It uses the standard fields of the [status record](../../output/status-record.md).

This module adds these counters:

- Home discovery: [`data.accounts_excluded`](#dataaccounts_excluded), [`data.homes_excluded`](#datahomes_excluded), [`data.homes_count`](#datahomes_count) and [`data.codex_homes_count`](#datacodex_homes_count).
- Scope: [`data.artifacts_excluded`](#dataartifacts_excluded), [`data.entries_excluded`](#dataentries_excluded), [`data.symlinks_excluded`](#datasymlinks_excluded), [`data.data_vaults_excluded`](#datadata_vaults_excluded-dataprotected_by_macos_excluded) and [`data.protected_by_macos_excluded`](#datadata_vaults_excluded-dataprotected_by_macos_excluded).
- Records written: [`data.transcript_entries_emitted`](#datatranscript_entries_emitted), [`data.history_entries_emitted`](#datahistory_entries_emitted), [`data.session_index_entries_emitted`](#datasession_index_entries_emitted), [`data.threads_emitted`](#datathreads_emitted), [`data.state_databases_emitted`](#datastate_databases_emitted) and [`data.jsonl_files_emitted`](#datajsonl_files_emitted).
- Neutral counts: [`data.state_databases_count`](#datastate_databases_count), [`data.lines_read_count`](#datalines_read_count), [`data.blank_lines_count`](#datablank_lines_count), [`data.unparsed_count`](#dataunparsed_count) and [`data.timestamp_missing_count`](#datatimestamp_missing_count).
- Lost evidence: [`data.read_errors`](#dataread_errors), [`data.depth_skipped`](#datadepth_skipped) and [`data.compressed_rollouts_skipped`](#datacompressed_rollouts_skipped).

The issue kinds are `read`, `max_depth` and `compressed_rollout`, which set `partial`, and the home discovery reasons. A `read`, `max_depth` or `compressed_rollout` issue has the `account` of the home. `shared_home` and `home_without_account` do not lose evidence. The other discovery reasons are `home_symlink`, `home_not_directory`, `home_unreadable`, `unusable_uid`, `unlisted_home_symlink` and `current_user_unavailable`. See [Coverage](../../output/coverage.md) for these reasons.

## Data formatting

- **Source lines are verbatim.** `entry` is the decoded line. Kangal decodes numbers with `json.Number`, so a large integer keeps all its digits. Kangal adds no key inside `entry`. A line that forges a Kangal key, such as `record_kind`, stays inside `entry`.
- **A line that does not decode** has `parse_error`, `raw_line_base64`, `raw_line_sha1` and `raw_line_original_length`. `raw_line` holds the printable text when the line is valid UTF-8. A line with a second JSON value after the first one does not decode. A line that is not valid UTF-8 does not decode, because the JSON decoder would replace the invalid bytes. A line with the value `null` or an array decodes, and `entry` holds that value. These lines do not set `partial`, because the record keeps all the bytes.
- **Thread values.** `thread` holds each column as SQLite returned it. A blob, and text that is not valid UTF-8, become a base64 string in `thread`. A NaN or an infinite number becomes its text. `thread_values` gives the details of each such value, keyed by the JSON Pointer of the column. Each entry has `value_type`, and `sha1` and `original_length` for bytes, or `error` set to `out of range` for a number. NULL stays `null`.
- **Timestamps** follow the `_time` and `_raw` convention. `_time` is UTC in RFC 3339 format. `_raw` keeps the source value. A rollout `timestamp` is a UTC string with milliseconds. A history `ts` is Unix seconds. A session index `updated_at` is an RFC 3339 string. Kangal reads it as a rollout `timestamp`. A thread column is Unix seconds, or Unix milliseconds when the name ends in `_ms`. A time outside the years 0 to 9999 in UTC has `_raw` and `<name>_error` set to `out of range`, and no `_time`. A rollout `timestamp` with an offset, such as `9999-12-31T23:59:59-05:00`, can be in that range as written and outside it in UTC. File times are Unix nanoseconds in `_raw`.
- **Local time.** The date folders and the time in a rollout file name are in local time, not UTC. Kangal does not read them as times. Use the line `timestamp`.
- **Output volume.** Rollouts can be hundreds of megabytes, and one line can be several megabytes. Plan storage for this. Kangal reads one line at a time. The read buffer is 1 MiB. A longer line is read in parts and joined into one copy. Peak memory is a small multiple of the longest line, plus the 1 MiB read buffer, because Kangal keeps the parts, the joined line, the decoded value and the record of one line.
- **Secrets.** Rollouts, history and thread rows contain prompt text and tool output verbatim. They can contain secret values.

## Field reference

### `event_time`

**Source:** Derived — depends on the record kind

| Record | Source of the time |
|---|---|
| `transcript_entry` | The `timestamp` of the line. |
| `history_entry` | The `ts` of the line. |
| `session_index_entry` | The `updated_at` of the line. |
| `thread` | `updated_at_ms`, then `updated_at`, then `created_at_ms`, then `created_at`. |
| `state_database` | The modification time of the database file. This is the last write to the database file, not to its `-wal` file. |
| `jsonl_file` | The modification time of the file. This is the last write to the file, not the start of the session. |
| `excluded_entry`, `collection_error`, `collection_status` | The collection time. |

When the source has no usable time, `event_time` is the collection time. A legacy rollout from 2025 has no `timestamp` on its item lines. The first line of such a file, the header, has a time.[^8]

### `event_time_desc`

**Source:** Derived

Names the time. Rollout line: `rollout line timestamp (UTC time Codex wrote the line)`. History line: `prompt history ts (Unix seconds when Codex saved the prompt)`. Session index line: `session index updated_at (time Codex wrote the thread name)`. Thread: `threads table <column> (derived store, not the rollout line time)`. State database: `state database file modification time; last write to the database file, not to its -wal file`. File: `file modification time; last write to the file, not session start`. A time that is not available starts with `collection_time` and gives the reason, for example `collection_time (rollout line has no timestamp)`, `collection_time (rollout line timestamp not parseable)`, `collection_time (rollout line not parseable)`, `collection_time (history line ts not usable)`, `collection_time (history line has no ts)`, `collection_time (history line not parseable)`, `collection_time (session index line has no updated_at)`, `collection_time (session index line updated_at not parseable)`, `collection_time (session index line not parseable)` or `collection_time (threads row has no usable time)`.

### `username`

**Source:** Directory service account name

The account name of the home, from `dscl`. It is empty for a home that has no account. It is never the owner of the file. A rollout that a user copied from another account keeps the name of the home where Kangal found it.

### `source_path`

**Source:** Absolute path of the file

The file that holds the line or the row. A `thread` record and a `state_database` record have the path of the database, not of the staged copy.

### `data.record_kind`

**Source:** Kangal

One of the record kinds above.

### `data.source_type`

**Source:** Kangal

Names the artifact: `session_rollout`, `archived_rollout`, `prompt_history`, `session_index` or `state_database`.

### `data.line_number`

**Source:** Position in the file

The physical line, counted from 1. Blank lines count. Use it with `sed -n '<number>p' <file>` to find the line again.

### `data.thread_id_from_path`

**Source:** Rollout file name

The thread UUID in `rollout-<time>-<uuid>.jsonl`. Rollout records only. It is not present when the file name has another form. The file is still collected. It joins every line of the file to its thread.

### `data.rollout_id_from_path`

**Source:** Rollout file name

The part after `_` in the file name. Present only for a rollout that Codex wrote after a thread revert.

### `data.entry`

**Source:** The JSON line, as Codex wrote it

The whole line. Kangal keeps the keys of the source and adds none. Current rollout lines have `timestamp`, `ordinal`, `type`, `payload` and, for some `response_item` lines, `metadata`.[^2] The `type` values include `session_meta`, `turn_context`, `response_item`, `event_msg`, `compacted` and `token_usage_record`. `session_meta.payload` can hold `id`, `cwd`, `originator`, `cli_version`, `source`, `model_provider` and `git`.[^3] A `source` of `exec` can show non-interactive use. `turn_context.payload` can hold `approval_policy`, the sandbox settings, and `model`.[^3] A `function_call` is what the model proposed. The matching `function_call_output` is a recorded claim. Neither proves that the command ran as written. Child and subagent rollouts, and `compacted` records, can repeat much of the parent thread. Kangal does not remove duplicates. A history `entry` has `session_id`, `ts` and `text`.[^4] A session index `entry` has `id`, `thread_name` and `updated_at`.[^12] The module keeps any other source key.

### `data.timestamp_time`, `data.timestamp_raw`, `data.timestamp_error`

**Source:** `entry.timestamp` of a rollout line

`timestamp_time` is the parsed time in UTC. `timestamp_raw` is the source value. `timestamp_error` is the reason when the value is not a string or does not parse, or `out of range` when the time in UTC is outside the years 0 to 9999. In that case there is no `timestamp_time`. A line with no `timestamp`, or a `null` one, has none of the three keys.

### `data.updated_at_time`, `data.updated_at_raw`, `data.updated_at_error`

**Source:** `entry.updated_at` of a session index line

The same rules as for [`data.timestamp_time`](#datatimestamp_time-datatimestamp_raw-datatimestamp_error). `updated_at_time` is the parsed time in UTC. `updated_at_raw` is the source value. `updated_at_error` is the reason when the value is not a string or does not parse, or `out of range`. A line with no `updated_at`, or a `null` one, has none of the three keys. A `thread` record has `updated_at_time` for the `updated_at` column. See [`data.created_at_time`](#datacreated_at_time-datacreated_at_ms_time-dataupdated_at_time-dataupdated_at_ms_time-dataarchived_at_time).

### `data.ts_time`, `data.ts_raw`, `data.ts_error`

**Source:** `entry.ts` of a history line

`ts_time` is the time in UTC. `ts_raw` is the source number. `ts_error` is the reason when `ts` is not an integer or is outside the years 0 to 9999 (`out of range`). A `ts` with the value `null` is not a number, so the record has `ts_raw` set to `null` and `ts_error`. This is different from a rollout `timestamp`, where `null` gives none of the three keys. A line with no `ts` has none of the three keys.

### `data.parse_error`

**Source:** JSON decoder

A line that did not decode, with the reason. The raw bytes are in `raw_line_base64`.

### `data.raw_line`, `data.raw_line_base64`, `data.raw_line_sha1`, `data.raw_line_original_length`

**Source:** The line that did not decode

The line without its line feed. `raw_line` is the printable text and is present only when the line is valid UTF-8. `raw_line_base64` is the exact bytes. `raw_line_sha1` and `raw_line_original_length` identify them.

### `data.thread`

**Source:** The `threads` table row

Every column of the row, with the column names that SQLite gives. Codex changes this table between versions. The module keeps any column. The known columns include `id`, `rollout_path`, `created_at`, `updated_at`, `created_at_ms`, `updated_at_ms`, `source`, `cwd`, `title`, `sandbox_policy`, `approval_mode`, `archived`, `archived_at` and `first_user_message`.[^5] <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span> The module was not tested against a live `threads` table. Compare the keys with the Codex version on the host.

### `data.thread_values`

**Source:** Derived

Only when the row has a value that JSON cannot carry. See Data formatting.

### `data.created_at_time`, `data.created_at_ms_time`, `data.updated_at_time`, `data.updated_at_ms_time`, `data.archived_at_time`

**Source:** The column with the same name, without `_time`

The time in UTC. A `_raw` key next to it keeps the integer from the database. When the value is out of range, there is an `_error` key set to `out of range` and no `_time` key. When the value is not an integer, for example text, a real number or bytes, `_raw` has the value as in `thread`, `_error` is `the value is not an integer`, and there is no `_time` key. A real number that is infinite has `_error` set to `out of range`. A column that is `NULL` or not in the table has none of these keys.

### `data.database_sha1`, `data.database_original_length`, `data.wal_sha1`, `data.wal_original_length`, `data.shm_sha1`, `data.shm_original_length`, `data.journal_sha1`, `data.journal_original_length`

**Source:** The staged copy of each database file

On `thread` and `state_database` records. The SHA-1 and the length of the bytes that Kangal copied. A sidecar file that does not exist, or that is a symbolic link, has no keys. Use them to match the copy with the file on the host. The `collection_error` record of a failed database also has the keys of each file that Kangal copied in full. A file that Kangal could not copy has no keys, and the error names it.

### `data.sidecars_not_used`

**Source:** Kangal

On `thread` and `state_database` records, and on the `collection_error` record of a state database. The sidecar files that Kangal did not copy because they are symbolic links: `wal`, `shm` or `journal`. SQLite read the database without them, so rows that are only in such a file are not in the output. Each such file has an `excluded_entry` record with `symlink_target`.

### `data.database_path`

**Source:** Kangal

On `state_database` records. The path of the database on the host, the same as `source_path`.

### `data.row_count`

**Source:** Derived

On `state_database` records. The number of rows that Kangal read from the `threads` table. It is 0 for an empty table. It is not present when Kangal could not read the table.

### `data.file`

**Source:** `fstat` of the open file

`jsonl_file` and `state_database` records. The [file metadata object](../../output/record-schema.md#file-metadata-object) of the file. On a `jsonl_file` record, `source` is `fstat`: the object describes the descriptor whose bytes Kangal read. `logical_size` is the size at the open; Kangal reads up to this size, so a line that Codex appends after the open is not read. When the open failed, the object comes from the `fstatat` that Kangal made before the open, and `source` is `fstatat`. On a `state_database` record, the object describes the database file at the copy. `uid` and `owner_user` are context only. They do not set `username`. `modified_time` is the last write, `changed_time` the last change of the inode, and `birth_time` the creation time on APFS. `sha1` in the object is the same value as `content_sha1` (`jsonl_file`) or `database_sha1` (`state_database`), only after a whole read or copy.

### `data.content_sha1`

**Source:** The bytes that Kangal read

The SHA-1 of the file. It is not present when the read failed.

### `data.line_count`, `data.blank_line_count`, `data.entry_count`, `data.unparsed_count`

**Source:** Derived

Per file. `line_count` is the number of physical lines, and it matches `wc -l` except for a last line with no line feed. `blank_line_count` counts lines with only whitespace. `entry_count` counts lines that decoded. `unparsed_count` counts lines with raw bytes. `entry_count` plus `unparsed_count` is the number of non-blank lines.

### `data.read_error`, `data.evidence_partial`

**Source:** The failed open or read

On a `jsonl_file` record when Kangal could not open the file, or the file changed before the open, or the read stopped. The lines that Kangal emitted before the failure stay. On a `state_database` record when Kangal copied the database and could not read the `threads` table, for example because the table does not exist or the copy is not a valid database. The `thread` records that Kangal emitted before the failure stay. The rows that Kangal did not read are not in the output, so `evidence_partial` is `true`. The status has `read_errors` and an issue of kind `read`.

### `data.path`, `data.reason`, `data.symlink_target`, `data.symlink_target_error`

**Source:** Kangal

On `excluded_entry` records. `symlink_target` is the target that Kangal read without following the link. `symlink_target_error` replaces it when the read of the link failed. The `excluded_entry` record of a home that macOS protects also has `read_error` and `uf_datavault`. `read_error` is `<stage>: <error>`, where the stage is `lstat` or `open`. After a failed open, the record also has `file`, the [file metadata object](../../output/record-schema.md#file-metadata-object) of the `lstat` of the home. When Kangal could not read the file flags, the record has `uf_datavault_error`, and `uf_datavault` is `null`. When EPERM on a home stays a failure, its `collection_error` record has `uf_datavault_error` if Kangal could not read the file flags.

### `data.accounts_excluded`

**Source:** Home discovery

Accounts that are not homes: no home directory, `/var/empty`, a path that is not absolute, or a path that does not exist. They do not set `partial`.

### `data.homes_excluded`

**Source:** Home discovery

Entries of `/Users` that are not homes, such as `Shared`. They do not set `partial`.

### `data.homes_count`

**Source:** Derived

The homes that Kangal opened and scanned. A home that Kangal could not open, or that macOS protects, is not in this count.

### `data.codex_homes_count`

**Source:** Derived

The homes that have a `.codex` directory.

### `data.artifacts_excluded`

**Source:** Derived

The artifacts that do not exist: `.codex`, `sessions/`, `archived_sessions/`, `history.jsonl`, `session_index.jsonl`, and the state database. A home with no Codex has a count and no record.

### `data.entries_excluded`

**Source:** Derived

The `excluded_entry` records for paths that are outside the scope. It does not set `partial`.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Derived — discovered account homes

Counts of account homes that macOS protects. When the stat or open of a home gives EPERM, Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects). `data_vaults_excluded` counts the homes with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the homes with no flag, for example `/var/db/lockdown`, that gave EPERM while Kangal ran as root with Full Disk Access. Each protected home has an `excluded_entry` record with `read_error` and `uf_datavault`. It does not set `partial`.

To find Full Disk Access, Kangal opens `/Library/Application Support/com.apple.TCC/TCC.db` read-only one time. In all other cases, an EPERM home is a `collection_error` and sets `partial`.

### `data.symlinks_excluded`

**Source:** Derived

The symbolic links that Kangal did not follow. It does not set `partial`.

### `data.transcript_entries_emitted`

**Source:** Derived

The `transcript_entry` records that Kangal wrote.

### `data.history_entries_emitted`

**Source:** Derived

The `history_entry` records that Kangal wrote.

### `data.session_index_entries_emitted`

**Source:** Derived

The `session_index_entry` records that Kangal wrote.

### `data.threads_emitted`

**Source:** Derived

The `thread` records that Kangal wrote.

### `data.jsonl_files_emitted`

**Source:** Derived

The `jsonl_file` records that Kangal wrote.

### `data.state_databases_emitted`

**Source:** Derived

The `state_database` records that Kangal wrote. One for each state database that Kangal copied.

### `data.state_databases_count`

**Source:** Derived

The state databases that Kangal read to the end.

### `data.lines_read_count`

**Source:** Derived

The physical lines that Kangal read in all JSONL files.

### `data.blank_lines_count`

**Source:** Derived

The blank lines among them. A blank line has no record.

### `data.unparsed_count`

**Source:** Derived

The lines that did not decode and that a record keeps as raw bytes. It does not set `partial`.

### `data.timestamp_missing_count`

**Source:** Derived

The rollout lines that have no `timestamp` key, or a `timestamp` that is `null`. A legacy file has many. These lines use the collection time as `event_time`. A line with a `timestamp` that Kangal cannot use has `timestamp_error`, and this counter does not count it. History lines are not counted. It does not set `partial`.

### `data.read_errors`

**Source:** Derived

The JSONL files that Kangal could not open or read in full, and the state databases that Kangal copied and could not read. It sets `partial`.

### `data.depth_skipped`

**Source:** Derived

The directories that are more than 16 levels below `sessions/` or `archived_sessions/`. Kangal does not read them. Kangal counts only the top directory that it skipped. It does not count the directories below that directory. It sets `partial`, and each counted directory has an issue of kind `max_depth`.

### `data.compressed_rollouts_skipped`

**Source:** Derived

The `.jsonl.zst` rollouts. Kangal does not decode them. It sets `partial`, and each one has an issue of kind `compressed_rollout` with the path.

## Retention period

A user, or the `codex delete` command, removes a thread.[^10] Codex moves the rollout of an archived thread to `archived_sessions/`.[^11] `history.jsonl` is trimmed by `history.max_bytes`.[^4] <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span> This page does not state whether Codex removes old rollouts by itself.

## Example output

The examples are records from a unit-test fixture, not from a live host. The paths, names and identifiers are invented. The `thread` record has only five columns, and the status record is from a run that had no other files. A run on a live host has more columns and keys. The `file` objects have the keys and value types of a live run of this version; `accessed_time` repeats the fixture modification time. Further research needed: a live record for each kind.

A `transcript_entry` record for a `turn_context` line.

```json
{
  "module": "codex_transcripts",
  "category": "ai",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-23T10:00:00Z",
  "event_time": "2026-11-23T09:11:13Z",
  "event_time_desc": "rollout line timestamp (UTC time Codex wrote the line)",
  "source_path": "/Users/john.doe/.codex/sessions/2026/11/23/rollout-2026-11-23T10-11-12-0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b.jsonl",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "entry": {
      "ordinal": 1,
      "payload": {
        "approval_policy": "never",
        "sandbox_policy": {
          "type": "danger-full-access"
        }
      },
      "timestamp": "2026-11-23T09:11:13.000Z",
      "type": "turn_context"
    },
    "line_number": 2,
    "record_kind": "transcript_entry",
    "source_type": "session_rollout",
    "thread_id_from_path": "0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
    "timestamp_raw": "2026-11-23T09:11:13.000Z",
    "timestamp_time": "2026-11-23T09:11:13Z"
  }
}
```

The `jsonl_file` record for the same file.

```json
{
  "module": "codex_transcripts",
  "category": "ai",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-23T10:00:00Z",
  "event_time": "2026-11-23T09:11:14.573807846Z",
  "event_time_desc": "file modification time; last write to the file, not session start",
  "source_path": "/Users/john.doe/.codex/sessions/2026/11/23/rollout-2026-11-23T10-11-12-0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b.jsonl",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "blank_line_count": 0,
    "content_sha1": "f413fc196768366c36873a64125e847bbd3eb603",
    "entry_count": 2,
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-11-23T09:11:14.573807846Z",
      "accessed_time_raw": "1795425074.573807846",
      "birth_time": "2026-11-23T09:11:12.573381139Z",
      "birth_time_raw": "1795425072.573381139",
      "changed_time": "2026-11-23T09:11:14.573807846Z",
      "changed_time_raw": "1795425074.573807846",
      "device": 16777231,
      "flags": 0,
      "gid": 20,
      "inode": 233970051,
      "link_count": 1,
      "logical_size": 321,
      "mode": 33188,
      "modified_time": "2026-11-23T09:11:14.573807846Z",
      "modified_time_raw": "1795425074.573807846",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "john.doe",
      "path": "/Users/john.doe/.codex/sessions/2026/11/23/rollout-2026-11-23T10-11-12-0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b.jsonl",
      "sha1": "f413fc196768366c36873a64125e847bbd3eb603",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 501,
      "write_generation": null
    },
    "line_count": 2,
    "record_kind": "jsonl_file",
    "source_type": "session_rollout",
    "thread_id_from_path": "0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
    "unparsed_count": 0
  }
}
```

A `history_entry` record.

```json
{
  "module": "codex_transcripts",
  "category": "ai",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-23T10:00:00Z",
  "event_time": "2025-11-23T08:53:20Z",
  "event_time_desc": "prompt history ts (Unix seconds when Codex saved the prompt)",
  "source_path": "/Users/john.doe/.codex/history.jsonl",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "entry": {
      "session_id": "0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
      "text": "list the files",
      "ts": 1763888000
    },
    "line_number": 1,
    "record_kind": "history_entry",
    "source_type": "prompt_history",
    "ts_raw": 1763888000,
    "ts_time": "2025-11-23T08:53:20Z"
  }
}
```

A `thread` record.

```json
{
  "module": "codex_transcripts",
  "category": "ai",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-23T10:00:00Z",
  "event_time": "2025-11-23T08:55:00Z",
  "event_time_desc": "threads table updated_at (derived store, not the rollout line time)",
  "source_path": "/Users/john.doe/.codex/state_5.sqlite",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "created_at_raw": 1763888000,
    "created_at_time": "2025-11-23T08:53:20Z",
    "database_original_length": 8192,
    "database_sha1": "79fc6bff72625494f723b48e821554d765493264",
    "record_kind": "thread",
    "source_type": "state_database",
    "thread": {
      "created_at": 1763888000,
      "id": "0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
      "rollout_path": "/Users/john.doe/.codex/sessions/2026/11/23/x.jsonl",
      "title": "Fix the build",
      "updated_at": 1763888100
    },
    "updated_at_raw": 1763888100,
    "updated_at_time": "2025-11-23T08:55:00Z"
  }
}
```

A `session_index_entry` record.

```json
{
  "module": "codex_transcripts",
  "category": "ai",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-23T10:00:00Z",
  "event_time": "2026-11-23T09:20:00.123456Z",
  "event_time_desc": "session index updated_at (time Codex wrote the thread name)",
  "source_path": "/Users/john.doe/.codex/session_index.jsonl",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "entry": {
      "id": "0198a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
      "thread_name": "Fix the build",
      "updated_at": "2026-11-23T09:20:00.123456Z"
    },
    "line_number": 1,
    "record_kind": "session_index_entry",
    "source_type": "session_index",
    "updated_at_raw": "2026-11-23T09:20:00.123456Z",
    "updated_at_time": "2026-11-23T09:20:00.123456Z"
  }
}
```

A `state_database` record for a database with two `threads` rows.

```json
{
  "module": "codex_transcripts",
  "category": "ai",
  "collection_id": "",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-11-23T10:00:00Z",
  "event_time": "2026-11-23T09:28:18.079817956Z",
  "event_time_desc": "state database file modification time; last write to the database file, not to its -wal file",
  "source_path": "/Users/john.doe/.codex/state_5.sqlite",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "database_original_length": 12288,
    "database_path": "/Users/john.doe/.codex/state_5.sqlite",
    "database_sha1": "fc2585419cffe1abdcff5de283f8d6a85262731f",
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-11-23T09:28:18.079817956Z",
      "accessed_time_raw": "1795426098.079817956",
      "birth_time": "2026-11-23T09:28:18.074564201Z",
      "birth_time_raw": "1795426098.074564201",
      "changed_time": "2026-11-23T09:28:18.079817956Z",
      "changed_time_raw": "1795426098.079817956",
      "device": 16777231,
      "flags": 0,
      "gid": 20,
      "inode": 236826191,
      "link_count": 1,
      "logical_size": 12288,
      "mode": 33188,
      "modified_time": "2026-11-23T09:28:18.079817956Z",
      "modified_time_raw": "1795426098.079817956",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "john.doe",
      "path": "/Users/john.doe/.codex/state_5.sqlite",
      "sha1": "fc2585419cffe1abdcff5de283f8d6a85262731f",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 501,
      "write_generation": null
    },
    "record_kind": "state_database",
    "row_count": 2,
    "source_type": "state_database"
  }
}
```

## References

[^1]: [OpenAI, Codex source: home directory](https://github.com/openai/codex/blob/main/codex-rs/utils/home-dir/src/lib.rs) — the Codex home is `$CODEX_HOME`, or `~/.codex` when the variable is not set.
[^2]: [OpenAI, Codex source: rollout line format](https://github.com/openai/codex/blob/main/codex-rs/history/src/rollout_payload.rs) — the keys and the line types of a rollout line.
[^3]: [OpenAI, Codex source: protocol](https://github.com/openai/codex/blob/main/codex-rs/protocol/src/protocol.rs) — the fields of `session_meta` and `turn_context`.
[^4]: [OpenAI, Codex source: message history](https://github.com/openai/codex/blob/main/codex-rs/message-history/src/lib.rs) — the `history.jsonl` line format, `history.max_bytes` and `history.persistence`.
[^5]: [OpenAI, Codex source: state database](https://github.com/openai/codex/blob/main/codex-rs/state/src/sqlite.rs) — the state database, its version in the file name, and the `threads` table.
[^6]: [OpenAI, Codex issue 21660](https://github.com/openai/codex/issues/21660) — rollout files are created with mode 0644.
[^7]: [OpenAI, Codex source: rollout compression](https://github.com/openai/codex/blob/main/codex-rs/rollout/src/compression.rs) — older rollouts can become `.jsonl.zst` when an experimental feature is on.
[^8]: [OpenAI, Codex issue 26877](https://github.com/openai/codex/issues/26877) — the legacy rollout format that has no envelope and no line timestamps.
[^9]: [OpenAI, Codex configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference) — hooks and the `notify` command can run at agent events.
[^10]: [OpenAI, Codex issue 24948](https://github.com/openai/codex/issues/24948) — rollout sizes, and the files and rows that a thread delete removes.
[^11]: [OpenAI, Codex source: rollout recorder](https://github.com/openai/codex/blob/main/codex-rs/rollout/src/recorder.rs) — the rollout path under `sessions/YYYY/MM/DD/`, the local-time file name, and the flat `archived_sessions/` directory.
[^12]: [OpenAI, Codex source: session index](https://github.com/openai/codex/blob/main/codex-rs/rollout/src/session_index.rs) — the `session_index.jsonl` line with `id`, `thread_name` and `updated_at`.
