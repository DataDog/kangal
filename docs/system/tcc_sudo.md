---
new: true
---
# TCC Privacy Grants & Sudo Usage

**Category**: system<br>
**Evidence type**: SQLite + Unified Log<br>
**Default paths**: `/Library/Application Support/com.apple.TCC/TCC.db`, `<user home>/Library/Application Support/com.apple.TCC/TCC.db`<br>
**Source code**: `internal/modules/system/tcc_sudo.go`<br>
**Last updated**: 2026-10-24

## Description

### Evidence context

macOS stores privacy decisions in system and user TCC databases. This page calls each database a **scope**. An `access` row names a client, privacy service, decision and last change time.[^1][^2]

The decision and reason can suggest user consent, an MDM policy or a system default.[^1][^3] The last change time does not show grant creation or each use of the permission. These records do not prove which permission macOS enforces.

### What Kangal collects

Kangal reads each accessible TCC database and keeps every column returned by its schema. It emits grant records for `access` and `mdm_overrides`, and row records for other tables with simple names.

Kangal also reads sudo entries from the shared Unified Log source.[^4][^5] A join links a grant to the latest matching sudo command. A command-path join needs an absolute-path client. An acting-user join is a weak match. Neither proves that the granted binary ran. A missing join does not prove that sudo did not run the client.

## Tables used

| Table | Scopes | Output |
|---|---|---|
| `access` | system and user | `tcc_grant` records. |
| `mdm_overrides` | system and user, when present | `tcc_grant` records. |
| Every other table with a simple name | system and user | `tcc_table_row` records, one per row. |

The module reads `access` and `mdm_overrides` first in every database that has them. It then reads the other tables in name order. It emits at most 4096 rows from one database, across all tables. It counts the rows after that limit in `rows_skipped`, does not read them, and marks the scope `partial`. On the tested host (macOS 26.6.2), the other tables were `access_overrides`, `active_policy`, `admin`, `expired`, `integrity_flag` and `policies`. Apple does not document them, so their rows carry no labels.

The module builds the SQL for a table only when the name is a safe SQLite identifier. A safe identifier has only ASCII letters, digits and underscores. It has at most 128 bytes and no leading digit. The module does not read a table with any other legal SQLite name. Column names have no such restriction.

The scope outcome records an unsafe name in `errors` as `table <name>: the table name "<preview>" (<n> bytes) is not a simple SQLite identifier`. A table name over 4096 bytes appears in each table error as a quoted 4 KiB preview with its length. The scope is then `partial`.

The module does not copy a component file larger than 8 MiB, and the scope is `malformed`. A stored value cannot exceed that bound. A computed value past it fails its table read, and the scope outcome records the error.

## Record kinds

`data.evidence_kind` names the kind, except status uses `record_type` and errors and chunks use `record_kind`. Run-level `collection_meta` records are separate.

### `tcc_grant`

One row of `access` or `mdm_overrides`. For each row read.

### `tcc_table_row`

One row of any other readable table. For each row read.

### `tcc_scope_outcome`

The result for one scope. Once per scope, after its rows.

### `collection_error`

A source that failed as a whole: a database, `dscl` or the `/Users` listing. The Unified Log is not one of these sources. For a database, right after its `tcc_scope_outcome`. For `dscl` and `/Users`, before the first scope.

### `collection_status`

The terminal summary of the run. Once, unless the output rejected an earlier record.

### `sudo_command`

One sudo command execution, or an entry that did not parse. For each notice.

### `sudo_notice`

A sudo rejection or error notice. It is not an execution. For each notice.

### `sudo_command_exit`

A sudo exit event for an earlier execution. For each corroborated exit.

### `sudo_command_continuation`

One `(command continued)` part of a split notice. For each part.

### `sudo_log_line`

A log line that the provider could not decode. Emitted when the provider sends an undecodable raw line.

### `evidence_chunk`

One part of a raw line that is too large for its sudo record. Right after that record, one for each 192 KiB of the line.

## Data formatting

- **Blobs and invalid UTF-8 text**: a cell becomes `{value, hex, base64, length, truncated, sha256}`. The retained forms stop at 4096 bytes. `length` and `sha256` cover the complete bytes. Example: the `csreq` column.[^7]
- **Long text**: a text cell over 4096 bytes becomes `{value, length, truncated, sha256}`.
- **Column names**: the module replaces a column name that has more than 4096 bytes, or that is not valid UTF-8, with the key `<prefix>…[<n> bytes, sha256:<hex>]`. If a different column name is the same as this key, the module adds ` [<k>]` to the key. `<k>` is the lowest number from 1 that no other column key uses. `column_names_base64` gives the base64 of the column name in the database for each changed key. Each column keeps its value, and the module sets `evidence_partial: true` on the row.
- **Column names with ` [<k>]`**: the key shows that a column name in the database is the same as a key that the module made. Examine the schema. This key is not sufficient to show that a person changed the database.
- **Non-finite numbers and out-of-range dates**: a `REAL` that is NaN or infinite becomes the string `"NaN"`, `"+Inf"` or `"-Inf"`. A date outside years 0 to 9999 becomes an RFC 3339 string. `columns_values` describes each such cell with an RFC 6901 pointer into `columns`.
- **Timestamps**: `last_modified` is Unix seconds. `event_time` is its UTC conversion, and `last_modified_raw` keeps the original value. `last_modified_time` repeats the conversion as a string when the value is an integer. The integer must fall between the first second of year 0 and the last second of year 9999.
- **Timestamp edge values**: a value of 0 gives `1970-01-01T00:00:00Z`. A missing or null value gives the collection time. A value that is not an integer in that range also gives the collection time, and sets `last_modified_error: "out of range"`.
- **Labels**: label fields are convenience values. The raw integer stays in `columns`.
- **Size guard**: a record over 920 KiB loses its largest values first. Each cut value keeps a preview, its length and a digest in `size_capped_fields`, and the record gets `evidence_partial: true`. A cell can become `{omitted_for_size, encoded_length, encoded_sha256}`. A blob or text cell adds `length`, `sha256` and `truncated` to that object. A whole map can become `{omitted_for_size, key_count, keys}`, and `size_capped_fields` then holds the length and digest of the map.
- **Raw lines**: a raw line that makes a sudo record larger than 920 KiB is not cut. It moves to `evidence_chunk` records, and the parent keeps its length and SHA-1.

### Limits

The module has the limits below. Each limit shows in the output when it acts.

| Limit | Value | Effect when reached |
|---|---|---|
| Rows from one database | 4096, across all tables | The module counts later rows in `rows_skipped` and does not read them. The scope is `partial`. |
| Staged component size | 8 MiB for the database and for each sidecar | The module stops staging, and the scope is `malformed`. A computed value past 8 MiB fails its table read. |
| Simple SQLite table name | 128 bytes | The module does not read the table. The scope outcome records that the table name is not a simple SQLite identifier, and the scope is `partial`. |
| Retained cell, column name, table name in an error, envelope value, `sudo_join` value, and issue or source-error value | 4096 bytes | The module keeps a preview with the length and a digest. A cut cell, column name or envelope value sets `evidence_partial: true`. |
| Encoded record size | 920 KiB | The size guard cuts the largest values first and sets `evidence_partial: true`. The status record sets `partial` instead. A raw line moves to `evidence_chunk` records first. |
| Raw bytes in one `evidence_chunk` record | 192 KiB | The parent record names the number of chunks in `raw_line_chunk_count`. |
| Listed source issues and source errors | 256 entries each, and the size budget | `source_issues_truncated` is `true`, or `size_capped_fields["source_errors"]` counts the omitted source errors. The module still processed each omitted home or source. |
| Join index | 4096 keys in each map, a path key up to 1024 bytes, a user key up to 255 bytes | A key past the cap is not stored. The module counts it in `sudo_index_entries_skipped` and sets `partial`. A key over a length limit can never match a grant. The module counts it in `sudo_index_long_keys_skipped`, with no `partial`. |
| `dscl` run time | 5 seconds | `dscl` is a failed source, and the filesystem fallback runs. |
| Continuation window | 2 seconds of log time | The module completes the held notice with `window_gap`. A later part is orphaned. |
| Held notices | 32 | The module completes the oldest notice early, with `pending_bound`. It counts the event in `sudo_pending_bound_count`. |
| Reassembled message | 128 KiB | The module keeps a prefix and sets `reassembled_message_truncated`. The length and digest cover the complete message. |
| Tracked executions | 1024 processes | The module forgets the oldest process. A later exit event of that process becomes an execution with `exit_trailer_ambiguous`. |

## Field reference

### `module`

**Source:** Derived

Standard Kangal envelope.

### `category`

**Source:** Derived

Standard Kangal envelope.

### `tool`

**Source:** Derived

Standard Kangal envelope.

### `tool_version`

**Source:** Derived

Standard Kangal envelope.

### `collection_id`

**Source:** Derived

Standard Kangal envelope.

### `collected`

**Source:** Derived

Start time of the collection run. Every record of one run has the same value.

### `hostname`

**Source:** Derived

Host name that Kangal recorded for the run. It is the same on every record.

### `username`

**Source:** Directory services, or the sudo message

Scope account name for grant, row, outcome and database `collection_error` records. Empty for the system scope, an unresolved account and an unlisted home. The acting user for sudo records and their `evidence_chunk` records. Empty for the status record, for `sudo_log_line` and its `evidence_chunk` records, and for a `dscl` or `/Users` failure. Cut to 4096 bytes.

### `source_path`

**Source:** Derived

Scope database path. The system database path on the status record. `unified_log` on sudo and `evidence_chunk` records. `/usr/bin/dscl` or `/Users` on a discovery `collection_error`. Cut to 4096 bytes.

### `event_time`

**Source:** Derived

Time of the evidence. See the table below.

| Kind | `event_time` | `event_time_desc` |
|---|---|---|
| `tcc_grant`, `tcc_table_row` | `last_modified` as UTC. This is the last row change, not grant creation. | `TCC <table> row last_modified (last row change, not grant creation)` |
| Same, no usable value | Collection time. | `collection_time (no last_modified value in this row)` or `collection_time (last_modified is not integer Unix seconds in the encodable range, raw value kept in last_modified_raw)` |
| `tcc_scope_outcome` | Collection time. | `collection_time (scope outcome)` |
| `collection_error` | Collection time. | `collection_time (collection error)` |
| `collection_status` | Collection time. | `collection_time (status record)` |
| `sudo_command` | Unified Log entry timestamp. | `unified log entry timestamp (sudo command execution)`, or `unified log entry timestamp (unparsed sudo log entry)` when the message did not parse |
| `sudo_notice` | Unified Log entry timestamp. | `unified log entry timestamp (sudo rejection or error notice, not an execution)` |
| `sudo_command_exit` | Unified Log entry timestamp. | `unified log entry timestamp (sudo command exit, not a new execution)` |
| `sudo_command_continuation` | Unified Log entry timestamp. | `unified log entry timestamp (sudo command-line continuation part)` |
| Any of the four kinds above, no usable log timestamp | Collection time. | `collection_time (log timestamp unknown)` |
| `sudo_log_line` | Collection time. | `collection_time (malformed unified log line)` |
| `evidence_chunk` | The value of its parent record. | The value of its parent record. |

### `event_time_desc`

**Source:** Derived

Names the source of `event_time`.

### `data.evidence_kind`

**Source:** Derived

Kind of a TCC row, scope outcome or sudo record. See Record kinds.

### `data.scope`

**Source:** Derived

`system` or `user`. Included on TCC rows and scope outcomes.

### `data.table`

**Source:** Table name

TCC rows: Source table.

### `data.columns`

**Source:** One row of the table

TCC rows: Every column of the row. A key is the column name. Values keep their SQLite type or the cell forms in Data formatting.

`columns` holds source columns. The module keeps every column verbatim, and this page documents the columns below. On the tested host (macOS 26.6.2), `access` had `service`, `client`, `client_type`, `auth_value`, `auth_reason`, `auth_version`, `csreq`, `policy_id` and `indirect_object_identifier_type`. It also had `indirect_object_identifier`, `indirect_object_code_identity`, `flags`, `last_modified`, `pid`, `pid_version`, `boot_uuid` and `last_reminded`. On the same host, the `admin` and `integrity_flag` tables had `key` and `value`.

| Column | Source | Meaning |
|---|---|---|
| `service` | `access.service` | TCC service name, for example `kTCCServiceDeveloperTool`. |
| `client` | `access.client` | Bundle ID or absolute path of the client. |
| `client_type` | `access.client_type` | 0 for a bundle ID, 1 for an absolute path. |
| `auth_value`, `auth_reason` | `access.auth_value`, `access.auth_reason` | Decision and reason as integers. |
| `csreq` | `access.csreq` | Code signing requirement blob that binds the grant to a signing identity.[^7] |
| `last_modified` | `access.last_modified` | Unix seconds of the last row change. |

Meaning of the other columns: <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

The module reads each cell in full before it bounds the value. A forged database can therefore use about 8 MiB per column of one row.

### `data.columns_values`

**Source:** Derived

TCC rows: Details of each cell that the module replaced with a string. Present only when such a cell exists. See the related field sections.

Each key is an RFC 6901 pointer into `columns`. It is `/<column>`, with `~` written as `~0` and `/` written as `~1`. The nested field sections describe each value.

### `data.columns_values.<pointer>.value_type`

**Source:** Derived

`float` for a NaN or infinite `REAL`. `date` for a date outside years 0 to 9999.

### `data.columns_values.<pointer>.error`

**Source:** Derived

`out of range`.

### `data.last_modified_raw`

**Source:** `columns.last_modified`

TCC rows: Original value. Present when the row has that column. Usually an integer.

### `data.last_modified_time`

**Source:** Derived

TCC rows: UTC time of `last_modified`, in RFC 3339 form. Present only when the value is an integer from the first second of year 0 to the last second of year 9999.

### `data.last_modified_error`

**Source:** Derived

TCC rows: `out of range`. Present only when the value is not null and not usable. The raw value stays in `last_modified_raw`.

### `data.column_names_base64`

**Source:** Derived

TCC rows: Column key to base64 of the column name in the database. Present only for names over 4096 bytes or not valid UTF-8. A key can have ` [<k>]` as its last part. See Data formatting.

### `data.database_sha1`

**Source:** SHA-1 of the staged copy

Hex SHA-1 of the copied `database` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.wal_sha1`

**Source:** SHA-1 of the staged copy

Hex SHA-1 of the copied `wal` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.shm_sha1`

**Source:** SHA-1 of the staged copy

Hex SHA-1 of the copied `shm` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.journal_sha1`

**Source:** SHA-1 of the staged copy

Hex SHA-1 of the copied `journal` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.database_original_length`

**Source:** Length of the staged copy

Number of copied `database` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.wal_original_length`

**Source:** Length of the staged copy

Number of copied `wal` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.shm_original_length`

**Source:** Length of the staged copy

Number of copied `shm` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.journal_original_length`

**Source:** Length of the staged copy

Number of copied `journal` bytes. Included on TCC rows and scope outcomes for each staged file.

### `data.evidence_partial`

**Source:** Derived

TCC rows: `true` when a cell was truncated, a column name was replaced, or the size guard cut a value.

Scope outcome: Only when the size guard acted.

Sudo records: `true` when the message did not parse or the size guard cut a value. Also `true` for the last four causes under `data.parse_ambiguous`.

### `data.size_capped_fields`

**Source:** Derived

TCC rows: Present only when the size guard cut a value. See the related field sections.

Scope outcome: Only when the size guard acted.

Status: Present when the size guard acted on the status record, or when `source_errors` has a cut value or omits an entry. When the guard acted, `partial` is `true`, and the status record has no `evidence_partial`.

Sudo records: Only when the size guard acted.

The key is the cut field. A top-level field uses its own name, for example `raw_message` or `errors`. A field inside a nested map uses `<container>.<key>`, for example `log_fields.eventMessage`, `sudo_fields.PWD` or `acquisition.components`. The value depends on the cut.

The guard cuts top-level fields and some nested maps. On rows, the maps are `columns`, `columns_values`, `column_names_base64` and `acquisition`. On a scope outcome, the map is `acquisition`, and on sudo records, `log_fields` and `sudo_fields`. When the `<container>.<key>` entries of a map do not fit, the container name holds a count instead. One container entry can hold `values_capped`, `cells_omitted`, `length` and `sha256` together.

| Value keys | Cut |
| --- | --- |
| `length`, `sha256` | A string. The field keeps a 4096-byte preview. `sha256` covers the original. |
| `length`, `items`, `sha256` | A list of strings. The field keeps the leading items that fit in 4096 bytes. `length` and `sha256` cover the list with its items separated by newlines. |
| `encoded_length`, `items`, `encoded_sha256` | A list of objects, such as `acquisition.components`. The digest covers the JSON form of the list. |
| `values_capped` | Under a container name, such as `column_names_base64`. Count of values that the guard cut to a preview inside that map, when their `<container>.<key>` entries did not fit. |
| `cells_omitted` | Under a container name, such as `columns`. Count of cells that became digest objects inside that map. |
| `length`, `sha256` | Under a container name, such as `columns`. The whole map became `{omitted_for_size, key_count, keys}`. `sha256` covers the JSON form of the map. |
| `length`, `sha256` under `envelope_username` or `envelope_source_path` | The envelope value was over 4096 bytes. |
| `length`, `sha256` under `source_errors.<key>` | Status record only. The error text of that source was over 4096 bytes. `source_errors` keeps the preview. |
| `entries_omitted` under `source_errors` | Status record only. Count of failed sources that `source_errors` does not list. |

### `data.source_metadata`

**Source:** `stat` of the database file

Database file metadata from `stat`. Included on TCC rows.

### `data.source_metadata.path`

**Source:** Derived

Database path.

### `data.source_metadata.mode`

**Source:** `stat` of the database file

Permission bits, for example `0644`.

### `data.source_metadata.size`

**Source:** `stat` of the database file

Size in bytes.

### `data.source_metadata.mod_time`

**Source:** `stat` of the database file

Modification time of the database file, UTC, RFC 3339.

### `data.source_metadata.birth_time`

**Source:** `stat` of the database file

Creation time of the database file. Present only when the kernel reports it. It is not a grant time.

### `data.source_metadata.uid`

**Source:** `stat` of the database file

Database file owner ID.

### `data.source_metadata.gid`

**Source:** `stat` of the database file

Database file group ID.

### `data.source_metadata.owner_user`

**Source:** Directory services lookup of `uid` and `gid`

Name for the database owner ID. Empty when the lookup fails.

### `data.source_metadata.owner_group`

**Source:** Directory services lookup of `uid` and `gid`

Name for the database group ID. Empty when the lookup fails.

### `data.source_metadata.hostname`

**Source:** Derived

Host name.

### `data.acquisition`

**Source:** Derived

How the database was read. Included on TCC rows and scope outcomes when acquisition started. Rows omit the `tables` key.

To read a TCC database, the process that runs Kangal needs Full Disk Access.[^6] The module observes the database and its `-wal`, `-shm` and `-journal` files. It does not follow links. It refuses a symbolic link or a non-regular file anywhere on the path, and it records the refusal.

After these checks, the module copies each file into a private directory and opens the copy read-only. A file that changes identity during the copy gives an `integrity_refused` scope. A file that changes size during the copy sets `changed_during_staging`, and the scope is `partial`.

Each staged file adds `<file>_sha1` and `<file>_original_length` to the `tcc_grant`, `tcc_table_row` and `tcc_scope_outcome` records. `<file>` is `database`, `wal`, `shm` or `journal`. The values describe the copied bytes, also when the file changed during staging. A file that was absent, refused or not copied adds no key.

The staged copy is not an atomic snapshot. A concurrent writer can change it during collection.

`acquisition` is absent when the module did not start to read the files. This happens in these cases:

- The scope is `absent`.
- The first `lstat` fails, and the scope is `blocked`.
- The database file is a symbolic link or not a regular file.
- Cancellation comes before the first `lstat`.

A `blocked` scope that fails during staging has `acquisition`.

### `data.acquisition.read_path`

**Source:** Derived

`staged_copy` or `refused`. Empty when observation or staging fails.

### `data.acquisition.staged_copy`

**Source:** Derived

`true` when the module read a staged copy.

### `data.acquisition.copy_error`

**Source:** Derived

Text of an observation, staging or refusal failure. Empty when none.

### `data.acquisition.failure_phase`

**Source:** Derived

Phase of a read failure: `stage`, `open`, `list_tables` or `schema`. Empty when no phase applies.

### `data.acquisition.refusal_kind`

**Source:** Derived

`symlink`, `non_regular` or `integrity`. Empty when not refused.

### `data.acquisition.refusal_path`

**Source:** `lstat` and `readlink` of the component

Path of the refused component.

### `data.acquisition.refusal_target`

**Source:** `lstat` and `readlink` of the component

Link target of the refused component.

### `data.acquisition.wal_present`

**Source:** `lstat` of the sidecar

Whether the `-wal` sidecar exists.

### `data.acquisition.shm_present`

**Source:** `lstat` of the sidecar

Whether the `-shm` sidecar exists.

### `data.acquisition.changed_during_staging`

**Source:** Derived

A component changed size while the module copied it, or a sidecar was removed before the copy. The staged set can be torn.

### `data.acquisition.components`

**Source:** `lstat` of each file

One object per file. See the related field sections.

### `data.acquisition.components[].path`

**Source:** Derived

Component path.

### `data.acquisition.components[].state`

**Source:** `lstat` of the component

`regular`, `symlink`, `non_regular`, `absent` or `observe_error`.

### `data.acquisition.components[].link_target`

**Source:** `readlink` of the component

Link target. Only when `state` is `symlink` and `readlink` worked.

### `data.acquisition.components[].readlink_error`

**Source:** Derived

Error text of a failed `readlink`. Only when `state` is `symlink`.

### `data.acquisition.components[].error`

**Source:** Derived

Error text of the observation. Only when `state` is `observe_error`.

### `data.acquisition.components[].vanished_before_staging`

**Source:** Derived

`true` when a sidecar that observation found was gone before staging. Absent otherwise.

### `data.acquisition.components[].changed_during_staging`

**Source:** Derived

`true` when the file changed size while the module copied it. Absent otherwise.

### `data.acquisition.ancestor_symlinks`

**Source:** `lstat` of each directory on the path

Objects with `path` and `link_target`, both strings, for a symlinked directory on the path. A root-owned link directly under `/` to `private/<name>` is listed but not refused.

### `data.acquisition.tables`

**Source:** `sqlite_master`

All table names in the database. Only on `tcc_scope_outcome`.

### `data.auth_value_label`

**Source:** `columns.auth_value`

TCC grants only: `denied` (0), `unknown` (1), `allowed` (2), `limited (service-scoped partial access, for example Photos)` (3), or `unmapped (auth_value <n>)` for another integer. `unmapped (non-integer auth_value)` when the cell is absent, NULL or not an integer.

### `data.allowed_label`

**Source:** `columns.allowed`

TCC grants only: Legacy column. `not_allowed` (0), `allowed` (1), `unmapped (community-reported partial state value 2)` (2), or `unmapped (allowed <n>)` for another integer. `unmapped (non-integer allowed)` when the cell is not an integer. `unavailable (no allowed column in this schema)` when the cell is absent or NULL.

### `data.auth_reason_label`

**Source:** `columns.auth_reason`

TCC grants only: `none`, `error`, `user_consent`, `user_set`, `system_set`, `service_policy`, `mdm_policy`, `service_override_policy`, `missing_usage_string`, `prompt_timeout`, `preflight_unknown`, `entitled`, `app_type_policy` or `prompt_cancel` (0 to 13), or `unmapped (auth_reason <n>)` for another integer. `unmapped (non-integer auth_reason)` when the cell is not an integer. `unavailable (no auth_reason column in this schema)` when the cell is absent or NULL.

The `auth_value` labels come from the Fleet mapping. The `auth_reason` labels come from Apple's `es_tcc_authorization_reason_t`. Apple publishes that enum for EndpointSecurity events. Its match to `TCC.db` integers is community-correlated.[^2][^3]

### `data.client_type_label`

**Source:** `columns.client_type`

TCC grants only: `bundle_id` (0), `absolute_path` (1), or `unmapped (client_type <n>)` for another integer. `unmapped (non-integer client_type)` when the cell is not an integer. `unavailable (no client_type value)` when the cell is absent or NULL.

### `data.sudo_join`

**Source:** Derived

TCC grants only: `null` when no sudo command matched. See `data.sudo_join.matched_by`.

`sudo_join` holds the fields below. Each logged value stops at 4096 bytes. A cut value adds `<key>_truncated`, `<key>_length` and `<key>_sha256`, which cover the complete value.

Sudo can log `sudo -v` and `sudo -l` as `COMMAND=validate` and `COMMAND=list`. These notices can be the latest acting-user match.

### `data.sudo_join.matched_by`

**Source:** Derived

`command_path`, `resolved_command_path` or `acting_user`.

`command_path` needs `client_type` 1 and a command path that is equal to the client after the module cleans both paths. `resolved_command_path` uses a relative path that sudo logged, resolved against the logged `PWD`. Neither works for a path with a `..` component, a notice with `CHROOT=`, or a `parse_ambiguous` notice.

`acting_user` matches the scope account name for any grant. A scope with no account name never gets it. Only an execution that `/usr/bin/sudo` logged adds join keys. An execution from another process image has `process_image_unverified: true` and never joins. The join keeps the latest notice for each key. The Limits table gives the key limits.

### `data.sudo_join.command`

**Source:** Matched sudo notice

Values from the matched notice.

### `data.sudo_join.command_path`

**Source:** Matched sudo notice

Values from the matched notice.

### `data.sudo_join.argv`

**Source:** Matched sudo notice

Values from the matched notice.

### `data.sudo_join.acting_user`

**Source:** Matched sudo notice

Values from the matched notice.

### `data.sudo_join.tty`

**Source:** Matched sudo notice

Values from the matched notice.

### `data.sudo_join.target_user`

**Source:** Matched sudo notice

Values from the matched notice.

### `data.sudo_join.command_path_decoded`

**Source:** Matched sudo notice

Present when the notice has them.

### `data.sudo_join.command_path_resolved`

**Source:** Matched sudo notice

Present when the notice has them.

### `data.sudo_join.process_image_path`

**Source:** Matched sudo notice

Present when the notice has them.

### `data.sudo_join.command_truncated`

**Source:** Derived

Always present. `true` when the module cut `command`.

### `data.sudo_join.timestamp_known`

**Source:** Matched sudo notice

`false` when the log entry had no usable timestamp.

### `data.sudo_join.unified_log_time`

**Source:** Matched sudo notice

RFC 3339 time of the notice. `null` when unknown.

### `data.sudo_join.parse_ambiguous`

**Source:** Matched sudo notice

Copied from the notice when set.

### `data.sudo_join.exit_trailer_ambiguous`

**Source:** Matched sudo notice

Copied from the notice when set.

### `data.path`

**Source:** Derived

Complete database path on a scope outcome or database error. A discovery error uses `/usr/bin/dscl` or `/Users`.

### `data.scope_state`

**Source:** Derived

Scope outcome: The result of the scope. See the list below.

The `scope_state` values are:

- `read`: the module read every table and emitted every row.
- `partial`: a table failed, a component changed during staging, or rows were skipped.
- `absent`: no database exists.
- `blocked`: the first `lstat` failed, or the module was denied access. This is typically a lack of Full Disk Access.
- `malformed`: the file is present but unreadable, or every table failed. A failure to check the staging parent, or to make or check the staging directory, also gives this state. A permission error in these steps gives `blocked`. Such a failure does not show damage to the database.
- `symlink_refused`: the database, a sidecar or a directory on the path is a link.
- `non_regular_refused`: a component is not a regular file.
- `integrity_refused`: a file changed identity during staging.
- `interrupted`: the run was cancelled.

A scope in the `blocked`, `malformed` or refused state also gets a `collection_error` record. An `interrupted` scope gets one when a read error came first. The `read`, `partial` and `absent` states get none.

### `data.grants_emitted`

**Source:** Derived

Number of `tcc_grant` rows emitted. A scope outcome gives its scope count. Status gives the total. A failed scope gives a lower bound.

### `data.table_rows_emitted`

**Source:** Derived

Number of `tcc_table_row` rows emitted. A scope outcome gives its scope count. Status gives the total. A failed scope gives a lower bound.

### `data.rows_skipped`

**Source:** Derived

Rows past the 4096-row limit for one database. A scope outcome gives its scope count. Status gives the total. These rows are not read, and the scope is `partial`.

### `data.tables_read_count`

**Source:** Derived

Scope outcome: Tables read with no error. It includes a table with rows past the 4096-row limit.

### `data.scope_origin`

**Source:** Directory services or `/Users`

Scope outcome: User scopes only. `directory_services`, `unusable_uid` or `unlisted_home`.

The module finds user scopes with `dscl`. `dscl` lists each account with its `RecordName`, UniqueID and every `NFSHomeDirectory` value. Each home value is a home, and spellings of one path, such as `/var/root` and `/private/var/root`, are one home. A `dscl` run that takes longer than 5 seconds is a failed `dscl` source. The scope user name is the first `RecordName` value, and `username_kind` is `directory_services`. A record with no `RecordName` value stays `unresolved`, with the error `the directory-service record has no RecordName value`.

Accounts with a UID from 1 to 499 use `directory_services`, like other named accounts. The other `scope_origin` values are:
- `unusable_uid`: an account with a home and a UID that does not parse.
- `unlisted_home`: a `/Users` folder that directory services does not list.

The module walks to each directory-service home before it opens a database, and it does not follow links. It does not follow a home that is a symbolic link. It asks `os/user` for a name to find the directory owner of an unlisted or unusable-UID home, and for the `owner_user` and `owner_group` of each database file. It deduplicates databases by cleaned path text in the `/private` form, so `/var/root` and `/private/var/root` are one scope. Case variants of one folder can still appear as two scopes.

In the filesystem fallback, the module uses the home of the current user, `/var/root`, and every folder in `/Users` except `Shared`. It includes names that start with a dot. The current user’s fallback home keeps its account-database name and UID, and uses `directory_services`. Other unnamed fallback homes use `unlisted_home`. When `dscl` fails, the module records no `home_without_account` issue. An empty decoded `dscl` result is not a failure.

### `data.uid`

**Source:** Directory services, or the folder owner

Scope outcome: User scopes only. Omitted when unknown. For `unlisted_home` it is the folder owner, not the account.

### `data.username`

**Source:** First `RecordName` value

Scope outcome: User scopes only. Empty when the module cannot resolve the account name.

### `data.username_kind`

**Source:** Derived

Scope outcome: User scopes only. `directory_services`, `directory_owner` or `unresolved`. See the related field sections.

`username_kind` is `directory_owner` for an `unlisted_home` scope whose folder owner resolves. `username` stays empty, and `directory_owner` names the owner. The owner is not the database user.

### `data.username_resolution_error`

**Source:** Derived

Scope outcome: Present when the account lookup failed. For an `unusable_uid` scope it holds the failure text and the raw UniqueID in quotes. For a record with no name it is `the directory-service record has no RecordName value`.

### `data.directory_owner`

**Source:** Owner of the home folder

Scope outcome: Present for `unlisted_home` and `unusable_uid` homes when the folder owner resolves. It is not the database user.

### `data.symlink_target`

**Source:** `readlink` of the database

Scope outcome: Present only when the database file itself is a symbolic link. The module does not follow it.

### `data.errors`

**Source:** Derived

Scope outcome: Every error for the scope. Present when there is one. Examples are `table <name>: <error>`, `<n> rows past the 4096-row limit were not emitted` and `a component changed during staging, so the staged copy may be torn`.

### `data.record_kind`

**Source:** Derived

`collection_error` or `evidence_chunk`.

### `data.source`

**Source:** Derived

Collection error: The failed source: `tcc_database`, `dscl` or `users_directory`.

### `data.error`

**Source:** Derived

Collection error: Error text. For a database it repeats the scope failure from `errors`, and `source_errors` holds the same text. When every table failed, `. ` separates the table errors in the text.

### `data.record_type`

**Source:** Derived

Status: `collection_status`.

### `data.termination`

**Source:** Derived

Status: `completed`, `cancelled` or `failed`. Always present. `failed` means the module stopped on an error that was not a cancellation. Examples are a failure to acquire the shared log handle and a `Consume` handle error.

Read `collection_status` first. If `termination` is `completed` and `partial` is `false`, every scope was read or absent, and the log source was read. If `partial` is `true`, check the `scopes_*_count` keys, `source_errors`, `source_issues` and the log keys. If `termination` is `cancelled` or `failed`, the run ended early. A `collection_error` record names each failed database, a failed `dscl` source, or an unreadable `/Users` listing. A failed Unified Log source has no `collection_error` record, and a cancellation is not a failed source.

The log summary keys are absent when `Consume` returned an error. A `Consume` error that is not a cancellation is a handle error, for example a released handle. Then `termination` is `failed`, the module reads no TCC database, and the module returns the error to Kangal. The status record has no `source_errors` entry for it.

The log summary keys are also absent when the module cannot acquire the shared log handle. In that case `termination` is `failed`, the module reads no TCC database, and `scope_count` is 0. The `query_scope`, `query_end` and `invocation` keys are absent too. Only `source_errors["unified_log"]` shows the failure.

### `data.partial`

**Source:** Derived

Status: Always present. `true` when evidence is missing or incomplete. See the lists below.

Conditions that set `partial` to `true`:

- A scope that is neither `read` nor `absent`. This includes a scope with rows past the 4096-row limit.
- Any `source_errors` entry.
- Cancellation, or a `termination` other than `completed`.
- Any record with `evidence_partial: true`.
- A malformed sudo line, an unparseable notice, or a gap control.
- A join key dropped at the 4096-key cap.
- Truncated `stderr` from the provider.
- A source issue that loses evidence.
- A value that the size guard cut on the status record itself.

Conditions that do not set `partial`:

- A truncated issue list. An omitted issue that loses evidence still sets `partial`.
- A `home_without_account` or `shared_home` issue.
- The `accounts_skipped`, `homes_skipped`, `artifacts_skipped`, `sudo_index_long_keys_skipped` and `sudo_unverified_image_skipped` counters.
- A `last_modified_error` value, because the raw value stays in the record.

### `data.records_emitted`

**Source:** Derived

Status: Always present. Records that the output accepted before this one, `evidence_chunk` records included.

### `data.scope_count`

**Source:** Derived

Status: Scopes attempted.

### `data.scopes_read_count`

**Source:** Derived

Status only. Number of scopes in the `read` state.

### `data.scopes_partial_count`

**Source:** Derived

Status only. Number of scopes in the `partial` state.

### `data.scopes_blocked_count`

**Source:** Derived

Status only. Number of scopes in the `blocked` state.

### `data.scopes_malformed_count`

**Source:** Derived

Status only. Number of scopes in the `malformed` state.

### `data.scopes_symlink_refused_count`

**Source:** Derived

Status only. Number of scopes in the `symlink_refused` state.

### `data.scopes_non_regular_refused_count`

**Source:** Derived

Status only. Number of scopes in the `non_regular_refused` state.

### `data.scopes_integrity_refused_count`

**Source:** Derived

Status only. Number of scopes in the `integrity_refused` state.

### `data.scopes_interrupted_count`

**Source:** Derived

Status only. Number of scopes in the `interrupted` state.

### `data.artifacts_skipped`

**Source:** Derived

Status: Scopes with no database (`absent`).

### `data.accounts_skipped`

**Source:** Directory services

Status: Accounts that are not homes. These accounts have no home value, a `/var/empty` home in either spelling, a relative home, or a home that does not exist.

### `data.homes_skipped`

**Source:** `/Users` listing

Status: `/Users/Shared` and `/Users` entries that are neither a directory nor a symbolic link. Always present.

### `data.sudo_routed_count`

**Source:** Unified Log provider

Status: Items routed to this module: entries, trailers and malformed lines. Gap controls are not counted.

### `data.sudo_commands_emitted`

**Source:** Derived

Status: Executions emitted, including unparsed ones.

### `data.sudo_parse_errors`

**Source:** Derived

Status: Executions that did not parse.

### `data.sudo_line_errors`

**Source:** Derived

Status: `sudo_log_line` records.

### `data.sudo_gap_errors`

**Source:** Unified Log provider

Status: Gap controls received.

### `data.sudo_notices_emitted`

**Source:** Derived

Status only. Number of `sudo_notice` records.

### `data.sudo_exits_emitted`

**Source:** Derived

Status only. Number of `sudo_command_exit` records.

### `data.sudo_attached_count`

**Source:** Derived

Status only. Continuation parts attached to a held notice.

### `data.sudo_orphaned_count`

**Source:** Derived

Status only. Continuation parts with no matching held notice.

### `data.sudo_reassembled_count`

**Source:** Derived

Status: Notices that the module reassembled from more than one part.

### `data.sudo_pending_bound_count`

**Source:** Derived

Status: Held notices completed early at the 32-notice bound.

### `data.joins_by_path_count`

**Source:** Derived

Status only. Grants joined by command path.

### `data.joins_by_resolved_count`

**Source:** Derived

Status only. Grants joined by resolved command path.

### `data.joins_by_user_count`

**Source:** Derived

Status only. Grants joined by acting user.

### `data.sudo_index_entries_skipped`

**Source:** Derived

Status: Join keys not stored because of the 4096-key cap. Always present. It sets `partial`. The `sudo_command` record is still emitted.

### `data.sudo_index_long_keys_skipped`

**Source:** Derived

Status: Join keys over the length limits, which can never match a grant. Always present. It does not set `partial`.

### `data.sudo_unverified_image_skipped`

**Source:** Derived

Status: Executions from a process image that is not `/usr/bin/sudo`. The module emits them but keeps their join keys out of the index. Always present. It does not set `partial`.

### `data.query_scope`

**Source:** Unified Log provider

Status: Interests of the shared query, separated by `,`, for example `sudo_commands` or `all`. Present once the log handle is acquired.

With `query_scope` `sudo_commands` alone, a completed run with no sudo records shows `routed_trailers` of 1 and `routed_entries` of 0. That is a recorded empty window. A broad or combined query routes no trailer to this module, so zero sudo records alone do not show an empty window.

The shared provider cannot always tell whether an undecodable line was sudo evidence. A gap control is a signal that the provider sends instead of the line. It carries no data and produces no record. Only a consumer with the `sudo_commands` interest gets a gap control. A consumer with only the `all` or `connected_devices` interest gets none. The line reaches this module as the table shows, according to `query_scope`.

| Query | Undecodable line | Who keeps the raw line |
|---|---|---|
| `sudo_commands` alone | Delivered to this module. | This module emits `sudo_log_line`. |
| `all` (broad) | This module gets a gap control. | The `all` consumer keeps the line. This module counts it in `unroutable_malformed`. |
| `sudo_commands` with another focused interest (combined) | The provider sends the line to every focused consumer that is reading. | Each consumer keeps an unclassified copy. This module emits `sudo_log_line`. |

A combined query sends no gap controls and counts no line in `unroutable_malformed`. Each consumer counts the malformed lines that it receives in `routed_malformed`.

A gap control and a malformed line that arrives in place have the same effect. Each notice that the module holds at that moment gets `parse_ambiguous: true`, does not join by path, and can still join by acting user. The module counts each gap control in `sudo_gap_errors`. The provider contract is in [Shared Unified Log provider](../ARCHITECTURE.md#shared-unified-log-provider).

### `data.query_end`

**Source:** Unified Log provider

Status: End of the query, UTC. Present once the log handle is acquired.

### `data.invocation`

**Source:** Unified Log provider

Status: The exact `log show` command. Present once the log handle is acquired.

### `data.source_lines_read`

**Source:** Unified Log provider

Status only. Items counted for the complete shared source.

### `data.source_entries`

**Source:** Unified Log provider

Status only. Decoded entries counted for the complete shared source.

### `data.source_malformed`

**Source:** Unified Log provider

Status only. Malformed lines counted for the complete shared source.

### `data.source_trailers`

**Source:** Unified Log provider

Status only. Summary trailers counted for the complete shared source.

### `data.routed_lines`

**Source:** Unified Log provider

Status only. Items counted for the items routed to this module.

### `data.routed_entries`

**Source:** Unified Log provider

Status only. Decoded entries counted for the items routed to this module.

### `data.routed_malformed`

**Source:** Unified Log provider

Status only. Malformed lines counted for the items routed to this module.

### `data.routed_trailers`

**Source:** Unified Log provider

Status only. Summary trailers counted for the items routed to this module.

### `data.unroutable_malformed`

**Source:** Unified Log provider

Status: Malformed lines that the provider did not route to this module.

### `data.queue_capacity`

**Source:** Unified Log provider

Status only. Number of items the consumer queue can hold.

### `data.backpressure_events`

**Source:** Unified Log provider

Status only. Number of times the provider waited for this consumer queue.

### `data.backpressure_duration_ms`

**Source:** Unified Log provider

Status only. Total provider wait for this consumer queue, in milliseconds.

### `data.source_reported_count`

**Source:** Unified Log provider

Status: Count that the log source reported. Present when it reported one.

### `data.stderr`

**Source:** Unified Log provider

Status only. Standard error from `log show`. Included when available.

### `data.stderr_truncated`

**Source:** Unified Log provider

Status only. `true` when the provider cut standard error. Included when set.

### `data.cancelled`

**Source:** Derived

Status only. `true` when the run was cancelled. Included when set.

### `data.cancellation_reason`

**Source:** Derived

Status only. Reason the run was cancelled. Included when cancellation occurs.

### `data.source_errors`

**Source:** Derived

Status: Present when a source failed. See the related field sections.

`source_errors` maps a source to its error text, and holds no other keys. The map holds at most 256 entries, and fewer when the size budget ends it. Named sources come before database paths. A key or a value over 4096 bytes keeps a 4 KiB preview. The length and digest of a cut value are in `size_capped_fields` under `source_errors.<key>`. `size_capped_fields["source_errors"]` counts the omitted entries in `entries_omitted`.

The keys of `source_errors` are:

- `unified_log`: `<phase>: <error>` for each failed phase, with one line for each phase, or the error alone when the module cannot acquire the handle.
- `dscl`: the `dscl` failure text.
- `users_directory`: the `/Users` listing failure text.
- A database path: the failure text of that scope.

A source failure that the provider reports keeps the summary keys. It adds `source_errors["unified_log"]` as `<phase>: <error>`, with one line for each failed phase. The phase is `prepare`, `start`, `read` or `wait`.

### `data.source_issues`

**Source:** Derived

Status: Present when discovery found issues. See `data.source_issues[].kind`.

Each entry describes one discovery issue. The list holds at most 256 entries, and fewer when the size budget ends it. A value over 4096 bytes is cut and adds `<key>_truncated`, `<key>_length` and `<key>_sha256`.

### `data.source_issues[].kind`

**Source:** Derived

The issue kind. The table below gives its meaning.

| `kind` | Meaning | Sets `partial` |
|---|---|---|
| `home_without_account` | A `/Users` folder that no directory-service account publishes. The module still collects its database. | No |
| `shared_home` | Several accounts share one home. The `path` is in the `/private` form, and the `error` text is `these accounts also use this home: <names>`. | No |
| `home_symlink` | A directory-service home that is a symbolic link. The module does not follow it and does not collect its database. | Yes |
| `home_not_directory` | A directory-service home that is not a directory, for example `/dev/null`. The module does not collect its database. | Yes |
| `home_unreadable` | A directory-service home that the no-follow walk could not read. The `error` text holds the walk error. The module does not collect its database. | Yes |
| `unlisted_home_symlink` | A `/Users` folder that is a symbolic link. The module does not follow it and does not collect its database. | Yes |

The module lists `/Users/Shared` and entries that are neither a directory nor a symbolic link only in `homes_skipped`. It lists an account without a usable home only in `accounts_skipped`.

### `data.source_issues[].path`

**Source:** Directory services or `/Users`

The home path.

### `data.source_issues[].error`

**Source:** Derived

What happened, the discovery error, and the UID when known, separated by `, `. The UID text is `directory owner uid <n>` for an unlisted home and `uid_raw "<n>"` otherwise.

### `data.source_issues_truncated`

**Source:** Derived

Status: Present and `true` only when entries are not listed. Each omitted home was still processed.

### `data.acting_user`

**Source:** Message text before ` : `

Sudo records: User that ran sudo.

### `data.tty`

**Source:** `TTY`, `PWD`, `USER` fields

Sudo records: `TTY` value. Empty when sudo did not log it.

### `data.cwd`

**Source:** `TTY`, `PWD`, `USER` fields

Sudo records: `PWD` value. Empty when sudo did not log it.

### `data.target_user`

**Source:** `TTY`, `PWD`, `USER` fields

Sudo records: `USER` value. Empty when sudo did not log it.

### `data.command`

**Source:** `COMMAND` field

Sudo records: Full `COMMAND` value.

### `data.command_path`

**Source:** `COMMAND` field

Sudo records: First token of `COMMAND`.

### `data.argv`

**Source:** `COMMAND` field

Sudo records: Rest of `COMMAND` after the first token.

### `data.command_path_decoded`

**Source:** Derived

Sudo records: Path with `#0nn` escapes decoded. Present when the decoded path is different from `command_path`.

### `data.command_path_resolved`

**Source:** Derived

Sudo records: Relative path resolved against `cwd`. Present when it applies. The module does not resolve `validate` and `list`, the operation names that `sudo -v` and `sudo -l` log.

### `data.sudo_fields`

**Source:** Message fields

Sudo records: Every `KEY=value` field except `COMMAND`. Exit events add `SIGNAL` and `EXIT`.

### `data.notice_reason`

**Source:** Message text

Reason of a rejection or error notice. Included on `sudo_notice` only.

### `data.raw_message`

**Source:** `eventMessage`

Sudo records: Message as logged. For a split notice, the first part.

### `data.log_fields`

**Source:** Unified Log entry

Sudo records: Every field of the log entry, verbatim.

### `data.process_image_path`

**Source:** `processImagePath`

Sudo records: Process that wrote the entry. Present when the entry names one. A binary that is not `/usr/bin/sudo` can write sudo-format text.

### `data.process_image_unverified`

**Source:** Derived

Sudo records: Present, and `true`, when `process_image_path` is absent or is not `/usr/bin/sudo`. An execution with this key never joins a grant.

### `data.raw_line`

**Source:** Provider

Sudo records: The retained raw line. Present only when the retained bytes are valid UTF-8 and the line is not chunked.

`sudo_log_line` records keep the raw-line fields, `evidence_kind`, `evidence_partial: true` and `parse_error`. A chunked parent omits `raw_line` and `raw_line_base64`.

### `data.raw_line_base64`

**Source:** Provider

Base64 of retained raw bytes. Absent on a parent whose line is chunked. Each `evidence_chunk` holds up to 192 KiB of those bytes.

### `data.raw_line_sha1`

**Source:** Provider

Sudo records: SHA-1 of the complete line.

### `data.raw_line_original_length`

**Source:** Provider

Sudo records: Length of the complete line in bytes.

### `data.raw_line_truncated`

**Source:** Provider

Sudo records: Present, and `true`, only when the provider cut the line. The retained bytes are then a prefix.

### `data.evidence_chunked`

**Source:** Derived

`true` on a chunked parent and its `evidence_chunk` records.

A raw line is chunked when it makes its record larger than 920 KiB. The parent record comes first, and its chunks follow in order. Decode each `raw_line_base64` value. Join the decoded bytes in `raw_line_chunk_index` order. The result is the retained line. Its SHA-1 is the parent's `raw_line_sha1` when the provider did not cut the line.

### `data.evidence_id`

**Source:** Derived

Shared identifier on a chunked parent and all its `evidence_chunk` records.

### `data.raw_line_chunk_count`

**Source:** Derived

Number of chunks for the line. Included on a chunked parent and its `evidence_chunk` records.

### `data.parse_error`

**Source:** Derived

Sudo records: Why the message did not parse.

### `data.parse_ambiguous`

**Source:** Derived

Sudo records: Field boundaries or the command are uncertain. The notice never joins by path. See the causes below.

A notice is `parse_ambiguous` when its field boundaries or its command are uncertain. A value that an attacker chose can forge field boundaries. A `parse_ambiguous` notice never joins by path, and it can still join by acting user. These are the causes:

- A key repeats. `sudo_fields_duplicates` lists the keys.
- The message holds more than one ` COMMAND=` text.
- A part boundary with an `unknown` join falls in the COMMAND segment, or the command is relative and resolves against `PWD`.
- The module cut the reassembled message at 128 KiB.
- A malformed line or a gap control arrived while the module held the notice.
- The source failed, or the run was cancelled, before the notice was complete.
- The module completed the notice early at the 32-notice bound.

The last four causes also set `evidence_partial: true`, whatever the number of parts.

### `data.sudo_fields_duplicates`

**Source:** Derived

Sudo records: Repeated keys. Only the first value is kept. Present with `parse_ambiguous` when a key repeats.

### `data.exit_trailer_ambiguous`

**Source:** Derived

Sudo records: The command ends like an exit event that nothing corroborated. This includes an exit of a process beyond the 1024-process limit. A `sudo_notice` whose command ends like an exit event can also carry it.

A command that ends in `; SIGNAL=` or `; EXIT=` is an exit event only when the same process logged that exact command earlier. The module tracks the latest command of at most 1024 processes. Otherwise the module keeps the notice as an execution and sets `exit_trailer_ambiguous`. This includes an exit event of a process that the module no longer tracks.

### `data.reassembly_completed_by`

**Source:** Derived

Sudo records: `next_notice`, `window_gap`, `pending_bound` or `source_end`. Present when the module held the notice.

Sudo logs each command in a documented format.[^8][^9] Sudo splits a notice longer than 960 bytes into parts. The module assumes this default `syslog_maxlen`. With a different value in sudoers, the `space` and `unknown` join marks can be wrong. The module holds a notice until the first of these events:

- the next notice from the same process
- a gap of more than two seconds in log time
- 32 held notices
- the end of the source

The module then reassembles the parts and records the event in `reassembly_completed_by`. It keeps every part as a `sudo_command_continuation` record. A part with no held notice is orphaned. A notice with no process identity is never held. The module emits it as logged.

A split notice without process identity is emitted part by part. A `COMMAND=` value in one part can be the only command seen.

### `data.command_reassembled`

**Source:** Derived

Sudo records: `true` when the module reassembled more than one part. Present only when the notice had more than one part or the module cut the message.

### `data.command_fragments`

**Source:** Derived

Number of parts in a reassembled or truncated notice.

### `data.command_fragment_joins`

**Source:** Derived

Sudo records: `space` or `unknown` for each boundary between parts. `space`: sudo dropped the spaces at the break, and the module inserted one space. `unknown`: the earlier part filled its budget. sudo then cut a word, or it dropped the spaces after a word that ended at the budget. The module joins these parts with no space. Holds at most the first 1024 boundaries. Present only for a notice with more than one part, or a truncated notice.

### `data.command_fragment_joins_omitted`

**Source:** Derived

Sudo records: The number of part boundaries after the first 1024. The module does not keep their join marks. The module calculates `command_fragments`, the length and the SHA-256 from all parts. Present only when the notice has more than 1024 boundaries.

### `data.reassembled_message_length`

**Source:** Derived

Number of bytes in the complete reassembled message. Included for a notice with more than one part or a truncated notice.

### `data.reassembled_message_sha256`

**Source:** Derived

SHA-256 of the complete reassembled message. Included for a notice with more than one part or a truncated notice.

### `data.reassembled_message_truncated`

**Source:** Derived

Sudo records: The retained message was cut at 128 KiB.

Included only for a notice with more than one part or a truncated notice.

### `data.reassembled_message`

**Source:** Derived

Sudo records: Reassembled message. Only when a split notice did not parse.

### `data.reassembly_gap_suspected`

**Source:** Derived

Sudo records: Present only on a reassembled notice. A gap control or malformed line arrived while the notice was held, or the source ended in failure or cancellation.

### `data.cwd_boundary_uncertain`

**Source:** Derived — order of `PWD` and subsequent fields

`true` when the command path is relative and a field other than `USER` follows `PWD`. An unescaped working directory can contain ` ; KEY=` and make an incorrect field boundary. The module then does not resolve the command against `cwd`. The record has no `command_path_resolved`. Included only when true.

### `data.raw_line_chunk_index`

**Source:** Derived

Evidence chunks: Position of the chunk, from 0.

### `data.continues`

**Source:** Derived

Link to the initial fragment. Included on an attached `sudo_command_continuation`.

### `data.continues.boot_uuid`

**Source:** Unified Log entry

Boot UUID of the process that logged the first part. `null` when unavailable.

### `data.continues.process_id`

**Source:** Unified Log entry

Process ID of the process that logged the first part.

### `data.continues.first_fragment_time`

**Source:** Unified Log entry

RFC 3339 time of the first part. `null` when unknown.

### `data.continuation_text`

**Source:** Sudo message

Text of one continuation part.

Continuation records also keep `acting_user`, `raw_message`, `log_fields`, process-image fields and raw-line fields. An attached part adds `fragment_index` and `continues`.

### `data.fragment_index`

**Source:** Derived

Part position on an attached continuation. The initial part is 1. The first continuation is 2.

### `data.orphan`

**Source:** Derived

Whether a continuation has no matching held notice.

### `data.orphan_reason`

**Source:** Derived

Reason that a continuation is orphaned. An orphan also has `evidence_partial: true`.

- `the log entry has no process identity`
- `the module holds no sudo notice from the same process within the continuation window`
- `the held notice of the same process was completed early at the pending bound`
- `the continuation user differs from the user of the held notice of the same process`

## Retention period

TCC databases keep a row until a reset such as `tccutil reset` removes it. <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span> The Unified Log store has a limit that macOS sets. The module did not measure that limit on the tested host (macOS 26.6.2). <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Kangal queries the Unified Log up to a fixed end time that is not later than one second after the collection start. It sets no start time. The `query_end` and `invocation` keys of the status record show the query.

## Example output

The records below are anonymised live output. They come from a root run with Full Disk Access on macOS 26.6.2, with this module alone. The status record lists both of its source issues. This run emitted no sudo record. An earlier run on the same host emitted two `sudo_notice` records. The field reference describes the sudo shape.

`tcc_grant`:

```json
{
  "module": "tcc_sudo",
  "category": "system",
  "collection_id": "5d1c7e42-9a3b-4f08-b6e1-2c47a90d3f15",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-24T09:42:45.797005Z",
  "event_time": "2026-02-23T15:39:46Z",
  "event_time_desc": "TCC access row last_modified (last row change, not grant creation)",
  "source_path": "/Library/Application Support/com.apple.TCC/TCC.db",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "acquisition": {
      "ancestor_symlinks": [],
      "changed_during_staging": false,
      "components": [
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db",
          "state": "regular"
        },
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db-wal",
          "state": "absent"
        },
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db-shm",
          "state": "absent"
        },
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db-journal",
          "state": "absent"
        }
      ],
      "copy_error": "",
      "failure_phase": "",
      "read_path": "staged_copy",
      "refusal_kind": "",
      "refusal_path": "",
      "refusal_target": "",
      "shm_present": false,
      "staged_copy": true,
      "wal_present": false
    },
    "allowed_label": "unavailable (no allowed column in this schema)",
    "auth_reason_label": "system_set",
    "auth_value_label": "denied",
    "client_type_label": "bundle_id",
    "columns": {
      "auth_reason": 4,
      "auth_value": 0,
      "auth_version": 1,
      "boot_uuid": "UNUSED",
      "client": "com.apple.Terminal",
      "client_type": 0,
      "csreq": null,
      "flags": 0,
      "indirect_object_code_identity": null,
      "indirect_object_identifier": "UNUSED",
      "indirect_object_identifier_type": 0,
      "last_modified": 1771861186,
      "last_reminded": 1771861186,
      "pid": null,
      "pid_version": null,
      "policy_id": null,
      "service": "kTCCServiceDeveloperTool"
    },
    "database_original_length": 81920,
    "database_sha1": "e723e66f737beeb20e91c013775c62931392aebb",
    "evidence_kind": "tcc_grant",
    "last_modified_raw": 1771861186,
    "last_modified_time": "2026-02-23T15:39:46Z",
    "scope": "system",
    "source_metadata": {
      "birth_time": "2025-12-17T17:14:44.272028416Z",
      "gid": 0,
      "hostname": "john-mac",
      "mod_time": "2026-10-19T15:58:00.797931432Z",
      "mode": "0644",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Application Support/com.apple.TCC/TCC.db",
      "size": 81920,
      "uid": 0
    },
    "sudo_join": null,
    "table": "access"
  }
}
```

`tcc_table_row`:

```json
{
  "module": "tcc_sudo",
  "category": "system",
  "collection_id": "5d1c7e42-9a3b-4f08-b6e1-2c47a90d3f15",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-24T09:42:45.797005Z",
  "event_time": "2026-10-24T09:42:45.797005Z",
  "event_time_desc": "collection_time (no last_modified value in this row)",
  "source_path": "/Library/Application Support/com.apple.TCC/TCC.db",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "acquisition": {
      "ancestor_symlinks": [],
      "changed_during_staging": false,
      "components": [
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db",
          "state": "regular"
        },
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db-wal",
          "state": "absent"
        },
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db-shm",
          "state": "absent"
        },
        {
          "path": "/Library/Application Support/com.apple.TCC/TCC.db-journal",
          "state": "absent"
        }
      ],
      "copy_error": "",
      "failure_phase": "",
      "read_path": "staged_copy",
      "refusal_kind": "",
      "refusal_path": "",
      "refusal_target": "",
      "shm_present": false,
      "staged_copy": true,
      "wal_present": false
    },
    "columns": {
      "key": "version",
      "value": 32
    },
    "database_original_length": 81920,
    "database_sha1": "e723e66f737beeb20e91c013775c62931392aebb",
    "evidence_kind": "tcc_table_row",
    "scope": "system",
    "source_metadata": {
      "birth_time": "2025-12-17T17:14:44.272028416Z",
      "gid": 0,
      "hostname": "john-mac",
      "mod_time": "2026-10-19T15:58:00.797931432Z",
      "mode": "0644",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Application Support/com.apple.TCC/TCC.db",
      "size": 81920,
      "uid": 0
    },
    "table": "admin"
  }
}
```

`tcc_scope_outcome`:

```json
{
  "module": "tcc_sudo",
  "category": "system",
  "collection_id": "5d1c7e42-9a3b-4f08-b6e1-2c47a90d3f15",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-10-24T09:42:45.797005Z",
  "event_time": "2026-10-24T09:42:45.797005Z",
  "event_time_desc": "collection_time (scope outcome)",
  "source_path": "/Users/john.doe/Library/Application Support/com.apple.TCC/TCC.db",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "acquisition": {
      "ancestor_symlinks": [],
      "changed_during_staging": false,
      "components": [
        {
          "path": "/Users/john.doe/Library/Application Support/com.apple.TCC/TCC.db",
          "state": "regular"
        },
        {
          "path": "/Users/john.doe/Library/Application Support/com.apple.TCC/TCC.db-wal",
          "state": "absent"
        },
        {
          "path": "/Users/john.doe/Library/Application Support/com.apple.TCC/TCC.db-shm",
          "state": "absent"
        },
        {
          "path": "/Users/john.doe/Library/Application Support/com.apple.TCC/TCC.db-journal",
          "state": "absent"
        }
      ],
      "copy_error": "",
      "failure_phase": "",
      "read_path": "staged_copy",
      "refusal_kind": "",
      "refusal_path": "",
      "refusal_target": "",
      "shm_present": false,
      "staged_copy": true,
      "tables": [
        "access",
        "access_overrides",
        "active_policy",
        "admin",
        "expired",
        "integrity_flag",
        "policies"
      ],
      "wal_present": false
    },
    "database_original_length": 98304,
    "database_sha1": "501d13f8bf36275d381f494cc53775358d7e9210",
    "evidence_kind": "tcc_scope_outcome",
    "grants_emitted": 123,
    "path": "/Users/john.doe/Library/Application Support/com.apple.TCC/TCC.db",
    "rows_skipped": 0,
    "scope": "user",
    "scope_origin": "directory_services",
    "scope_state": "read",
    "table_rows_emitted": 2,
    "tables_read_count": 7,
    "uid": 502,
    "username": "john.doe",
    "username_kind": "directory_services"
  }
}
```

`collection_status`:

```json
{
  "module": "tcc_sudo",
  "category": "system",
  "collection_id": "5d1c7e42-9a3b-4f08-b6e1-2c47a90d3f15",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-24T09:42:45.797005Z",
  "event_time": "2026-10-24T09:42:45.797005Z",
  "event_time_desc": "collection_time (status record)",
  "source_path": "/Library/Application Support/com.apple.TCC/TCC.db",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "accounts_skipped": 86,
    "artifacts_skipped": 50,
    "backpressure_duration_ms": 0,
    "backpressure_events": 0,
    "grants_emitted": 170,
    "homes_skipped": 2,
    "invocation": "/usr/bin/log show --style ndjson --info --debug --end 2026-10-24 09:42:46+0000 --predicate eventType == \"logEvent\" AND process == \"sudo\" AND (eventMessage CONTAINS \"COMMAND=\" OR eventMessage CONTAINS \" : TTY=\" OR eventMessage CONTAINS \" ; TTY=\" OR eventMessage CONTAINS \" : PWD=\" OR eventMessage CONTAINS \" ; PWD=\" OR eventMessage CONTAINS \"(command continued)\")",
    "joins_by_path_count": 0,
    "joins_by_resolved_count": 0,
    "joins_by_user_count": 0,
    "partial": false,
    "query_end": "2026-10-24T09:42:46Z",
    "query_scope": "sudo_commands",
    "queue_capacity": 16,
    "record_type": "collection_status",
    "records_emitted": 226,
    "routed_entries": 0,
    "routed_lines": 1,
    "routed_malformed": 0,
    "routed_trailers": 1,
    "rows_skipped": 0,
    "scope_count": 52,
    "scopes_blocked_count": 0,
    "scopes_integrity_refused_count": 0,
    "scopes_interrupted_count": 0,
    "scopes_malformed_count": 0,
    "scopes_non_regular_refused_count": 0,
    "scopes_partial_count": 0,
    "scopes_read_count": 2,
    "scopes_symlink_refused_count": 0,
    "source_entries": 0,
    "source_issues": [
      {
        "error": "no directory-service account publishes this home, directory owner uid 0",
        "kind": "home_without_account",
        "path": "/Users/_mbsetupuser"
      },
      {
        "error": "these accounts also use this home: daemon",
        "kind": "shared_home",
        "path": "/private/var/root"
      }
    ],
    "source_lines_read": 1,
    "source_malformed": 0,
    "source_reported_count": 0,
    "source_trailers": 1,
    "sudo_attached_count": 0,
    "sudo_commands_emitted": 0,
    "sudo_exits_emitted": 0,
    "sudo_gap_errors": 0,
    "sudo_index_entries_skipped": 0,
    "sudo_index_long_keys_skipped": 0,
    "sudo_line_errors": 0,
    "sudo_notices_emitted": 0,
    "sudo_orphaned_count": 0,
    "sudo_parse_errors": 0,
    "sudo_pending_bound_count": 0,
    "sudo_reassembled_count": 0,
    "sudo_routed_count": 1,
    "sudo_unverified_image_skipped": 0,
    "table_rows_emitted": 4,
    "termination": "completed",
    "unroutable_malformed": 0
  }
}
```

## References

[^1]: [Mac Forensics, TCC Database Forensics: macOS Privacy Permissions](https://www.macforensics.app/en/blog/tcc-database-forensics) - TCC.db locations, the `access` schema, the `auth_value` meaning, the community-documented `auth_reason` meaning, and the `last_modified` meaning.
[^2]: [Fleet, osquery `tcc_access` table](https://fleetdm.com/tables/tcc_access) - the `auth_value` mapping and scope semantics.
[^3]: [Apple, `es_tcc_authorization_reason_t`](https://developer.apple.com/documentation/endpointsecurity/es_tcc_authorization_reason_t) - the authorisation reason enum used for `auth_reason_label`.
[^4]: [Apple, Unified Logging](https://developer.apple.com/documentation/os/logging) - the unified log store.
[^5]: [sudo(8) man page](https://www.sudo.ws/docs/man/sudo.man/) - sudo logs each command that it runs.
[^6]: [Apple Support, Change Privacy & Security settings on Mac](https://support.apple.com/guide/mac-help/change-privacy-security-settings-on-mac-mchl211c911f/mac) - Full Disk Access lets an app read all files, including data from other apps.
[^7]: [Apple, Code Signing Requirement Language](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html) - the `csreq` blob.
[^8]: [sudoers(5), event logging](https://www.sudo.ws/docs/man/sudoers.man/#EVENT_LOGGING) - the sudo log format, the denial reasons, `#0nn` escaping and the `(command continued)` split at `syslog_maxlen`.
[^9]: [sudo source, `lib/eventlog/eventlog.c` (v1.9.17p2)](https://github.com/sudo-project/sudo/blob/v1.9.17p2/lib/eventlog/eventlog.c) - the field order and the split algorithm. The 960-byte default is `MAXSYSLOGLEN` in [`include/sudo_eventlog.h`](https://github.com/sudo-project/sudo/blob/v1.9.17p2/include/sudo_eventlog.h).
