# TCC Privacy Grants

**Category**: system<br>
**Evidence type**: SQLite<br>
**Default paths**: `/Library/Application Support/com.apple.TCC/TCC.db`, `<user home>/Library/Application Support/com.apple.TCC/TCC.db`<br>
**Source code**: `internal/modules/system/tcc_grants.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

macOS stores privacy decisions in system and user TCC databases. This page calls each database a **scope**. An `access` row names a client, privacy service, decision and last change time.[^1][^2]

The decision and reason can suggest user consent, an MDM policy or a system default.[^1][^3] The last change time does not show grant creation or each use of the permission. These records do not prove which permission macOS enforces.

### What Kangal collects

Kangal reads each accessible TCC database and keeps every column returned by its schema. It emits grant records for `access` and `mdm_overrides`, and row records for other tables with simple names.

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

`data.evidence_kind` names the kind, except status, errors and excluded entries use `record_kind`. Run-level `collection_meta` records are separate.

### `tcc_grant`

One row of `access` or `mdm_overrides`. For each row read.

### `tcc_table_row`

One row of any other readable table. For each row read.

### `tcc_scope_outcome`

The result for one scope. Once per scope, after its rows.

### `collection_error`

A source that failed as a whole: a database, `dscl` or the `/Users` listing. For a database, right after its `tcc_scope_outcome`. For `dscl` and `/Users`, before the first scope. The record has the standard shape: `source`, `error` and `path`. `source` is the `source_errors` key: the database path, `dscl` or `/Users`. For a user database, `username` is the scope account name.

### `excluded_entry`

A home or a database that macOS protects. Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects) after EPERM in these steps:

- The no-follow `lstat` of a home in the shared home discovery. `data.path` is the home.
- The no-follow walk of a home before the module opens its database. `data.path` is the path that the walk error names: the home or one of its parent directories.
- The first `lstat` of a database (stage `lstat`), or the read of a database (the failure stage is the `<stage>` in `data.read_error`). `data.path` is the database, or the path that the error names. For a user database, `data.path` is the home when Kangal cannot read the file flags of the entry and the home has the `UF_DATAVAULT` flag.

A path with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. A path with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record has `data.read_error` (`<stage>: <error>`) and `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. After a read failure, the record also has `data.file`, the [file metadata object](../output/record-schema.md#file-metadata-object) of the database from its first `lstat`. `username` is the account of the home or the scope, when there is one.

A home record comes before the first scope. A database record comes right after the `tcc_scope_outcome` of its scope, which has `scope_state` `protected_by_macos`. Such a path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no source issue.

In all other cases, EPERM stays a failure and sets `partial`. A home stays a `home_unreadable` issue. A database scope stays `blocked` or `malformed` with a `collection_error` record. That record also has `data.uf_datavault_error` when Kangal could not read the file flags.

### `collection_status`

The module writes one standard status record as its last record. See [Status record](../output/status-record.md) for the standard fields.

This module adds:

- the scope counts: `scope_count`, `scopes_read_count`, `scopes_partial_errors`, `scopes_blocked_errors`, `scopes_malformed_errors`, `scopes_symlink_refused_skipped`, `scopes_non_regular_refused_skipped`, `scopes_integrity_refused_skipped`, `scopes_interrupted_skipped` and `artifacts_excluded`
- the row counts: `grants_emitted`, `table_rows_emitted` and `rows_skipped`
- the home discovery counts: `accounts_excluded` and `homes_excluded`
- the counts of paths that macOS protects: `data_vaults_excluded` and `protected_by_macos_excluded`

The Field reference describes each counter. A scope that is neither `read`, `absent` nor `protected_by_macos` adds to an `_errors` or `_skipped` counter, so it sets `partial`.

Read `collection_status` first. If `termination` is `completed` and `partial` is `false`, the module read every scope that exists, except the paths that macOS protects. If `partial` is `true`, check the `scopes_*` counters, `source_errors` and `source_issues`. If `termination` is `cancelled` or `failed`, the run ended early. A `collection_error` record names each failed database, a failed `dscl` source, or an unreadable `/Users` listing.

The keys of `source_errors` are:

- `dscl`: the `dscl` failure text.
- `/Users`: the `/Users` listing failure text.
- A database path: the failure text of that scope.
- `context`: the cancel cause, when the run was cancelled with a cause that is not the plain cancellation or deadline error.

Named sources come before database paths. Each entry keeps its full text.

Each `source_issues` entry is one home discovery issue. A record with `evidence_partial: true` sets `partial` through the standard `evidence_partial_emitted` counter. The kinds are:

| `kind` | Meaning | Sets `partial` |
|---|---|---|
| `home_without_account` | A `/Users` folder that no directory-service account publishes. The module still collects its database. | No |
| `shared_home` | Several accounts share one home. Each other account has one issue. The `path` is the home as discovery gives it. The `account` gives the account name when it is known. The `error` text names the account. | No |
| `home_symlink` | A directory-service home that is a symbolic link. The module does not follow it and does not collect its database. | Yes |
| `home_not_directory` | A directory-service home that is not a directory, for example `/dev/null`. The module does not collect its database. | Yes |
| `home_unreadable` | A directory-service home that the no-follow walk could not read. The `error` text holds the walk error. The module does not collect its database. A home that macOS protects is an [`excluded_entry`](#excluded_entry) record instead. | Yes |
| `unlisted_home_symlink` | A `/Users` folder that is a symbolic link. The module does not follow it and does not collect its database. | Yes |

The module counts `/Users/Shared` and entries that are neither a directory nor a symbolic link only in `homes_excluded`. It counts an account without a usable home only in `accounts_excluded`.

## Data formatting

- **Blobs and invalid UTF-8 text**: a cell becomes `{value, hex, base64, length, truncated, sha256}`. The retained forms stop at 4096 bytes. `length` and `sha256` cover the complete bytes. Example: the `csreq` column.[^4]
- **Long text**: a text cell over 4096 bytes becomes `{value, length, truncated, sha256}`.
- **Column names**: the module replaces some column names with the key `<prefix>…[<n> bytes, sha256:<hex>]`. This applies to a name that has more than 4096 bytes or that is not valid UTF-8. If a different column name is the same as this key, the module adds ` [<k>]` to the key. `<k>` is the lowest number from 1 that no other column key uses. `column_names_base64` gives the base64 of the column name in the database for each changed key. Each column keeps its value, and the module sets `evidence_partial: true` on the row.
- **Column names with ` [<k>]`**: the key shows a column name in the database that is the same as a key from the module. Examine the schema. This key is not sufficient to show that a person changed the database.
- **Non-finite numbers and out-of-range dates**: a `REAL` that is NaN or infinite becomes the string `"NaN"`, `"+Inf"` or `"-Inf"`. A date outside years 0 to 9999 becomes an RFC 3339 string. `columns_values` describes each such cell with an RFC 6901 pointer into `columns`.
- **Timestamps**: `last_modified` is Unix seconds. `event_time` is its UTC conversion, and `last_modified_raw` keeps the original value. `last_modified_time` repeats the conversion as a string when the value is an integer. The integer must fall between the first second of year 0 and the last second of year 9999.
- **Timestamp edge values**: a value of 0 gives `1970-01-01T00:00:00Z`. A missing or null value gives the collection time. A value that is not an integer in that range also gives the collection time, and sets `last_modified_error: "out of range"`.
- **Labels**: label fields are convenience values. The raw integer stays in `columns`.
- **Large records**: the module keeps a large record whole. The output writer splits a record over 920 KiB into `evidence_manifest` and `evidence_chunk` records without loss. See [large output records](../guide/output.md#large-output-records).

### Limits

The module has the limits below. Each limit shows in the output when it acts.

| Limit | Value | Effect when reached |
|---|---|---|
| Rows from one database | 4096, across all tables | The module counts later rows in `rows_skipped` and does not read them. The scope is `partial`. |
| Staged component size | 8 MiB for the database and for each sidecar | The module stops staging, and the scope is `malformed`. A computed value past 8 MiB fails its table read. |
| Simple SQLite table name | 128 bytes | The module does not read the table. The scope outcome records that the table name is not a simple SQLite identifier, and the scope is `partial`. |
| Retained cell, column name, table name in an error and envelope source path | 4096 bytes | The module keeps a preview with the length and a digest. A cut cell or column name sets `evidence_partial: true`. The full database path stays in `data`. |
| Encoded record size | 920 KiB | The module does not cut the record. The output writer splits it into chunks. The status record drops issues from the end of `source_issues` instead, and it keeps every other value. |
| Listed source issues | 1,024 entries, and the record size | `source_issues_truncated` is `true`. `source_issue_count` counts every issue. The module still processed each omitted home. |
| `dscl` run time | 5 seconds | `dscl` is a failed source, and the filesystem fallback runs. |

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

Start time of the collection run. Every record of one run has the same value. The status and `collection_error` records also use this time as `event_time`.

### `hostname`

**Source:** Derived

Host name that Kangal recorded for the run. It is the same on every record.

### `username`

**Source:** Directory services

Scope account name for grant, row and outcome records. Empty for the system scope, an unresolved account and an unlisted home. The scope account name on the `collection_error` record of a user database. Empty for the status record and for the other `collection_error` records. Cut to 4096 bytes.

### `source_path`

**Source:** Derived

Scope database path. The system database path on the status record. The failed path on a `collection_error`: the database path, `/usr/bin/dscl` or `/Users`. Cut to 4096 bytes, except on a `collection_error`.

### `event_time`

**Source:** Derived

Time of the evidence. See the table below.

| Kind | `event_time` | `event_time_desc` |
|---|---|---|
| `tcc_grant`, `tcc_table_row` | `last_modified` as UTC. This is the last row change, not grant creation. | `TCC <table> row last_modified (last row change, not grant creation)` |
| Same, no usable value | Collection time. | `collection_time (no last_modified value in this row)` or `collection_time (last_modified is not integer Unix seconds in the encodable range, raw value kept in last_modified_raw)` |
| `tcc_scope_outcome` | Collection time. | `collection_time (scope outcome)` |
| `collection_error` | Collection time. | `collection_time (source error)` |
| `collection_status` | Collection time. | `collection_time (status record)` |

### `event_time_desc`

**Source:** Derived

Names the source of `event_time`.

### `data.evidence_kind`

**Source:** Derived

Kind of a TCC row or scope outcome. See Record kinds.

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
| `csreq` | `access.csreq` | Code signing requirement blob that binds the grant to a signing identity.[^4] |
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

TCC rows: `true` when a cell was truncated or a column name was replaced.

### `data.file`

**Source:** `fstatat` of the database file

The [file metadata object](../output/record-schema.md#file-metadata-object) of the database file, with source `fstatat`. On TCC rows. On a scope outcome, only when the database file itself is a symbolic link: the object of the link, with `symlink_target` (the `readlink` text) or `symlink_target_error`. The module does not follow the link. On an `excluded_entry` record of a database that macOS protects after a read failure, the object from the first `lstat`.

### `data.acquisition`

**Source:** Derived

How the database was read. Included on TCC rows and scope outcomes when acquisition started. Rows omit the `tables` key.

To read a TCC database, the process that runs Kangal needs Full Disk Access.[^5] The module observes the database and its `-wal`, `-shm` and `-journal` files. It does not follow links. It refuses a symbolic link or a non-regular file anywhere on the path, and it records the refusal.

After these checks, the module copies each file into a private directory and opens the copy read-only. A file that changes identity during the copy gives an `integrity_refused` scope. A file that changes size during the copy sets `changed_during_staging`, and the scope is `partial`.

Each staged file adds `<file>_sha1` and `<file>_original_length` to the `tcc_grant`, `tcc_table_row` and `tcc_scope_outcome` records. `<file>` is `database`, `wal`, `shm` or `journal`. The values describe the copied bytes, also when the file changed during staging. A file that was absent, refused or not copied adds no key.

The staged copy is not an atomic snapshot. A concurrent writer can change it during collection.

`acquisition` is absent when the module did not start to read the files. This happens in these cases:

- The scope is `absent`.
- The first `lstat` fails, and the scope is `blocked` or `protected_by_macos`.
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

TCC grants only. The values 0 to 13 map to `none`, `error`, `user_consent`, `user_set`, `system_set`, `service_policy`, `mdm_policy`, `service_override_policy`, `missing_usage_string`, `prompt_timeout`, `preflight_unknown`, `entitled`, `app_type_policy` and `prompt_cancel`. Another integer gives `unmapped (auth_reason <n>)`. `unmapped (non-integer auth_reason)` when the cell is not an integer. `unavailable (no auth_reason column in this schema)` when the cell is absent or NULL.

The `auth_value` labels come from the Fleet mapping. The `auth_reason` labels come from Apple's `es_tcc_authorization_reason_t`. Apple publishes that enum for EndpointSecurity events. Its match to `TCC.db` integers is community-correlated.[^2][^3]

### `data.client_type_label`

**Source:** `columns.client_type`

TCC grants only: `bundle_id` (0), `absolute_path` (1), or `unmapped (client_type <n>)` for another integer. `unmapped (non-integer client_type)` when the cell is not an integer. `unavailable (no client_type value)` when the cell is absent or NULL.

### `data.path`

**Source:** Derived

Complete database path on a scope outcome or database error. A discovery error uses `/usr/bin/dscl` or `/Users`. On an `excluded_entry` record, the path that macOS protects.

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
- `protected_by_macos`: the first `lstat` or the read gave EPERM, and macOS protects the database (see [`excluded_entry`](#excluded_entry)). `errors` keeps the error text.

A scope in the `blocked`, `malformed` or refused state also gets a `collection_error` record. An `interrupted` scope gets one when a read error came first. The `read`, `partial` and `absent` states get none. A `protected_by_macos` scope gets an `excluded_entry` record and no `collection_error` record.

### `data.grants_emitted`

**Source:** Derived

Number of `tcc_grant` rows emitted. A scope outcome gives its scope count. Status gives the total. A failed scope gives a lower bound.

### `data.table_rows_emitted`

**Source:** Derived

Number of `tcc_table_row` rows emitted. A scope outcome gives its scope count. Status gives the total. A failed scope gives a lower bound.

### `data.rows_skipped`

**Source:** Derived

Rows past the 4096-row limit for one database. A scope outcome gives its scope count. Status gives the total. The module does not read these rows, and the scope is `partial`. On the status record, a value above 0 sets `partial`.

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

The module walks to each directory-service home before it opens a database, and it does not follow links. It does not follow a home that is a symbolic link. It asks `os/user` for a name to find the directory owner of an unlisted or unusable-UID home. It also asks `os/user` for the `owner_user` and `owner_group` of each database file. It deduplicates databases by cleaned path text in the `/private` form, so `/var/root` and `/private/var/root` are one scope. Case variants of one folder can still appear as two scopes.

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

### `data.errors`

**Source:** Derived

Scope outcome: Every error for the scope. Present when there is one. Examples are `table <name>: <error>` and `<n> rows past the 4096-row limit were not emitted`. Another example is `a component changed during staging, so the staged copy may be torn`.

### `data.record_kind`

**Source:** Derived

`collection_status`, `collection_error` or `excluded_entry`.

### `data.source`

**Source:** Derived

Collection error: The failed source, which is also its `source_errors` key: the database path, `dscl` or `/Users`.

### `data.error`

**Source:** Derived

Collection error: Error text. For a database it repeats the scope failure from `errors`, and `source_errors` holds the same text. When every table failed, `. ` separates the table errors in the text.

### `data.scope_count`

**Source:** Derived

Status: Scopes attempted.

### `data.scopes_read_count`

**Source:** Derived

Status only. Number of scopes in the `read` state.

### `data.scopes_partial_errors`

**Source:** Derived

Status only. Number of scopes in the `partial` state. A value above 0 sets `partial`.

### `data.scopes_blocked_errors`

**Source:** Derived

Status only. Number of scopes in the `blocked` state. A value above 0 sets `partial`.

### `data.scopes_malformed_errors`

**Source:** Derived

Status only. Number of scopes in the `malformed` state. A value above 0 sets `partial`.

### `data.scopes_symlink_refused_skipped`

**Source:** Derived

Status only. Number of scopes in the `symlink_refused` state. A value above 0 sets `partial`.

### `data.scopes_non_regular_refused_skipped`

**Source:** Derived

Status only. Number of scopes in the `non_regular_refused` state. A value above 0 sets `partial`.

### `data.scopes_integrity_refused_skipped`

**Source:** Derived

Status only. Number of scopes in the `integrity_refused` state. A value above 0 sets `partial`.

### `data.scopes_interrupted_skipped`

**Source:** Derived

Status only. Number of scopes in the `interrupted` state. A value above 0 sets `partial`.

### `data.artifacts_excluded`

**Source:** Derived

Status: Scopes with no database (`absent`). It does not set `partial`.

### `data.accounts_excluded`

**Source:** Directory services

Status: Accounts that are not homes. These accounts have no home value, a `/var/empty` home in either spelling, a relative home, or a home that does not exist. It does not set `partial`.

### `data.homes_excluded`

**Source:** `/Users` listing

Status: `/Users/Shared` and `/Users` entries that are neither a directory nor a symbolic link. Always present. It does not set `partial`.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Derived — home discovery and database reads

Status only. Counts of homes and databases that macOS protects. `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. Always present. They do not set `partial`. See [`excluded_entry`](#excluded_entry).

### `data.read_error`

**Source:** Derived

Excluded entry: the EPERM error of the protected path, as `<stage>: <error>`.

### `data.uf_datavault`

**Source:** File flags from the listing of the parent directory

Excluded entry: `true` when the path has the `UF_DATAVAULT` flag, `false` when it has no flag. `null` when Kangal could not read the file flags.

### `data.uf_datavault_error`

**Source:** Derived

Why Kangal could not read the file flags after EPERM. Included on an `excluded_entry` record, and on a database `collection_error` record, only when the flags lookup failed.

## Join with sudo_history

Join the records at query time. Use these rules.

- Join `client` of a `tcc_grant` record that has `client_type` 1 to `command_path`, `command_path_decoded` or `command_path_resolved` of a [`sudo_history`](../execution/sudo_history.md) record. Use `command_path_decoded` when the client path has a space, because sudo 1.9.13 and later log a space as `#040`.
- Use only `sudo_history` records that have `evidence_kind` `sudo_command`. Exit, rejection and unparsed records do not show a command run.
- Do not use a sudo record that has `parse_ambiguous`, `process_image_unverified` or a `sudo_fields.CHROOT` value. A forged line can cause these.
- Compare only absolute paths that have no `..` component.
- Join `username` only when it is not empty. A system-scope grant has an empty `username`.

When you sort the grant time (`last_modified`, shown as `event_time`) and the sudo `event_time` together, a grant followed by a sudo event shows the order of the two. A match does not prove that the granted binary ran.

## Retention period

TCC databases keep a row until a reset such as `tccutil reset` removes it. <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

## Example output

The records below are anonymised live output. They come from a root run with Full Disk Access on macOS 26.6.2, with this module alone. The status record lists both of its source issues.

`tcc_grant`:

```json
{
  "module": "tcc_grants",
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
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-10-19T15:58:00.797931432Z",
      "accessed_time_raw": "1792425480.797931432",
      "birth_time": "2025-12-17T17:14:44.272028416Z",
      "birth_time_raw": "1765991684.272028416",
      "changed_time": "2026-10-19T15:58:00.797931432Z",
      "changed_time_raw": "1792425480.797931432",
      "device": 16777234,
      "flags": 0,
      "gid": 0,
      "inode": 6924407,
      "link_count": 1,
      "logical_size": 81920,
      "mode": 33188,
      "modified_time": "2026-10-19T15:58:00.797931432Z",
      "modified_time_raw": "1792425480.797931432",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Application Support/com.apple.TCC/TCC.db",
      "source": "fstatat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "last_modified_raw": 1771861186,
    "last_modified_time": "2026-02-23T15:39:46Z",
    "scope": "system",
    "table": "access"
  }
}
```

`tcc_table_row`:

```json
{
  "module": "tcc_grants",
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
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-10-19T15:58:00.797931432Z",
      "accessed_time_raw": "1792425480.797931432",
      "birth_time": "2025-12-17T17:14:44.272028416Z",
      "birth_time_raw": "1765991684.272028416",
      "changed_time": "2026-10-19T15:58:00.797931432Z",
      "changed_time_raw": "1792425480.797931432",
      "device": 16777234,
      "flags": 0,
      "gid": 0,
      "inode": 6924407,
      "link_count": 1,
      "logical_size": 81920,
      "mode": 33188,
      "modified_time": "2026-10-19T15:58:00.797931432Z",
      "modified_time_raw": "1792425480.797931432",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Application Support/com.apple.TCC/TCC.db",
      "source": "fstatat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "scope": "system",
    "table": "admin"
  }
}
```

`tcc_scope_outcome`:

```json
{
  "module": "tcc_grants",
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
  "module": "tcc_grants",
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
    "accounts_excluded": 86,
    "artifacts_excluded": 50,
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "grants_emitted": 170,
    "homes_excluded": 2,
    "partial": false,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 226,
    "rows_skipped": 0,
    "scope_count": 52,
    "scopes_blocked_errors": 0,
    "scopes_integrity_refused_skipped": 0,
    "scopes_interrupted_skipped": 0,
    "scopes_malformed_errors": 0,
    "scopes_non_regular_refused_skipped": 0,
    "scopes_partial_errors": 0,
    "scopes_read_count": 2,
    "scopes_symlink_refused_skipped": 0,
    "source_issue_count": 2,
    "source_issues": [
      {
        "error": "no directory-service account publishes this home, directory owner uid 0",
        "kind": "home_without_account",
        "path": "/Users/_mbsetupuser"
      },
      {
        "account": "daemon",
        "error": "another account uses this home, so Kangal collects it once, for that account, and not again for daemon",
        "kind": "shared_home",
        "path": "/var/root"
      }
    ],
    "table_rows_emitted": 4,
    "termination": "completed"
  }
}
```

## References

[^1]: [Mac Forensics, TCC Database Forensics: macOS Privacy Permissions](https://www.macforensics.app/en/blog/tcc-database-forensics) - TCC.db locations, the `access` schema, the `auth_value` meaning, the community-documented `auth_reason` meaning, and the `last_modified` meaning.
[^2]: [Fleet, osquery `tcc_access` table](https://fleetdm.com/tables/tcc_access) - the `auth_value` mapping and scope semantics.
[^3]: [Apple, `es_tcc_authorization_reason_t`](https://developer.apple.com/documentation/endpointsecurity/es_tcc_authorization_reason_t) - the authorisation reason enum used for `auth_reason_label`.
[^4]: [Apple, Code Signing Requirement Language](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html) - the `csreq` blob.
[^5]: [Apple Support, Change Privacy & Security settings on Mac](https://support.apple.com/guide/mac-help/change-privacy-security-settings-on-mac-mchl211c911f/mac) - Full Disk Access lets an app read all files, including data from other apps.
