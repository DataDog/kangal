# Chrome Notifications

**Category**: Browser<br>
**Evidence type**: JSON (Preferences), LevelDB WAL logs and SSTables (Platform Notifications)<br>
**Default paths** (Kangal scans them for each Chrome-family variant: Chrome, Chrome Canary, Chrome Beta and Chromium):

- `~/Library/Application Support/Google/Chrome/[Profile]/Preferences`
- `~/Library/Application Support/Google/Chrome/[Profile]/Platform Notifications/*.log`
- `~/Library/Application Support/Google/Chrome/[Profile]/Platform Notifications/*.ldb`
- `~/Library/Application Support/Google/Chrome Canary/[Profile]/Preferences`
- `~/Library/Application Support/Google/Chrome Canary/[Profile]/Platform Notifications/*.log`
- `~/Library/Application Support/Google/Chrome Canary/[Profile]/Platform Notifications/*.ldb`
- `~/Library/Application Support/Google/Chrome Beta/[Profile]/Preferences`
- `~/Library/Application Support/Google/Chrome Beta/[Profile]/Platform Notifications/*.log`
- `~/Library/Application Support/Google/Chrome Beta/[Profile]/Platform Notifications/*.ldb`
- `~/Library/Application Support/Chromium/[Profile]/Preferences`
- `~/Library/Application Support/Chromium/[Profile]/Platform Notifications/*.log`
- `~/Library/Application Support/Chromium/[Profile]/Platform Notifications/*.ldb`

**Source code**: `internal/modules/browser/chrome/notifications.go`, `internal/modules/browser/chrome/leveldb.go`, `internal/modules/browser/chrome/leveldb_table.go`, `internal/modules/browser/chrome/notifications_proto.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Chrome stores notification permissions and interaction counts in `Preferences`. It stores platform notification data in LevelDB. Attackers can use notification subscriptions for popups.[^nviso] These records do not show all previous permission changes.

### What Kangal collects

Kangal collects permission settings, interaction counts, raw content settings and the LevelDB entries of the `Platform Notifications` store.[^database] It reads the entries of the WAL logs (`.log`) and the SSTables (`.ldb`). It keeps deletion entries. Kangal reports the source and parsing gaps that it finds. A missing record does not prove missing activity.

## Record kinds

These kinds use `data.record_kind`.

### `permission`

One record per origin with a permission entry in `Preferences`. Kangal merges matching interaction data into the record.

### `interaction`

One record per origin found only in `notification_interactions`, without an explicit permission entry.

### `content_settings`

When the profile's `content_settings` tree has data, Kangal emits one additional record of this kind. `data.content_settings` keeps notification-scoped entries.

### `parser_diagnostic`

This kind reports items that Kangal read but could not fully parse. The record keeps their raw values. These items are:

- A `Preferences` file that does not parse as JSON.
- Wrong-type `Preferences` subtrees and entries.
- Malformed WAL entries.
- SSTable blocks or entries that do not decode.

When Kangal could not read all of a `Preferences` file, this record keeps the bytes that Kangal read. The record comes after the `collection_error` record of the file. If Kangal read no bytes, only the `collection_error` record occurs.

A WAL log or an SSTable can stop its parse after it gave records. For such a file, a record with `status = "platform_log_parse_aborted"` or `status = "sstable_parse_aborted"` keeps the count and the file data.

### `collection_error`

One record for each whole source that Kangal could not safely open, read or parse. A source is a Chrome variant directory, a profile directory or a `Preferences` file. It can also be a `Platform Notifications` directory, a WAL log or an `.ldb` SSTable. Refer to [`collection_error` records](#collection_error-records) in the field reference.

### `excluded_entry`

One record for each symlinked profile directory. Kangal does not follow profile symlinks, so the profile is out of scope by design. Kangal also writes one record for each artifact path that is a symbolic link: `Preferences`, the `Platform Notifications` directory, a `.log` WAL file or an `.ldb` file. When `Preferences` is a link, Kangal still reads the `Platform Notifications` store of the profile. Refer to [`excluded_entry` records](#excluded_entry-records) in the field reference.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The open of a Chrome variant directory, for example `~/Library/Application Support/Google/Chrome`. `data.read_error` is `chrome_variant_directory_open: <error>`. The record keeps `data.file`, `data.status` and `data.chrome_variant`.

`data.path` is the denied path. If Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. It is `null` when Kangal could not read the file flags, and `data.uf_datavault_error` then gives the cause. `username` is the user of the home, as on the other records of the module. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags. A listing that fails after the open also stays a `collection_error` record.

### `DATA`

One record per DATA notification entry in a LevelDB WAL log or SSTable. When Kangal can parse the protobuf value, a write includes the stored notification content.

### `RESOURCES`

One record per RESOURCES entry in a LevelDB WAL log or SSTable. These records keep the LevelDB key identity and raw key metadata.

### Other parsed WAL prefixes

The key parser can keep other parsed prefix strings as `data.record_kind` values. These records keep key identity and raw values.

### `collection_status`

The module writes the standard [status record](../../output/status-record.md) as its last record.

This module adds:

- `profiles_count`: profile directories that the module processed. A
  symlinked profile directory does not count.
- `profiles_excluded`: symlinked profile directories that the module does not
  follow. Each one has an `excluded_entry` record.
- `symlinks_excluded`: artifact paths that are symbolic links. Kangal does not
  follow them, by design. Each one has an `excluded_entry` record. This count
  does not set `partial`.
- `read_errors`: sources that the module could not open, read or parse. Each
  one has a `source_errors` entry under its path. A source without records
  also has a `collection_error` record. A value above 0 sets `partial`.
- `preferences_unparsed_count`: `Preferences` files that do not parse as JSON.
  The `parser_diagnostic` record keeps all raw bytes, so the value does not
  set `partial`.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

## Data formatting

### Source access and profile metadata

The collector opens each Chrome profile directory relative to the verified Chrome variant directory. It opens `Preferences` and `Platform Notifications` relative to that pinned profile directory. It opens WAL log and SSTable children relative to the verified `Platform Notifications` directory, with `O_NOFOLLOW`. Thus, the collector does not follow final path components. It also does not open profile-relative artifacts again through absolute paths that can change.

The collector also reads Chrome profile metadata (display name, Google account email, GAIA ID) from the same `Preferences` file. It adds the metadata to each profile-scoped record as `data.chrome_profile`. `collection_error` and `excluded_entry` records also have `data.chrome_profile`, with the metadata that Kangal knew when the source failed. A `collection_error` record of a Chrome variant directory has `data.chrome_variant` instead.

### WAL log and SSTable records

LevelDB writes new entries to the WAL log (`.log`) first. Later, it moves them to SSTables (`.ldb`) and starts a new log. Thus, a store can have notification entries in both file types. Kangal reads all of them with the same key and value decoders. The records of both file types have the same shape:

- `source_path` is the `.log` or `.ldb` file that has the entry.
- `data.source_format` is `wal` for a WAL log entry and `sstable` for an SSTable entry.
- `data.ldb_op` is `write` for a value entry and `delete` for a deletion entry (a tombstone).
- `data.ldb_seq` is the LevelDB sequence number of the entry. A higher number is a newer change.
- An SSTable record also has `data.block_offset` (the file offset of the data block) and `data.entry_offset` (the offset of the entry in the decompressed block).

A deletion entry is evidence: it shows that Chrome removed the notification after it stored it. Kangal keeps each deletion as a record with the key fields and no content fields.

Kangal does not merge or remove duplicate keys. When the same key is in a WAL log and in an SSTable, or more than one time in one file, Kangal writes one record for each entry. Use `data.ldb_seq` to put the changes of one key in sequence.

Kangal reads an SSTable only through the file descriptor of its safe open (`O_NOFOLLOW`). It does not open the LevelDB database, and it does not write to the store. It does not create `LOCK`, `LOG` or `MANIFEST` files. It reads one block at a time. It verifies the CRC32C of each block and decompresses Snappy blocks. The SSTable filter block has no entries, so Kangal does not read it.

**Partial rule for SSTables.** A fully read SSTable does not set `partial`. Kangal handles bad SSTable data as follows:

- A data block with a bad CRC32C, a decompression failure or an unknown compression type gives a `parser_diagnostic` record. The record has all raw block bytes in `raw`.
- A bad entry in a block gives a `parser_diagnostic` record with `status = "malformed_block_entry"`. The record has all raw bytes from that entry to the end of the entries. The entries before the bad entry stay.
- In these two cases, Kangal continues with the next block. The records do not set `evidence_partial`, because they keep all raw bytes of the bad data. The same rule applies to a WAL `crc_mismatch` record.
- A block handle outside the file gives `block_handle_out_of_range` with no raw bytes and `evidence_partial = true`.
- If Kangal cannot read the footer or index block of an SSTable, it writes a `collection_error` record with the status `sstable_unreadable`. That record keeps all bytes of the file in `raw_table`.
- If the index has the same block handle more than one time, Kangal parses that block one time. It writes one `parser_diagnostic` record with `status = "duplicate_block_handle"` and the number of repeats in `error`. This record does not set `evidence_partial`, because no entry is lost.
- A read error after some records gives a `source_errors` entry and a `parser_diagnostic` record with `status = "sstable_parse_aborted"`.

### Timestamp storage

Chrome stores these protobuf timestamps as Windows-epoch microseconds.[^conversion] The proto name `creation_time_millis` is misleading; Kangal keeps its output name `creation_time`.

### Binary value formatting

**Artifact:** LevelDB keys, protobuf bytes, and diagnostic raw bytes

While the record has exact-output budget, small binary fields use `value`, `hex`, `base64` and `length`.
`hex` and `base64` keep exact bytes. Invalid UTF-8 can become replacement characters in the JSON text under `value`. For larger fields, or after a record uses its exact-output budget, Kangal does not include duplicate `value` and `hex` fields.
It includes exact `base64`, full `length`, full-content `sha1`, `exact_bytes_preserved = true` and `exact_encoding = "base64"`.
The base64 text gives the exact bytes. Budget-exhausted fields include `format_reason = "record_exact_output_budget_exhausted"` and `exact_output_budget_bytes`.

These rules apply to resource blobs, `data_payload`, unknown protobuf raw bytes and parser-error raw bytes. They also apply to the diagnostic fields `raw`, `raw_fragment`, `raw_current` and `raw_value`. Oversized protobuf text fields use the same exact base64 form with `encoding = "utf-8"`, and Kangal does not emit an unbounded string.

When Kangal read all bytes of the Preferences file, diagnostic `raw_preferences` uses the same exact formatting. When the read of the Preferences file failed, the collector emits the bytes that it read. `length` is then the full known file size. The object also has `captured_length`, `captured_sha1`, `truncated = true`, `base64_truncated = true`, `exact_bytes_preserved = false`, `exact_encoding = "base64_prefix"` and `capture_reason`.

**Empty results**

A zero-record profile can have empty notification settings. Possible explanations are no previous prompt or removed settings. The records alone cannot show which history is correct. A warning about zero records does not show successful or full collection. Read the diagnostics and module status before you interpret missing records.

**content_settings collection conditions**

When the profile's `content_settings` tree has data, Kangal emits one additional record of this kind.
`data.content_settings` keeps notification-scoped entries. `data.out_of_scope_content_settings` keeps other content-settings subtrees.

**parser_diagnostic collection conditions**

This kind reports items that Kangal read but could not fully parse.
For Preferences, it reports a file that does not parse as JSON (`json_parse_failed`, with all raw bytes). It also reports a file with a failed read (`read_failed`), when Kangal read some bytes of the file. The record keeps those bytes. The file also has a `collection_error` record.
It also reports notification subtrees with an incorrect JSON type. Recoverable raw values and status fields identify the evidence limits.
WAL log and SSTable diagnostics can use `ldb_op = "malformed"`, as well as `write` or `delete`.

**collection_error collection conditions**

A whole source that failed. An SSTable whose footer or index block Kangal cannot read is a failed source (`sstable_unreadable`).

A WAL log or an SSTable can give records before its parse error. Such a file has a `source_errors` entry and no `collection_error` record, and its records stay. It also has a `parser_diagnostic` record with `status = "platform_log_parse_aborted"` or `status = "sstable_parse_aborted"`. That record has `records_emitted_before_error`, the file data and `evidence_partial = true`.

Kangal skips entries of a Chrome variant directory that are not directories or symlinks, and writes no record for them.

**excluded_entry collection conditions**

A symlinked profile directory. `path` is the path of the symlink. The record also keeps the Chrome variant directory that has the symlink.

An artifact path that is a symbolic link: `Preferences`, the `Platform Notifications` directory, a `.log` WAL file or an `.ldb` file. `path` is the path of the link, and `file.symlink_target` is its target.

The directory listing or an earlier probe can see a path as a file that is not a link, and the open can then see it as a link. Kangal does not exclude such a path. It gives a `collection_error` record whose `integrity_issues` have `opened_file_mismatch`. A symbolic link can change after the `Lstat` and before Kangal reads its target. Such a link gives the same `collection_error` record, with `status: opened_file_mismatch`. The same rule applies to a `Preferences` link that changes while Kangal finds the profiles.

Kangal runs the `Lstat` and the `Readlink` of a path relative to the open parent directory, as it does the open. Thus, the link in the record is the link that the open saw. The directory listing can be old, so Kangal runs `Lstat` again on a `.log` file that the listing shows as a link. When the path is not a link now, Kangal opens and reads it as a regular file.

A symbolic link at the Chrome variant directory is not an artifact path. It gives a `collection_error` record.

**DATA collection conditions**

One record per DATA notification entry in a LevelDB WAL log or SSTable.
When Kangal can parse the protobuf value, a write includes the stored notification content.
A delete keeps the key, operation, sequence, origin and URL, and has no content fields.
When matching Preferences permission and interaction data exists, Kangal merges it into the record.
For the event time, Kangal uses the first available value of these:

1. The protobuf notification timestamp.
2. The creation time.
3. The modification time of the WAL log or SSTable.

**RESOURCES collection conditions**

One record per RESOURCES entry in a LevelDB WAL log or SSTable. These records keep the LevelDB key identity and raw key metadata.
They can contain decoded resource bytes without user-visible notification text.
When matching Preferences permission and interaction data exists, Kangal merges it into the record. The event time is the modification time of the WAL log or SSTable.

**Other parsed WAL prefixes collection conditions**

The key parser can keep other parsed prefix strings as `data.record_kind` values.
These records keep key identity and raw values. A write with a value has `value_parse_status: "unsupported_record_type"`.
They use the modification time of the WAL log or SSTable. Kangal can also attach matching Preferences permission and interaction data.

**SSTable collection conditions**

Kangal reads each regular `.ldb` file and writes one record for each entry, as for a WAL log entry. The [WAL log and SSTable records](#wal-log-and-sstable-records) section gives the source fields and the partial rule.
A final-component symlink at an `.ldb` path gives an `excluded_entry` record and no target metadata. Another `.ldb` path that is not a regular file gives a `collection_error` record.

**collection_status collection conditions**

The module writes the status record on completion, on a stream error and on
cancellation. After a callback failure, the module does not call the callback
again, so no status record follows. The status record has no `source_path`,
`data.source` or `data.chrome_profile`. These values do not prove full parsing
or full source coverage.

## Field reference

### `module`


**Source:** Kangal envelope

Module identifier: `chrome_notifications`.

### `category`


**Source:** Kangal envelope

Module category: `browser`.

### `collection_id`


**Source:** Kangal envelope

Identifier for this collection. It can be empty without a collection context.

### `hostname`


**Source:** Kangal envelope

Host name for the collection.

### `username`


**Source:** Kangal envelope

User name from the home directory path that contains the profile, also on `excluded_entry` records. The user name does not identify an actor. Module status uses an empty string.

### `collected`


**Source:** Kangal envelope

Record collection time in UTC RFC3339Nano.

### `event_time`

**Source:** Kangal envelope

Timestamp of the last permission change for the origin. Kangal converts it from a Chrome microsecond timestamp (microseconds since 1601-01-01) to RFC3339 UTC.

When `last_modified` is absent or zero, Kangal uses the `Preferences` file mtime.

For interaction-only records, Kangal uses the `last_modified` from `notification_interactions`.

For platform notification records, Kangal uses the first available value of these: the protobuf `NotificationData.timestamp`, the protobuf creation time, then the LevelDB WAL file mtime.

Kangal parses the Chrome microsecond timestamp one time from the artifact and uses that value for `event_time`. Thus, derived fields cannot differ because of a second parse.

### `event_time_desc`

**Source:** Kangal envelope

Label describing `event_time`:

- `"notification permission last modified"`: for records with a permission entry
- `"notification interaction last modified"`: for interaction-only records
- `"preferences file mtime"`: for raw `content_settings` and readable Preferences diagnostic records
- `"platform notification timestamp"`: for platform records with a protobuf notification timestamp
- `"platform notification creation time"`: for platform records with only protobuf creation time
- `"platform notification log mtime"`: for platform records or diagnostics that fall back to WAL log mtime
- `"platform notification SSTable mtime"`: for platform records or diagnostics that fall back to SSTable mtime
- `"collection time"`: for a Preferences diagnostic record when the file mtime could not be determined
- `"collection_time (source error)"`: for `collection_error` records
- `"collection_time (excluded entry)"`: for `excluded_entry` records

### `tool`


**Source:** Kangal envelope

Tool name: `kangal`.

### `tool_version`


**Source:** Kangal envelope

Kangal build version, or `dev`.

### `source_path`

**Source:** Kangal envelope

Artifact path.

### `data`

**Source:** Kangal

Record fields.

When they exist, `raw_entry` keeps the source `setting` and `last_modified` keys. `raw_interaction_entry` keeps the matching interaction entry. `interactions[].raw_counts` keeps `display_count`, `click_count` and other source counters. The same rule applies inside `permission.interactions[]`.

`content_settings` keeps notification/push keys and `permission_actions`, including keys inside `exceptions`. `out_of_scope_content_settings` keeps the other siblings. Each source container keeps other source keys verbatim. Kangal does not assign meanings to unknown source keys.

### `data.source`


**Source:** Kangal routing

Source identifier: `preferences` for Preferences records, or `platform_notifications` for platform notification records. Module status has no source field.

### `data.record_kind`


**Source:** Kangal routing

Record shape. The module uses `permission`, `interaction`, `content_settings`, `parser_diagnostic`, `collection_error`, `excluded_entry` and `collection_status`. The [status record](../../output/status-record.md) section gives the `collection_status` fields.

Platform entries keep their parsed prefix, including `DATA` for notification content and `RESOURCES` for resource bytes. Other parsed key prefixes can also occur.

### `data.chrome_profile`


**Source:** Preferences plus discovery

Profile context on profile-scoped records. This object is missing before profile discovery and on module status. If Preferences is unreadable or invalid, optional identity fields can be unavailable.

### `data.chrome_profile.directory`


**Source:** Profile discovery

Profile directory name, such as `Default` or `Profile 1`. Included on every profile-scoped record.

### `data.chrome_profile.browser`


**Source:** Profile discovery

Chrome-family browser variant, such as `Chrome` or `Chromium`. Included on every profile-scoped record.

### `data.chrome_profile.name`


**Source:** Preferences profile/account_info

Profile display name, or the first Google account full name when the profile name is empty. Missing when blank or unavailable.

### `data.chrome_profile.email`


**Source:** Preferences profile/account_info

First Google account email address from Preferences. Missing when blank or unavailable.

### `data.chrome_profile.gaia_id`


**Source:** Preferences profile/account_info

First Google account GAIA identifier from Preferences. Missing when blank or unavailable.

### `data.status`

**Source:** Kangal diagnostic

Status code of a diagnostic record. The conditions for each path apply.

Diagnostic records use `record_kind = "parser_diagnostic"`. They keep the parser status for these cases:

- Malformed `Preferences`. `raw_preferences` holds all the bytes when the JSON did not parse. After a read failure, it holds the bytes that Kangal read.
- Wrong-type Preferences subtrees: `unexpected_json_type` with `json_path`, `expected`, `raw_type` and `raw`.
- Malformed permission settings: `setting_parse_status`, `setting_raw_type` and `setting_raw`.
- Unparseable platform-notification keys, and short or malformed WriteBatch payloads.
- CRC-mismatched physical WAL records: `crc_mismatch`, with the raw WAL record bytes.
- Trailing partial WAL headers (`trailing_partial_header`) and empty-key deletions.
- A WAL log whose parse stopped after it gave records. The record has `platform_log_parse_aborted`, `records_emitted_before_error`, `file` (with `stat_error` when the entry stat failed) and `evidence_partial = true`.
- SSTable data blocks that do not decode: `block_checksum_mismatch`, `block_decompress_failed`, `unknown_block_compression` or `block_handle_out_of_range`, with all raw block and trailer bytes in `raw` when Kangal read them. Only `block_handle_out_of_range`, which has no raw bytes, has `evidence_partial = true`.
- SSTable block handles that the index repeats: `duplicate_block_handle`, with `block_offset` and the number of repeats in `error`. Chrome does not write repeated handles.
- SSTable entries that do not decode: `malformed_block_entry`, `short_internal_key` or `unknown_value_type`, with the raw bytes in `raw` and `raw_value`.
- An SSTable whose parse stopped after it gave records: `sstable_parse_aborted`, with the same fields as `platform_log_parse_aborted`.

The fields depend on what Kangal could recover. Common fields are `status`, `error`, `path`, `file`, `json_path`, `raw_type`, `source_format`, `ldb_op`, `ldb_seq`, `batch_offset` (WAL logs), `block_offset` and `entry_offset` (SSTables). Others are `key`, `raw_preferences`, `raw_preferences_capture_status`, `raw_preferences_capture_bytes`, `raw_preferences_capture_error`, `raw_value`, `raw`, `raw_fragment`, `raw_current` and `integrity_issues`.

### `collection_error` records

One record for each whole source that failed. The record has the shape of the shared [`collection_error` record](../../output/status-record.md). `source_path`, `data.source` and `data.path` are the path of the failed source. The status record has a `source_errors` entry under the same path.

| Field | Content |
|-------|---------|
| `data.record_kind` | `collection_error` |
| `data.source` | Path of the failed source |
| `data.path` | Path of the failed source |
| `data.error` | `<stage>: <status>: <error text>`, then `; mode <mode>` and `; integrity issues: <list>` when they are known. The stage is `chrome_variant_directory_open`, `chrome_variant_directory_read`, `profile_directory_open`, `preferences_probe`, `preferences`, `platform_directory_open`, `platform_directory_read`, `platform_log_open`, `platform_log`, `platform_notifications`, `preference_notifications`, `sstable_stat`, `sstable_open` or `sstable`. The status is `stat_failed`, `open_failed`, `non_regular_file`, `integrity_mismatch`, `read_failed`, `sstable_unreadable` or another failure status |
| `username` | Account of the home that has the source |
| `data.status` | Failure status, as in `data.error`, when the stage has one |
| `data.file` | The [file metadata object](../../output/record-schema.md#file-metadata-object) of the source. `source` is `fstat` when the values come from the open descriptor, `lstat` or `fstatat` when they come from the `Lstat` before the open (`fstatat` relative to an open directory), and `not_observed` when Kangal has no stat. For a WAL log without an open, the `Lstat` of the directory entry. Its times are descriptive: the record `event_time` is the collection time |
| `data.stat_error` | Error of the WAL log entry stat, when it failed. `data.file` is then `not_observed` |
| `data.integrity_issues` | Integrity issues of the open, when there are some |
| `data.records_emitted_before_error` | For the `platform_log` and `sstable` stages: records written before the parse error (0) |
| `data.raw_table` | For `sstable_unreadable`: all bytes of the SSTable file, as a binary object. If the read stopped, the bytes read before the error |
| `data.raw_table_read_error` | For `sstable_unreadable`: the read error when Kangal could not read all bytes of the file |
| `data.chrome_profile` | `directory`, `browser` and, when known, `name`, `email` and `gaia_id` of the profile. Not on a Chrome variant directory |
| `data.chrome_variant` | Browser name, only for a Chrome variant directory stage |

### `excluded_entry` records

One record for each symlinked profile directory. The record does not set `partial`, and it counts in `profiles_excluded`.

| Field | Content |
|-------|---------|
| `username` | Account from the home directory path that contains the profile |
| `data.record_kind` | `excluded_entry` |
| `data.path` | Path of the symlinked profile directory |
| `data.reason` | `symlinked profile directory; Kangal does not follow profile symlinks` |
| `data.chrome_profile` | `directory` (the symlink name) and `browser` |
| `data.chrome_variant` | Browser name of the Chrome variant directory |
| `data.chrome_variant_path` | Path of the Chrome variant directory that has the symlink |
| `data.chrome_variant_file` | The [file metadata object](../../output/record-schema.md#file-metadata-object) of the Chrome variant directory, from the `fstat` of its open descriptor. Its times are descriptive: the record `event_time` is the collection time |


One record for each artifact path that is a symbolic link. Kangal does not
follow the link, by design, also when its target does not exist. The record
does not set `partial`, and it counts in `symlinks_excluded`. Kangal does not
read the link target.

| Field | Content |
|-------|---------|
| `username` | Account from the home directory path that contains the profile |
| `data.record_kind` | `excluded_entry` |
| `data.path` | Path of the symbolic link |
| `data.reason` | `symlink not followed` |
| `data.file` | The [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat` (`source: fstatat` for an entry of the open profile or store directory), not of its target. Its `symlink_target` is the link target; when Kangal cannot read it, `symlink_target` is `null` and `symlink_target_error` gives the error |
| `data.chrome_profile` | `directory` and `browser` of the profile |

### `data.error`

**Source:** Kangal diagnostic

Error text of a diagnostic record. The conditions for each path apply.

### `data.origin`

**Source:** Preferences key or parsed WAL key

Source pattern for Preferences; derived origin for platform records.

The URL pattern identifying the origin.

For Preferences-based records, the origin is the raw key from the content settings map, as Chrome stores it (for example, `"https://example.com:443,*"`). The `,*` suffix is the internal Chrome form of a wildcard subpath.

For platform notification records, Kangal derives the origin from the Chromium structured notification ID when it is present. If not, Kangal uses URL-like key suffixes. Kangal canonicalises the origin for matching. It removes default ports (`:443` for HTTPS, `:80` for HTTP) and keeps other ports (for example, `"https://example.com:8443"`). The origin never includes the Chrome `,*` suffix of Preferences keys.

### `data.setting`

**Source:** Preferences setting

Integer enum decoder; missing when no valid setting exists.

Nested object with the permission decision:

- `value`: Integer ContentSetting value (see [ContentSetting values](#contentsetting-values))
- `name`: Human-readable name (`allow`, `block`, `ask`, `default`, `session_only`, or `unknown`)

Only present for records with a permission entry.

<span id="contentsetting-values"></span>

**ContentSetting values**

Kangal maps integer `setting.value` through the generic ContentSetting enum.[^enum] Chrome documents `allow`, `block` and `ask` for notification settings.[^settings]

| Value | Name | Description |
|-------|------|-------------|
| 0 | `default` | No explicit decision; browser default applies |
| 1 | `allow` | Notifications permitted |
| 2 | `block` | Notifications blocked |
| 3 | `ask` | No explicit decision; the browser prompts the user when the site calls `Notification.requestPermission()` |
| 4 | `session_only` | Generic enum label only. Notification-policy meaning for the source version is not known.[^settings] |
| (absent) | — | `setting` key not present in the entry; Kangal omits the `setting` field from the record |
| (malformed) | — | `setting` key is present but not an integer; Kangal emits `setting_parse_status`, `setting_raw_type` and `setting_raw` |
| (other)  | `unknown` | Setting value present but not one of the documented values above |

The table also gives values for `data.permission.setting`.

### `data.permission.setting`

**Source:** Preferences setting

Integer enum decoder; missing when no valid setting exists.

### `data.setting.value`

**Source:** Preferences setting

Raw integer.

### `data.permission.setting.value`

**Source:** Preferences setting

Raw integer.

### `data.setting.name`

**Source:** Kangal enum decoder

`default`, `allow`, `block`, `ask`, `session_only` or `unknown`; see [setting values](#contentsetting-values).

### `data.permission.setting.name`

**Source:** Kangal enum decoder

`default`, `allow`, `block`, `ask`, `session_only` or `unknown`; see [setting values](#contentsetting-values).

### `data.last_modified`

**Source:** Preferences last_modified

Missing without a positive parsed timestamp.

Nested object with the modification timestamp:

- `value`: Original Chrome microsecond timestamp (integer, microseconds since 1601-01-01)
- `formatted`: RFC3339Nano UTC timestamp

Absent when no timestamp is recorded for the origin.

### `data.permission.last_modified`

**Source:** Preferences last_modified

Missing without a positive parsed timestamp.

### `data.last_modified.value`

**Source:** Preferences last_modified

Windows-epoch microseconds.

### `data.permission.last_modified.value`

**Source:** Preferences last_modified

Windows-epoch microseconds.

### `data.last_modified.formatted`

**Source:** Kangal conversion

UTC RFC3339Nano. A time outside the years 0-9999 has a null `formatted` and `formatted_error: "out of range"`.

### `data.permission.last_modified.formatted`

**Source:** Kangal conversion

UTC RFC3339Nano.

### `data.permission`

**Source:** Matched Preferences origin

Included only when a matching permission or interaction block exists.

`Preferences` can have permission or interaction data for the same origin as a platform notification record. Kangal then merges that data here as a nested object:

- `setting`: nested `{value, name}` object (same format as `data.setting` above)
- `last_modified`: nested `{value, formatted}` object
- `interactions`: array of daily interaction objects (same format as `data.interactions` above)

Absent when no `Preferences` data matches the notification's origin.

The merged Preferences entry can contain unexpected or malformed values. Kangal then emits parse-diagnostic sub-fields next to the decoded fields. They use the conventions of the [Preference parse status fields](#preference-parse-status-fields):

- `setting_parse_status`, `setting_raw_type`, `setting_raw`: present when the `setting` value is not a recognised integer type
- `last_modified_parse_status`, `last_modified_raw_type`, `last_modified_raw`, `last_modified_parse_error`, `last_modified_as_int64`: present when `last_modified` is invalid, non-positive, out of range (`out_of_range`, after the year 9999), unsupported, or at risk of precision loss
- `interactions_parse_status`, `interactions_setting_raw_type`, `interactions_parse_error`, `interactions_setting_raw`: present when the `notification_interactions[origin].setting` value is not an object

### `data.interactions`

**Source:** Preferences interaction setting

Missing when no decoded buckets exist.

Array of daily interaction objects, sorted ascending by date. Each object contains:

- `date`: Date string in `YYYY-MM-DD` format
- `date_unix`: Unix timestamp (seconds) for the start of that day (UTC)
- `display_count`: Number of notifications displayed that day
- `click_count`: Number of notifications clicked that day
- `raw_counts`: Original Chrome bucket value for that day. For normal buckets, this value is the complete `{display_count, click_count, ...}` map. It keeps future or unknown counters.

If Chrome stores a non-integer day key, the collector keeps that bucket with `parse_status = "invalid_day_key"` and `date_raw`. It does not drop the counts.

If Chrome stores a daily bucket that is not an object, the collector emits `parse_status = "unexpected_counts_type"`, `raw_counts` and `raw_counts_type`. The decoded `display_count` and `click_count` are then zero in that bucket. A count value in an object bucket can be non-numeric. The collector then emits `parse_status = "unexpected_count_value"` and keeps the full `raw_counts` object. It sets only the invalid decoded count to zero. When more than one parse problem affects the same bucket, `parse_statuses` lists all statuses. For compatibility, `parse_status` keeps the first status.

Absent when no interaction data exists for the origin.

### `data.interactions[].display_count`

**Source:** Preferences daily bucket

Decoded daily counts. Invalid values become zero; Kangal keeps the raw values.

### `data.interactions[].click_count`

**Source:** Preferences daily bucket

Decoded daily counts. Invalid values become zero; Kangal keeps the raw values.

### `data.interactions[].date`

**Source:** Preferences daily bucket

Valid UTC date or invalid source day key; date_raw replaces date on invalid keys.

### `data.interactions[].date_raw`

**Source:** Preferences daily bucket

Valid UTC date or invalid source day key; date_raw replaces date on invalid keys.

### `data.interactions[].date_unix`

**Source:** Preferences daily bucket

Parsed day key in Unix seconds; missing for invalid keys.

### `data.interactions[].raw_counts`

**Source:** Preferences daily bucket

Full source bucket, including unknown keys.

### `data.interactions[].raw_counts_type`

**Source:** Preferences daily bucket

Conditional type description and first diagnostic status.

### `data.interactions[].parse_status`

**Source:** Preferences daily bucket

Conditional type description and first diagnostic status.

### `data.interactions[].parse_statuses`

**Source:** Preferences daily bucket

Included only for multiple bucket problems.

### `data.setting_parse_status`

**Source:** Preferences parse diagnostics

Conditional setting diagnostics for an invalid source value.

### `data.setting_raw_type`

**Source:** Preferences parse diagnostics

Conditional setting diagnostics for an invalid source value.

### `data.setting_parse_error`

**Source:** Preferences setting conversion error

Kangal includes this field when a JSON number cannot convert to int64, including fractional numbers and integers outside the int64 range.

<span id="preference-parse-status-fields"></span>

### `data.last_modified_parse_status`

**Source:** Preferences parse diagnostics

Conditional timestamp diagnostics; parse_error only for conversion errors.

Kangal shows malformed or lossy Preference values on the affected record. It does not only log them:

- `last_modified_parse_status`, `last_modified_parse_error`, `last_modified_raw_type`, `last_modified_raw`, and `last_modified_as_int64` describe invalid, non-positive, unsupported, or precision-risky `last_modified` values.
- `interactions_parse_status`, `interactions_parse_error`, `interactions_setting_raw_type`, and `interactions_setting_raw` describe a present `notification_interactions[origin].setting` value that is not an object.

### `data.last_modified_raw_type`

**Source:** Preferences parse diagnostics

Conditional timestamp diagnostics; parse_error only for conversion errors.

### `data.last_modified_parse_error`

**Source:** Preferences parse diagnostics

Conditional timestamp diagnostics; parse_error only for conversion errors.

### `data.last_modified_as_int64`

**Source:** Preferences parse diagnostics

Conditional integer conversion when float64 precision is at risk.

### `data.interactions_parse_status`

**Source:** Preferences parse diagnostics

Included for a non-object interaction setting.

### `data.interactions_setting_raw_type`

**Source:** Preferences parse diagnostics

Included for a non-object interaction setting.

### `data.interactions_parse_error`

**Source:** Preferences parse diagnostics

Included for a non-object interaction setting.

### `data.setting_raw`

**Source:** Preferences parse diagnostics

Original invalid source value; missing if no corresponding issue.

### `data.last_modified_raw`

**Source:** Preferences parse diagnostics

Original invalid source value; missing if no corresponding issue.

### `data.interactions_setting_raw`

**Source:** Preferences parse diagnostics

Original invalid source value; missing if no corresponding issue.

### `data.permission.interactions`

**Source:** Preferences interaction setting

Missing when no decoded buckets exist.

### `data.permission.interactions[].display_count`

**Source:** Preferences daily bucket

Decoded daily counts. Invalid values become zero; Kangal keeps the raw values.

### `data.permission.interactions[].click_count`

**Source:** Preferences daily bucket

Decoded daily counts. Invalid values become zero; Kangal keeps the raw values.

### `data.permission.interactions[].date`

**Source:** Preferences daily bucket

Valid UTC date or invalid source day key; date_raw replaces date on invalid keys.

### `data.permission.interactions[].date_raw`

**Source:** Preferences daily bucket

Valid UTC date or invalid source day key; date_raw replaces date on invalid keys.

### `data.permission.interactions[].date_unix`

**Source:** Preferences daily bucket

Parsed day key in Unix seconds; missing for invalid keys.

### `data.permission.interactions[].raw_counts`

**Source:** Preferences daily bucket

Full source bucket, including unknown keys.

### `data.permission.interactions[].raw_counts_type`

**Source:** Preferences daily bucket

Conditional type description and first diagnostic status.

### `data.permission.interactions[].parse_status`

**Source:** Preferences daily bucket

Conditional type description and first diagnostic status.

### `data.permission.interactions[].parse_statuses`

**Source:** Preferences daily bucket

Included only for multiple bucket problems.

### `data.permission.setting_parse_status`

**Source:** Preferences parse diagnostics

Conditional setting diagnostics for an invalid source value.

### `data.permission.setting_raw_type`

**Source:** Preferences parse diagnostics

Conditional setting diagnostics for an invalid source value.

### `data.permission.setting_parse_error`

**Source:** Preferences setting conversion error

Kangal includes this field when a JSON number cannot convert to int64, including fractional numbers and integers outside the int64 range.

### `data.permission.last_modified_parse_status`

**Source:** Preferences parse diagnostics

Conditional timestamp diagnostics; parse_error only for conversion errors.

### `data.permission.last_modified_raw_type`

**Source:** Preferences parse diagnostics

Conditional timestamp diagnostics; parse_error only for conversion errors.

### `data.permission.last_modified_parse_error`

**Source:** Preferences parse diagnostics

Conditional timestamp diagnostics; parse_error only for conversion errors.

### `data.permission.last_modified_as_int64`

**Source:** Preferences parse diagnostics

Conditional integer conversion when float64 precision is at risk.

### `data.permission.interactions_parse_status`

**Source:** Preferences parse diagnostics

Included for a non-object interaction setting.

### `data.permission.interactions_setting_raw_type`

**Source:** Preferences parse diagnostics

Included for a non-object interaction setting.

### `data.permission.interactions_parse_error`

**Source:** Preferences parse diagnostics

Included for a non-object interaction setting.

### `data.permission.setting_raw`

**Source:** Preferences parse diagnostics

Original invalid source value; missing if no corresponding issue.

### `data.permission.last_modified_raw`

**Source:** Preferences parse diagnostics

Original invalid source value; missing if no corresponding issue.

### `data.permission.interactions_setting_raw`

**Source:** Preferences parse diagnostics

Original invalid source value; missing if no corresponding issue.

### `data.raw_entry`

**Source:** Preferences source containers

Full entry or split content-settings subtree. Kangal keeps unknown source keys. Optional when no corresponding data exists.

The complete, unchanged entry map from the Chrome content settings for this origin. For permission records, the map is `notifications[origin]`. For interaction-only records, the map is `notification_interactions[origin]`. The map keeps all Chrome-internal keys that the collector does not decode one by one (expiry, session model, provider metadata and others).

### `data.content_settings`

**Source:** Preferences source containers

Full entry or split content-settings subtree. Kangal keeps unknown source keys. Optional when no corresponding data exists.

The notification-scoped content settings subtree. Kangal emits it when Chrome stores notification-related state outside the normalised `notifications` and `notification_interactions` maps. The collector keeps keys whose names include `notification` or `push`, and `permission_actions`.

### `data.out_of_scope_content_settings`

**Source:** Preferences source containers

Full entry or split content-settings subtree. Kangal keeps unknown source keys. Optional when no corresponding data exists.

Content-settings siblings of the notification-scoped subtree that this module does not parse, such as geolocation. Kangal emits these values to show the scope filter. Thus, Kangal does not silently drop adjacent Preferences evidence.

### `data.raw_interaction_entry`

**Source:** Preferences source container

Full matching entry, including malformed values and unknown keys.

The complete interaction entry. Kangal keeps it when it merges a permission record with matching interaction data. The entry keeps interaction-entry keys that are outside the decoded daily `interactions` array.

### `data.raw_interaction_entry_type`

**Source:** Kangal type check

Included when the matching interaction entry is not an object.

### `data.integrity_issues`

**Source:** File metadata checks

Conditional integrity warnings.

Array of source-integrity warnings that Kangal found when it opened the artifact, such as size, uid or gid drift between lstat and fstat. A fatal identity mismatch gives a diagnostic record and no parsed evidence.

---

### `data.key`

**Source:** WAL log or SSTable entry

Key bytes; raw_value exists when the entry has a value, including recoverable malformed keys.

Binary formatting of the LevelDB key bytes. Kangal emits this field for platform records and key-parse diagnostics. A key at or below the binary exact-output limit has `value`, `hex`, `base64` and `length`. A larger or budget-exhausted key has no duplicate `value` and `hex` fields. It has exact `base64` that gives the full bytes, with full `length`, full-content `sha1`, `exact_bytes_preserved = true` and `exact_encoding = "base64"`.

### `data.raw_value`

**Source:** WAL log or SSTable entry

Value bytes. Present when the entry has a value, including recoverable malformed keys and SSTable entries that do not decode.

### `data.ldb_op`

**Source:** WAL log or SSTable entry

write, delete or malformed.

`"write"` for an insert or update; `"delete"` for a deletion entry (a tombstone); `"malformed"` for a WAL log or SSTable item that does not decode.

### `data.ldb_seq`

**Source:** WAL log or SSTable entry

LevelDB sequence number of the entry. In a WAL log it comes from the WriteBatch header; in an SSTable it comes from the internal key. A higher number is a newer change.

### `data.batch_offset`

**Source:** WAL log

Offset of the item in the WAL block or WriteBatch. Only on WAL log diagnostics.

### `data.source_format`

**Source:** Kangal

`wal` for a record from a WAL log (`.log`), `sstable` for a record from an SSTable (`.ldb`). On platform notification records and their diagnostics.

### `data.block_offset`

**Source:** SSTable

File offset of the SSTable data block that has the entry. Only on SSTable records.

### `data.entry_offset`

**Source:** SSTable

Offset of the entry in the decompressed data block. Only on SSTable records.

### `data.key_parts`

**Source:** WAL key parser

Included for a recognised key shape.

Decoded key components when the key matches Chrome's platform-notification key shape:

- `record_type`: key prefix such as `"DATA"` or `"RESOURCES"`
- `origin_encoded`: Chrome's encoded origin component
- `type_byte`: binary formatting of the key's type marker byte
- `notification_url`: suffix after the key type byte and separator
- `notification_id`: reconstructed key notification ID as `[type_byte]#[notification_url]`
- `notification_id_parts`: best-effort parse of Chromium's notification ID format, including persistent/non-persistent kind, origin, developer tag or persistent notification ID, shown-by-browser marker, and token when present
- `origin_from_key`: decoded origin from the `origin_encoded` key component when recognized

### `data.key_parts.record_type`

**Source:** WAL prefix

DATA, RESOURCES or another parsed prefix.

### `data.notification_url`

**Source:** WAL key parser

Parsed text. Origin fields are missing when unavailable. Oversized text uses the binary object below.

The suffix after the key type byte and `#` separator. For modern Chromium, the suffix is the remainder of the structured notification ID. It is not always a clickable URL. Older records, or malformed records that Kangal can use, can store a bare URL here.

### `data.notification_id`

**Source:** WAL key parser

Parsed text. Origin fields are missing when unavailable. Oversized text uses the binary object below.

The notification ID that Kangal reconstructs from the key suffix. Chromium notification IDs[^id] usually have one of these shapes:

- `p#<origin>#[1|0]<developer-tag-or-persistent-id>` for persistent notifications.
- `n#<origin>#<token>` for non-persistent notifications.

This field is separate from `data.notification_id_from_proto`, which comes from the value protobuf.

### `data.origin_from_key`

**Source:** WAL key parser

Origin decoded from the WAL key component `origin_encoded`. Missing when no origin can be decoded. Large text uses the binary object format.

### `data.key_parts.origin_encoded`

**Source:** WAL key parser

Parsed text. Origin fields are missing when unavailable. Oversized text uses the binary object below.

### `data.key_parts.notification_url`

**Source:** WAL key parser

Parsed text. Origin fields are missing when unavailable. Oversized text uses the binary object below.

### `data.key_parts.notification_id`

**Source:** WAL key parser

Parsed text. Origin fields are missing when unavailable. Oversized text uses the binary object below.

### `data.key_parts.origin_from_key`

**Source:** WAL key parser

Parsed text. Origin fields are missing when unavailable. Oversized text uses the binary object below.

### `data.key_parts.type_byte`

**Source:** WAL key

Exact type-marker bytes.

### `data.origin_mismatch`

**Source:** Kangal comparison

True only when the decoded key origin differs from the origin in the structured notification ID or URL suffix after normalisation. Otherwise missing.

### `data.key_parts.notification_id_parts`

**Source:** Structured notification ID

May be null when ID parts are unavailable.

### `data.key_parts.notification_id_parts.raw`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.prefix`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.kind`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.origin`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.tail`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.tag_flag`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.developer_tag`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.persistent_notification_id`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.token`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.parse_status`

**Source:** Notification ID parser

Conditional parts from the recognised prefix and tail. persistent_notification_id here is text, not the protobuf integer.

### `data.key_parts.notification_id_parts.shown_by_browser`

**Source:** Notification ID parser

Conditional decoded ID flags.

### `data.key_parts.notification_id_parts.has_developer_tag`

**Source:** Notification ID parser

Conditional decoded ID flags.

### `data.title`

**Source:** DATA protobuf

Stored notification title from `NotificationData` field 1.[^proto]

Notification text fields occur only on writes with the corresponding protobuf field. Missing fields and deletions have no text key. Explicit empty text stays `""`; large text uses the binary object format.

### `data.body`

**Source:** DATA protobuf

Stored notification body from `NotificationData` field 4.[^proto] See the [text conditions](#datatitle).

### `data.tag`

**Source:** DATA protobuf

Stored notification tag from `NotificationData` field 5.[^proto] See the [text conditions](#datatitle).

### `data.icon_url`

**Source:** DATA protobuf

Stored notification icon URL from `NotificationData` field 6.[^proto] See the [text conditions](#datatitle).

### `data.lang`

**Source:** DATA protobuf

Kangal includes these fields only when the parser reads them; empty lang is missing. Kangal keeps other explicit empty text.

Kangal reads this value from proto field 3 of the embedded `NotificationData` message. Chromium defines that field as `lang`, the BCP 47 language tag of the notification. Modern Web Notification API usage deprecates this field, and it is usually empty. Thus, the collector emits `lang` **only when it is not empty**. If not, the key is absent. Treat its presence as unusual.

### `data.image_url`

**Source:** DATA protobuf

Kangal includes these fields only when the parser reads them; empty lang is missing. Kangal keeps other explicit empty text.

### `data.badge_url`

**Source:** DATA protobuf

Kangal includes these fields only when the parser reads them; empty lang is missing. Kangal keeps other explicit empty text.

### `data.notification_id_from_proto`

**Source:** DATA protobuf

Kangal includes these fields only when the parser reads them; empty lang is missing. Kangal keeps other explicit empty text.

### `data.origin_from_proto`

**Source:** DATA protobuf

Kangal includes these fields only when the parser reads them; empty lang is missing. Kangal keeps other explicit empty text.

### `data.persistent_notification_id`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.service_worker_registration_id`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.num_clicks`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.num_action_button_clicks`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.time_until_first_click_millis`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.time_until_last_click_millis`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.time_until_close_millis`

**Source:** DATA protobuf

Decoded source integers; duration fields use milliseconds. Missing when not decoded.

### `data.replaced_existing_notification`

**Source:** DATA protobuf

Decoded flags; missing when not decoded.

### `data.has_triggered`

**Source:** DATA protobuf

Decoded flags; missing when not decoded.

### `data.is_shown_by_browser`

**Source:** DATA protobuf

Decoded flags; missing when not decoded.

### `data.silent`

**Source:** DATA protobuf

Decoded flags; missing when not decoded.

### `data.renotify`

**Source:** DATA protobuf

Decoded flags; missing when not decoded.

### `data.require_interaction`

**Source:** DATA protobuf

Decoded flags; missing when not decoded.

### `data.creation_time`

**Source:** DATA protobuf

Decoded Windows-epoch microseconds; value is always included, formatted only for positive values.

### `data.timestamp`

**Source:** DATA protobuf

Decoded Windows-epoch microseconds; value is always included, formatted only for positive values.

### `data.show_trigger_timestamp`

**Source:** DATA protobuf

Decoded Windows-epoch microseconds; value is always included, formatted only for positive values.

### `data.creation_time.value`

**Source:** DATA protobuf

Raw microseconds, including non-positive values.

### `data.timestamp.value`

**Source:** DATA protobuf

Raw microseconds, including non-positive values.

### `data.show_trigger_timestamp.value`

**Source:** DATA protobuf

Raw microseconds, including non-positive values.

### `data.creation_time.formatted`

**Source:** Kangal conversion

UTC RFC3339Nano; missing for non-positive values.

### `data.timestamp.formatted`

**Source:** Kangal conversion

UTC RFC3339Nano; missing for non-positive values.

### `data.show_trigger_timestamp.formatted`

**Source:** Kangal conversion

UTC RFC3339Nano; missing for non-positive values.

### `data.creation_time_parse_status`

**Source:** Kangal protobuf parser

Conditional non_positive or unsupported_record_type diagnostics.

### `data.timestamp_parse_status`

**Source:** Kangal protobuf parser

Conditional non_positive or unsupported_record_type diagnostics.

### `data.value_parse_status`

**Source:** Kangal protobuf parser

Conditional non_positive or unsupported_record_type diagnostics.

### `data.direction`

**Source:** DATA protobuf enum

Decoded numeric and named value.

### `data.closed_reason`

**Source:** DATA protobuf enum

Decoded numeric and named value.

### `data.direction.value`

**Source:** DATA protobuf enum

Raw enum integer.

### `data.closed_reason.value`

**Source:** DATA protobuf enum

Raw enum integer.

### `data.direction.name`


**Source:** Kangal enum decoder

Decoded direction: `left_to_right`, `right_to_left`, `auto` or `unknown`.

### `data.closed_reason.name`


**Source:** Kangal enum decoder

Decoded close reason: `user`, `developer`, `unknown`, or `unrecognized_` followed by the integer.

### `data.data_payload`

**Source:** DATA bytes or RESOURCES protobuf

Optional decoded byte fields.

### `data.image`

**Source:** DATA bytes or RESOURCES protobuf

Optional decoded byte fields.

For `record_kind = "RESOURCES"` write records, the collector decodes resource blobs from the value protobuf:

- `image`: notification image bytes
- `notification_icon`: notification icon bytes
- `badge`: badge bytes
- `action_icons`: array of action-icon byte blobs

Resource fields follow the upstream schema.[^resources] Resource parser diagnostics use the same `unknown_proto_fields`, `proto_parse_errors` and truncation marker conventions as `DATA` records.

### `data.notification_icon`

**Source:** DATA bytes or RESOURCES protobuf

Optional decoded byte fields.

### `data.badge`

**Source:** DATA bytes or RESOURCES protobuf

Optional decoded byte fields.

### `data.action_icons`

**Source:** RESOURCES protobuf

Decoded action-icon bytes; missing when empty.

### `data.vibration_pattern`

**Source:** DATA protobuf

Decoded values, with a truncation marker if bounded. A valid empty packed value can produce null.

### `data.actions`

**Source:** DATA protobuf

Decoded actions; missing when empty.

### `data.actions[].action`

**Source:** Action protobuf

Optional decoded text.

### `data.actions[].title`

**Source:** Action protobuf

Optional decoded text.

### `data.actions[].icon_url`

**Source:** Action protobuf

Optional decoded text.

### `data.actions[].placeholder`

**Source:** Action protobuf

Optional decoded text.

### `data.actions[].type`

**Source:** Action protobuf

Optional enum object.

### `data.actions[].type.value`

**Source:** Action protobuf

Raw enum integer.

### `data.actions[].type.name`

**Source:** Kangal enum decoder

button, text or unknown.

### `data.serialized_metadata`

**Source:** DATA metadata map

Keys with exact text become map keys; missing values become null. Duplicate keys replace earlier map values.

### `data.serialized_metadata.<source_key>`

**Source:** Metadata source container

`source_key` is the original metadata key. Kangal keeps unknown source keys; null means a missing entry value.

### `data.serialized_metadata_entries`

**Source:** DATA metadata entries

Every parsed raw entry, including duplicate keys.

### `data.serialized_metadata_entries[].raw`

**Source:** Metadata entry protobuf

Exact entry bytes.

### `data.serialized_metadata_entries[].key`

**Source:** Metadata entry protobuf

Missing if the corresponding source field is missing.

### `data.serialized_metadata_entries[].value`

**Source:** Metadata entry protobuf

Missing if the corresponding source field is missing.

### `data.serialized_metadata_duplicate_keys`

**Source:** Kangal metadata decoder

Repeated exact map keys; missing without duplicates.

### `data.unknown_proto_fields`

**Source:** Protobuf parser

Conditional unknown fields; scope identifies the source message.

When present, the collector emits additional protobuf fields including:

- `notification_id_from_proto`, `persistent_notification_id`, `origin_from_proto`, `service_worker_registration_id`
- `creation_time`, `timestamp`, and `show_trigger_timestamp` as Chrome microsecond timestamp objects. Each object always has a `value` field. It has a `formatted` RFC3339Nano UTC field only when `value > 0`. A time outside the years 0-9999 has a null `formatted` and `formatted_error: "out of range"`. Such a time does not set `event_time`. When the embedded `timestamp` is non-positive, Kangal also emits `timestamp_parse_status = "non_positive"` (refer to the non-positive note in the paragraph below)
- `num_clicks`, `num_action_button_clicks`, `time_until_first_click_millis`, `time_until_last_click_millis`, `time_until_close_millis`, `closed_reason`, `has_triggered`, `is_shown_by_browser`
- `replaced_existing_notification`: boolean (proto field 6 of `NotificationDatabaseDataProto`). `true` when Chrome overwrote an earlier notification with the same tag. Use it to find notification-tag persistence patterns, where each new write hides an earlier record.
- `image_url`, `badge_url`, `direction`, `silent`, `renotify`, `require_interaction`
- `data_payload` uses the binary formatting described above. `hex` and `base64` keep exact bytes. Invalid UTF-8 can become replacement characters in `value`. Above the exact-output budget, Kangal uses exact base64-only evidence with full `sha1`, full `length`, and `exact_bytes_preserved = true`.
- `actions` with action ID, title, icon URL, type, and placeholder when present
- `vibration_pattern` as an integer array or null. A valid empty packed value can produce null.
- `serialized_metadata` as a key/value map, and `serialized_metadata_entries` with each raw metadata entry. When Kangal merges repeated keys in the map, it emits `serialized_metadata_duplicate_keys`

Kangal keeps unknown or future protobuf fields in `unknown_proto_fields`, with scope, field number, wire type, raw length and raw bytes. It keeps malformed protobuf tails in `proto_parse_errors`. Kangal sets limits on large or highly repetitive protobufs and marks each limit with a truncation marker. Examples are `proto_fields_truncated`, `notification_data_fields_truncated`, `actions_truncated`, `vibration_pattern_truncated`, `unknown_proto_fields_truncated` and `proto_parse_errors_truncated`.

The outer `creation_time` or the embedded `timestamp` can be present but non-positive. The collector then still emits the raw `*.value` and adds `creation_time_parse_status = "non_positive"` or `timestamp_parse_status = "non_positive"`. The record event time then comes from the next available timestamp source.

### `data.unknown_proto_fields[].scope`

**Source:** Kangal parser

Source message scope.

### `data.unknown_proto_fields[].field`

**Source:** Protobuf wire data

Field number, wire type and byte length.

### `data.unknown_proto_fields[].wire_type`

**Source:** Protobuf wire data

Field number, wire type and byte length.

### `data.unknown_proto_fields[].raw_length`

**Source:** Protobuf wire data

Field number, wire type and byte length.

### `data.unknown_proto_fields[].raw`

**Source:** Protobuf wire data

Original field bytes.

### `data.unknown_proto_fields[].value`

**Source:** Protobuf wire data

Included only for successfully decoded varint or fixed-width numeric wire types.

### `data.unknown_proto_fields_truncated`

**Source:** Kangal bound

Included as true when unknown fields exceed the bound.

### `data.max_unknown_proto_fields`

**Source:** Kangal bound

Limit and omitted-field count; included with truncation.

### `data.unknown_proto_fields_omitted`

**Source:** Kangal bound

Limit and omitted-field count; included with truncation.

### `data.serialized_metadata_entries[].unknown_proto_fields`

**Source:** Protobuf parser

Conditional unknown fields; scope identifies the source message.

### `data.serialized_metadata_entries[].unknown_proto_fields[].scope`

**Source:** Kangal parser

Source message scope.

### `data.serialized_metadata_entries[].unknown_proto_fields[].field`

**Source:** Protobuf wire data

Field number, wire type and byte length.

### `data.serialized_metadata_entries[].unknown_proto_fields[].wire_type`

**Source:** Protobuf wire data

Field number, wire type and byte length.

### `data.serialized_metadata_entries[].unknown_proto_fields[].raw_length`

**Source:** Protobuf wire data

Field number, wire type and byte length.

### `data.serialized_metadata_entries[].unknown_proto_fields[].raw`

**Source:** Protobuf wire data

Original field bytes.

### `data.serialized_metadata_entries[].unknown_proto_fields[].value`

**Source:** Protobuf wire data

Included only for successfully decoded varint or fixed-width numeric wire types.

### `data.serialized_metadata_entries[].unknown_proto_fields_truncated`

**Source:** Kangal bound

Included as true when unknown fields exceed the bound.

### `data.serialized_metadata_entries[].max_unknown_proto_fields`

**Source:** Kangal bound

Limit and omitted-field count; included with truncation.

### `data.serialized_metadata_entries[].unknown_proto_fields_omitted`

**Source:** Kangal bound

Limit and omitted-field count; included with truncation.

### `data.proto_parse_errors`

**Source:** Protobuf parser

Conditional malformed tails.

### `data.proto_parse_errors[].scope`

**Source:** Kangal parser

Source message scope.

### `data.proto_parse_errors[].offset`

**Source:** Protobuf parser

Byte offset in that message.

### `data.proto_parse_errors[].raw`

**Source:** Protobuf parser

Unparsed bytes.

### `data.proto_parse_errors_truncated`

**Source:** Kangal bound

True when error entries exceed the bound.

### `data.max_proto_parse_errors`

**Source:** Kangal bound

Limit and omitted-error count.

### `data.proto_parse_errors_omitted`

**Source:** Kangal bound

Limit and omitted-error count.

### `data.proto_fields_truncated`

**Source:** Kangal protobuf bound

Included as true when the field bound stops parsing.

### `data.max_proto_fields`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count; conditional on the bound.

### `data.remaining_proto_bytes`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count; conditional on the bound.

### `data.remaining_proto_raw`

**Source:** Protobuf parser

Remaining bytes when the bound stops parsing.

### `data.notification_data_fields_truncated`

**Source:** Kangal protobuf bound

Included as true when the field bound stops parsing.

### `data.max_notification_data_fields`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count; conditional on the bound.

### `data.notification_data_remaining_bytes`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count; conditional on the bound.

### `data.notification_data_remaining_raw`

**Source:** Protobuf parser

Remaining bytes when the bound stops parsing.

### `data.resource_fields_truncated`

**Source:** Kangal protobuf bound

Included as true when the field bound stops parsing.

### `data.max_resource_fields`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count; conditional on the bound.

### `data.resource_remaining_bytes`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count; conditional on the bound.

### `data.resource_remaining_raw`

**Source:** Protobuf parser

Remaining bytes when the bound stops parsing.

### `data.actions[].fields_truncated`

**Source:** Kangal protobuf bound

True when entry field parsing stops at the bound.

### `data.actions[].max_fields`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count.

### `data.actions[].remaining_bytes`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count.

### `data.actions[].remaining_raw`

**Source:** Protobuf parser

Remaining entry bytes.

### `data.serialized_metadata_entries[].fields_truncated`

**Source:** Kangal protobuf bound

True when entry field parsing stops at the bound.

### `data.serialized_metadata_entries[].max_fields`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count.

### `data.serialized_metadata_entries[].remaining_bytes`

**Source:** Kangal protobuf bound

Field limit and remaining-byte count.

### `data.serialized_metadata_entries[].remaining_raw`

**Source:** Protobuf parser

Remaining entry bytes.

### `data.actions_truncated`

**Source:** Kangal repeated-field bound

True when repeated values exceed the bound.

### `data.max_actions`

**Source:** Kangal repeated-field bound

Applicable limit; included with truncation.

### `data.action_icons_truncated`

**Source:** Kangal repeated-field bound

True when repeated values exceed the bound.

### `data.max_action_icons`

**Source:** Kangal repeated-field bound

Applicable limit; included with truncation.

### `data.vibration_pattern_truncated`

**Source:** Kangal repeated-field bound

True when repeated values exceed the bound.

### `data.max_vibration_pattern_values`

**Source:** Kangal repeated-field bound

Applicable limit; included with truncation.

### `data.file`

**Source:** `fstat` of the open descriptor, or the `Lstat` before the open

The [file metadata object](../../output/record-schema.md#file-metadata-object) of the source file. Included on these records:

- Preferences `parser_diagnostic` records. The object is `not_observed` when Kangal could not stat the file.
- `parser_diagnostic` records with `status = "platform_log_parse_aborted"` or `status = "sstable_parse_aborted"`. On these two, `modified_time` is the `event_time` when it is available.

### `data.evidence_partial`

**Source:** Kangal diagnostic

Always `true` when present. The record does not have all the evidence of its source. Included on `parser_diagnostic` records with `status = "platform_log_parse_aborted"` or `status = "sstable_parse_aborted"`, and on SSTable diagnostics with `status = "block_handle_out_of_range"`. SSTable diagnostics that keep all raw bytes of a bad block or entry do not have it. The status record counts these records in `evidence_partial_emitted`.

### `data.path`

**Source:** Kangal diagnostic

Conditional source path, JSON path, expected type or observed type.

### `data.json_path`

**Source:** Kangal diagnostic

Conditional source path, JSON path, expected type or observed type.

### `data.expected`

**Source:** Kangal diagnostic

Conditional source path, JSON path, expected type or observed type.

### `data.raw_type`

**Source:** Kangal diagnostic

Conditional source path, JSON path, expected type or observed type.

### `data.raw`

**Source:** Preferences diagnostic or WAL parser

Original JSON value for Preferences; binary object for WAL bytes.

### `data.raw_fragment`

**Source:** WAL parser or Preferences reader

Conditional recoverable bytes; raw_preferences can contain a captured prefix only.

### `data.raw_current`

**Source:** WAL parser or Preferences reader

Conditional recoverable bytes; raw_preferences can contain a captured prefix only.

### `data.raw_preferences`

**Source:** WAL parser or Preferences reader

Conditional recoverable bytes; raw_preferences can contain a captured prefix only.

### `data.raw_preferences_capture_status`

**Source:** Preferences reader

Conditional capture result or read error.

### `data.raw_preferences_capture_error`

**Source:** Preferences reader

Conditional capture result or read error.

### `data.raw_preferences_capture_bytes`

**Source:** Preferences reader

Captured byte count when capture status exists.

### `data.<binary_field>`

**Source:** Source artifact

This table applies inside every `binary object` above, including unknown fields, remaining bytes, resource arrays and UTF-8 text objects.

### `data.<binary_field>.value`

**Source:** Kangal record construction

JSON text from the bytes. Invalid UTF-8 can become replacement characters. Empty bytes use an empty string; missing in base64-only objects.

### `data.<binary_field>.hex`

**Source:** Kangal record construction

Exact bytes in hexadecimal text. Empty bytes use an empty string; missing in base64-only objects.

### `data.<binary_field>.base64`

**Source:** Kangal record construction

Exact bytes, or a captured Preferences prefix. Empty bytes use an empty string.

### `data.<binary_field>.length`

**Source:** Kangal record construction

Full byte count, or known source size for a captured prefix.

### `data.<binary_field>.sha1`

**Source:** Kangal record construction

Full-content hash for base64-only exact bytes.

### `data.<binary_field>.exact_bytes_preserved`

**Source:** Kangal record construction

True for exact base64-only bytes; false for a captured prefix. Missing for the small-byte form.

### `data.<binary_field>.exact_encoding`

**Source:** Kangal record construction

`base64` for exact bytes; `base64_prefix` for a captured prefix.

### `data.<binary_field>.value_omitted_reason`

**Source:** Kangal record construction

`large_binary_exact_base64_only` when duplicate forms are missing.

### `data.<binary_field>.hex_omitted_reason`

**Source:** Kangal record construction

`large_binary_exact_base64_only` when duplicate forms are missing.

### `data.<binary_field>.format_reason`

**Source:** Kangal record construction

`record_exact_output_budget_exhausted` when the record budget selects base64-only output.

### `data.<binary_field>.exact_output_budget_bytes`

**Source:** Kangal record construction

Record budget, included with that reason.

### `data.<binary_field>.encoding`

**Source:** Kangal record construction

`utf-8` for text represented as a binary object.

### `data.<binary_field>.captured_length`

**Source:** Kangal record construction

Length of a captured Preferences prefix.

### `data.<binary_field>.captured_sha1`

**Source:** Kangal record construction

Prefix hash, not a full-source hash.

### `data.<binary_field>.truncated`

**Source:** Kangal record construction

True for Preferences output identified as a captured prefix.

### `data.<binary_field>.base64_truncated`

**Source:** Kangal record construction

True for Preferences output identified as a captured prefix.

### `data.<binary_field>.capture_reason`

**Source:** Kangal record construction

Preferences read status for the captured prefix.

## Example output

The examples use `record_kind` in place of the earlier `record_type` field.

**Example provenance:** These examples are for illustration. No live or fixture provenance is available. They are not collection results. Full real DATA and module-status examples are not available.

Permission entry with interaction history:

```json
{
  "module": "chrome_notifications",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-03-10T09:00:00Z",
  "event_time": "2025-11-14T17:32:08.123456Z",
  "event_time_desc": "notification permission last modified",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Preferences",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "source": "preferences",
    "chrome_profile": {
      "directory": "Default",
      "browser": "Chrome",
      "email": "john.doe@example.org",
      "gaia_id": "100000000000000000001",
      "name": "Example"
    },
    "origin": "https://news.example.com:443,*",
    "setting": {
      "value": 1,
      "name": "allow"
    },
    "last_modified": {
      "value": 13407615128123456,
      "formatted": "2025-11-14T17:32:08.123456Z"
    },
    "raw_entry": {
      "setting": 1,
      "last_modified": "13407615128123456"
    },
    "raw_interaction_entry": {
      "setting": {
        "1763164800": {
          "display_count": 4,
          "click_count": 1
        },
        "1763251200": {
          "display_count": 7,
          "click_count": 0
        }
      },
      "last_modified": "13407615128123456"
    },
    "interactions": [
      {
        "date": "2025-11-15",
        "date_unix": 1763164800,
        "display_count": 4,
        "click_count": 1,
        "raw_counts": {
          "display_count": 4,
          "click_count": 1
        }
      },
      {
        "date": "2025-11-16",
        "date_unix": 1763251200,
        "display_count": 7,
        "click_count": 0,
        "raw_counts": {
          "display_count": 7,
          "click_count": 0
        }
      }
    ],
    "record_kind": "permission"
  },
  "collection_id": ""
}
```

Interaction-only record (no explicit permission entry):

```json
{
  "module": "chrome_notifications",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-03-10T09:00:00Z",
  "event_time": "2025-10-01T08:15:00Z",
  "event_time_desc": "notification interaction last modified",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Preferences",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "source": "preferences",
    "chrome_profile": {
      "directory": "Default",
      "browser": "Chrome",
      "name": "Example"
    },
    "origin": "https://updates.example.org:443,*",
    "last_modified": {
      "value": 13403780100000000,
      "formatted": "2025-10-01T08:15:00Z"
    },
    "raw_entry": {
      "last_modified": "13403780100000000",
      "setting": {
        "1759276800": {
          "display_count": 2,
          "click_count": 2
        }
      }
    },
    "interactions": [
      {
        "date": "2025-10-01",
        "date_unix": 1759276800,
        "display_count": 2,
        "click_count": 2,
        "raw_counts": {
          "display_count": 2,
          "click_count": 2
        }
      }
    ],
    "record_kind": "interaction"
  },
  "collection_id": ""
}
```

Platform notification write: selected-field excerpt. The required `data.raw_value` bytes are unavailable. This excerpt is not a full record.

```json
{
  "module": "chrome_notifications",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-03-10T09:00:00Z",
  "event_time": "2025-11-09T14:22:00Z",
  "event_time_desc": "platform notification timestamp",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Platform Notifications/000003.log",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "source": "platform_notifications",
    "chrome_profile": {
      "directory": "Default",
      "browser": "Chrome",
      "email": "john.doe@example.org",
      "name": "Example"
    },
    "record_kind": "DATA",
    "origin": "https://news.example.com",
    "origin_from_key": "https://news.example.com",
    "notification_url": "https://news.example.com/#1breaking-story-42",
    "notification_id": "p#https://news.example.com/#1breaking-story-42",
    "source_format": "wal",
    "ldb_op": "write",
    "ldb_seq": 17,
    "key": {
      "value": "DATA:https_news.example.com_0\u0000p#https://news.example.com/#1breaking-story-42",
      "hex": "444154413A68747470735F6E6577732E6578616D706C652E636F6D5F3000702368747470733A2F2F6E6577732E6578616D706C652E636F6D2F2331627265616B696E672D73746F72792D3432",
      "base64": "REFUQTpodHRwc19uZXdzLmV4YW1wbGUuY29tXzAAcCNodHRwczovL25ld3MuZXhhbXBsZS5jb20vIzFicmVha2luZy1zdG9yeS00Mg==",
      "length": 76
    },
    "key_parts": {
      "record_type": "DATA",
      "origin_encoded": "https_news.example.com_0",
      "type_byte": {
        "value": "p",
        "hex": "70",
        "base64": "cA==",
        "length": 1
      },
      "notification_url": "https://news.example.com/#1breaking-story-42",
      "notification_id": "p#https://news.example.com/#1breaking-story-42",
      "notification_id_parts": {
        "raw": "p#https://news.example.com/#1breaking-story-42",
        "prefix": "p",
        "kind": "persistent",
        "shown_by_browser": false,
        "origin": "https://news.example.com/",
        "tag_flag": "1",
        "has_developer_tag": true,
        "developer_tag": "breaking-story-42"
      },
      "origin_from_key": "https://news.example.com"
    },
    "title": "Example notification",
    "body": "Open the article.",
    "tag": "breaking-story-42",
    "icon_url": "https://news.example.com/icon-192.png",
    "timestamp": {
      "value": 13407171720000000,
      "formatted": "2025-11-09T14:22:00Z"
    },
    "permission": {
      "setting": {
        "value": 1,
        "name": "allow"
      },
      "last_modified": {
        "value": 13407615128123456,
        "formatted": "2025-11-14T17:32:08.123456Z"
      }
    }
  },
  "collection_id": ""
}
```

**Status record example.** This example is for illustration and has anonymised
host values. One profile had a `Platform Notifications` path that is not a
directory, so `read_errors` is 1 and `partial` is `true`.

```json
{
  "module": "chrome_notifications",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000301",
  "hostname": "john-mac",
  "collected": "2026-03-10T09:00:00Z",
  "event_time": "2026-03-10T09:00:00Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "partial": true,
    "preferences_unparsed_count": 0,
    "profiles_count": 2,
    "profiles_excluded": 0,
    "protected_by_macos_excluded": 0,
    "read_errors": 1,
    "record_kind": "collection_status",
    "records_emitted": 14,
    "source_errors": {
      "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 1/Platform Notifications": "platform_directory_open: non_regular_file: not a directory: mode -rw-r--r--"
    },
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "termination": "completed"
  }
}
```

## References

- [Kangal notification parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/chrome/notifications.go) and [WAL parser](https://github.com/DataDog/kangal/blob/main/internal/modules/browser/chrome/leveldb.go) — emitted keys and parser behaviour.
[^proto]: [Chromium, notification data schema](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/notifications/notification_database_data.proto) — protobuf fields and enums.
[^conversion]: [Chromium, notification database conversions](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/notifications/notification_database_conversions.cc) — Windows-epoch microseconds, including `creation_time_millis`.
[^id]: [Chromium, notification ID generator](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/notifications/notification_id_generator.cc) — persistent and non-persistent ID shapes.
[^enum]: [Chromium, ContentSetting enum](https://raw.githubusercontent.com/chromium/chromium/main/components/content_settings/core/common/content_settings.h) — generic enum values.
[^settings]: [Chrome, contentSettings API](https://developer.chrome.com/docs/extensions/reference/api/contentSettings) — supported notification policies.
[^resources]: [Chromium, notification resource schema](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/notifications/notification_database_resources.proto) — stored image and icon fields.
[^database]: [Chromium, notification database](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/notifications/notification_database.cc) — LevelDB storage and key prefixes.
[^nviso]: [NVISO, Hunting Chromium notifications](https://blog.nviso.eu/2024/09/06/hunting-chromium-notifications/) — notification-abuse research; not a schema specification.
