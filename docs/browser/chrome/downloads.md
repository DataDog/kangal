---
new: true
---
# Chrome Downloads

**Category**: browser<br>
**Evidence type**: SQLite<br>
**Default paths**: `~/Library/Application Support/Google/Chrome/<profile>/History`, `Google/Chrome Canary/<profile>/History`, `Google/Chrome Beta/<profile>/History`, and `Chromium/<profile>/History` under the same Application Support directory<br>
**Source code**: `internal/modules/browser/chrome/downloads.go`<br>
**Last updated**: 2026-11-21

## Description

### Evidence context

Chrome download history contains URLs, target paths, transfer byte counts and status.[^1] It does not prove who started a download, opened the file, or executed it.

### What Kangal collects

Kangal collects download rows, matching URL-chain and slice rows, and unmatched or uncertain companions from Chrome-family profiles at the default paths.[^2] It reports acquisition and parsing gaps without reading download target files.

## Tables used

| Table | Output | Association |
|---|---|---|
| `downloads` | `data.download` | One complete source row per download record |
| `downloads_url_chains` | `data.url_chains` | Integer `id` matches `downloads.id`; order by `chain_index` when available |
| `downloads_slices` | `data.slices` | Integer `download_id` matches `downloads.id`; order by `offset` when available |

Companion rows without a matching integer ID remain in `orphan_chain` or `orphan_slice` records when both association columns are available. A missing companion association column or unavailable primary `id` produces `unassociated_chain` or `unassociated_slice` records and a schema error. These records state the missing key and association uncertainty; they do not prove that a primary match is absent. Duplicate primary IDs retain all primary rows and are marked as ambiguous, even if the URL-chain table is missing or cannot be associated. Matching companions are repeated on these rows. Chain gaps or duplicate indices are marked as anomalies. Neither condition creates inferred URLs.

If the primary download scan fails and the required association columns are available, all readable companion rows are retained in `recovery_chain` and `recovery_slice` records. These records state that association is uncertain. They can repeat companion rows attached to primary records before the failure. Keep recovery rows separate from true orphan counts and account for these possible repeats when counting evidence.

## Record kinds

### `download`

One primary `downloads` row with matching chain and slice rows. Duplicate integer
IDs keep every primary row; companions can occur on each matching record.

### `orphan_chain`

One URL-chain row without a matching integer primary ID. This is written only
when the required association columns are available.

### `orphan_slice`

One slice row without a matching integer primary ID, under the same association
conditions as `orphan_chain`.

### `recovery_chain`

One readable URL-chain row after a primary scan failure. Association is uncertain;
it can repeat a companion attached before that failure.

### `recovery_slice`

One readable slice after a primary scan failure. It can repeat an earlier
attachment and is counted separately from true orphans.

### `unassociated_chain`

One URL-chain row when a required association column is unavailable. Its missing
key and table explain why association is uncertain; it is not proof of an orphan.

### `unassociated_slice`

One slice row with unavailable association keys, under the same conditions as
`unassociated_chain`.

### `collection_error`

One record for each whole source that failed. A failed source is a browser
root or a profile directory that Kangal could not open or read. It can also be
a History database that Kangal could not acquire, open or read. The record has the shape of the shared
[`collection_error` record](../../ARCHITECTURE.md#status-record).
`data.source`, `data.path` and `source_path` are the path of the failed
source, and `data.error` is `<stage>: <error text>`. The stage is
`browser_discovery`, `profile_discovery`, `acquisition`, `sqlite_open` or
`sqlite_integrity`. The status record has a `source_errors` entry under the
same path. `username` is the account of the home. The record also has
`data.chrome_profile`, and `data.refused_component` when a path component of
the source is a symlink that Kangal did not follow, at any stage.

### `source_evidence`

The evidence of a failed stage. Examples are the acquisition data of a History
copy, the table of a failed query or the refused symlink component of a path.
It follows the `collection_error` record of a whole source that failed. It
also comes for a part of a History database that failed while other parts
were read. Such a part is a missing table or column, a failed count or query,
or an integrity check that found damage. These parts have a `source_errors` entry or a
`source_issues` entry, but no `collection_error` record.

### `symlink_not_followed`

One record for each symlinked profile directory. It keeps the link evidence.
Kangal does not read the link target. An `excluded_entry` record for the same
path follows it.

### `excluded_entry`

One record for each symlinked profile directory. The profile is out of scope by
design: the record does not set `partial`, and it counts in
`profiles_excluded`. It has `data.path` and `data.reason`
(`symlinked profile directory; Kangal does not follow profile symlinks`).

There is also one record for each `History` path or `-wal`, `-shm` or
`-journal` sidecar that is a stable symbolic link. Kangal does not follow it,
by design, and does not read its target. The record does not set `partial`,
and it counts in `symlinks_excluded`. It has `data.path`, `data.reason`
(`symlink not followed`), `data.symlink_target`, `data.identity`,
`data.identity_after`, `data.target_followed` (`false`) and
`data.chrome_profile`. A `History` link stops the read of that profile. Kangal
does not copy a sidecar link, and reads the database without it. The
acquisition entry of the link has `excluded_reason`. A link that changes while
Kangal reads its target is not excluded: the acquisition fails.

### `collection_status`

The module writes the standard [status record](../../ARCHITECTURE.md#status-record) as its last record.

This module adds:

- `profiles_count`: History databases that the module processed.
- `downloads_emitted`: written `download` records.
- `url_chain_rows_count`, `slice_rows_count`: rows in the readable companion
  tables. Each row counts once, also when a join is ambiguous.
- `orphans_emitted`: written `orphan_chain` and `orphan_slice` records.
- `recoveries_emitted`: written `recovery_chain` and `recovery_slice` records.
  They come after a failed primary scan and can repeat earlier attachments.
- `unassociated_emitted`: written `unassociated_chain` and `unassociated_slice`
  records.
- `download_errors`: `download` records with an item error. The error is an
  ID that is not an integer (`association_error`), a failed duplicate-ID count
  (`association_summary_error`) or a failed companion query
  (`companion_errors`). Each one is also an issue of kind `association`,
  `association_summary` or `companion_query`. A value above 0 sets `partial`.
- `profiles_excluded`: symlinked profile directories that the module does not
  follow. Each one has an `excluded_entry` record.
- `symlinks_excluded`: artifact paths that are symbolic links. Kangal does not
  follow them, by design. Each one has an `excluded_entry` record. This count
  does not set `partial`.
- `source_errors`: one entry under the path of each source with a failure. A
  whole source that failed also has a `collection_error` record.
- `source_issues` of kind `unsupported_schema`: a missing companion table, a
  missing `downloads` table, or a table without its association column.
- `acquisition_is_atomic`: always `false`. The copies are sequential.
- `companion_counts_complete`: `false` when discovery, acquisition, SQLite
  open or integrity, schema, or a companion count prevents full source counts.
  A symlinked profile directory is out of scope and does not change it.
  The counts then describe only the readable sources.

## Data formatting

Source values remain under `download`, `url_chains`, `slices`, or the orphan, recovery, or unassociated `row`. Column names are preserved, including unknown and generated columns. NULL stays `null`. Binary values have `value`, uppercase `hex`, `base64`, and `length`. Use hex or base64 for exact bytes because a string cannot preserve invalid UTF-8.

Text in declared `DATE`, `DATETIME`, and `TIMESTAMP` columns keeps its original spelling and timezone text. The query uses SQLite's unary `+` expression to prevent driver date parsing. This expression preserves the runtime integer, real, text, binary, or NULL value; it does not cast an entire column to text.[^4]

Non-finite REAL values use a tagged object because JSON cannot encode them as numbers. `type` is `sqlite_real`, `value` is `+Inf`, `-Inf`, or `NaN`, and `ieee754_binary64` is the exact observed 64-bit value as 16 lowercase hexadecimal digits. Finite numbers stay numbers. Only received floating-point values are tagged; a SQLite NULL remains `null`.

Known timestamps have a separate `timestamps` object. Each entry retains `value` and adds `formatted` as RFC3339Nano UTC. Chrome uses microseconds since 1601-01-01.[^1] Zero, negative, wrong-type, or out-of-range timestamps have a null formatted value. A recognized legacy `full_path`/`url` schema is preserved without a guessed Chrome epoch conversion.

**download collection conditions**

One primary `downloads` row with matching chain and slice rows. Duplicate integer
IDs keep every primary row; companions can occur on each matching record.
Inline errors and `evidence_partial=true` identify detected gaps.

**collection_error collection conditions**

A whole source that failed. A `source_evidence` record with the evidence of the
failed stage can follow it.

**source_evidence collection conditions**

The evidence of a failed stage. `failed_stage` and `error` identify the gap.
Context fields depend on the failed stage. Readable rows can follow the record.

**symlink_not_followed collection conditions**

A symlinked profile directory. The record has `evidence_partial=true` when
Kangal could not observe the link.

**collection_status collection conditions**

The module writes the status record on completion, on a source failure and on
cancellation. It does not write it after a callback failure. Zero data counts
with `partial=false` and `companion_counts_complete=true` describe no rows in
the processed scope.

No current live-test field inventory or example receipt is available. This page
uses source and tests for its inventory. No current record shows the examples’
historical provenance.

## Field reference

### `module`

**Source:** Module registration

Module name

### `category`

**Source:** Module registration

`browser`

### `collection_id`

**Source:** Kangal collection context

Collection identifier; can be empty without that context

### `hostname`

**Source:** Host lookup

Collected host name

### `username`

**Source:** Home directory

User name associated with the source path; does not identify the actor

### `collected`

**Source:** Record builder clock

Record creation time in RFC3339Nano UTC

### `source_path`

**Source:** Source path

Source path for this record. The key is missing when the path is empty.

### `tool`

**Source:** Record builder

`kangal`

### `tool_version`

**Source:** Build version

Kangal version, or `dev`

### `data`

**Source:** Module output

Fields for the indicated record kind.

### `event_time`

**Source:** Derived — `downloads.start_time`

A valid nonzero modern start time gives the browser download start time. If it is missing or invalid, the collection start time is used. This fallback is not a download timestamp.

### `event_time_desc`

**Source:** Derived

`browser download start time` identifies a source timestamp. `collection start time; download start time unavailable` identifies the fallback. Orphan, recovery, unassociated, error, and status descriptions state that the source event time is unavailable or that the time is the collection start.

### `data.record_kind`

**Source:** Derived

`download`, `orphan_chain`, `orphan_slice`, `recovery_chain`, `recovery_slice`, `unassociated_chain`, `unassociated_slice`, `source_evidence`, `symlink_not_followed`, `collection_error`, `excluded_entry`, or `collection_status`. The [status record](../../ARCHITECTURE.md#status-record) section gives the `collection_status` fields.

### `data.chrome_profile.directory`

**Source:** Profile directory

Directory name; source context, not an actor identity

### `data.chrome_profile.browser`

**Source:** Matched browser root

Browser variant name; blank on terminal status

### `data.download`

**Source:** Full `downloads` row

All discovered source columns

`data.download`, `data.url_chains[]`, `data.slices[]`, and `data.row` keep all
discovered source keys, including unknown keys. The source-column Type cells
show the possible JSON types, rather than only SQLite declarations. Integer and
finite REAL values are JSON numbers; text is a string; NULL is null. BLOBs and
non-finite REAL values use the objects below. This also applies to malformed
values in known columns. Source columns missing from a schema are not included.

`data.download`, `state_name`, `url_chains`, `slices`, `timestamps`, and
`acquisition` exist on primary records. Companion records contain `row` and
`acquisition`. Association diagnostics exist only on their corresponding error
paths. Boolean anomaly and uncertainty keys are omitted when not set; their
absence is not a new completeness guarantee. `timestamps` can be empty; each
entry exists only when the corresponding source column exists.

- `id`: Browser download identifier
- `guid`: Stored download GUID
- `current_path`, `target_path`: Recorded current and target local paths; no target file is opened
- `start_time`, `end_time`, `last_access_time`: Original integer timestamp values
- `received_bytes`, `total_bytes`: Recorded received and expected transfer byte counts
- `state`: Raw browser download-state code; not a current file check
- `danger_type`: Raw browser danger classification; not a Kangal malware verdict
- `interrupt_reason`: Raw download interruption code
- `hash`: Stored content SHA-256 BLOB; distinct from the acquisition SHA-1
- `opened`: Stored opened flag; does not identify an actor or prove execution
- `transient`: Stored transient-download flag
- `referrer`: Recorded HTTP referrer
- `site_url`: Recorded initiating site URL
- `embedder_download_data`: Stored embedder data; kept without protocol decoding
- `tab_url`, `tab_referrer_url`: Recorded initiating tab URL and tab referrer
- `http_method`: Stored request method
- `by_ext_id`, `by_ext_name`: Recorded initiating extension ID and name
- `by_web_app_id`: Recorded initiating web-app ID
- `etag`, `last_modified`: Stored server response validators; not filesystem timestamps
- `mime_type`, `original_mime_type`: Stored MIME types

Current Chromium source defines these columns.[^1] The module also keeps every other discovered column.

Unknown numeric codes remain raw. They are not assigned a guessed meaning.

### `data.state_name`

**Source:** Derived from `downloads.state`

Stored download-state label; null for missing, NULL, non-integer, or unknown values

`data.download.state` keeps the raw database value. `data.state_name` adds the label below. These values use Chromium's stored History enum, which differs from its runtime enum.[^5]

| Stored value | `data.state_name` | Meaning |
|---|---|---|
| `0` | `in_progress` | The browser recorded an unfinished download |
| `1` | `complete` | The browser recorded a completed download |
| `2` | `cancelled` | The browser recorded a cancelled download |
| `3` | `legacy_bug_140687` | Legacy state code; Chromium migrates this value to interrupted[^1] |
| `4` | `interrupted` | The browser recorded an interrupted download |

An interrupted download can be resumed. It does not necessarily mean a permanent failure. Use the raw `interrupt_reason` for the recorded interruption code. The module does not decode that code. A stored `in_progress` value does not confirm that a transfer is active now. A stored `complete` value does not confirm that the target file still exists. These labels describe the acquired database only.

### `data.url_chains`


**Source:** Full matching `downloads_url_chains` rows

Ordered request chain rows; empty when none can be associated. Each row keeps all source columns and values, including unknown columns.

- `id`: Stored download ID.
- `chain_index`: Recorded position; zero is the initial request, and the largest index is the final recorded URL.[^1]
- `url`: Full stored URL.

### `data.slices`


**Source:** Full matching `downloads_slices` rows

Recorded transfer ranges; empty when none can be associated. Each row keeps all source columns and values, including unknown columns.

- `download_id`: Stored download ID.
- `offset`: Slice offset in the target file, in bytes.[^1]
- `received_bytes`: Recorded byte count for the slice.
- `finished`: Stored slice completion flag.

### `data.row`


**Source:** Full companion row

One full source-table row on an orphan, recovery or unassociated record. Chain records use the `data.url_chains[]` source shape; slice records use the `data.slices[]` source shape.

### `data.association_uncertain`

**Source:** Association diagnostic

True when missing association keys or a failed primary scan prevent reliable companion association

### `data.association_reason`

**Source:** Unassociated-row diagnostic

`missing_companion_association_column` or `primary_association_column_unavailable`

### `data.association_table`

**Source:** Unassociated-row diagnostic

Table whose required association key is unavailable

### `data.primary_scan_error`

**Source:** Recovery diagnostic

The primary scan failure that caused recovery; these rows can repeat earlier attachments

### `data.timestamps.start_time`

**Source:** `downloads.start_time`

Raw `value` and UTC `formatted` start time

### `data.timestamps.end_time`

**Source:** `downloads.end_time`

Raw `value` and UTC `formatted` end time; unset values stay null

### `data.timestamps.last_access_time`

**Source:** `downloads.last_access_time`

Raw `value` and UTC `formatted` recorded access time

### `data.companion_errors`

**Source:** Companion query diagnostic

Table-name-to-error map; readable primary rows and any companion prefix are available

### `data.association_error`

**Source:** Derived ID-type check

Primary ID cannot be used for association

### `data.association_summary_error`

**Source:** Duplicate-ID query diagnostic

The duplicate count is unavailable; readable primary and companion rows are available

### `data.association_ambiguous`

**Source:** Derived duplicate-ID count

Multiple primary rows have the same integer ID

### `data.matching_download_rows`

**Source:** Derived count

Number of primary rows with that integer ID

### `data.url_chain_anomaly`

**Source:** Derived index check

Chain indices have a gap, duplicate, or invalid type

### `data.acquisition`

**Source:** Source artifact

The `files.<name>` paths below are relative to `data.acquisition`.
`<name>` is `History`, `History-wal`, `History-shm`, or `History-journal`.
`identity.*` paths are relative to an acquired-file or profile-link identity.
A file observation can contain only `present=false`; later fields depend on
successful observation and copy. A failed acquisition can leave missing observations in the
`files` map. Do not treat omitted fields as zero values.


Diagnostics after acquisition retain the acquisition map, even when no usable rows are read. Table diagnostics also identify the affected table.

Acquisition evidence can be partial when a source read fails. Missing fields are not proof of a zero-length source. SQLite can update the private copy during recovery; the SHA-1 identifies the source bytes acquired before that recovery.

Acquisition method and file observations; included after staging begins

### `data.acquisition.acquisition_is_atomic`

**Source:** Derived

Always false for separate byte copies

### `data.acquisition.method`

**Source:** Derived

`no_follow_byte_copy`

### `data.acquisition.files`

**Source:** Source observations

One entry each for History, WAL, SHM, and rollback journal

### `data.acquisition.files.<name>.present`

**Source:** Source directory observation

Whether the source file existed

### `data.acquisition.files.<name>.identity`

**Source:** Source file metadata

Device, inode, size, mode, UID, GID, modification time, and change time

### `data.acquisition.files.<name>.copied_bytes`

**Source:** Owned copy

Bytes copied

### `data.acquisition.files.<name>.sha1`

**Source:** Owned copy

Lowercase SHA-1 of the copied source bytes

### `data.acquisition.files.<name>.target_followed`

**Source:** Derived safe-read result

False for rejected symlink or non-regular source

### `data.acquisition.files.<name>.symlink_target`

**Source:** Link text

Recorded symlink text; no target content was read

### `data.acquisition.files.<name>.excluded_reason`

**Source:** Derived safe-read result

`symlink not followed` for a stable symbolic link that Kangal excluded by
design. The same path has an `excluded_entry` record.

### `data.acquisition.files.<name>.identity_after`

**Source:** Post-observation link metadata

Full identity after the descriptor-relative target read, or null if unavailable

### `data.acquisition.files.<name>.target_association_unknown`

**Source:** Link integrity diagnostic

True when target-read failure or an identity change prevents binding the recorded text to the original entry

### `data.acquisition.files.<name>.symlink_observation_error`

**Source:** Link integrity diagnostic

Target-read, post-stat, or identity-change error; before and after observations are separate

### `data.failed_stage`

**Source:** Collector diagnostic, on `source_evidence`

Failed step: `browser_discovery`, `profile_discovery`, `acquisition`,
`sqlite_open`, `sqlite_integrity`, `schema`, `companion_count`,
`downloads_query` or `companion_query`

### `data.error`

**Source:** Collector diagnostic, on `source_evidence`

Error text of the failed step

### `data.path`

**Source:** Profile-link observation, on `symlink_not_followed`

Path of the symlinked profile directory

### `data.evidence_partial`

**Source:** Derived

A source or interpretation gap was detected. The status record counts these
records in `evidence_partial_emitted` and has `partial: true`.

The status record is the last record. A callback failure stops delivery, also of the status record. Source errors do not silently remove other profiles. A companion query error retains the readable primary download row and any companion rows read before the error. A profile-directory read error retains the returned entry prefix. An integrity failure is visible; readable rows from the private copy can still be recovered.

Profile-link identities use the same metadata shape as acquired-file identities. Target text is read through the directory descriptor used for enumeration. An ancestor replacement does not redirect that read to another directory. A failed or changed observation is explicit, and no link target content is read.

### `data.target_followed`

**Source:** Profile-link observation

False; link target content was not read

### `data.symlink_target`

**Source:** Profile-link observation

Recorded link text, or null when unavailable

### `data.identity`


**Source:** Profile-link metadata

Identity of the profile symlink before the link-text read through the enumerated directory descriptor. Null when the initial observation is unavailable. Kangal does not read the target content.

### `data.identity_after`


**Source:** Profile-link metadata

Identity of the profile symlink after the link-text read through the same directory descriptor. Null when the final observation is unavailable. An identity change can prevent association with the original entry.

### `data.target_association_unknown`

**Source:** Profile-link integrity

True if the initial observation, target read, or identity check fails, or the link changes

### `data.symlink_observation_error`

**Source:** Profile-link diagnostic

Failed identity or target observation, or recorded replacement; available identities and target text are visible

### `data.table`

**Source:** Error context, on `source_evidence`

Table whose schema, query, or count failed

### `data.association_column`

**Source:** Error or association context

Missing association key required to join the table; unassociated rows are visible

### `data.refused_component`

**Source:** Refused source-path component, on `collection_error` and `source_evidence`

Full source link `path`, `target`, `identity`, and `target_followed=false`; no target read. It comes for every failed stage whose error is a refused symlink component

### `data.refused_component.identity`

**Source:** Source link stat

Device, Inode, Generation, Mode, LinkCount, UID, GID, Size, Flags, and the Sec/Nsec pairs for ATime, MTime, CTime, and BTime

Evidence and source context

For `data.refused_component.identity`, every member below is a JSON integer
from the refused component's `stat`: `Device`, `Inode`, `Generation`, `Mode`,
`LinkCount`, `UID`, `GID`, `Size`, and `Flags`. They identify the source entry,
mode bits, ownership, size, and flags. Time members `ATimeSec`, `ATimeNsec`,
`MTimeSec`, `MTimeNsec`, `CTimeSec`, `CTimeNsec`, `BTimeSec`, and `BTimeNsec`
contain Unix seconds and nanoseconds for access, modification, metadata change,
and birth time. These capitalised members differ from the lowercase acquired-file
identity members above.

For every source BLOB container, `value`, `hex`, and `base64` are strings and
`length` is an integer number. `value` is a JSON string conversion; `hex` and
`base64` give exact bytes. For every non-finite REAL container, `type`, `value`,
and `ieee754_binary64` are strings with the meanings in Data formatting. These
members apply inside any kept source row and timestamp `value`.

### `data.chrome_profile`

**Source:** Matched profile

Contains `directory` and `browser`; this module adds no account fields

### `data.timestamps`

**Source:** Primary timestamp columns

Entries for discovered `start_time`, `end_time`, and `last_access_time`

### `data.companion_errors.<table>`

**Source:** Companion query failure

Error for the affected table

### `data.refused_component.path`

**Source:** Refused path component

Link path at which source opening stopped

### `data.refused_component.target`

**Source:** Link text

Recorded target text; empty if unavailable

### `data.refused_component.target_followed`

**Source:** Safe source open

False

### `data.identity.device`

**Source:** `stat` identity

Recorded source file identity

### `data.identity_after.device`

**Source:** `stat` identity

Recorded source file identity

### `data.acquisition.files.<name>.identity.device`

**Source:** `stat` identity

Recorded source file identity

### `data.acquisition.files.<name>.identity_after.device`

**Source:** `stat` identity

Recorded source file identity

### `data.identity.inode`

**Source:** `stat` identity

Recorded source file identity

### `data.identity_after.inode`

**Source:** `stat` identity

Recorded source file identity

### `data.acquisition.files.<name>.identity.inode`

**Source:** `stat` identity

Recorded source file identity

### `data.acquisition.files.<name>.identity_after.inode`

**Source:** `stat` identity

Recorded source file identity

### `data.identity.size`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.identity_after.size`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.acquisition.files.<name>.identity.size`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.acquisition.files.<name>.identity_after.size`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.identity.mode`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.identity_after.mode`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.acquisition.files.<name>.identity.mode`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.acquisition.files.<name>.identity_after.mode`

**Source:** `stat` metadata

Bytes and full Unix mode bits

### `data.identity.uid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.identity_after.uid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.acquisition.files.<name>.identity.uid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.acquisition.files.<name>.identity_after.uid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.identity.gid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.identity_after.gid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.acquisition.files.<name>.identity.gid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.acquisition.files.<name>.identity_after.gid`

**Source:** `stat` metadata

Source owner and group IDs

### `data.identity.mtime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.identity_after.mtime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.acquisition.files.<name>.identity.mtime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.acquisition.files.<name>.identity_after.mtime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.identity.ctime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.identity_after.ctime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.acquisition.files.<name>.identity.ctime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.acquisition.files.<name>.identity_after.ctime`

**Source:** `stat` metadata

Objects with `Sec` and `Nsec`; change time is not creation time

### `data.identity.mtime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.identity_after.mtime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.acquisition.files.<name>.identity.mtime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.acquisition.files.<name>.identity_after.mtime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.identity.ctime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.identity_after.ctime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.acquisition.files.<name>.identity.ctime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.acquisition.files.<name>.identity_after.ctime.Sec`

**Source:** `stat`

Unix seconds for the named time

### `data.identity.mtime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.identity_after.mtime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.acquisition.files.<name>.identity.mtime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.acquisition.files.<name>.identity_after.mtime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.identity.ctime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.identity_after.ctime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.acquisition.files.<name>.identity.ctime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.acquisition.files.<name>.identity_after.ctime.Nsec`

**Source:** `stat`

Nanosecond part of the named time

### `data.timestamps.start_time.value`

**Source:** Corresponding `downloads` column

Unchanged source value, including binary/non-finite wrappers

### `data.timestamps.end_time.value`

**Source:** Corresponding `downloads` column

Unchanged source value, including binary/non-finite wrappers

### `data.timestamps.last_access_time.value`

**Source:** Corresponding `downloads` column

Unchanged source value, including binary/non-finite wrappers

### `data.timestamps.start_time.formatted`

**Source:** Chrome-epoch conversion

Null for an invalid, unsupported legacy, or unavailable timestamp

### `data.timestamps.end_time.formatted`

**Source:** Chrome-epoch conversion

Null for an invalid, unsupported legacy, or unavailable timestamp

### `data.timestamps.last_access_time.formatted`

**Source:** Chrome-epoch conversion

Null for an invalid, unsupported legacy, or unavailable timestamp

## Retention period

This module does not show a fixed retention period. It reports rows in acquired profile databases. Browser settings, user actions, profile removal, and private browsing can change which rows the database keeps. A missing row is not proof that no download occurred.

## Example output

This existing example has a stated historical local origin, but no current
receipt verifies that provenance. It is illustrative here. User, path, URL, GUID,
file identity, and hash values are anonymised. The added `state_name` follows the
stored state. The example has no transfer slices.

```json
{
  "module": "chrome_downloads",
  "category": "browser",
  "collection_id": "example-collection",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-10-02T11:27:05.804997Z",
  "event_time": "2024-09-23T14:41:16.435004Z",
  "event_time_desc": "browser download start time",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/History",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "acquisition": {
      "acquisition_is_atomic": false,
      "files": {
        "History": {
          "copied_bytes": 637304832,
          "identity": {
            "device": 16777229,
            "inode": 100,
            "size": 637304832,
            "mode": 33152,
            "uid": 501,
            "gid": 20,
            "mtime": {
              "Sec": 1790939877,
              "Nsec": 260528926
            },
            "ctime": {
              "Sec": 1790939877,
              "Nsec": 260528926
            }
          },
          "present": true,
          "sha1": "0000000000000000000000000000000000000000"
        },
        "History-journal": {
          "copied_bytes": 8720,
          "identity": {
            "device": 16777229,
            "inode": 100,
            "size": 8720,
            "mode": 33152,
            "uid": 501,
            "gid": 20,
            "mtime": {
              "Sec": 1790939944,
              "Nsec": 140880127
            },
            "ctime": {
              "Sec": 1790939944,
              "Nsec": 140880127
            }
          },
          "present": true,
          "sha1": "0000000000000000000000000000000000000000"
        },
        "History-shm": {
          "present": false
        },
        "History-wal": {
          "present": false
        }
      },
      "method": "no_follow_byte_copy"
    },
    "chrome_profile": {
      "browser": "Chrome",
      "directory": "Default"
    },
    "download": {
      "by_ext_id": "",
      "by_ext_name": "",
      "by_web_app_id": "",
      "current_path": "/Users/john.doe/Downloads/example.zip",
      "danger_type": 0,
      "embedder_download_data": "example",
      "end_time": 13371576123039528,
      "etag": "",
      "guid": "00000000-0000-4000-8000-000000000000",
      "hash": {
        "base64": "",
        "hex": "",
        "length": 0,
        "value": ""
      },
      "http_method": "",
      "id": 1,
      "interrupt_reason": 0,
      "last_access_time": 0,
      "last_modified": "example",
      "mime_type": "image/jpeg",
      "opened": 0,
      "original_mime_type": "image/jpeg",
      "received_bytes": 131940,
      "referrer": "https://example.test/download",
      "site_url": "",
      "start_time": 13371576076435004,
      "state": 1,
      "tab_referrer_url": "https://example.test/download",
      "tab_url": "https://example.test/download",
      "target_path": "/Users/john.doe/Downloads/example.zip",
      "total_bytes": 131940,
      "transient": 0
    },
    "record_kind": "download",
    "state_name": "complete",
    "slices": [],
    "timestamps": {
      "end_time": {
        "formatted": "2024-09-23T14:42:03.039528Z",
        "value": 13371576123039528
      },
      "last_access_time": {
        "formatted": null,
        "value": 0
      },
      "start_time": {
        "formatted": "2024-09-23T14:41:16.435004Z",
        "value": 13371576076435004
      }
    },
    "url_chains": [
      {
        "chain_index": 0,
        "id": 1,
        "url": "https://example.test/download"
      }
    ]
  }
}
```

No current provenance record is available for this status example. It is not
a same-run companion to the data example above. One History database has no
companion tables, and Kangal could not acquire another one. These failures
prevent full host-wide companion totals. The counters describe readable
sources. Host, path and collection labels are anonymised.

```json
{
  "module": "chrome_downloads",
  "category": "browser",
  "collection_id": "example-collection",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-02T14:17:42.198799Z",
  "event_time": "2026-10-02T14:17:42.198799Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "acquisition_is_atomic": false,
    "companion_counts_complete": false,
    "download_errors": 0,
    "downloads_emitted": 808,
    "evidence_partial_emitted": 0,
    "orphans_emitted": 0,
    "partial": true,
    "profiles_count": 5,
    "profiles_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 812,
    "recoveries_emitted": 0,
    "slice_rows_count": 0,
    "source_errors": {
      "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 4/History": "acquisition: permission denied"
    },
    "source_issue_count": 2,
    "source_issues": [
      {
        "kind": "unsupported_schema",
        "path": "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 3/History",
        "error": "missing or unsupported table downloads_url_chains"
      },
      {
        "kind": "unsupported_schema",
        "path": "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 3/History",
        "error": "missing or unsupported table downloads_slices"
      }
    ],
    "symlinks_excluded": 0,
    "termination": "completed",
    "unassociated_emitted": 0,
    "url_chain_rows_count": 1028
  }
}
```

## References

[^1]: [Chromium, download database implementation](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/history/core/browser/download_database.cc) — table definitions, associations, source fields, and timestamps.
[^2]: [Chromium, User Data Directory](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/user_data_dir.md) — standard browser and profile locations.

- [SQLite, Backup API](https://www.sqlite.org/backup.html) and [SQLite, Write-Ahead Logging](https://www.sqlite.org/wal.html) — snapshot semantics and the role of WAL sidecars. Direct live-source backup was not selected because ordinary read-only connections can create or interact with source sidecars. [SQLite URI parameters](https://www.sqlite.org/uri.html) explains why immutable mode is unsafe for a changing live source.

[^4]: [SQLite, expression operators](https://www.sqlite.org/lang_expr.html#operators) and [SQLite, expression affinity](https://www.sqlite.org/datatype3.html#affinity_of_expressions) — unary `+` keeps values and removes column-expression affinity.
[^5]: [Chromium, stored download constants](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/history/core/browser/download_constants.h) — download-state values saved to the History database.
