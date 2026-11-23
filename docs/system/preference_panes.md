# Preference Panes

**Category**: System<br>
**Evidence type**: Bundle files, property lists, file identity, and reported code-signing metadata<br>
**Default paths**: `/System/Library/PreferencePanes/`, `/Library/PreferencePanes/`, and each discovered local user's `~/Library/PreferencePanes/`<br>
**Source code**: `internal/modules/system/preference_panes.go`, `internal/modules/system/plugin_bundles.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

A preference pane bundle contains code and metadata for settings interfaces. Bundle identity, declared content types, hashes, and signing results can help compare installed handlers. A file does not prove that its code ran or identify who installed it.[^1][^2]

### What Kangal collects

Kangal reads matching entries in the listed built-in, all-user, and discovered local-user roots. It keeps full readable plists, source metadata, executable hashes, and assessment results. It does not read linked bundle targets or search arbitrary application bundles. For missing, malformed, or changed sources, Kangal emits status or evidence with gaps.

Collection is live. Path checks cannot exclude every replace-and-restore race. Current live-test notes are unavailable; field checks use source and tests, and live completeness is unknown.

## Record kinds

The discriminator is `data.record_kind`.

### `bundle`

One matching immediate directory entry. For a link, an observation failure, or a non-directory entry, Kangal can emit evidence with gaps.

### `source_status`

One source-scope result, including an empty, missing, or unreadable root.

### `collection_error`

One failed source: a root that Kangal could not open or read completely, or a failed home discovery source. `data.source` names the source (the root path or `home_discovery`). `data.path` gives the path, and `data.error` gives the error text.

The error text starts with the stage that failed:

- For a root: `open`, `stat`, `read`, `verify` or `close`, for example `open: …`.
- For home discovery: `run` or `decode` for `dscl` (path `directory_service`), and `read directory`, `identity`, `verify` or `close` for `/Users`.

An issue with one account or one home is not a failed source. It is in `source_issues` with kind `home_discovery`, and it has no `collection_error` record.

The [status record](../output/status-record.md) section describes this record. The matching `source_status` record keeps the observation.

### `collection_status`

The last record of the module tells you how the run ended and if some evidence is missing. The [status record](../output/status-record.md) section describes the standard fields.

This module adds:

| Field | Meaning |
|---|---|
| `roots_count` | Selected roots: the fixed roots and one root for each discovered home. |
| `roots_scanned_count` | Roots that Kangal opened safely. |
| `roots_excluded` | Roots that do not exist. An absent root does not set `partial`. |
| `entries_count` | All immediate entries in the scanned roots. |
| `matched_entries_count` | Entries with the `.prefPane` suffix. |
| `bundles_emitted` | `bundle` records written. |
| `evidence_partial_emitted` | `bundle` records with `evidence_partial: true`. Kangal counts these records when it writes them. A value above 0 sets `partial`. |
| `source_read_errors` | Root open, integrity, read or close failures. Each failed root is also in `source_errors` under its path, with the stage at the start of the text. |
| `home_discovery_errors` | Home discovery issues and failed home discovery sources. A failed source is in `source_errors["home_discovery"]` with a `collection_error` record. An issue with one account or one home is in `source_issues` with kind `home_discovery`. |
| `chunks_emitted` | `evidence_chunk` records written for large records. |
| `enrichment_failed_count` | `bundle` records whose executable hash, code signing or notarization check failed. The error text is in `data.errors`. These checks are enrichment, so this counter does not set `partial`. A check that a cancellation stopped does not count: the record then has `evidence_partial: true`. |
| `symlinks_excluded` | Bundle entries that are symbolic links. Kangal does not follow them, by design. Each one has a `bundle` record whose `source_entry` has `entry_type: symlink` and the `symlink_target`. A value above 0 does not set `partial`. |

A run without errors and with zero bundles means that no matching entry was found in the selected roots.

### `evidence_chunk`

One part of a record whose full data exceeds the record limit. A summary alone does not contain the full evidence.

## Data formatting

Plist keys keep their spelling and nested structure. Unknown keys stay included. Plist data bytes use JSON base64 strings.
Non-finite reals use an object with string fields `type: "plist_real"`, `value`, and either `ieee754_binary64` or `ieee754_binary32`.
The bit string keeps the decoded IEEE-754 representation. Finite reals are JSON numbers.
Plist dates outside years 0000–9999 use an object with string fields `type: "plist_date"` and `value`.
`value` contains the formatted RFC3339Nano date. Other dates use JSON timestamp strings.

`info_plist_raw` has only `length`, `sha1`, and `base64`. These describe the kept bytes, which can be an 8 MiB prefix.
`info_plist_sha1` describes the full stream only after a full read and successful integrity checks. Decode failure alone does not remove this digest.
Raw metadata times use Unix seconds and nanoseconds. Formatted times use UTC and RFC3339Nano. Zero is a value that is not missing.
SHA-1 supports content comparison; it does not prove authenticity. Output order is unspecified.

## Field reference

### `module`

**Source:** Record construction

Module identifier.

### `category`

**Source:** Record construction

`system`.

### `collection_id`

**Source:** Record construction

Collection identifier; can be empty without a run.

### `hostname`

**Source:** Record construction

Host name; can be empty without a run.

### `username`

**Source:** Record construction

Account for a user root, or observed owner for a bundle in another root. This is not actor attribution. The `collection_status` record has no username.

### `collected`

**Source:** Record construction

Time when Kangal builds the record.

### `event_time`

**Source:** Record construction

Bundle entry modification time when available, otherwise collection time. Source-root status records use collection time. Home-discovery status uses collection start time. The `collection_error` record uses the time the module started. The `collection_status` record uses the time the module started. Chunks and summaries copy the parent time. These times do not prove installation or execution.

### `event_time_desc`

**Source:** Record construction

`bundle entry modification time; not installation or execution time` or `collection time; source modification time unavailable` for bundles. Source status uses `collection start time` or `collection time` according to its scope. The `collection_error` record uses `collection_time (source error)`. The `collection_status` record uses `collection_time (status record)`.

### `source_path`

**Source:** Record construction

Unresolved source path; not included when empty, as in the `collection_status` record.

### `tool`

**Source:** Record construction

`kangal`.

### `tool_version`

**Source:** Record construction

Build version, or `dev`.

### `data`

**Source:** Module output

Record fields described below.

### `data.record_kind`

**Source:** Record role

`bundle`, `source_status`, `collection_error`, `collection_status`, or `evidence_chunk`.

### `data.scope`

**Source:** Selected root

`builtin`, `system`, `user`, or `home_discovery`.

### `data.source_entry`

**Source:** Directory observation

Bundle entry; also included on some root failures.

### `data.evidence_partial`

**Source:** Acquisition checks

Included on bundles; true when acquisition or parsing is not full. A failed executable hash, a failed signing or notarization check, a bundle symbolic link that Kangal does not follow, or a bundle component that does not exist (see `data.bundle_incomplete`) does not set it. Each record with `true` counts in `evidence_partial_emitted` and makes the status record partial.

### `data.bundle_incomplete`

**Source:** Plist and executable open

`true` when a bundle component does not exist on disk: `Contents`, `Contents/Info.plist`, `Contents/MacOS` or the declared executable. A missing component is an observed fact, not lost evidence, so it does not set `evidence_partial`. The error text is in `data.errors`. Absent when Kangal finds every component. On current macOS, many `/System/Library/PreferencePanes` bundles are stubs without `Contents`.

### `data.errors`

**Source:** Acquisition checks

Different bundle diagnostics, including signing and policy failures.

### `data.info_plist`

**Source:** Contents/Info.plist

Full decoded source value, including unknown keys. A non-dictionary root is kept with an error. Source keys such as `CFBundleIdentifier`, `CFBundleVersion`, and `CFBundleExecutable` keep their artifact meaning. Null before a decoded value is available.

### `data.info_plist_file`

**Source:** Opened plist metadata

File metadata. Null when safe observation is unavailable. Unavailable values inside the object are null; zero is a valid observed value.

### `data.info_plist_sha1`

**Source:** Initial plist byte stream

Full-stream SHA-1 after a full read and integrity checks that pass. Decode failure alone does not remove the digest. Null after read or integrity failure.

### `data.info_plist_decode_mode`

**Source:** Decoder retry

Optional `relaxed_apple_xml`; only the header changes for decoding, not source bytes or body values.

### `data.info_plist_observation`

**Source:** Refused plist link

Optional diagnostic object; shape below. No target read.

### `data.executable_file`

**Source:** Shared SHA-1 observation

Observed file reference. Null until Kangal tries to observe the source. A refused final link uses this object; a refused ancestor uses `data.executable_observation`.

### `data.executable_observation`

**Source:** Refused executable ancestor

Optional diagnostic object for an ancestor link. Kangal does not observe the executable itself.

### `data.executable_sha1`

**Source:** Shared SHA-1 service

Full-stream digest after safe observation and hashing. Null until a digest is available. A failed hash keeps its error text in `data.errors` and does not set `evidence_partial`.

### `data.code_signing`

**Source:** Signing display

Reported signing data; display alone does not verify a signature. Null before inspection.

### `data.notarization`

**Source:** Policy assessment

Current execute-policy result, not proof of a historical ticket. A policy rejection does not prove malicious code. The container can be null before assessment.

### `data.enrichment_integrity_valid`

**Source:** Final generation checks

True when bundle, plist, and executable association checks pass. Not signature verification. The checks use the file identity, not the hash: the value can be `true` when `executable_sha1` is null because the hash failed.

### `data.enrichment_skipped`

**Source:** Acquisition checks

Optional `incomplete_primary_evidence`. Full stable plist and executable evidence are necessary for commands. Early failure or cancellation can omit this field; absence does not mean success.[^impl].

### `data.info_plist_raw`

**Source:** Captured plist bytes

Raw evidence after read, integrity, decode, or size failure. Its bytes can be an 8 MiB prefix.

### `data.info_plist_raw.length`

**Source:** Kept bytes

Byte count.

### `data.info_plist_raw.sha1`

**Source:** Kept bytes

Digest of these bytes; can differ from the full-stream digest.

### `data.info_plist_raw.base64`

**Source:** Kept bytes

Base64 text that you can decode.

### `data.info_plist_truncated`

**Source:** Retention limit

Optional true when more than 8 MiB is read; parsing is not attempted.

### `data.source_entry.name`

**Source:** Directory entry

Final name.

### `data.source_entry.entry_type`

**Source:** Stat or directory entry

Observed type; observation failures can keep an unknown value, directory-entry type text, or null.

### `data.source_entry.symlink_target`

**Source:** Link text

No target read; null for an ordinary source entry.

### `data.source_entry.observation_error`

**Source:** Observation

Failure text, null in other cases.

### `data.source_entry.metadata`

**Source:** Stat

Full metadata shape below.

### `data.source_entry.refused_component`

**Source:** Refused ancestor

Optional object with `path` (string), `symlink_target` (string), and `metadata` (object). Identity belongs to the ancestor.

### `data.info_plist_observation.path`

**Source:** Refused link

Requested file path.

### `data.executable_observation.path`

**Source:** Refused link

Requested file path.

### `data.info_plist_observation.refused_component`

**Source:** Refused link

Refused component path.

### `data.executable_observation.refused_component`

**Source:** Refused link

Refused component path.

### `data.info_plist_observation.symlink_target`

**Source:** Refused link

Link text; target is not read.

### `data.executable_observation.symlink_target`

**Source:** Refused link

Link text; target is not read.

### `data.info_plist_observation.metadata`

**Source:** Refused link

Refused component identity; not the requested file identity.

### `data.executable_observation.metadata`

**Source:** Refused link

Refused component identity; not the requested file identity.

### `data.executable_file.path`

**Source:** Shared SHA-1 observation

Observed path; can be empty after observation failure.

### `data.executable_file.original_path`

**Source:** Shared SHA-1 observation

Optional when different from path; can be empty on a reference failure.

### `data.executable_file.symlink_target`

**Source:** Shared SHA-1 observation

Link text for a refused final link; empty in other cases.

### `data.executable_file.metadata`

**Source:** Shared SHA-1 observation

Observed identity, or source `not_observed` with null values.

### `data.executable_file.integrity_issues`

**Source:** Shared file observation

Observation diagnostics. Can be null when no issue is reported.

### `data.source_entry.metadata.source`

**Source:** Observation method

`fstat`, `fstatat`, or `not_observed`.

### `data.source_entry.refused_component.metadata.source`

**Source:** Observation method

`fstat`, `fstatat`, or `not_observed`.

### `data.info_plist_file.source`

**Source:** Observation method

`fstat`, `fstatat`, or `not_observed`.

### `data.info_plist_observation.metadata.source`

**Source:** Observation method

`fstat`, `fstatat`, or `not_observed`.

### `data.executable_file.metadata.source`

**Source:** Observation method

`fstat`, `fstatat`, or `not_observed`.

### `data.executable_observation.metadata.source`

**Source:** Observation method

`fstat`, `fstatat`, or `not_observed`.

### `data.source_entry.metadata.object_type`

**Source:** Not acquired by stat

Always null; entry_type is separate.

### `data.source_entry.refused_component.metadata.object_type`

**Source:** Not acquired by stat

Always null; entry_type is separate.

### `data.info_plist_file.object_type`

**Source:** Not acquired by stat

Always null; entry_type is separate.

### `data.info_plist_observation.metadata.object_type`

**Source:** Not acquired by stat

Always null; entry_type is separate.

### `data.executable_file.metadata.object_type`

**Source:** Not acquired by stat

Always null; entry_type is separate.

### `data.executable_observation.metadata.object_type`

**Source:** Not acquired by stat

Always null; entry_type is separate.

### `data.source_entry.metadata.write_generation`

**Source:** Not acquired by stat

Always null.

### `data.source_entry.refused_component.metadata.write_generation`

**Source:** Not acquired by stat

Always null.

### `data.info_plist_file.write_generation`

**Source:** Not acquired by stat

Always null.

### `data.info_plist_observation.metadata.write_generation`

**Source:** Not acquired by stat

Always null.

### `data.executable_file.metadata.write_generation`

**Source:** Not acquired by stat

Always null.

### `data.executable_observation.metadata.write_generation`

**Source:** Not acquired by stat

Always null.

### `data.source_entry.metadata.device`

**Source:** Darwin stat

Filesystem device identity. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.device`

**Source:** Darwin stat

Filesystem device identity. Null when not available; zero is a valid observed value.

### `data.info_plist_file.device`

**Source:** Darwin stat

Filesystem device identity. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.device`

**Source:** Darwin stat

Filesystem device identity. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.device`

**Source:** Darwin stat

Filesystem device identity. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.device`

**Source:** Darwin stat

Filesystem device identity. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.inode`

**Source:** Darwin stat

Inode identity; compare with device. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.inode`

**Source:** Darwin stat

Inode identity; compare with device. Null when not available; zero is a valid observed value.

### `data.info_plist_file.inode`

**Source:** Darwin stat

Inode identity; compare with device. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.inode`

**Source:** Darwin stat

Inode identity; compare with device. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.inode`

**Source:** Darwin stat

Inode identity; compare with device. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.inode`

**Source:** Darwin stat

Inode identity; compare with device. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.stat_generation`

**Source:** Darwin stat

Darwin stat generation. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.stat_generation`

**Source:** Darwin stat

Darwin stat generation. Null when not available; zero is a valid observed value.

### `data.info_plist_file.stat_generation`

**Source:** Darwin stat

Darwin stat generation. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.stat_generation`

**Source:** Darwin stat

Darwin stat generation. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.stat_generation`

**Source:** Darwin stat

Darwin stat generation. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.stat_generation`

**Source:** Darwin stat

Darwin stat generation. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.access_mask`

**Source:** Darwin stat

Permission bits. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.access_mask`

**Source:** Darwin stat

Permission bits. Null when not available; zero is a valid observed value.

### `data.info_plist_file.access_mask`

**Source:** Darwin stat

Permission bits. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.access_mask`

**Source:** Darwin stat

Permission bits. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.access_mask`

**Source:** Darwin stat

Permission bits. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.access_mask`

**Source:** Darwin stat

Permission bits. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.mode`

**Source:** Darwin stat

Full Unix mode, including type bits. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.mode`

**Source:** Darwin stat

Full Unix mode, including type bits. Null when not available; zero is a valid observed value.

### `data.info_plist_file.mode`

**Source:** Darwin stat

Full Unix mode, including type bits. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.mode`

**Source:** Darwin stat

Full Unix mode, including type bits. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.mode`

**Source:** Darwin stat

Full Unix mode, including type bits. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.mode`

**Source:** Darwin stat

Full Unix mode, including type bits. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.link_count`

**Source:** Darwin stat

Hard-link count. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.link_count`

**Source:** Darwin stat

Hard-link count. Null when not available; zero is a valid observed value.

### `data.info_plist_file.link_count`

**Source:** Darwin stat

Hard-link count. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.link_count`

**Source:** Darwin stat

Hard-link count. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.link_count`

**Source:** Darwin stat

Hard-link count. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.link_count`

**Source:** Darwin stat

Hard-link count. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.uid`

**Source:** Darwin stat

Numeric owner ID. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.uid`

**Source:** Darwin stat

Numeric owner ID. Null when not available; zero is a valid observed value.

### `data.info_plist_file.uid`

**Source:** Darwin stat

Numeric owner ID. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.uid`

**Source:** Darwin stat

Numeric owner ID. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.uid`

**Source:** Darwin stat

Numeric owner ID. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.uid`

**Source:** Darwin stat

Numeric owner ID. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.gid`

**Source:** Darwin stat

Numeric group ID. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.gid`

**Source:** Darwin stat

Numeric group ID. Null when not available; zero is a valid observed value.

### `data.info_plist_file.gid`

**Source:** Darwin stat

Numeric group ID. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.gid`

**Source:** Darwin stat

Numeric group ID. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.gid`

**Source:** Darwin stat

Numeric group ID. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.gid`

**Source:** Darwin stat

Numeric group ID. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.logical_size`

**Source:** Darwin stat

Stat size; directory size is not total contents size. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.logical_size`

**Source:** Darwin stat

Stat size; directory size is not total contents size. Null when not available; zero is a valid observed value.

### `data.info_plist_file.logical_size`

**Source:** Darwin stat

Stat size; directory size is not total contents size. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.logical_size`

**Source:** Darwin stat

Stat size; directory size is not total contents size. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.logical_size`

**Source:** Darwin stat

Stat size; directory size is not total contents size. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.logical_size`

**Source:** Darwin stat

Stat size; directory size is not total contents size. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.flags`

**Source:** Darwin stat

Filesystem flags. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.flags`

**Source:** Darwin stat

Filesystem flags. Null when not available; zero is a valid observed value.

### `data.info_plist_file.flags`

**Source:** Darwin stat

Filesystem flags. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.flags`

**Source:** Darwin stat

Filesystem flags. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.flags`

**Source:** Darwin stat

Filesystem flags. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.flags`

**Source:** Darwin stat

Filesystem flags. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.atime_sec`

**Source:** Darwin stat

Access time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.atime_sec`

**Source:** Darwin stat

Access time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.atime_sec`

**Source:** Darwin stat

Access time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.atime_sec`

**Source:** Darwin stat

Access time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.atime_sec`

**Source:** Darwin stat

Access time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.atime_sec`

**Source:** Darwin stat

Access time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.atime_nsec`

**Source:** Darwin stat

Access time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.atime_nsec`

**Source:** Darwin stat

Access time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.atime_nsec`

**Source:** Darwin stat

Access time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.atime_nsec`

**Source:** Darwin stat

Access time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.atime_nsec`

**Source:** Darwin stat

Access time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.atime_nsec`

**Source:** Darwin stat

Access time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.atime_formatted`

**Source:** Darwin stat

Access time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.atime_formatted`

**Source:** Darwin stat

Access time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_file.atime_formatted`

**Source:** Darwin stat

Access time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.atime_formatted`

**Source:** Darwin stat

Access time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.atime_formatted`

**Source:** Darwin stat

Access time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.atime_formatted`

**Source:** Darwin stat

Access time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.mtime_sec`

**Source:** Darwin stat

Modification time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.mtime_sec`

**Source:** Darwin stat

Modification time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.mtime_sec`

**Source:** Darwin stat

Modification time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.mtime_sec`

**Source:** Darwin stat

Modification time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.mtime_sec`

**Source:** Darwin stat

Modification time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.mtime_sec`

**Source:** Darwin stat

Modification time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.mtime_nsec`

**Source:** Darwin stat

Modification time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.mtime_nsec`

**Source:** Darwin stat

Modification time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.mtime_nsec`

**Source:** Darwin stat

Modification time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.mtime_nsec`

**Source:** Darwin stat

Modification time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.mtime_nsec`

**Source:** Darwin stat

Modification time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.mtime_nsec`

**Source:** Darwin stat

Modification time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.mtime_formatted`

**Source:** Darwin stat

Modification time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.mtime_formatted`

**Source:** Darwin stat

Modification time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_file.mtime_formatted`

**Source:** Darwin stat

Modification time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.mtime_formatted`

**Source:** Darwin stat

Modification time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.mtime_formatted`

**Source:** Darwin stat

Modification time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.mtime_formatted`

**Source:** Darwin stat

Modification time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.ctime_sec`

**Source:** Darwin stat

Metadata change time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.ctime_sec`

**Source:** Darwin stat

Metadata change time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.ctime_sec`

**Source:** Darwin stat

Metadata change time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.ctime_sec`

**Source:** Darwin stat

Metadata change time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.ctime_sec`

**Source:** Darwin stat

Metadata change time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.ctime_sec`

**Source:** Darwin stat

Metadata change time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.ctime_nsec`

**Source:** Darwin stat

Metadata change time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.ctime_nsec`

**Source:** Darwin stat

Metadata change time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.ctime_nsec`

**Source:** Darwin stat

Metadata change time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.ctime_nsec`

**Source:** Darwin stat

Metadata change time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.ctime_nsec`

**Source:** Darwin stat

Metadata change time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.ctime_nsec`

**Source:** Darwin stat

Metadata change time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.ctime_formatted`

**Source:** Darwin stat

Metadata change time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.ctime_formatted`

**Source:** Darwin stat

Metadata change time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_file.ctime_formatted`

**Source:** Darwin stat

Metadata change time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.ctime_formatted`

**Source:** Darwin stat

Metadata change time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.ctime_formatted`

**Source:** Darwin stat

Metadata change time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.ctime_formatted`

**Source:** Darwin stat

Metadata change time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.btime_sec`

**Source:** Darwin stat

Filesystem birth time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.btime_sec`

**Source:** Darwin stat

Filesystem birth time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.btime_sec`

**Source:** Darwin stat

Filesystem birth time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.btime_sec`

**Source:** Darwin stat

Filesystem birth time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.btime_sec`

**Source:** Darwin stat

Filesystem birth time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.btime_sec`

**Source:** Darwin stat

Filesystem birth time: Unix seconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.btime_nsec`

**Source:** Darwin stat

Filesystem birth time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.btime_nsec`

**Source:** Darwin stat

Filesystem birth time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_file.btime_nsec`

**Source:** Darwin stat

Filesystem birth time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.btime_nsec`

**Source:** Darwin stat

Filesystem birth time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.btime_nsec`

**Source:** Darwin stat

Filesystem birth time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.btime_nsec`

**Source:** Darwin stat

Filesystem birth time: Nanoseconds. Null when not available; zero is a valid observed value.

### `data.source_entry.metadata.btime_formatted`

**Source:** Darwin stat

Filesystem birth time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.source_entry.refused_component.metadata.btime_formatted`

**Source:** Darwin stat

Filesystem birth time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_file.btime_formatted`

**Source:** Darwin stat

Filesystem birth time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.info_plist_observation.metadata.btime_formatted`

**Source:** Darwin stat

Filesystem birth time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_file.metadata.btime_formatted`

**Source:** Darwin stat

Filesystem birth time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.executable_observation.metadata.btime_formatted`

**Source:** Darwin stat

Filesystem birth time: UTC RFC3339Nano text. Null when not available; zero is a valid observed value.

### `data.code_signing.authority_chain_present`

**Source:** codesign display

Whether display output reports authorities; not signature verification. Included when inspection runs.

### `data.code_signing.authorities`

**Source:** codesign display

Reported certificate authorities. Included when inspection runs. Can be null.

### `data.code_signing.identifier`

**Source:** codesign display

Reported code identifier. Included when inspection runs. Can be empty.

### `data.code_signing.team_id`

**Source:** codesign display

Reported team identifier. Included when inspection runs. Can be empty.

### `data.code_signing.source`

**Source:** codesign display

Inspection command or service source. Included when inspection runs. Can be empty.

### `data.notarization.notarized`

**Source:** Assessment result

Included for empty status or final `notarized`/`not_notarized` status.

### `data.notarization.assessment_status`

**Source:** Assessment result

Included when non-empty.

### `data.notarization.assessment_target`

**Source:** Assessment result

Included when non-empty.

### `data.notarization.source`

**Source:** Assessment result

Included when non-empty.

### `data.notarization.assessment_kind`

**Source:** Module assessment

Always `execute` when assessment runs.

### `data.status`

**Source:** Acquisition result

The outcome of one source in a `source_status` record: `empty`, `absent`, `unavailable`, or `partial`.

### `data.error`

**Source:** Acquisition failure

The error text in a `source_status` or `collection_error` record. A `source_status` record without a failure has no `error`.

### `data.source`

**Source:** Acquisition failure

The failed source in a `collection_error` record: the root path, or `home_discovery`.

### `data.path`

**Source:** Acquisition failure

The path of the failed source in a `collection_error` record.

### `data.evidence_chunked`

**Source:** Chunk encoding

True on a summary when the full encoded record is larger than 920 KiB. Smaller records keep their data in one record. Datadog can truncate a log above 1 MB even when intake reports success.[^output].

### `data.evidence_id`

**Source:** Chunk encoding

SHA-256 of the full initial JSON record. Match children to the summary with this ID, then order children by `chunk_index`. Decode `data_base64` and join the bytes. Compare the count, offsets, lengths, and `evidence_sha256` with the summary before you parse the full data JSON. Missing chunks or a failed checksum prevent reconstruction; checksums do not prove authenticity.[^impl].

### `data.evidence_sha256`

**Source:** Chunk encoding

Summary and child: SHA-256 of initial data JSON.

### `data.evidence_bytes`

**Source:** Chunk encoding

Summary: initial data byte count.

### `data.evidence_chunks`

**Source:** Chunk encoding

Summary: child count.

### `data.evidence_encoding`

**Source:** Chunk encoding

Summary: `json;base64`.

### `data.original_record_kind`

**Source:** Chunk encoding

Child: parent record_kind.

### `data.chunk_index`

**Source:** Chunk encoding

Child: zero-based index.

### `data.chunk_offset`

**Source:** Chunk encoding

Child: initial data byte offset.

### `data.chunk_count`

**Source:** Chunk encoding

Child: total child count.

### `data.data_base64`

**Source:** Chunk encoding

Base64 of this part of the initial data JSON. Each child contains at most 192 KiB before base64 encoding.

### `data.data_length`

**Source:** Chunk encoding

Child: decoded byte count.

### `data.data_total_length`

**Source:** Chunk encoding

Child: initial data byte count.

### `data.source_entry.refused_component.path`

**Source:** Refused ancestor observation

Refused ancestor path. Included only for this refusal case.

### `data.source_entry.refused_component.symlink_target`

**Source:** Refused ancestor observation

Literal ancestor link text; no target read. Included only for this refusal case.

### `data.source_entry.refused_component.metadata`

**Source:** Refused ancestor observation

Refused ancestor identity, not the requested entry identity. Included only for this refusal case.

## Example output

The examples use `record_kind` in place of the earlier `record_type` field.

These are selected-field excerpts from existing examples. No current same-run provenance record is available for these examples.

### Built-in bundle

```json
{
  "module": "preference_panes",
  "category": "system",
  "username": "root",
  "collected": "2026-10-06T14:01:06.096461Z",
  "event_time": "2026-09-03T06:29:42Z",
  "event_time_desc": "bundle entry modification time; not installation or execution time",
  "source_path": "/System/Library/PreferencePanes/Security.prefPane",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "code_signing": {
      "authorities": [
        "macOS Software Signing",
        "Apple Code Signing Certification Authority",
        "Apple Root CA"
      ],
      "authority_chain_present": true,
      "identifier": "com.apple.preference.security",
      "source": "codesign --display --verbose=4",
      "team_id": ""
    },
    "enrichment_integrity_valid": true,
    "errors": [
      "spctl assessment for \"/System/Library/PreferencePanes/Security.prefPane\": exit status 3: /System/Library/PreferencePanes/Security.prefPane: rejected (the code is valid but does not seem to be an app)"
    ],
    "evidence_partial": true,
    "executable_file": {
      "integrity_issues": null,
      "metadata": {
        "access_mask": 493,
        "atime_formatted": "2026-09-03T06:29:42Z",
        "atime_nsec": 0,
        "atime_sec": 1788416982,
        "btime_formatted": "2026-09-03T06:29:42Z",
        "btime_nsec": 0,
        "btime_sec": 1788416982,
        "ctime_formatted": "2026-09-03T06:29:42Z",
        "ctime_nsec": 0,
        "ctime_sec": 1788416982,
        "device": 16777229,
        "flags": 524320,
        "gid": 0,
        "inode": 1152921500312240709,
        "link_count": 1,
        "logical_size": 1293888,
        "mode": 33261,
        "mtime_formatted": "2026-09-03T06:29:42Z",
        "mtime_nsec": 0,
        "mtime_sec": 1788416982,
        "object_type": null,
        "source": "fstat",
        "stat_generation": 0,
        "uid": 0,
        "write_generation": null
      },
      "path": "/System/Library/PreferencePanes/Security.prefPane/Contents/MacOS/Security",
      "symlink_target": ""
    },
    "executable_sha1": "56747015d7ba5c18a80f2d465a73333cca285ff0",
    "info_plist": {
      "BuildMachineOSBuild": "23A344017",
      "CFBundleDevelopmentRegion": "English",
      "CFBundleExecutable": "Security",
      "CFBundleGetInfoString": "Security & Privacy Preference Pane",
      "CFBundleIcons": {
        "CFBundlePrimaryIcon": {
          "CFBundleIconName": "SecurityPrefIcon"
        }
      },
      "CFBundleIdentifier": "com.apple.preference.security",
      "CFBundleInfoDictionaryVersion": "14.0",
      "CFBundlePackageType": "BNDL",
      "CFBundleShortVersionString": "14.0",
      "CFBundleSignature": "????",
      "CFBundleSupportedPlatforms": [
        "MacOSX"
      ],
      "DTCompiler": "com.apple.compilers.llvm.clang.1_0",
      "DTPlatformBuild": "",
      "DTPlatformName": "macosx",
      "DTPlatformVersion": "26.7",
      "DTSDKBuild": "25G221",
      "DTSDKName": "macosx26.7.internal",
      "DTXcode": "2630",
      "DTXcodeBuild": "17E6107",
      "LSMinimumSystemVersion": "26.7",
      "NSMainNibFile": "SecurityPref",
      "NSPrefPaneAllowsXAppleSystemPreferencesURLScheme": true,
      "NSPrefPaneIconFile": "SystemPreferences_Security",
      "NSPrefPaneIconName": "prefPane",
      "NSPrefPaneRemoteViewClass": "SecurityPrefRemoteViewService",
      "NSPrefPaneSearchParameters": "Security",
      "NSPrefPaneSupportsAutoLayout": true,
      "NSPrincipalClass": "AppleSecurity_Pref"
    },
    "info_plist_file": {
      "access_mask": 420,
      "atime_formatted": "2026-09-03T06:29:42Z",
      "atime_nsec": 0,
      "atime_sec": 1788416982,
      "btime_formatted": "2026-09-03T06:29:42Z",
      "btime_nsec": 0,
      "btime_sec": 1788416982,
      "ctime_formatted": "2026-09-03T06:29:42Z",
      "ctime_nsec": 0,
      "ctime_sec": 1788416982,
      "device": 16777229,
      "flags": 524320,
      "gid": 0,
      "inode": 1152921500312240706,
      "link_count": 1,
      "logical_size": 2039,
      "mode": 33188,
      "mtime_formatted": "2026-09-03T06:29:42Z",
      "mtime_nsec": 0,
      "mtime_sec": 1788416982,
      "object_type": null,
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "info_plist_sha1": "2dbd3e3c2e9a0c2f14ffc416bc60379ce0294256",
    "notarization": {
      "assessment_kind": "execute",
      "assessment_status": "unsupported_target",
      "assessment_target": "/System/Library/PreferencePanes/Security.prefPane"
    },
    "record_kind": "bundle",
    "scope": "builtin",
    "source_entry": {
      "entry_type": "directory",
      "metadata": {
        "access_mask": 493,
        "atime_formatted": "2026-09-03T06:29:42Z",
        "atime_nsec": 0,
        "atime_sec": 1788416982,
        "btime_formatted": "2026-09-03T06:29:42Z",
        "btime_nsec": 0,
        "btime_sec": 1788416982,
        "ctime_formatted": "2026-09-03T06:29:42Z",
        "ctime_nsec": 0,
        "ctime_sec": 1788416982,
        "device": 16777229,
        "flags": 524288,
        "gid": 0,
        "inode": 1152921500312240704,
        "link_count": 3,
        "logical_size": 96,
        "mode": 16877,
        "mtime_formatted": "2026-09-03T06:29:42Z",
        "mtime_nsec": 0,
        "mtime_sec": 1788416982,
        "object_type": null,
        "source": "fstatat",
        "stat_generation": 0,
        "uid": 0,
        "write_generation": null
      },
      "name": "Security.prefPane",
      "observation_error": null,
      "symlink_target": null
    }
  }
}
```

### Built-in stub

```json
{
  "module": "preference_panes",
  "category": "system",
  "username": "root",
  "collected": "2026-10-06T14:01:05.48878Z",
  "event_time": "2026-09-03T06:29:42Z",
  "event_time_desc": "bundle entry modification time; not installation or execution time",
  "source_path": "/System/Library/PreferencePanes/Bluetooth.prefPane",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundle_incomplete": true,
    "code_signing": null,
    "enrichment_integrity_valid": false,
    "enrichment_skipped": "incomplete_primary_evidence",
    "errors": [
      "open plugin path component \"Contents\": no such file or directory"
    ],
    "evidence_partial": false,
    "executable_file": null,
    "executable_sha1": null,
    "info_plist": null,
    "info_plist_file": null,
    "info_plist_sha1": null,
    "notarization": null,
    "record_kind": "bundle",
    "scope": "builtin",
    "source_entry": {
      "entry_type": "directory",
      "metadata": {
        "access_mask": 493,
        "atime_formatted": "2026-09-03T06:29:42Z",
        "atime_nsec": 0,
        "atime_sec": 1788416982,
        "btime_formatted": "2026-09-03T06:29:42Z",
        "btime_nsec": 0,
        "btime_sec": 1788416982,
        "ctime_formatted": "2026-09-03T06:29:42Z",
        "ctime_nsec": 0,
        "ctime_sec": 1788416982,
        "device": 16777229,
        "flags": 524288,
        "gid": 0,
        "inode": 1152921500312240040,
        "link_count": 2,
        "logical_size": 64,
        "mode": 16877,
        "mtime_formatted": "2026-09-03T06:29:42Z",
        "mtime_nsec": 0,
        "mtime_sec": 1788416982,
        "object_type": null,
        "source": "fstatat",
        "stat_generation": 0,
        "uid": 0,
        "write_generation": null
      },
      "name": "Bluetooth.prefPane",
      "observation_error": null,
      "symlink_target": null
    }
  }
}
```

### Collection status

The example paths are placeholders.

```json
{
  "module": "preference_panes",
  "category": "system",
  "collected": "2026-10-06T14:01:05.450561Z",
  "event_time": "2026-10-06T14:01:05.450561Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundles_emitted": 40,
    "chunks_emitted": 0,
    "entries_count": 40,
    "evidence_partial_emitted": 40,
    "home_discovery_errors": 0,
    "matched_entries_count": 40,
    "partial": true,
    "record_kind": "collection_status",
    "records_emitted": 44,
    "roots_count": 5,
    "roots_excluded": 0,
    "roots_scanned_count": 3,
    "source_errors": {
      "/Users/example/Library/PreferencePanes": "open: open plugin path component \"Library\": operation not permitted",
      "/Users/other/Library/PreferencePanes": "open: open plugin path component \"Library\": operation not permitted"
    },
    "source_issue_count": 0,
    "source_read_errors": 2,
    "termination": "completed"
  }
}
```

## References

[^1]: [Apple, Anatomy of a Preference Pane Bundle](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/PreferencePanes/Concepts/Anatomy.html) — bundle format, keys, and library directories.
[^2]: [Apple, The Preference Application](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/PreferencePanes/Concepts/Application.html) — historical preference-pane loading and hosting.

[^output]: [Datadog, Send logs](https://docs.datadoghq.com/api/latest/logs/send-logs/) — per-log intake limit and truncation behavior.

[^impl]: [Kangal, shared bundle acquisition](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plugin_bundles.go), [record chunking](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plugin_records.go), and [module source](https://github.com/DataDog/kangal/blob/main/internal/modules/system/preference_panes.go) — emitted fields, failure paths, and timestamps.
