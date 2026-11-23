# Directory Service Plug-ins

**Category**: System<br>
**Evidence type**: Native and legacy module bundles, property lists, reported signing, and current loaded-module diagnostics<br>
**Default paths**: `/System/Library/OpenDirectory/Modules/`, `/Library/OpenDirectory/Modules/`, `/Library/DirectoryServices/PlugIns/`<br>
**Source code**: `internal/modules/system/directory_service_plugins.go`, `internal/modules/system/directory_modules_report.go`, `internal/modules/system/plugin_bundles.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

OpenDirectory modules and legacy DirectoryService plug-ins can provide directory services.[^1][^3] Installed files and a current loaded-module report do not prove historical execution, actor identity or installation time.

### What Kangal collects

Kangal collects immediate entries from three fixed directories and a raw `odutil show modules` report. It keeps unexpected entries and partial evidence without loading plug-in code or following symbolic links.

## Record kinds

This module uses `data.record_kind`.

### `bundle`

One immediate source entry, including unexpected types and partial evidence.
`evidence_partial` and `errors` identify missing or failed parts; a bundle record does not prove that the plug-in is usable.

### `source_status`

A source root that is empty, missing, unavailable, or only partly read. The status gives the source outcome, not a bundle.

### `loaded_modules_report`

Raw output from the current odutil diagnostic, with capture and command errors.

### `collection_error`

One failed source: a plug-in root that Kangal could not open or read completely, or an odutil run that gave no output. `data.source` names the source, `data.path` gives its path, and `data.error` gives the error text. The error text starts with the stage that failed, for example `open: …`. The stages are `open`, `stat`, `read`, `verify` or `close` for a root, and `run` for odutil. The [status record](../output/status-record.md) section describes this record. The matching `source_status` record or report keeps the observation. An odutil run that failed but gave output has no `collection_error` record: the report keeps the output, and the error is in `source_errors["odutil"]` only.

### `collection_status`

The last record of the module tells you how the run ended and if some evidence is missing. The [status record](../output/status-record.md) section describes the standard fields.

This module adds:

| Field | Meaning |
|---|---|
| `roots_count` | Fixed roots that Kangal planned to read. |
| `roots_scanned_count` | Roots that Kangal opened safely. |
| `roots_excluded` | Roots that do not exist. An absent root does not set `partial`. |
| `entries_count` | Immediate entries that the roots returned, unexpected types included. |
| `bundles_emitted` | `bundle` records written, partial records included. |
| `evidence_partial_emitted` | `bundle` and `loaded_modules_report` records with `evidence_partial: true`. Kangal counts these records when it writes them. A value above 0 sets `partial`. |
| `source_read_errors` | Root open, descriptor, directory read, close and final root identity failures. Each failed root is also in `source_errors` under its path, with the stage at the start of the text. |
| `loaded_reports_emitted` | `loaded_modules_report` records written. |
| `command_errors` | odutil reports marked partial because of a command, capture, truncation or command integrity error. The error text is in `source_errors["odutil"]`, after `run: `. |
| `chunks_emitted` | `evidence_chunk` records written for large records. The other counters count the original records. |
| `enrichment_failed_count` | `bundle` records whose executable hash or code signing check failed. The error text is in `data.errors`. These checks are enrichment, so this counter does not set `partial`. A check that a cancellation stopped does not count: the record then has `evidence_partial: true`. |
| `symlinks_excluded` | Bundle entries that are symbolic links. Kangal does not follow them, by design. Each one has a `bundle` record whose `source_entry` has `entry_type: symlink` and the `symlink_target`. A value above 0 does not set `partial`. |

### `evidence_chunk`

A linked part of a large record. The parent summary keeps the original record type.

## Data formatting

- `record_kind` distinguishes bundle evidence, the raw loaded-module report, source status, failed sources, final collection status, and linked `evidence_chunk` records.
- `info_plist` keeps the complete decoded source structure. Unknown and nested keys remain present. Source keys cannot replace Kangal envelope fields.
- Plist byte values become Base64 strings. Ordinary plist dates become timestamp strings.
  A date outside JSON years 0000–9999 becomes an object with string `type: plist_date` and string `value`.
- Timestamps use UTC and RFC3339Nano. Raw seconds and nanoseconds remain in metadata.
- SHA-1 values use lowercase hexadecimal for evidence correlation. SHA-1 does not prove authenticity.
- A plist read retains at most 8 MiB. Larger files keep a prefix in `info_plist_raw`, a complete-stream SHA-1 when the read succeeds, and an explicit truncation error. Kangal does not parse the incomplete prefix.
- Non-finite plist reals use a tagged `plist_real` map with the reported value and decoded IEEE-754 bit pattern. `ieee754_binary64` or `ieee754_binary32` identifies the representation. Finite values keep their numeric form.
- Unavailable values are `null`. An available zero is still zero. Output order is unspecified.

Kangal reads each fixed directory in batches and keeps every immediate entry, including unexpected files, links, and failed reads. It does not follow symbolic links, load plug-in code, change daemon state, or read node configurations. Commands for bundle enrichment run only after the primary plist and declared executable pass safe-read checks. Check `evidence_partial`, `errors`, and integrity fields before using an enrichment result.

## Field reference

### `event_time`

**Source:** Derived

Bundle records use the observed entry modification time. This is not installation or execution time. Source status and loaded-report records use collection time. The `collection_error` and `collection_status` records use the time the module started, with `event_time_desc` `collection_time (source error)` and `collection_time (status record)`.

If entry metadata is unavailable, the bundle record uses collection time.

### `event_time_desc`

**Source:** Derived

Label for the selected [event time](#event_time). For a bundle without entry metadata, the label includes the reason for the collection-time fallback.

### `data.record_kind`

**Source:** Derived

Record kind from [Record kinds](#record-kinds), including linked `evidence_chunk` records.

Check status, counters and errors before you interpret zero bundle records. Reconstruct all chunks and check their integrity before you use chunked evidence.

### `data.scope`

**Source:** Derived

Source scope: `builtin_modern` for system OpenDirectory entries, `system_modern` for third-party OpenDirectory entries, or `legacy` for DirectoryService entries.

The loaded-module report uses `loaded_snapshot`. A `collection_error` record has no `scope`.

### `data.bundle_path`

**Source:** Derived

Unresolved immediate entry path, on bundle records only. It does not prove that the entry is a valid bundle.

### `data.source_entry`

**Source:** Directory observation

Source entry, including observation failures. On source_status records, Kangal includes this field only when an observation exists.

An unavailable source root can also have `source_entry`. An optional `refused_component` has `path`, `symlink_target`, and `metadata` for a refused ancestor link. Its identity belongs to that ancestor, not the requested root. This keeps root symbolic-link evidence when the parent can be opened safely.

### `data.info_plist`

**Source:** Decoded plist

Decoded source plist object, including unknown keys; null when unavailable. A non-dictionary root stays in the record and causes a partial error.

If standard decoding fails, Kangal can normalise supported relaxed Apple XML header syntax in the owned bytes and retry. A successful retry sets `info_plist_decode_mode: "relaxed_apple_xml"`. Only header syntax changes for decoding; body values remain unchanged. No second source read occurs. If both decoders fail, the record keeps the original raw bytes and both errors.

### `data.info_plist_file`

**Source:** Opened plist

Metadata for the safely opened plist. For a refused plist link, this field is null.

`info_plist_observation` keeps the path, refused component, link target and refused-component metadata. That observation is diagnostic identity, not a safely read plist.

### `data.info_plist_sha1`

**Source:** Hash service

SHA-1 of the full original byte stream. Null unless the read and integrity checks pass. Relaxed XML decoding does not change the hashed bytes.

### `data.executable_sha1`

**Source:** Hash service

SHA-1 of the full executable byte stream; null when unavailable. See the safe-file conditions in [`data.executable_file`](#dataexecutable_file). A failed hash keeps its error text in `data.errors` and does not set `evidence_partial`.

### `data.info_plist_decode_mode`

**Source:** Decoder

relaxed_apple_xml only when the retry succeeds

### `data.executable_file`

**Source:** Hash service observation

Shared-service file observation, with `path`, `original_path`, `symlink_target`, `metadata` and `integrity_issues`. A failed observation can keep a refused link and its identity.

The executable name must be one safe basename. Kangal refuses names that can escape the bundle. Linked, non-regular or changed executables produce partial evidence. A missing executable sets `bundle_incomplete` instead.

### `data.executable_file.path`

**Source:** Hash service reference

Recorded path; can be empty.

### `data.executable_file.symlink_target`

**Source:** Hash service reference

Link text; can be empty.

### `data.executable_file.original_path`

**Source:** Hash service reference

Original path only when different from path

### `data.executable_file.metadata`

**Source:** Hash service reference

Full metadata map, including unavailable values

### `data.executable_file.integrity_issues`

**Source:** Hash service

Identity issues, or null when none were supplied

### `data.code_signing`

**Source:** Signing service

Reported signing map, or null when enrichment did not run

Signing diagnostics are in `data.errors`, not in the signing map.
An ad hoc signature can have no certificate authority chain. A path or identifier prefix does not prove Apple origin. No notarization or signature-verification claim is made. The separate diagnostic report below supplies current reported loaded state only.

External bundle commands require a complete stable plist dictionary and a safely observed declared executable. A failed executable hash does not skip these commands. Incomplete, refused, malformed, or oversized sources skip these commands. `enrichment_skipped` records the reason and `code_signing` remains unavailable.

### `data.enrichment_integrity_valid`

**Source:** Derived

True only when Kangal observed the original plist and executable, and final bundle, plist and executable generation checks pass. The checks use the file identity, not the hash: the value can be `true` when `executable_sha1` is null because the hash failed.

This does not prove cryptographic signature validity or full parsing. Raw assessment output after an integrity failure cannot prove a stable association.

### `data.evidence_partial`

**Source:** Derived

True when a bundle or loaded-module report record has an unavailable or failed part. A failed executable hash, a failed code signing check, a bundle symbolic link that Kangal does not follow, or a bundle component that does not exist (see [`data.bundle_incomplete`](#databundle_incomplete)) does not set it. Read [`data.errors`](#dataerrors) for the diagnostics. Each record with `true` counts in `evidence_partial_emitted` and makes the status record partial.

### `data.bundle_incomplete`

**Source:** Plist and executable open

`true` when a bundle component does not exist on disk: `Contents`, `Contents/Info.plist`, `Contents/MacOS` or the declared executable. A missing component is an observed fact, not lost evidence, so it does not set `evidence_partial`. The error text is in `data.errors`. Absent when Kangal finds every component.

### `data.errors`

**Source:** Derived

Diagnostic list for failed or unavailable parts of the record. An empty list does not prove cryptographic signature validity.

### `data.enrichment_skipped`

**Source:** Derived

incomplete_primary_evidence when source checks prevent enrichment

### `data.info_plist_raw`

**Source:** Captured plist bytes

Captured bytes with `length`, `sha1` and `base64`. The hash is from these bytes, which can be a prefix.

It is separate from the full-stream `info_plist_sha1`. Kangal does not include this field when decoding finishes without an error.

### `data.info_plist_raw.length`

**Source:** Derived

Captured byte length

### `data.info_plist_raw.sha1`

**Source:** Captured plist bytes

Digest of the captured bytes.

### `data.info_plist_raw.base64`

**Source:** Captured plist bytes

Base64 of the captured bytes.

### `data.info_plist_truncated`

**Source:** Derived

True when the source is more than the 8 MiB capture limit, including when a later read or integrity check fails. Kangal does not include this field when decoding finishes without an error.

### `data.info_plist_observation`

**Source:** Refused symlink

Optional diagnostic for a refused component; not proof that the requested file was observed

### `data.info_plist_observation.path`

**Source:** Refused symlink

Requested file path.

### `data.info_plist_observation.refused_component`

**Source:** Refused symlink

Path of the refused component.

### `data.info_plist_observation.symlink_target`

**Source:** Refused symlink

Text of the refused link.

### `data.info_plist_observation.metadata`

**Source:** Refused symlink

Identity of the refused component; not the requested executable or plist

### `data.executable_observation`

**Source:** Refused symlink

Optional diagnostic for a refused component; not proof that the requested file was observed

### `data.executable_observation.path`

**Source:** Refused symlink

Requested file path.

### `data.executable_observation.refused_component`

**Source:** Refused symlink

Path of the refused component.

### `data.executable_observation.symlink_target`

**Source:** Refused symlink

Text of the refused link.

### `data.executable_observation.metadata`

**Source:** Refused symlink

Identity of the refused component; not the requested executable or plist

### `data.source_entry.refused_component`

**Source:** Refused ancestor

Optional source ancestor observation

### `data.source_entry.refused_component.path`

**Source:** Refused ancestor

Path of the refused ancestor.

### `data.source_entry.refused_component.symlink_target`

**Source:** Refused ancestor

Text of the refused ancestor link.

### `data.source_entry.refused_component.metadata`

**Source:** Refused ancestor

Ancestor metadata

### `data.evidence_chunked`

**Source:** Record encoder

True on a large-record summary

Records whose complete serialized line exceeds 920 KiB use a summary and linked chunks. The summary keeps the standard record envelope, original `record_kind` and `scope`, and `evidence_chunked: true`. `evidence_id` is SHA-256 of the original full JSON line. `evidence_sha256` identifies the original JSON-encoded `data`; `evidence_bytes` is its length and `evidence_chunks` is the expected number of child records. `evidence_encoding` is `json;base64`.

Each child uses `record_kind: evidence_chunk` and retains `original_record_kind`, `scope`, `evidence_id`, and `evidence_sha256`. It has zero-based `chunk_index`, `chunk_offset`, `chunk_count`, `data_base64`, `data_length`, and `data_total_length`. Each chunk contains at most 192 KiB of the original JSON data bytes. Decode Base64, order by index, concatenate, check offsets and total length, then verify SHA-256 and parse JSON. This restores the complete original data, including every decoded plist key and retained raw command byte. No large decoded field or raw prefix is silently removed.

Callback failure stops further delivery. An incomplete chunk set is incomplete evidence, even if its summary arrived. The final counter reports successfully delivered chunk records; it does not replace the expected child count in each summary.

### `data.evidence_id`

**Source:** Record encoder

Identifier for the full record on a summary.

### `data.evidence_sha256`

**Source:** Record encoder

Digest of the original JSON data on a summary.

### `data.evidence_encoding`

**Source:** Record encoder

Encoding on a summary: json;base64.

### `data.evidence_bytes`

**Source:** Record encoder

Original data length in bytes.

### `data.evidence_chunks`

**Source:** Record encoder

Expected number of child records.

### `data.original_record_kind`

**Source:** Record encoder

Original record kind on a child record.

### `data.data_base64`

**Source:** Record encoder

Encoded chunk bytes on a child record.

### `data.chunk_index`

**Source:** Record encoder

Zero-based chunk position.

### `data.chunk_offset`

**Source:** Record encoder

Offset of the chunk in the original data bytes.

### `data.chunk_count`

**Source:** Record encoder

Expected number of chunks.

### `data.data_length`

**Source:** Record encoder

Length of this chunk in bytes.

### `data.data_total_length`

**Source:** Record encoder

Total original data length in bytes.

### `data.source_entry.path`

**Source:** Bundle, source observation or odutil report

Unresolved path and final entry name.

### `data.source_entry.name`

**Source:** Bundle, source observation or odutil report

Unresolved path and final entry name.

### `data.source_entry.entry_type`

**Source:** Bundle, source observation or odutil report

Observed type, such as `directory`, `regular`, `symlink`, `fifo`, `socket`, or `other`; an unobserved immediate entry uses `unknown`; an unobserved source root uses null.

### `data.source_entry.symlink_target`

**Source:** Bundle, source observation or odutil report

Link text, without a target read; `null` for an ordinary entry.

### `data.source_entry.observation_error`

**Source:** Bundle, source observation or odutil report

Metadata or link-text observation failure, otherwise `null`.

### `data.source_entry.metadata`

**Source:** Bundle, source observation or odutil report

Complete metadata shape below.

`source_entry.metadata`, `info_plist_file`, and `executable_file.metadata` use the following shape:

Integrity checks compare stable identity fields before and after reads. They exclude access time. A failure remains in `errors`; it cannot establish that all emitted fields came from one stable generation.

### `data.source_entry.metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.info_plist_file.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.executable_file.metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.info_plist_observation.metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.executable_observation.metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.source_entry.refused_component.metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.command_metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.command_observation.metadata.source`

**Source:** Bundle, source observation or odutil report

Observation method: `fstatat` for directory entries and `fstat` for opened files. An unavailable observation has source not_observed. Its other keys are null.

### `data.source_entry.metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.info_plist_file.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.executable_file.metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.info_plist_observation.metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.executable_observation.metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.source_entry.refused_component.metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.command_metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.command_observation.metadata.device`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.source_entry.metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.info_plist_file.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.executable_file.metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.info_plist_observation.metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.executable_observation.metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.source_entry.refused_component.metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.command_metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.command_observation.metadata.inode`

**Source:** Bundle, source observation or odutil report

Recorded filesystem identity. Use both when comparing files.

### `data.source_entry.metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.info_plist_file.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.executable_file.metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.info_plist_observation.metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.executable_observation.metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.source_entry.refused_component.metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.command_metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.command_observation.metadata.stat_generation`

**Source:** Bundle, source observation or odutil report

Darwin stat generation value.

### `data.source_entry.metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.info_plist_file.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.executable_file.metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.info_plist_observation.metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.executable_observation.metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.source_entry.refused_component.metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.command_metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.command_observation.metadata.write_generation`

**Source:** Bundle, source observation or odutil report

Unavailable from this observation; `null`.

### `data.source_entry.metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.info_plist_file.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.executable_file.metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.info_plist_observation.metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.executable_observation.metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.source_entry.refused_component.metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.command_metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.command_observation.metadata.object_type`

**Source:** Bundle, source observation or odutil report

Native vnode type is not available from stat; `null`. Entry type is separate, and `mode` keeps stat type bits.

### `data.source_entry.metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.info_plist_file.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.executable_file.metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.info_plist_observation.metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.executable_observation.metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.source_entry.refused_component.metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.command_metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.command_observation.metadata.access_mask`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.source_entry.metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.info_plist_file.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.executable_file.metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.info_plist_observation.metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.executable_observation.metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.source_entry.refused_component.metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.command_metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.command_observation.metadata.mode`

**Source:** Bundle, source observation or odutil report

Permission bits and complete Unix mode value.

### `data.source_entry.metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.info_plist_file.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.executable_file.metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.info_plist_observation.metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.executable_observation.metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.source_entry.refused_component.metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.command_metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.command_observation.metadata.link_count`

**Source:** Bundle, source observation or odutil report

Stat link count.

### `data.source_entry.metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.info_plist_file.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.executable_file.metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.info_plist_observation.metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.executable_observation.metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.source_entry.refused_component.metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.command_metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.command_observation.metadata.uid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.source_entry.metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.info_plist_file.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.executable_file.metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.info_plist_observation.metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.executable_observation.metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.source_entry.refused_component.metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.command_metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.command_observation.metadata.gid`

**Source:** Bundle, source observation or odutil report

Numeric owner and group IDs.

### `data.source_entry.metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.info_plist_file.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.executable_file.metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.info_plist_observation.metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.executable_observation.metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.source_entry.refused_component.metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.command_metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.command_observation.metadata.logical_size`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.source_entry.metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.info_plist_file.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.executable_file.metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.info_plist_observation.metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.executable_observation.metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.source_entry.refused_component.metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.command_metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.command_observation.metadata.flags`

**Source:** Bundle, source observation or odutil report

Stat size and file flags. Directory size is not the sum of bundle contents.

### `data.source_entry.metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.info_plist_file.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.executable_file.metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.info_plist_observation.metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.executable_observation.metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.source_entry.refused_component.metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.command_metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.command_observation.metadata.atime_sec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.source_entry.metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.info_plist_file.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.executable_file.metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.info_plist_observation.metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.executable_observation.metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.source_entry.refused_component.metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.command_metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.command_observation.metadata.atime_nsec`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.source_entry.metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.info_plist_file.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.executable_file.metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.info_plist_observation.metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.executable_observation.metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.source_entry.refused_component.metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.command_metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.command_observation.metadata.atime_formatted`

**Source:** Bundle, source observation or odutil report

Access time, raw and formatted. A read can change this value.

### `data.source_entry.metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.info_plist_file.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.executable_file.metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.info_plist_observation.metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.executable_observation.metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.source_entry.refused_component.metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.command_metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.command_observation.metadata.mtime_sec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.source_entry.metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.info_plist_file.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.executable_file.metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.info_plist_observation.metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.executable_observation.metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.source_entry.refused_component.metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.command_metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.command_observation.metadata.mtime_nsec`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.source_entry.metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.info_plist_file.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.executable_file.metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.info_plist_observation.metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.executable_observation.metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.source_entry.refused_component.metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.command_metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.command_observation.metadata.mtime_formatted`

**Source:** Bundle, source observation or odutil report

Modification time, raw and formatted.

### `data.source_entry.metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.info_plist_file.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.executable_file.metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.info_plist_observation.metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.executable_observation.metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.source_entry.refused_component.metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.command_metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.command_observation.metadata.ctime_sec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.source_entry.metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.info_plist_file.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.executable_file.metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.info_plist_observation.metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.executable_observation.metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.source_entry.refused_component.metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.command_metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.command_observation.metadata.ctime_nsec`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.source_entry.metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.info_plist_file.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.executable_file.metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.info_plist_observation.metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.executable_observation.metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.source_entry.refused_component.metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.command_metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.command_observation.metadata.ctime_formatted`

**Source:** Bundle, source observation or odutil report

Metadata change time, raw and formatted.

### `data.source_entry.metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.info_plist_file.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.executable_file.metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.info_plist_observation.metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.executable_observation.metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.source_entry.refused_component.metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.command_metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.command_observation.metadata.btime_sec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.source_entry.metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.info_plist_file.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.executable_file.metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.info_plist_observation.metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.executable_observation.metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.source_entry.refused_component.metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.command_metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.command_observation.metadata.btime_nsec`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.source_entry.metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.info_plist_file.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.executable_file.metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.info_plist_observation.metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.executable_observation.metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.source_entry.refused_component.metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.command_metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.command_observation.metadata.btime_formatted`

**Source:** Bundle, source observation or odutil report

Filesystem birth time, raw and formatted. It does not establish plug-in installation time.

### `data.code_signing.authority_chain_present`

**Source:** Bundle, source observation or odutil report

The display output contained certificate authorities. This is not signature verification.

### `data.code_signing.authorities`

**Source:** Bundle, source observation or odutil report

Reported certificate authority strings.

### `data.code_signing.identifier`

**Source:** Bundle, source observation or odutil report

Reported code identifier. Missing values are empty strings.

### `data.code_signing.team_id`

**Source:** Bundle, source observation or odutil report

Reported team identifier. Missing values are empty strings.

### `data.code_signing.source`

**Source:** Bundle, source observation or odutil report

Inspection provenance.

### `data`

**Source:** Source artifact

The report preserves text and exact bytes instead of interpreting table columns. Unknown fields and output format changes remain in the raw evidence. The directory inventory and report are separate observations; Kangal does not equate every installed entry with a reported loaded module.

Each stream map has:

The module writes one `collection_status` record as its last record, also after a cancellation or a failure. After an output callback failure, the module writes no more records. Empty roots do not prevent collection from the other roots or acquisition of the diagnostic report.

The standard `username` field identifies the observed source owner when a UID lookup succeeds. Fixed system-root status records identify the system source owner. The loaded-module report and the `collection_status` record have no account attribution. This field does not identify an actor.

Field paths in the tables below are relative to the named container unless they start with `data.`.
Metadata also applies to refused-component observations and command metadata.

### `data.source`

**Source:** Bundle, source observation or odutil report

Fixed source provenance and command arguments.

### `data.command_path`

**Source:** Bundle, source observation or odutil report

Fixed source provenance and command arguments.

### `data.arguments`

**Source:** Bundle, source observation or odutil report

Fixed source provenance and command arguments.

### `data.interpretation`

**Source:** Bundle, source observation or odutil report

Current reported loaded-module snapshot; no historical execution proof.

### `data.started_at`

**Source:** Bundle, source observation or odutil report

UTC collection interval for this diagnostic.

### `data.finished_at`

**Source:** Bundle, source observation or odutil report

UTC collection interval for this diagnostic.

### `data.timeout_seconds`

**Source:** Bundle, source observation or odutil report

Five-second context timeout.

### `data.retention_limit`

**Source:** Bundle, source observation or odutil report

Combined stdout and stderr retention budget: 8 MiB. Streams continue to be hashed after retention fills.

### `data.command_metadata`

**Source:** Bundle, source observation or odutil report

Safely observed command executable metadata in the shape above. The command must be a root-owned executable regular file without group or other write permissions.

### `data.command_observation`

**Source:** Bundle, source observation or odutil report

Optional original failed-acquisition observation. It uses the `source_entry` object fields, including refused link metadata.

### `data.exit_code`

**Source:** Bundle, source observation or odutil report

Command exit code; `-1` for a failure without an available process exit code, or null when acquisition or safety validation prevented a command attempt.

### `data.stdout`

**Source:** Bundle, source observation or odutil report

Separate captured streams, or null when acquisition or safety validation prevented a command attempt. A start failure after validation keeps empty stream maps.

### `data.stderr`

**Source:** Bundle, source observation or odutil report

Separate captured streams, or null when acquisition or safety validation prevented a command attempt. A start failure after validation keeps empty stream maps.

### `data.stdout.text`

**Source:** Bundle, source observation or odutil report

Captured output as text. Invalid UTF-8 can be replaced in JSON text; use `base64` for exact bytes.

### `data.stderr.text`

**Source:** Bundle, source observation or odutil report

Captured output as text. Invalid UTF-8 can be replaced in JSON text; use `base64` for exact bytes.

### `data.stdout.base64`

**Source:** Bundle, source observation or odutil report

Exact captured raw bytes.

### `data.stderr.base64`

**Source:** Bundle, source observation or odutil report

Exact captured raw bytes.

### `data.stdout.retained_length`

**Source:** Bundle, source observation or odutil report

Number of bytes kept in this stream.

### `data.stderr.retained_length`

**Source:** Bundle, source observation or odutil report

Number of bytes kept in this stream.

### `data.stdout.stream_length`

**Source:** Bundle, source observation or odutil report

Number of stdout bytes received, including bytes beyond the capture limit. On interruption, this counts only the received prefix.

### `data.stderr.stream_length`

**Source:** Bundle, source observation or odutil report

Number of stderr bytes received, including bytes beyond the capture limit. On interruption, this counts only the received prefix.

### `data.stdout.stream_sha1`

**Source:** Bundle, source observation or odutil report

Hexadecimal SHA-1 of all stdout bytes received, including bytes beyond the capture limit. On interruption, this hashes only the received prefix.

### `data.stderr.stream_sha1`

**Source:** Bundle, source observation or odutil report

Hexadecimal SHA-1 of all stderr bytes received, including bytes beyond the capture limit. On interruption, this hashes only the received prefix.

### `data.stdout.truncated`

**Source:** Bundle, source observation or odutil report

Received output exceeded the bytes kept for this stream.

### `data.stderr.truncated`

**Source:** Bundle, source observation or odutil report

Received output exceeded the bytes kept for this stream.

### `data.stdout.capture_completed`

**Source:** Bundle, source observation or odutil report

No timeout, cancellation, or pipe-wait interruption was recorded. A nonzero process exit can still have complete captured streams.

### `data.stderr.capture_completed`

**Source:** Bundle, source observation or odutil report

No timeout, cancellation, or pipe-wait interruption was recorded. A nonzero process exit can still have complete captured streams.

### `data.status`

**Source:** Source observation

The outcome of one source root in a `source_status` record: `empty`, `absent`, `unavailable`, or `partial`. `empty` requires a completed scan with zero immediate entries and a stable root. A read or final root-identity failure prevents that status.

### `data.error`

**Source:** Source observation

The error text of a failed root in a `source_status` or `collection_error` record.

### `data.source`

**Source:** Source observation or odutil report

The failed source in a `collection_error` record: the root path, or `odutil` for the loaded-module report.

### `data.path`

**Source:** Source observation or odutil report

The path of the failed source in a `collection_error` record.

## Example output

The examples use `record_kind` in place of the earlier `record_type` field.

These examples show selected fields from historical samples, with schema corrections. Host and collection identifiers are not shown.
Current live-test notes for these samples are unavailable. The examples show bundle data, a raw diagnostic report, and status.

### Native bundle

```json
{
  "module": "directory_service_plugins",
  "category": "system",
  "username": "root",
  "collected": "2026-10-02T13:09:53.030723Z",
  "event_time": "2026-09-03T06:29:42Z",
  "event_time_desc": "bundle entry modification time; not installation or execution time",
  "source_path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundle_path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle",
    "code_signing": {
      "authorities": [
        "macOS Software Signing",
        "Apple Code Signing Certification Authority",
        "Apple Root CA"
      ],
      "authority_chain_present": true,
      "identifier": "com.apple.opendirectoryd.module.NetLogon",
      "source": "codesign --display --verbose=4",
      "team_id": ""
    },
    "enrichment_integrity_valid": true,
    "errors": [],
    "evidence_partial": false,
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
        "inode": 1152921500312223450,
        "link_count": 1,
        "logical_size": 121360,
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
      "original_path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle/Contents/MacOS/NetLogon",
      "path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle/Contents/MacOS/NetLogon",
      "symlink_target": ""
    },
    "executable_sha1": "99c99770ec5b0b139b9369e95678aab6fc3360f9",
    "info_plist": {
      "BuildMachineOSBuild": "23A344017",
      "CFBundleDevelopmentRegion": "English",
      "CFBundleExecutable": "NetLogon",
      "CFBundleIdentifier": "com.apple.opendirectoryd.module.NetLogon",
      "CFBundleInfoDictionaryVersion": "6.0",
      "CFBundleName": "NetLogon",
      "CFBundlePackageType": "BNDL",
      "CFBundleShortVersionString": "26.7",
      "CFBundleSignature": "????",
      "CFBundleSupportedPlatforms": [
        "MacOSX"
      ],
      "CFBundleVersion": "114",
      "DTCompiler": "com.apple.compilers.llvm.clang.1_0",
      "DTPlatformBuild": "",
      "DTPlatformName": "macosx",
      "DTPlatformVersion": "26.7",
      "DTSDKBuild": "25G221",
      "DTSDKName": "macosx26.7.internal",
      "DTXcode": "2630",
      "DTXcodeBuild": "17E6107",
      "LSMinimumSystemVersion": "26.7"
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
      "inode": 1152921500312223447,
      "link_count": 1,
      "logical_size": 1368,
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
    "info_plist_sha1": "e51b00f6affcbeb6a5ab1c4b41259e0e51972b82",
    "record_kind": "bundle",
    "scope": "builtin_modern",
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
        "inode": 1152921500312223445,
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
      "name": "NetLogon.bundle",
      "observation_error": null,
      "path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle",
      "symlink_target": null
    }
  }
}
```

### Current reported loaded modules

```json
{
  "module": "directory_service_plugins",
  "category": "system",
  "username": "",
  "collected": "2026-10-02T13:09:53.41474Z",
  "event_time": "2026-10-02T13:09:53.414733Z",
  "event_time_desc": "current diagnostic report collection time; not module execution time",
  "source_path": "/usr/bin/odutil",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "arguments": [
      "show",
      "modules"
    ],
    "command_metadata": {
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
      "inode": 1152921500312572469,
      "link_count": 1,
      "logical_size": 267856,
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
    "command_path": "/usr/bin/odutil",
    "errors": [],
    "evidence_partial": false,
    "exit_code": 0,
    "finished_at": "2026-10-02T13:09:53.41473Z",
    "interpretation": "current reported loaded-module snapshot; not execution or historical load proof",
    "record_kind": "loaded_modules_report",
    "retention_limit": 8388608,
    "scope": "loaded_snapshot",
    "source": "odutil show modules",
    "started_at": "2026-10-02T13:09:53.395432Z",
    "stderr": {
      "base64": "",
      "capture_completed": true,
      "retained_length": 0,
      "stream_length": 0,
      "stream_sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      "text": "",
      "truncated": false
    },
    "stdout": {
      "base64": "TW9kdWxlczoKCk5hbWUgICAgICAgICAgICBDYXBhYmlsaXRpZXMgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIEV4dGVybmFsIFBhdGggICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKLS0tLS0tLS0tLS0tLS0tIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gLS0tLS0tLS0gLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIApBY3RpdmVEaXJlY3RvcnkgQ29ubmVjdGlvbiwgRGlzY292ZXJ5LCBRdWVyeSAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAvU3lzdGVtL0xpYnJhcnkvT3BlbkRpcmVjdG9yeS9Nb2R1bGVzL0FjdGl2ZURpcmVjdG9yeS5idW5kbGUgClBsYXRmb3JtU1NPICAgICBBdXRoZW50aWNhdGlvbiwgQ29ubmVjdGlvbiwgTW9kaWZpY2F0aW9uLCBRdWVyeSAgICAgICAgICAgICAgICAgICAgIC9TeXN0ZW0vTGlicmFyeS9PcGVuRGlyZWN0b3J5L01vZHVsZXMvUGxhdGZvcm1TU08uYnVuZGxlICAgICAKUGxpc3RGaWxlICAgICAgIEF1dGhlbnRpY2F0aW9uLCBDb25uZWN0aW9uLCBNb2RpZmljYXRpb24sIFF1ZXJ5ICAgICAgICAgICAgICAgICAgICAgL1N5c3RlbS9MaWJyYXJ5L09wZW5EaXJlY3RvcnkvTW9kdWxlcy9QbGlzdEZpbGUuYnVuZGxlICAgICAgIApTeXN0ZW1DYWNoZSAgICAgVW5zcGVjaWZpZWQgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAvU3lzdGVtL0xpYnJhcnkvT3BlbkRpcmVjdG9yeS9Nb2R1bGVzL1N5c3RlbUNhY2hlLmJ1bmRsZSAgICAgCmNvbmZpZ3VyZSAgICAgICBBdXRoZW50aWNhdGlvbiwgQ29ubmVjdGlvbiwgUXVlcnkgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC9TeXN0ZW0vTGlicmFyeS9PcGVuRGlyZWN0b3J5L01vZHVsZXMvY29uZmlndXJlLmJ1bmRsZSAgICAgICAKa2V5Y2hhaW4gICAgICAgIENvbm5lY3Rpb24gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgL1N5c3RlbS9MaWJyYXJ5L09wZW5EaXJlY3RvcnkvTW9kdWxlcy9rZXljaGFpbi5idW5kbGUgICAgICAgIApsZGFwICAgICAgICAgICAgQXV0aGVudGljYXRpb24sIENvbm5lY3Rpb24sIERpc2NvdmVyeSwgTW9kaWZpY2F0aW9uLCBRdWVyeSAgICAgICAgICAvU3lzdGVtL0xpYnJhcnkvT3BlbkRpcmVjdG9yeS9Nb2R1bGVzL2xkYXAuYnVuZGxlICAgICAgICAgICAgCnNlYXJjaCAgICAgICAgICBDb25uZWN0aW9uLCBRdWVyeSAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC9TeXN0ZW0vTGlicmFyeS9PcGVuRGlyZWN0b3J5L01vZHVsZXMvc2VhcmNoLmJ1bmRsZSAgICAgICAgICAKCg==",
      "capture_completed": true,
      "retained_length": 1471,
      "stream_length": 1471,
      "stream_sha1": "4229934eea13f2720b37a7998a032bf2a9db8ee2",
      "text": "Modules:\n\nName            Capabilities                                               External Path                                                         \n--------------- ---------------------------------------------------------- -------- ------------------------------------------------------------ \nActiveDirectory Connection, Discovery, Query                                        /System/Library/OpenDirectory/Modules/ActiveDirectory.bundle \nPlatformSSO     Authentication, Connection, Modification, Query                     /System/Library/OpenDirectory/Modules/PlatformSSO.bundle     \nPlistFile       Authentication, Connection, Modification, Query                     /System/Library/OpenDirectory/Modules/PlistFile.bundle       \nSystemCache     Unspecified                                                         /System/Library/OpenDirectory/Modules/SystemCache.bundle     \nconfigure       Authentication, Connection, Query                                   /System/Library/OpenDirectory/Modules/configure.bundle       \nkeychain        Connection                                                          /System/Library/OpenDirectory/Modules/keychain.bundle        \nldap            Authentication, Connection, Discovery, Modification, Query          /System/Library/OpenDirectory/Modules/ldap.bundle            \nsearch          Connection, Query                                                   /System/Library/OpenDirectory/Modules/search.bundle          \n\n",
      "truncated": false
    },
    "timeout_seconds": 5
  }
}
```

### Collection status

```json
{
  "module": "directory_service_plugins",
  "category": "system",
  "collected": "2026-10-02T13:09:53.395102Z",
  "event_time": "2026-10-02T13:09:53.395102Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundles_emitted": 16,
    "chunks_emitted": 0,
    "command_errors": 0,
    "entries_count": 16,
    "evidence_partial_emitted": 0,
    "loaded_reports_emitted": 1,
    "partial": false,
    "record_kind": "collection_status",
    "records_emitted": 17,
    "roots_count": 3,
    "roots_excluded": 0,
    "roots_scanned_count": 3,
    "source_issue_count": 0,
    "source_read_errors": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [Apple, Property List for an Open Directory Plug-in](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/PropertyListforanOpenDirectoryPlug-in/PropertyListforanOpenDirectoryPlug-in.html) — legacy bundle schema, root, and deprecation notice.

- [Apple, Code Signing Guide](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) — display inspection and verification are separate operations.

[^3]: [Apple, Processing Open Directory Requests](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/ProcessingOpenDirectoryRequests/ProcessingOpenDirectoryRequests.html) — native architecture and legacy deprecation notice.

- Apple-supplied `odutil(1)` manual, dated November 15, 2016, installed at `/usr/share/man/man1/odutil.1` on macOS 26.7 (build 25G229), inspected October 2, 2026. The `show modules` entry defines the loaded-module listing. Use `man odutil` on the collection host to check its local command contract.
