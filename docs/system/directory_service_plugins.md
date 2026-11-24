# Directory Service Plug-ins

**Category**: System<br>
**Evidence type**: Native and legacy module bundles, property lists, reported signing, and current loaded-module diagnostics<br>
**Default paths**: `/System/Library/OpenDirectory/Modules/`, `/Library/OpenDirectory/Modules/`, `/Library/DirectoryServices/PlugIns/`<br>
**Source code**: `internal/modules/system/directory_service_plugins.go`, `internal/modules/system/directory_modules_report.go`, `internal/modules/system/plugin_bundles.go`<br>
**Last updated**: 2026-11-24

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
| `symlinks_excluded` | Bundle entries that are symbolic links. Kangal does not follow them, by design. Each one has a `bundle` record whose `source_entry.file` has `object_type: symlink` and the `symlink_target`. A value above 0 does not set `partial`. |

### `evidence_chunk`

A linked part of a large record. The parent summary keeps the original record type.

## Data formatting

- `record_kind` distinguishes bundle evidence, the raw loaded-module report, source status, failed sources, final collection status, and linked `evidence_chunk` records.
- `info_plist` keeps the complete decoded source structure. Unknown and nested keys remain present. Source keys cannot replace Kangal envelope fields.
- Plist byte values become Base64 strings. Ordinary plist dates become timestamp strings.
  A date outside JSON years 0000–9999 becomes an object with string `type: plist_date` and string `value`.
- Timestamps use UTC and RFC3339Nano. File times are in the file metadata objects, as `<name>_time` and `<name>_time_raw`.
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

An unavailable source root can also have `source_entry`. It has `name`, `observation_error`, `file` and, for a refused ancestor link, `refused_component_file`. The identity in `refused_component_file` belongs to that ancestor, not the requested root. This keeps root symbolic-link evidence when the parent can be opened safely.

### `data.info_plist`

**Source:** Decoded plist

Decoded source plist object, including unknown keys; null when unavailable. A non-dictionary root stays in the record and causes a partial error.

If standard decoding fails, Kangal can normalise supported relaxed Apple XML header syntax in the owned bytes and retry. A successful retry sets `info_plist_decode_mode: "relaxed_apple_xml"`. Only header syntax changes for decoding; body values remain unchanged. No second source read occurs. If both decoders fail, the record keeps the original raw bytes and both errors.

### `data.info_plist_file`

**Source:** Opened plist

The [file metadata object](../output/record-schema.md#file-metadata-object) of the opened plist, from `fstat` of the descriptor that Kangal read. `null` for a refused plist link. `sha1` in the object is the same value as `data.info_plist_sha1`, only when that digest is present.

### `data.info_plist_sha1`

**Source:** Hash service

SHA-1 of the full original byte stream. Null unless the read and integrity checks pass. Relaxed XML decoding does not change the hashed bytes.

### `data.executable_sha1`

**Source:** Hash service

SHA-1 of the full executable byte stream; null when unavailable. See the safe-file conditions in [`data.binary_file`](#databinary_file). A failed hash keeps its error text in `data.errors` and does not set `evidence_partial`.

### `data.info_plist_decode_mode`

**Source:** Decoder

relaxed_apple_xml only when the retry succeeds

### `data.binary_file`

**Source:** Shared SHA-1 observation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the executable. An observed executable has source `fstat`: the descriptor that the shared SHA-1 service opened. A refused final link has source `fstatat`, `object_type: symlink` and its link text in `symlink_target`. When `readlink` failed, `symlink_target` is `null` and `symlink_target_error` is the `readlink` error text. It is `"not read"` only when Kangal did not try a `readlink`. An object with source `not_observed` when the service gave no identity, for example for a refused ancestor link (see `data.executable_observation`). `null` until Kangal tries to observe the executable. `sha1` in the object is the same value as `data.executable_sha1`, only when that digest is present.

The executable name must be one safe basename. Kangal refuses names that can escape the bundle. Linked, non-regular or changed executables produce partial evidence. A missing executable sets `bundle_incomplete` instead.

### `data.executable_original_path`

**Source:** Shared SHA-1 observation

The path that Kangal gave to the SHA-1 service, only when it is different from `binary_file.path`.

### `data.executable_integrity_issues`

**Source:** Shared SHA-1 observation

Identity issues that the SHA-1 service reported for the executable, or `null` when it reported none.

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

### `data.info_plist_observation.refused_component_file`

**Source:** Refused link

The [file metadata object](../output/record-schema.md#file-metadata-object) of the refused link (source `fstatat`, `object_type: symlink`, with `symlink_target`, or `symlink_target: null` and `symlink_target_error` with the `readlink` error text when `readlink` failed), not of the requested plist. Kangal does not read the link target.

### `data.executable_observation`

**Source:** Refused symlink

Optional diagnostic for a refused component; not proof that the requested file was observed

### `data.executable_observation.path`

**Source:** Refused symlink

Requested file path.

### `data.executable_observation.refused_component_file`

**Source:** Refused link

The [file metadata object](../output/record-schema.md#file-metadata-object) of the refused link (source `fstatat`, `object_type: symlink`, with `symlink_target`, or `symlink_target: null` and `symlink_target_error` with the `readlink` error text when `readlink` failed), not of the requested executable. Kangal does not read the link target.

### `data.source_entry.refused_component_file`

**Source:** Refused ancestor

Only when a symbolic link in a parent folder stopped the observation: the [file metadata object](../output/record-schema.md#file-metadata-object) of that link (source `fstatat`, `object_type: symlink`, with `symlink_target`, or `symlink_target: null` and `symlink_target_error` with the `readlink` error text when `readlink` failed). It belongs to the ancestor, not to the requested entry. Kangal does not read the link target.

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

### `data.source_entry.name`

**Source:** Bundle, source observation or odutil report

Unresolved path and final entry name.

### `data.source_entry.observation_error`

**Source:** Bundle, source observation or odutil report

Metadata or link-text observation failure, otherwise `null`.

### `data.source_entry.file`

**Source:** `fstatat`

The [file metadata object](../output/record-schema.md#file-metadata-object) of the entry, from `fstatat` relative to the open parent folder. Kangal does not follow a symbolic link: a link has `object_type: symlink` and its link text in `symlink_target`, or `symlink_target_error` when `readlink` failed. An object with source `not_observed` when the stat failed (see `observation_error`). Integrity checks compare stable identity fields before and after reads. They exclude access time.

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
The file metadata object also applies to refused-component observations and `command_file`.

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

### `data.command_file`

**Source:** odutil report

The [file metadata object](../output/record-schema.md#file-metadata-object) of `/usr/bin/odutil`, from `fstat` of the descriptor that Kangal opened. The command must be a root-owned executable regular file without group or other write permissions. `null` when Kangal could not open it.

### `data.command_observation`

**Source:** Bundle, source observation or odutil report

Optional original failed-acquisition observation. It has the `source_entry` fields: `name`, `observation_error`, `file` and `refused_component_file`.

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

The bundle and report records are full records from a live run on macOS 26.7.2 as a user without privileges (2026-11-24). The host name and the collection ID are replaced. The status example is from an earlier run.

### Native bundle

```json
{
  "module": "directory_service_plugins",
  "category": "system",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-host",
  "username": "root",
  "collected": "2026-11-24T11:52:00.604451Z",
  "event_time": "2026-10-22T10:38:16Z",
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
    "binary_file": {
      "access_mask": 493,
      "accessed_time": "2026-10-22T10:38:16Z",
      "accessed_time_raw": "1792665496.000000000",
      "birth_time": "2026-10-22T10:38:16Z",
      "birth_time_raw": "1792665496.000000000",
      "changed_time": "2026-10-22T10:38:16Z",
      "changed_time_raw": "1792665496.000000000",
      "device": 16777231,
      "flags": 524320,
      "gid": 0,
      "inode": 1152921500312223453,
      "link_count": 1,
      "logical_size": 121360,
      "mode": 33261,
      "modified_time": "2026-10-22T10:38:16Z",
      "modified_time_raw": "1792665496.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle/Contents/MacOS/NetLogon",
      "sha1": "eb75890329e488a0e43f7cf6830d53a1917d24d0",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "executable_integrity_issues": null,
    "executable_sha1": "eb75890329e488a0e43f7cf6830d53a1917d24d0",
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
      "DTPlatformBuild": "25G325",
      "DTPlatformName": "macosx",
      "DTPlatformVersion": "26.7.1",
      "DTSDKBuild": "25G325",
      "DTSDKName": "macosx26.7.internal",
      "DTXcode": "2630",
      "DTXcodeBuild": "17E6107",
      "LSMinimumSystemVersion": "26.7"
    },
    "info_plist_file": {
      "access_mask": 420,
      "accessed_time": "2026-10-22T10:38:16Z",
      "accessed_time_raw": "1792665496.000000000",
      "birth_time": "2026-10-22T10:38:16Z",
      "birth_time_raw": "1792665496.000000000",
      "changed_time": "2026-10-22T10:38:16Z",
      "changed_time_raw": "1792665496.000000000",
      "device": 16777231,
      "flags": 524320,
      "gid": 0,
      "inode": 1152921500312223450,
      "link_count": 1,
      "logical_size": 1376,
      "mode": 33188,
      "modified_time": "2026-10-22T10:38:16Z",
      "modified_time_raw": "1792665496.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle/Contents/Info.plist",
      "sha1": "b9722e69fa223f292996b45b2f54e0c819f12940",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "info_plist_sha1": "b9722e69fa223f292996b45b2f54e0c819f12940",
    "record_kind": "bundle",
    "scope": "builtin_modern",
    "source_entry": {
      "file": {
        "access_mask": 493,
        "accessed_time": "2026-10-22T10:38:16Z",
        "accessed_time_raw": "1792665496.000000000",
        "birth_time": "2026-10-22T10:38:16Z",
        "birth_time_raw": "1792665496.000000000",
        "changed_time": "2026-10-22T10:38:16Z",
        "changed_time_raw": "1792665496.000000000",
        "device": 16777231,
        "flags": 524288,
        "gid": 0,
        "inode": 1152921500312223448,
        "link_count": 3,
        "logical_size": 96,
        "mode": 16877,
        "modified_time": "2026-10-22T10:38:16Z",
        "modified_time_raw": "1792665496.000000000",
        "object_type": "directory",
        "owner_group": "wheel",
        "owner_user": "root",
        "path": "/System/Library/OpenDirectory/Modules/NetLogon.bundle",
        "source": "fstatat",
        "stat_generation": 0,
        "uid": 0,
        "write_generation": null
      },
      "name": "NetLogon.bundle",
      "observation_error": null
    }
  }
}
```

### Current reported loaded modules

```json
{
  "module": "directory_service_plugins",
  "category": "system",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-host",
  "username": "",
  "collected": "2026-11-24T11:52:01.866942Z",
  "event_time": "2026-11-24T11:52:01.866837Z",
  "event_time_desc": "current diagnostic report collection time; not module execution time",
  "source_path": "/usr/bin/odutil",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "arguments": [
      "show",
      "modules"
    ],
    "command_file": {
      "access_mask": 493,
      "accessed_time": "2026-10-22T10:38:16Z",
      "accessed_time_raw": "1792665496.000000000",
      "birth_time": "2026-10-22T10:38:16Z",
      "birth_time_raw": "1792665496.000000000",
      "changed_time": "2026-10-22T10:38:16Z",
      "changed_time_raw": "1792665496.000000000",
      "device": 16777231,
      "flags": 524320,
      "gid": 0,
      "inode": 1152921500312572472,
      "link_count": 1,
      "logical_size": 267856,
      "mode": 33261,
      "modified_time": "2026-10-22T10:38:16Z",
      "modified_time_raw": "1792665496.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/usr/bin/odutil",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "command_path": "/usr/bin/odutil",
    "errors": [],
    "evidence_partial": false,
    "exit_code": 0,
    "finished_at": "2026-11-24T11:52:01.866835Z",
    "interpretation": "current reported loaded-module snapshot; not execution or historical load proof",
    "record_kind": "loaded_modules_report",
    "retention_limit": 8388608,
    "scope": "loaded_snapshot",
    "source": "odutil show modules",
    "started_at": "2026-11-24T11:52:01.821989Z",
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
