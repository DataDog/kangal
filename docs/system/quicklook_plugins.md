# Quick Look Plug-ins

**Category**: System<br>
**Evidence type**: plist + filesystem + code signing/Gatekeeper<br>
**Default paths**: `/System/Library/QuickLook`, `/Library/QuickLook`, each discovered local account's `~/Library/QuickLook`<br>
**Source code**: `internal/modules/system/quicklook_plugins.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

A Quick Look generator bundle contains code and metadata for document previews and thumbnails. Bundle identity, declared content types, hashes, and signing results can help compare installed handlers. A file does not prove that its code ran or identify who installed it.[^1][^2]

### What Kangal collects

Kangal reads matching entries in the listed built-in, all-user, and discovered local-user roots. It keeps full readable plists, source metadata, executable hashes, and assessment results. It does not read linked bundle targets or search arbitrary application bundles. For missing, malformed, or changed sources, Kangal emits status or evidence with gaps. Application-embedded handlers and modern extensions are outside these roots. Gatekeeper execute rejection does not prove a missing historical notarisation ticket.[^3][^4]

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

A root `collection_error` record also has `data.uf_datavault_error` when the open gave EPERM and Kangal could not read the file flags. A root or a home that macOS protects has no `collection_error` record. See [`excluded_entry`](#excluded_entry).

The [status record](../output/status-record.md) section describes this record. The matching `source_status` record keeps the observation.

### `excluded_entry`

One record for each path that macOS protects. After EPERM, Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects). A path with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. A path with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

Kangal applies these rules at these steps:

- The no-follow stat of a `/Users` entry in home discovery. `data.path` is the entry, and `data.read_error` is `lstat: lstat <path>: operation not permitted`. The record has no `username`.
- The open of a root. `data.path` is the root, and `data.read_error` is `open: <error>`. `username` is the account of the root. For a user root, when Kangal cannot read the file flags of the root and the home has the `UF_DATAVAULT` flag, `data.path` is the home. The root also keeps its `source_status` record, with `data.status` `protected_by_macos`.

The record also has `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. The record has no `file`. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry. A protected home has no `home_discovery` issue and no `home_discovery` `source_status` record, and it does not count in `home_discovery_errors`. A protected root does not count in `source_read_errors`.

In all other cases, EPERM stays a failure and sets `partial`.

### `collection_status`

The last record of the module tells you how the run ended and if some evidence is missing. The [status record](../output/status-record.md) section describes the standard fields.

This module adds:

| Field | Meaning |
|---|---|
| `scope` | Always `installed_bundles_in_declared_roots`. |
| `home_scope` | Always `discovered_local_accounts`. |
| `roots_count` | Selected roots: the fixed roots and one root for each discovered home. |
| `roots_scanned_count` | Roots with an acquired directory identity. |
| `roots_excluded` | Roots that do not exist. A missing root does not set `partial`. |
| `entries_count` | All immediate entries in the scanned roots. |
| `candidate_entries_count` | Entries with the `.qlgenerator` suffix. |
| `bundles_emitted` | `bundle` records written. |
| `evidence_partial_emitted` | `bundle` records with `evidence_partial: true`. Kangal counts these records when it writes them. A value above 0 sets `partial`. |
| `source_read_errors` | Root open, identity, read, close or integrity failures. Each failed root is also in `source_errors` under its path, with the stage at the start of the text. |
| `home_discovery_errors` | Home discovery issues and failed home discovery sources. A failed source is in `source_errors["home_discovery"]` with a `collection_error` record. An issue with one account or one home is in `source_issues` with kind `home_discovery`. |
| `event_time_fallback_count` | Bundles without an entry modification time. These records use collection time. |
| `chunks_emitted` | `evidence_chunk` records written for large records. |
| `enrichment_failed_count` | `bundle` records whose executable hash, code signing, Apple signature or notarization check failed. The error text is in `data.errors`. These checks are enrichment, so this counter does not set `partial`. A check that a cancellation stopped does not count: the record then has `evidence_partial: true`. |
| `symlinks_excluded` | Bundle entries that are symbolic links. Kangal does not follow them, by design. Each one has a `bundle` record whose `source_entry.file` has `object_type: symlink` and the `symlink_target`. A value above 0 does not set `partial`. |
| `data_vaults_excluded` | Homes and roots with the `UF_DATAVAULT` flag that gave EPERM. Each one has an `excluded_entry` record. Present also when it is 0. It does not set `partial`. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects). |
| `protected_by_macos_excluded` | Homes and roots with no `UF_DATAVAULT` flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. Present also when it is 0. It does not set `partial`. |

A run without errors and with zero bundles means that no matching entry was found in the selected roots.

### `evidence_chunk`

One part of a record whose full data exceeds the record limit. A summary alone does not contain the full evidence.

## Data formatting

Plist keys keep their spelling and nested structure. Unknown keys stay included. Plist data bytes use JSON base64 strings.
Non-finite reals use an object with string fields `type: "plist_real"`, `value`, and either `ieee754_binary64` or `ieee754_binary32`.
The bit string keeps the decoded IEEE-754 representation. Finite reals are JSON numbers.
Plist dates outside years 0000–9999 use an object with string fields `type: "plist_date"` and `value`.
`value` contains the formatted RFC3339Nano date. Other dates use JSON timestamp strings.

Kangal reads and decodes the whole `Info.plist`, with no size limit. A large file cannot hide its keys, and a large valid file is not partial. A very large record is written as [linked chunk records](../guide/output.md#large-output-records).

`info_plist_raw` has only `length`, `sha1`, and `base64`. These describe the kept bytes: the whole file, or after a read failure the bytes read before the failure.
`info_plist_sha1` describes the full stream only after a full read and successful integrity checks. Decode failure alone does not remove this digest.
SHA-1 supports content comparison; it does not prove authenticity.

File times are in the file metadata objects, as `<name>_time` (UTC, RFC3339Nano) and `<name>_time_raw` (`"<seconds>.<nanoseconds>"`). Zero is a value that is not missing.

Output order is unspecified.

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

Bundle entry modification time when available, otherwise collection time. Source status records use collection time. The `collection_error` and `collection_status` records use the time the module started. Chunks and summaries copy the parent time. These times do not prove installation or execution.

### `event_time_desc`

**Source:** Record construction

`bundle entry modification time; not installation or execution time` or `collection time; source modification time unavailable` for bundles. Source status records use `collection time`. The `collection_error` record uses `collection_time (source error)`. The `collection_status` record uses `collection_time (status record)`.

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

`bundle`, `source_status`, `collection_error`, `excluded_entry`, `collection_status`, or `evidence_chunk`.

### `data.scope`

**Source:** Selected root

`system`, `local`, `user`, or `home_discovery`. The `collection_status` record uses `installed_bundles_in_declared_roots`.

### `data.source_entry`

**Source:** Directory observation

Bundle entry; also included on some root failures.

It has `name`, `observation_error`, `file`, `entry_type` when the stat failed and, for a refused ancestor link, `refused_component_file`.

### `data.evidence_partial`

**Source:** Acquisition checks

Included on bundles; true when acquisition or parsing is not full. A failed executable hash, a failed signing or notarization check, a bundle symbolic link that Kangal does not follow, or a bundle component that does not exist (see `data.bundle_incomplete`) does not set it. Each record with `true` counts in `evidence_partial_emitted` and makes the status record partial.

### `data.bundle_incomplete`

**Source:** Plist and executable open

`true` when a bundle component does not exist on disk: `Contents`, `Contents/Info.plist`, `Contents/MacOS` or the declared executable. A missing component is an observed fact, not lost evidence, so it does not set `evidence_partial`. The error text is in `data.errors`. Absent when Kangal finds every component.

### `data.errors`

**Source:** Acquisition checks

Different bundle diagnostics, including signing and policy failures.

### `data.info_plist`

**Source:** Contents/Info.plist

Full decoded source value, including unknown keys. A non-dictionary root is kept with an error. Source keys such as `CFBundleIdentifier`, `CFBundleVersion`, and `CFBundleExecutable` keep their artifact meaning. Null before a decoded value is available.

### `data.info_plist_file`

**Source:** Opened plist

The [file metadata object](../output/record-schema.md#file-metadata-object) of the opened plist, from `fstat` of the descriptor that Kangal read. `null` for a refused plist link. `sha1` in the object is the same value as `data.info_plist_sha1`, only when that digest is present.

### `data.info_plist_sha1`

**Source:** Initial plist byte stream

Full-stream SHA-1 after a full read and integrity checks that pass. Decode failure alone does not remove the digest. Null after read or integrity failure.

### `data.info_plist_decode_mode`

**Source:** Decoder retry

Optional `relaxed_apple_xml`; only the header changes for decoding, not source bytes or body values.

### `data.info_plist_observation`

**Source:** Refused plist link

Optional diagnostic object; shape below. No target read.

### `data.binary_file`

**Source:** Shared SHA-1 observation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the executable. An observed executable has source `fstat`: the descriptor that the shared SHA-1 service opened. A refused final link has source `fstatat`, `object_type: symlink` and its link text in `symlink_target`. When `readlink` failed, `symlink_target` is `null` and `symlink_target_error` is the `readlink` error text. It is `"not read"` only when Kangal did not try a `readlink`. An object with source `not_observed` when the service gave no identity, for example for a refused ancestor link (see `data.executable_observation`). `null` until Kangal tries to observe the executable. `sha1` in the object is the same value as `data.executable_sha1`, only when that digest is present.

### `data.executable_original_path`

**Source:** Shared SHA-1 observation

The path that Kangal gave to the SHA-1 service, only when it is different from `binary_file.path`.

### `data.executable_integrity_issues`

**Source:** Shared SHA-1 observation

Identity issues that the SHA-1 service reported for the executable, or `null` when it reported none.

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

Raw evidence after a read, integrity, or decode failure. After a read failure, its bytes are the bytes read before the failure.

### `data.info_plist_raw.length`

**Source:** Kept bytes

Byte count.

### `data.info_plist_raw.sha1`

**Source:** Kept bytes

Digest of these bytes; can differ from the full-stream digest.

### `data.info_plist_raw.base64`

**Source:** Kept bytes

Base64 text that you can decode.

### `data.bundle_path`

**Source:** Directory entry

Unresolved bundle path on bundle records.

### `data.supported_utis`

**Source:** CFBundleDocumentTypes[].LSItemContentTypes

Included when plist root is a dictionary. Keeps strings in source order; Kangal keeps values with incorrect types in info_plist and reports errors.

### `data.apple_signature`

**Source:** Apple signature verification

Apple trust result. Null before verification is available; an unknown result is not evidence of Apple origin.

### `data.system_location_anomaly`

**Source:** Apple trust and root

True for verified non-Apple signing in the system root; false for verified Apple signing there; null in other cases.

### `data.source_path`

**Source:** Home discovery issue

Only home-discovery status duplicates the affected source path here.

### `data.source_entry.name`

**Source:** Directory entry

Final name.

### `data.source_entry.entry_type`

**Source:** Directory entry

Only when the stat of the entry failed: the type from the directory listing, as Go file mode text. With a stat, the type is `source_entry.file.object_type`.

### `data.source_entry.observation_error`

**Source:** Observation

Failure text, null in other cases.

### `data.source_entry.file`

**Source:** `fstatat`

The [file metadata object](../output/record-schema.md#file-metadata-object) of the entry, from `fstatat` relative to the open parent folder. Kangal does not follow a symbolic link: a link has `object_type: symlink` and its link text in `symlink_target`, or `symlink_target_error` when `readlink` failed. An object with source `not_observed` when the stat failed (see `observation_error`). Integrity checks compare stable identity fields before and after reads. They exclude access time.

### `data.source_entry.refused_component_file`

**Source:** Refused ancestor

Only when a symbolic link in a parent folder stopped the observation: the [file metadata object](../output/record-schema.md#file-metadata-object) of that link (source `fstatat`, `object_type: symlink`, with `symlink_target`, or `symlink_target: null` and `symlink_target_error` with the `readlink` error text when `readlink` failed). It belongs to the ancestor, not to the requested entry. Kangal does not read the link target.

### `data.info_plist_observation.path`

**Source:** Refused link

Requested file path.

### `data.executable_observation.path`

**Source:** Refused link

Requested file path.

### `data.info_plist_observation.refused_component_file`

**Source:** Refused link

The [file metadata object](../output/record-schema.md#file-metadata-object) of the refused link (source `fstatat`, `object_type: symlink`, with `symlink_target`, or `symlink_target: null` and `symlink_target_error` with the `readlink` error text when `readlink` failed), not of the requested plist. Kangal does not read the link target.

### `data.executable_observation.refused_component_file`

**Source:** Refused link

The [file metadata object](../output/record-schema.md#file-metadata-object) of the refused link (source `fstatat`, `object_type: symlink`, with `symlink_target`, or `symlink_target: null` and `symlink_target_error` with the `readlink` error text when `readlink` failed), not of the requested executable. Kangal does not read the link target.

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

### `data.apple_signature.status`

**Source:** Verification and integrity checks

`apple`, `non_apple`, `unsigned`, `invalid`, or `unknown`. Non-Apple requires verified signing and an Apple requirement mismatch.

### `data.apple_signature.diagnostic`

**Source:** Verification and integrity checks

Tool diagnostic; can be empty.

### `data.apple_signature.signature_valid`

**Source:** Verification and integrity checks

Signature check result. Null when the result is unknown.

### `data.apple_signature.apple_anchor`

**Source:** Verification and integrity checks

Apple requirement result. Null when the result is unknown.

### `data.apple_signature.source`

**Source:** Verification and integrity checks

Check source.

### `data.apple_signature.error`

**Source:** Verification and integrity checks

Failure text; can be empty.

### `data.apple_signature.association_valid`

**Source:** Verification and integrity checks

True only after the final integrity checks; false changes effective status to unknown.

### `data.apple_signature.observed_verification`

**Source:** Verification and integrity checks

Only on association failure; earlier unassociated verification with status, diagnostic, signature_valid, apple_anchor, source, and error of the types above.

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

### `data.notarization.error`

**Source:** Assessment result

Included when non-empty; also added to data.errors.

### `data.status`

**Source:** Acquisition result

The outcome of one source in a `source_status` record: `empty`, `missing`, `unavailable`, or `partial`, or `protected_by_macos` (a root that macOS protects; see [`excluded_entry`](#excluded_entry)).

### `data.error`

**Source:** Acquisition failure

The error text in a `source_status` or `collection_error` record. A `source_status` record without a failure has no `error`.

### `data.read_error`

**Source:** Derived

The EPERM error of a path that macOS protects, as `<stage>: <error>`. The stage is `lstat` or `open`. Included only on `excluded_entry` records. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).

### `data.uf_datavault`

**Source:** Filesystem — file flags from the listing of the parent directory

`true` when the protected path has the `UF_DATAVAULT` flag, `false` when it has no flag. `null` when Kangal could not read the file flags. Included only on `excluded_entry` records.

### `data.uf_datavault_error`

**Source:** Derived

Why Kangal could not read the file flags of the path after EPERM. Included on an `excluded_entry` record, and on a root `collection_error` record after EPERM, only when the flags lookup failed.

### `data.reason`

**Source:** Derived

One of the two reasons of a path that macOS protects. See [`excluded_entry`](#excluded_entry). Included only on `excluded_entry` records.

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

### `data.apple_signature.observed_verification.status`

**Source:** Verification and integrity checks

Earlier verification before association failure, when available. `apple`, `non_apple`, `unsigned`, `invalid`, or `unknown`. Non-Apple requires verified signing and an Apple requirement mismatch.

### `data.apple_signature.observed_verification.diagnostic`

**Source:** Verification and integrity checks

Earlier verification before association failure, when available. Tool diagnostic; can be empty.

### `data.apple_signature.observed_verification.signature_valid`

**Source:** Verification and integrity checks

Earlier verification before association failure, when available. Signature check result. Null when the result is unknown.

### `data.apple_signature.observed_verification.apple_anchor`

**Source:** Verification and integrity checks

Earlier verification before association failure, when available. Apple requirement result. Null when the result is unknown.

### `data.apple_signature.observed_verification.source`

**Source:** Verification and integrity checks

Earlier verification before association failure, when available. Check source.

### `data.apple_signature.observed_verification.error`

**Source:** Verification and integrity checks

Earlier verification before association failure, when available. Failure text; can be empty.

## Example output

The examples use `record_kind` in place of the earlier `record_type` field.

The bundle record is a full record from a live run on macOS 26.7.2 as a user without privileges (2026-11-24). The host name and the collection ID are replaced.

```json
{
  "module": "quicklook_plugins",
  "category": "system",
  "collection_id": "00000000-0000-0000-0000-000000000000",
  "hostname": "example-host",
  "username": "root",
  "collected": "2026-11-24T11:52:04.587142Z",
  "event_time": "2026-10-22T10:38:16Z",
  "event_time_desc": "bundle entry modification time; not installation or execution time",
  "source_path": "/System/Library/QuickLook/PDF.qlgenerator",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "apple_signature": {
      "apple_anchor": true,
      "association_valid": true,
      "diagnostic": "",
      "error": "",
      "signature_valid": true,
      "source": "codesign --verify; codesign --verify -R=anchor apple",
      "status": "apple"
    },
    "bundle_path": "/System/Library/QuickLook/PDF.qlgenerator",
    "code_signing": {
      "authorities": [
        "macOS Software Signing",
        "Apple Code Signing Certification Authority",
        "Apple Root CA"
      ],
      "authority_chain_present": true,
      "identifier": "com.apple.qlgenerator.pdf",
      "source": "codesign --display --verbose=4",
      "team_id": ""
    },
    "enrichment_integrity_valid": true,
    "errors": [
      "spctl assessment for \"/System/Library/QuickLook/PDF.qlgenerator\": exit status 3: /System/Library/QuickLook/PDF.qlgenerator: rejected (the code is valid but does not seem to be an app)"
    ],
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
      "inode": 1152921500312486426,
      "link_count": 1,
      "logical_size": 137648,
      "mode": 33261,
      "modified_time": "2026-10-22T10:38:16Z",
      "modified_time_raw": "1792665496.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/QuickLook/PDF.qlgenerator/Contents/MacOS/PDF",
      "sha1": "5a12e3590074a6a4464b2e67e874a3b167825c3f",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "executable_integrity_issues": null,
    "executable_sha1": "5a12e3590074a6a4464b2e67e874a3b167825c3f",
    "info_plist": {
      "BuildMachineOSBuild": "23A344017",
      "CFBundleDevelopmentRegion": "English",
      "CFBundleDocumentTypes": [
        {
          "CFBundleTypeRole": "QLGenerator",
          "LSItemContentTypes": [
            "com.adobe.pdf"
          ]
        }
      ],
      "CFBundleExecutable": "PDF",
      "CFBundleGetInfoString": "5.0, Copyright Apple Inc. 2007-2013",
      "CFBundleIdentifier": "com.apple.qlgenerator.pdf",
      "CFBundleInfoDictionaryVersion": "6.0",
      "CFBundleName": "PDF",
      "CFBundleShortVersionString": "5.0",
      "CFBundleSupportedPlatforms": [
        "MacOSX"
      ],
      "CFBundleVersion": "1018.5.5",
      "CFPlugInDynamicRegisterFunction": "",
      "CFPlugInDynamicRegistration": "NO",
      "CFPlugInFactories": {
        "0D5B252D-0B33-4E7A-88E2-C77728B9C565": "QuickLookGeneratorPluginFactory"
      },
      "CFPlugInTypes": {
        "5E2D9680-5022-40FA-B806-43349622E5B9": [
          "0D5B252D-0B33-4E7A-88E2-C77728B9C565"
        ]
      },
      "CFPlugInUnloadFunction": "",
      "DTCompiler": "com.apple.compilers.llvm.clang.1_0",
      "DTPlatformBuild": "",
      "DTPlatformName": "macosx",
      "DTPlatformVersion": "26.7.2",
      "DTSDKBuild": "25G325",
      "DTSDKName": "macosx26.7.internal",
      "DTXcode": "2630",
      "DTXcodeBuild": "17E6107",
      "LSMinimumSystemVersion": "26.7",
      "QLNeedsToBeRunInMainThread": false,
      "QLSupportsConcurrentRequests": true,
      "QLThumbnailMinimumSize": 17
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
      "inode": 1152921500312486423,
      "link_count": 1,
      "logical_size": 2209,
      "mode": 33188,
      "modified_time": "2026-10-22T10:38:16Z",
      "modified_time_raw": "1792665496.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Library/QuickLook/PDF.qlgenerator/Contents/Info.plist",
      "sha1": "c21b2e802e8e710424722492f253e71b2db1c939",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "info_plist_sha1": "c21b2e802e8e710424722492f253e71b2db1c939",
    "notarization": {
      "assessment_status": "unsupported_target",
      "assessment_target": "/System/Library/QuickLook/PDF.qlgenerator",
      "error": "spctl assessment for \"/System/Library/QuickLook/PDF.qlgenerator\": exit status 3: /System/Library/QuickLook/PDF.qlgenerator: rejected (the code is valid but does not seem to be an app)"
    },
    "record_kind": "bundle",
    "scope": "system",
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
        "inode": 1152921500312486421,
        "link_count": 3,
        "logical_size": 96,
        "mode": 16877,
        "modified_time": "2026-10-22T10:38:16Z",
        "modified_time_raw": "1792665496.000000000",
        "object_type": "directory",
        "owner_group": "wheel",
        "owner_user": "root",
        "path": "/System/Library/QuickLook/PDF.qlgenerator",
        "source": "fstatat",
        "stat_generation": 0,
        "uid": 0,
        "write_generation": null
      },
      "name": "PDF.qlgenerator",
      "observation_error": null
    },
    "supported_utis": [
      "com.adobe.pdf"
    ],
    "system_location_anomaly": false
  }
}
```

### Collection status

This status has the counts of an earlier real run in the current schema. The user root paths are placeholders. Small source records required no evidence chunks.

```json
{
  "module": "quicklook_plugins",
  "category": "system",
  "collection_id": "example-collection",
  "hostname": "john-mac",
  "collected": "2026-10-02T13:11:01.940277Z",
  "event_time": "2026-10-02T13:11:01.940277Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundles_emitted": 19,
    "candidate_entries_count": 19,
    "chunks_emitted": 0,
    "data_vaults_excluded": 0,
    "entries_count": 19,
    "event_time_fallback_count": 0,
    "evidence_partial_emitted": 19,
    "home_discovery_errors": 0,
    "home_scope": "discovered_local_accounts",
    "partial": true,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 24,
    "roots_count": 5,
    "roots_excluded": 1,
    "roots_scanned_count": 2,
    "scope": "installed_bundles_in_declared_roots",
    "source_errors": {
      "/Users/example/Library/QuickLook": "open: open plugin path component \"Library\": operation not permitted",
      "/Users/other/Library/QuickLook": "open: open plugin path component \"Library\": operation not permitted"
    },
    "source_issue_count": 0,
    "source_read_errors": 2,
    "termination": "completed"
  }
}
```

## References

[^1]: [Apple, Creating and Configuring a Quick Look Project](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLProjectConfig.html) — generator structure, document types, and Quick Look settings.
[^2]: [Apple, Quick Look Architecture](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) — standard generator roots and app-embedded source scope.
[^3]: [Apple, Code Signing Guide](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Introduction/Introduction.html) — signatures and requirements. The collector uses the local codesign verification interface.
[^4]: [Apple, Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) — notarization and distribution policy. Gatekeeper policy failure is distinct from source absence.


[^output]: [Datadog, Send logs](https://docs.datadoghq.com/api/latest/logs/send-logs/) — per-log intake limit and truncation behavior.

[^impl]: [Kangal, shared bundle acquisition](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plugin_bundles.go), [record chunking](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plugin_records.go), and [shared Quick Look and Spotlight implementation](https://github.com/DataDog/kangal/blob/main/internal/modules/system/spotlight_importers.go) — emitted fields, failure paths, and timestamps.
