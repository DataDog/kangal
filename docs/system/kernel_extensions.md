# Kernel Extensions

**Category**: System<br>
**Evidence type**: Filesystem + `kmutil showloaded` + KextPolicy SQLite + codesign/notarization<br>
**Default paths**: `/Library/Extensions`, `/Library/StagedExtensions`, `/System/Library/Extensions`<br>
**Source code**: `internal/modules/system/kernel_extensions.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Kernel extensions add code to the kernel. Installed bundles, reported load state, and approval policy are separate types of evidence. None alone proves who installed a bundle or that its code ran. Policy values are not a user-action log.[^approval]

### What Kangal collects

Kangal reads the listed extension directories, full plists, `kmutil` load output, and both KextPolicy tables. It adds executable hashes and signing or assessment results. Kangal uses canonical bundle targets. Path and assessment checks do not prove that the code is benign.[^source]

The last record is a status record. A failed source (`kmutil`, a scan directory or the KextPolicy database) gives a `collection_error` record and sets `partial`. A bundle path that resolves to a bundle that Kangal already collected gives an `excluded_entry` record. A loaded kext with no matching bundle record gives a `loaded_kext` record. Malformed load lines give no load record, but the status keeps the full `kmutil` output. Empty output does not prove that no extensions exist.

## Tables used

The module reads every column from `kext_policy` and `kext_policy_mdm` in
`/var/db/SystemPolicyConfiguration/KextPolicy`. It groups rows by `bundle_id`.
These tables are implementation details. Apple does not publish their schema.[^source]

## Record kinds

Bundle, placeholder and policy anomaly records have no `record_kind`. The other four kinds have one.

### Bundle record

One extension bundle with file, plist, load, policy, and assessment evidence.

### Stat-failure placeholder

One bundle whose metadata Kangal could not read. The record keeps the failure and null source fields, and a `not_observed` file object in `data.file`. It has `evidence_partial: true`.

### Policy anomaly record

One policy row with a scan error or an unusable bundle identifier. Its data contains policy evidence instead of bundle data.

### `collection_error`

One failed source, in the standard [`collection_error` shape](../output/status-record.md). `data.source` is `kmutil`, the scan directory or the KextPolicy database path. `data.path` is the source path (`/usr/bin/kmutil` for `kmutil`).

`data.error` starts with the stage:

- `showloaded` for `kmutil`.
- `read directory` for a scan directory.
- `stat`, `open`, `kext_policy` or `kext_policy_mdm` for the KextPolicy database.

Each failed KextPolicy table gives one record. A cancellation does not give this record.

The `kmutil` record also keeps the full combined output (stdout and stderr) of the failed run. The output is in `data.kmutil_output` when it is valid UTF-8. Otherwise, the bytes are in `data.kmutil_output_base64`.

### `loaded_kext`

One kext that `kmutil showloaded` reports as loaded, with no bundle record that has its identifier. Examples are a kext in a nested `PlugIns` directory, a kext in a kernel collection, or a kext whose bundle was removed after the load. A bundle whose `Info.plist` does not decode has no identifier, so its loaded kext also gets this record. `kmutil` gives no bundle path, so Kangal cannot match by path. Do not treat this record as malicious without other evidence.

- `data.bundle_id`: the identifier from the `kmutil` row.
- `data.load_status`: always `loaded`.
- `data.bundle_record_matched`: always `false`. No bundle record has this identifier. This value does not prove that the bundle is absent from disk.
- `data.kmutil`: the parsed load record. See Load record.

`source_path` is `/usr/bin/kmutil`. `hostname` and `collected` are the same as on the status record. `event_time` is the time at which `kmutil showloaded` ran, because macOS exposes no load time. `event_time_desc` is `kmutil_run_time (loaded kext without bundle)`. The records are in `kmutil` index order.

### `excluded_entry`

One bundle path that Kangal does not collect, because it resolves to a bundle that Kangal already collected. An example is a symlink to a bundle in another scan directory. `data.path` is the bundle path, and `data.reason` gives the bundle that Kangal collected. This record does not set `partial`.

### `collection_status`

The last record of each run is the standard [status record](../output/status-record.md).

This module adds:

- `kexts_emitted`: bundle and stat-failure placeholder records.
- `policy_anomalies_emitted`: policy anomaly records.
- `loaded_without_bundle_emitted`: `loaded_kext` records.
- `kmutil_output`: the full combined output (stdout and stderr) of a successful `kmutil` run, when it is valid UTF-8.
- `kmutil_output_base64`: the same output as base64, when it is not valid UTF-8.
- `duplicates_excluded`: bundle paths that resolve to a bundle already collected. Each one gives an `excluded_entry` record.
- `directories_excluded`: scan directories that do not exist.
- `policy_databases_excluded`: 1 when the KextPolicy database does not exist.
- `stat_errors`: stat-failure placeholders. Each one also gives an issue of kind `stat`. The placeholders also count in `evidence_partial_emitted`.
- `source_errors` keys: `kmutil`, a scan directory path, or the KextPolicy database path.

## Data formatting

Policy `modified_time` has no documented epoch in this module. For integer
values, Kangal keeps the raw seconds and supplies both Unix and Cocoa
interpretations. Use other evidence to select an epoch. The date alone
does not show which epoch applies.[^source]

Load state, policy rows, path tags, and assessment results are separate evidence.
Apple describes approval requirements in TN2459. That document does not define
all columns that Kangal collects from KextPolicy.[^approval]

- An empty policy array means no match in the collected table results. Those results can be partial.
- A policy value such as `allowed: 0` does not show that a user clicked Deny.
- `staged_custom` comes from the path. It does not predict activation after a reboot.
- A `false` result with an assessment error does not show a completed assessment. Read the error with the Boolean.

An ad hoc signature has no signing identity.[^adhoc] It does not show a machine-specific certificate
or malicious intent. Use other evidence to investigate it.

Kangal reads only regular plist files and follows symlinks that point to regular files.
It reads each plist whole, at any size.
For a device or a FIFO, Kangal records a read error and does not read the content.

A read that stops after some bytes keeps these bytes as a prefix, with `evidence_partial`.
A failed parse keeps all bytes of the file. Then no evidence is missing, so the record has no `evidence_partial`.
In `plist`, values that JSON cannot carry get a text stand-in (see `data.plist_values`).
The output writer splits a large record into [linked chunk events](../guide/output.md#large-output-records).

## Field reference

### `event_time`

**Source:** Bundle-path metadata

From the `Lstat` of the bundle path: the birth time, or else the modification time, in UTC. A symlink uses its own metadata. This time is not a verified install time. Stat placeholders and policy anomalies have the run collection time, the same time as the status record. A `loaded_kext` record has the `kmutil` run time.

### `event_time_desc`

**Source:** Bundle-path metadata

| Value | Record |
|---|---|
| `kext bundle directory creation time` | Bundle record with a birth time. |
| `kext bundle directory modification time` | Bundle record without a birth time. |
| `collection_time (kext bundle directory stat error)` | Stat-failure placeholder. |
| `collection_time (kext policy anomaly)` | Policy anomaly record. |
| `kmutil_run_time (loaded kext without bundle)` | `loaded_kext` record. |
| `collection_time (source error)` | `collection_error` record. |
| `collection_time (excluded entry)` | `excluded_entry` record. |
| `collection_time (status record)` | Status record. |

### `data.bundle_id`

**Source:** Info.plist — `CFBundleIdentifier`, or policy anomaly classification

Bundle identifier. Empty if unavailable. Policy anomaly records use `<kext-policy-anomaly>`.

### `data.bundle_name`

**Source:** Info.plist — `CFBundleName`

`Info.plist.CFBundleName`. Empty if unavailable.

### `data.bundle_version`

**Source:** Info.plist — `CFBundleVersion`

`Info.plist.CFBundleVersion`. Empty if unavailable.

### `data.path`

**Source:** Discovered bundle path

Discovered bundle path.

### `data.tag`

**Source:** Derived — bundle path and identifier

Kangal applies these rules in this order.

| Value | Condition |
|---|---|
| `system_builtin` | Path is under `/System/Library/Extensions/`. |
| `staged_custom` | Path is under `/Library/StagedExtensions/`. |
| `apple_builtin` | Identifier starts with `com.apple.`. |
| `custom` | No earlier rule applies. |

### `data.load_status`

**Source:** Derived — `kmutil` result

Load-state classification.

| Value | Condition |
|---|---|
| `loaded` | A parsed load record matches the bundle. |
| `not_loaded` | The command succeeded without a parsed match. |
| `unknown` | Missing bundle ID, command failure, or stat placeholder. |

### `data.kmutil_error`

**Source:** `kmutil` command or bundle-ID check

Command or missing-ID diagnostic. `null` when no error applies. A stat placeholder uses `stat failed, load status assessment skipped`.

### `data.file`

**Source:** Bundle-path `lstat`

The [file metadata object](../output/record-schema.md#file-metadata-object) of the bundle path, from its `lstat`. A stat-failure placeholder has an object with `source: not_observed`.

### `data.signing`

**Source:** Bundle code-signing display

Bundle signing display. A stat placeholder contains only `error: "stat failed, signing assessment skipped"`.

### `data.notarization`

**Source:** Bundle `spctl --assess --type install` result, or the bundle code-signing display

The notarization result of the bundle. `spctl` has no kext type, so Kangal uses the install type. When the code-signing display shows no signature, Kangal does not run `spctl`. The status is `unsigned`, and `source` is the code-signing source. A stat placeholder contains only `error: "stat failed, notarization assessment skipped"`.

### `data.kmutil`

**Source:** Parsed `kmutil showloaded` row

Parsed load record when matched. Otherwise `null`. See Load record.

### `data.user_approval`

**Source:** KextPolicy — `kext_policy`

Each `data.user_approval[]` item is a collected source policy row. Known columns include `team_id`, `bundle_id`, `allowed`, `developer_name`, `flags`, and `modified_time`. Kangal keeps unknown columns and source nulls. Byte values become base64. `allowed` is policy evidence, not a user-action log. Null means that the table was not available. An empty list means no collected match, but table results can be partial.

### `data.mdm_approval`

**Source:** KextPolicy — `kext_policy_mdm`

Each `data.mdm_approval[]` item is a collected source policy row. Known columns include `team_id`, `bundle_id`, `allowed`, `developer_name`, `flags`, and `modified_time`. Kangal keeps unknown columns and source nulls. Byte values become base64. `allowed` is policy evidence, not a user-action log. Null means that the table was not available. An empty list means no collected match, but table results can be partial.

### `data.binary`

**Source:** Validated `CFBundleExecutable`

Inner executable data. `null` if `CFBundleExecutable` is missing or empty, or if Kangal rejects it because it contains a separator or `..`.

### `data.binary_file`

**Source:** Validated `CFBundleExecutable`, `fstat` of the descriptor that the shared SHA-1 service opened

The [file metadata object](../output/record-schema.md#file-metadata-object) of the inner executable. `sha1` in the object is the SHA-1 of the executable. It is present only after a successful digest. When the observation fails, the object has `source: not_observed` and `data.binary.stat_error` has the error. `null` when `data.binary` is `null`.

### `data.plist`

**Source:** Full decoded `Info.plist`

Full decoded `Info.plist`. Known keys include `CFBundleExecutable`, `OSBundleRequired`, and `IOKitPersonalities`. Kangal keeps unknown source keys. `null` on decode failure. Bytes become base64 text. A date becomes its RFC 3339 text. A NaN or infinite real becomes its text, for example `NaN` or `+Inf`. So the record always encodes as JSON. `plist_values` has the details of bytes, NaN or infinite reals and dates outside the years 0–9999.

### `data.plist_values`

**Source:** Decoded plist

A map from a JSON Pointer in `plist` (for example `/IOKitPersonalities/<Name>/IOProbeScore`) to the details of a value that JSON cannot carry as is. Bytes have `value_type: "bytes"`, `sha1` and `original_length`. A NaN or infinite real has `value_type: "float"` and `error: "out of range"`. A date outside the years 0–9999 has `value_type: "date"` and `error: "out of range"`. Absent when there is no such value.

### `data.plist_sha1`

**Source:** Read plist bytes

SHA-1 of nonempty raw plist bytes, with decode failures. Otherwise `null`.

### `data.plist_error`

**Source:** Plist acquisition and decoding

Plist read/decode error. Otherwise `null`.

### `data.stat_error`

**Source:** Bundle-path `Lstat`

Only on a bundle stat failure placeholder. An access change or deletion can cause this error. It does not show a rootkit.

### `data.signing.signed`

**Source:** Code-signing display; not signature verification

Whether the signing tool reported certificate authorities. Present except on bundle stat placeholders. `false` alone does not distinguish unsigned from ad hoc.

### `data.signing.authorities`

**Source:** Code-signing display; not signature verification

Reported authority chain. Included only when non-empty.

### `data.signing.identifier`

**Source:** Code-signing display; not signature verification

Reported code identifier. Included only when non-empty.

### `data.signing.team_id`

**Source:** Code-signing display; not signature verification

Reported team identifier. Included only when non-empty.

### `data.signing.source`

**Source:** Code-signing display; not signature verification

Signing inspection source. Included only when non-empty.

### `data.signing.error`

**Source:** Code-signing display; not signature verification

Signing diagnostic. Included only when non-empty.

### `data.binary.signing.signed`

**Source:** Code-signing display; not signature verification

Whether the signing tool reported certificate authorities. Present except on bundle stat placeholders. `false` alone does not distinguish unsigned from ad hoc.

### `data.binary.signing.authorities`

**Source:** Code-signing display; not signature verification

Reported authority chain. Included only when non-empty.

### `data.binary.signing.identifier`

**Source:** Code-signing display; not signature verification

Reported code identifier. Included only when non-empty.

### `data.binary.signing.team_id`

**Source:** Code-signing display; not signature verification

Reported team identifier. Included only when non-empty.

### `data.binary.signing.source`

**Source:** Code-signing display; not signature verification

Signing inspection source. Included only when non-empty.

### `data.binary.signing.error`

**Source:** Code-signing display; not signature verification

Signing diagnostic. Included only when non-empty.

### `data.notarization.notarized`

**Source:** Bundle kext assessment

Legacy assessment Boolean. Present except on stat placeholders. It stays `false` on assessment errors.

### `data.notarization.assessment_status`

**Source:** Bundle kext assessment

The assessment result. The key is absent on stat placeholders and when the bundle path did not resolve. `data.notarization.notarized` is `true` only when the status is `notarized`.

| Value | Meaning |
|---|---|
| `notarized` | `spctl` accepted the kext with `source=Notarized Developer ID`. |
| `not_notarized` | `spctl` rejected a Developer ID signature (`source=Developer ID`, exit 3). |
| `apple_platform` | Apple platform signature. `spctl` gave `origin=macOS Software Signing` with no `source=` line (exit 3), and `codesign --verify -R=anchor apple` confirmed the Apple anchor. When the anchor check does not confirm it, the status is `assessment_error`. |
| `unsigned` | No signature: `spctl` gave `source=no usable signature`, or the code-signing display gave it. |
| `indeterminate` | `spctl` accepted the kext without a notarized source. Read `output`. |
| `assessment_error` | Other output, for example a rejection with no source (an ad hoc signature), or a failed run. When `spctl` gives only the Apple origin name and the anchor check does not confirm it, `error` has any earlier assessment error first. After it come the anchor check status and the `codesign` output, if any. Read `error`. |

### `data.notarization.source`

**Source:** Bundle kext assessment, or the bundle code-signing display

The `spctl` `source=` value, or the code-signing source when Kangal did not run `spctl`. The key is present only when the value is not empty.

### `data.notarization.output`

**Source:** Bundle kext assessment

The complete `spctl` output. The key is present only when Kangal ran `spctl` and `spctl` gave output.

### `data.notarization.error`

**Source:** Bundle kext assessment

Assessment diagnostic, when non-empty.

### `data.binary.path`

**Source:** Validated `CFBundleExecutable` and shared executable services

Attempted executable path. Always in a non-null object.

### `data.binary.stat_error`

**Source:** Validated `CFBundleExecutable` and shared executable services

Executable observation error, when non-empty.

### `data.binary.checksum_error`

**Source:** Validated `CFBundleExecutable` and shared executable services

Executable digest error, when non-empty.

### `data.binary.signing`

**Source:** Validated `CFBundleExecutable` and shared executable services

The signing fields above. Always present. Kangal does not emit `binary.notarization`.

### `data.kmutil.index`

**Source:** `kmutil showloaded` output

Parsed load index. The index is not a durable identity.

### `data.kmutil.refs`

**Source:** `kmutil showloaded` output

Parsed reference count.

### `data.kmutil.address`

**Source:** `kmutil showloaded` output

Source load-address token.

### `data.kmutil.size`

**Source:** `kmutil showloaded` output

Source memory-size token.

### `data.kmutil.wired`

**Source:** `kmutil showloaded` output

Source wired-memory token.

### `data.kmutil.version`

**Source:** `kmutil showloaded` output

Reported version.

### `data.kmutil.uuid`

**Source:** `kmutil showloaded` output

Reported UUID.

### `data.kmutil.linked_against`

**Source:** `kmutil showloaded` output

Resolved dependency IDs, or unresolved index strings. Can be empty.

### `data.kmutil.source`

**Source:** `kmutil showloaded` output

`kmutil showloaded`.

### `data.kmutil.load_time_note`

**Source:** `kmutil showloaded` output

`macOS exposes no per-kext load timestamp`.

### `data.user_approval[].modified_time_raw`

**Source:** KextPolicy — `modified_time`

The source value, kept in place of the modified-time column. Included when the column exists.

### `data.user_approval[].modified_time_unix`

**Source:** Derived — KextPolicy `modified_time`

UTC RFC3339Nano interpretation as Unix seconds. Null unless the source value is an integer. The epoch is not documented. Compare with other evidence.

### `data.user_approval[].modified_time_cocoa`

**Source:** Derived — KextPolicy `modified_time`

UTC RFC3339Nano interpretation as Cocoa seconds. Null unless the source value is an integer. This alternative does not prove the epoch.

### `data.mdm_approval[].modified_time_raw`

**Source:** KextPolicy — `modified_time`

The source value, kept in place of the modified-time column. Included when the column exists.

### `data.mdm_approval[].modified_time_unix`

**Source:** Derived — KextPolicy `modified_time`

UTC RFC3339Nano interpretation as Unix seconds. Null unless the source value is an integer. The epoch is not documented. Compare with other evidence.

### `data.mdm_approval[].modified_time_cocoa`

**Source:** Derived — KextPolicy `modified_time`

UTC RFC3339Nano interpretation as Cocoa seconds. Null unless the source value is an integer. This alternative does not prove the epoch.

### `data.row.modified_time_raw`

**Source:** KextPolicy — `modified_time`

The source value, kept in place of the modified-time column. Included when the column exists.

### `data.row.modified_time_unix`

**Source:** Derived — KextPolicy `modified_time`

UTC RFC3339Nano interpretation as Unix seconds. Null unless the source value is an integer. The epoch is not documented. Compare with other evidence.

### `data.row.modified_time_cocoa`

**Source:** Derived — KextPolicy `modified_time`

UTC RFC3339Nano interpretation as Cocoa seconds. Null unless the source value is an integer. This alternative does not prove the epoch.

### `data.row.scan_error`

**Source:** Policy row scan

Scan diagnostic. The partial row has only the non-null values that Kangal read before the error, without the usual column transformations.

### `data.row.parse_error`

**Source:** Policy row parsing

`bundle_id is empty` on an empty-ID anomaly.

### `data.kext_policy_table`

**Source:** Policy anomaly classification

`user` or `mdm`: the source table group.

### `data.sentinel_key`

**Source:** Policy anomaly classification

`<scan_error>`, `<empty_bundle_id>`, or `<empty_bundle_id>:<teamID>`. Source IDs that start with `<` can also have this shape.

### `data.row`

**Source:** KextPolicy source row

Full collected anomaly row, with unknown source columns and any scan or parse diagnostic.

### `data.plist_raw_base64`

**Source:** Plist file read

File bytes in base64, present on a failed read or a failed parse.
A read that stops after some bytes keeps these bytes. Otherwise the field holds the whole file.

### `data.plist_raw_sha1`

**Source:** Full plist file bytes

SHA-1 of the full bytes read. Absent for a partial read.

### `data.plist_raw_prefix_sha1`

**Source:** Plist prefix that Kangal kept

SHA-1 of the prefix that Kangal kept. This is not a hash of the full file.

### `data.plist_raw_original_length`

**Source:** `Fstat` for a partial read, or the full byte count for a finished read

File size in bytes. If the file changes during the read, the initial `Fstat` size can be stale.

### `data.plist_raw_truncated`

**Source:** Plist read that stops after some bytes

`true` when the bytes are only a prefix of the file, because the read failed after these bytes.

### `data.evidence_partial`

**Source:** Plist read or parse error, or bundle-path `Lstat`

`true` when Kangal cannot read the full plist (the read stops after some bytes or keeps no bytes). Also `true` on a stat-failure placeholder. A plist that does not decode does not set this field when `plist_raw_base64` keeps all of its bytes.
An `Info.plist` that does not exist does not set this field: see `data.bundle_incomplete`.
Splitting a full record into chunks does not set this field.

### `data.bundle_incomplete`

**Source:** Plist file open and bundle `Lstat`

`true` when the bundle has no `Info.plist` on disk. Some built-in kexts, for example `iPodDriver.kext`, have no `Info.plist`. A missing file is an observed fact. No evidence is lost, so the record keeps `plist_error` and `load_status: "unknown"` without `evidence_partial`. Absent when the bundle has an `Info.plist`.

Source: [`plist.go`](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plist.go).

## Example output

These excerpts are illustrative and show selected fields. No collection evidence is available for them.
The excerpts do not show all fields, such as `collection_id`.

### Loaded bundle

```json
{
  "module": "kernel_extensions",
  "category": "system",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-06-05T14:22:10.847291Z",
  "event_time": "2026-01-15T09:03:44Z",
  "event_time_desc": "kext bundle directory creation time",
  "source_path": "/Library/Extensions/com.vendor.SensorKext.kext",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundle_id": "com.vendor.SensorKext",
    "bundle_name": "VendorSensorKext",
    "bundle_version": "4.2.1",
    "path": "/Library/Extensions/com.vendor.SensorKext.kext",
    "tag": "custom",
    "load_status": "loaded",
    "kmutil_error": null,
    "file": {
      "access_mask": 493,
      "accessed_time": "2026-01-15T09:03:44Z",
      "accessed_time_raw": "1768467824.000000000",
      "birth_time": "2026-01-15T09:03:44Z",
      "birth_time_raw": "1768467824.000000000",
      "changed_time": "2026-01-15T09:03:44Z",
      "changed_time_raw": "1768467824.000000000",
      "device": 16777234,
      "flags": 0,
      "gid": 0,
      "inode": 13539565,
      "link_count": 3,
      "logical_size": 96,
      "mode": 16877,
      "modified_time": "2026-01-15T09:03:44Z",
      "modified_time_raw": "1768467824.000000000",
      "object_type": "directory",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Extensions/com.vendor.SensorKext.kext",
      "source": "lstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "signing": {
      "signed": true,
      "authorities": [
        "Developer ID Application: Vendor Inc (TEAMID12345)",
        "Developer ID Certification Authority",
        "Apple Root CA"
      ],
      "identifier": "com.vendor.SensorKext",
      "team_id": "TEAMID12345",
      "source": "codesign --display --verbose=4"
    },
    "notarization": {
      "notarized": true,
      "assessment_status": "notarized",
      "source": "Notarized Developer ID",
      "output": "/Library/Extensions/com.vendor.SensorKext.kext: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Vendor Inc (TEAMID12345)\n"
    },
    "kmutil": {
      "index": 42,
      "refs": 0,
      "address": "0xfffffe0007a1c000",
      "size": "0x12000",
      "wired": "0x12000",
      "version": "4.2.1",
      "uuid": "A1B2C3D4-E5F6-7890-ABCD-EF1234567890",
      "linked_against": [
        "com.apple.kpi.bsd",
        "com.apple.kpi.iokit"
      ],
      "source": "kmutil showloaded",
      "load_time_note": "macOS exposes no per-kext load timestamp"
    },
    "user_approval": [
      {
        "team_id": "TEAMID12345",
        "bundle_id": "com.vendor.SensorKext",
        "allowed": 1,
        "developer_name": "Vendor Inc",
        "flags": 0,
        "modified_time_raw": 1705305824,
        "modified_time_unix": "2024-01-15T08:03:44Z",
        "modified_time_cocoa": "2055-01-15T08:03:44Z"
      }
    ],
    "mdm_approval": [],
    "binary": {
      "path": "/Library/Extensions/com.vendor.SensorKext.kext/Contents/MacOS/SensorKext",
      "signing": {
        "signed": true,
        "authorities": [
          "Developer ID Application: Vendor Inc (TEAMID12345)",
          "Developer ID Certification Authority",
          "Apple Root CA"
        ],
        "identifier": "com.vendor.SensorKext",
        "team_id": "TEAMID12345",
        "source": "codesign --display --verbose=4"
      }
    },
    "binary_file": {
      "access_mask": 493,
      "accessed_time": "2026-01-15T09:03:44Z",
      "accessed_time_raw": "1768467824.000000000",
      "birth_time": "2026-01-15T09:03:44Z",
      "birth_time_raw": "1768467824.000000000",
      "changed_time": "2026-01-15T09:03:44Z",
      "changed_time_raw": "1768467824.000000000",
      "device": 16777234,
      "flags": 0,
      "gid": 0,
      "inode": 3655832,
      "link_count": 1,
      "logical_size": 98304,
      "mode": 33261,
      "modified_time": "2026-01-15T09:03:44Z",
      "modified_time_raw": "1768467824.000000000",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/Library/Extensions/com.vendor.SensorKext.kext/Contents/MacOS/SensorKext",
      "sha1": "a3f5d2e1b4c7890f2a3d4e5f6a7b8c9d0e1f2a3b",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "plist": {
      "CFBundleExecutable": "SensorKext",
      "CFBundleIdentifier": "com.vendor.SensorKext",
      "CFBundleName": "VendorSensorKext",
      "CFBundleVersion": "4.2.1",
      "OSBundleRequired": "Root",
      "IOKitPersonalities": {}
    },
    "plist_sha1": "b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
    "plist_error": null
  }
}
```

### Bundle not in parsed load results

This excerpt shows `not_loaded` after a successful `kmutil` command with no parsed
match. It does not show why the bundle is not in the command results.

```json
{
  "module": "kernel_extensions",
  "category": "system",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-06-08T10:00:00.000000Z",
  "event_time": "2026-03-01T12:00:00Z",
  "event_time_desc": "kext bundle directory creation time",
  "source_path": "/Library/Extensions/com.unknown.driver.kext",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "bundle_id": "com.unknown.driver",
    "bundle_name": "UnknownDriver",
    "bundle_version": "1.0.0",
    "path": "/Library/Extensions/com.unknown.driver.kext",
    "tag": "custom",
    "load_status": "not_loaded",
    "kmutil_error": null,
    "kmutil": null,
    "user_approval": null,
    "mdm_approval": null,
    "plist": {
      "CFBundleIdentifier": "com.unknown.driver",
      "CFBundleVersion": "1.0.0"
    },
    "plist_error": null
  }
}
```

## References

[^source]: [Kangal kernel extension collector](https://github.com/DataDog/kangal/blob/main/internal/modules/system/kernel_extensions.go) and [shared enrichment](https://github.com/DataDog/kangal/blob/main/internal/modules/system/enrichment.go) — collection fields and limits.
[^approval]: [Apple TN2459: User-Approved Kernel Extension Loading](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) — approval mechanism. It is not a policy-column specification.
[^adhoc]: [Apple: ad hoc signature flag](https://developer.apple.com/documentation/security/seccodesignatureflags/adhoc) — signing without an identity.
