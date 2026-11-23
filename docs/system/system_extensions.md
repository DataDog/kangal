# System Extensions

**Category**: System<br>
**Evidence type**: System extensions database (`db.plist`) + staged bundles + codesign/notarization<br>
**Default paths**: `/Library/SystemExtensions/db.plist` and staged bundles under `/Library/SystemExtensions/<uniqueID>/<identifier>.systemextension`<br>
**Source code**: `internal/modules/system/system_extensions.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

System extensions provide services such as network, endpoint-security, and driver functions outside the kernel. Database state and installed bundles are different evidence. Neither proves execution or maliciousness.[^1][^2]

### What Kangal collects

Kangal reads the system-extension database and compares it with bundles in the staged roots. It keeps full source entries, file metadata, executable hashes, and signing or policy results. A missing or unreadable database can make every discovered bundle look like an orphan; read database errors before you interpret this mismatch.[^source]

## Record kinds

The discriminator is `data.record_kind`.

### `system_extension`

One database member, including a malformed member kept as source evidence.

### `staged_bundle_orphan`

One disk bundle with no matching collected database entry. Database collection failure can also cause this mismatch.

### `database_file`

A database that Kangal read but cannot decode. The record keeps all the database bytes in `raw_db`, so it does not set `partial`.

### `collection_error`

One failed source, in the standard [`collection_error` shape](../ARCHITECTURE.md#status-record): the database or a staged directory that Kangal cannot read. `data.source` and `data.path` are the failed path. `data.error` starts with the stage:

- `stat`: Kangal cannot stat the database, or the database is not a regular file.
- `read`: Kangal cannot read the database.
- `read directory`: Kangal cannot list a directory under the root.

### `collection_status`

The last record of each run is the standard [status record](../ARCHITECTURE.md#status-record).

This module adds:

- `extensions_in_db_count`: database entries parsed across roots, malformed members included.
- `extensions_emitted`: database extension records.
- `orphans_emitted`: orphan records, stat-failure orphans included.
- `build_errors`: database stat and read errors, and directory scan errors. Each one is also in `source_errors` under its path and gives a `collection_error` record.
- `databases_unparsed_count`: databases that do not decode. Each one gives a `database_file` record with the raw bytes. This count does not set `partial`.
- `stat_errors`: orphan bundles that Kangal cannot stat. Each one also gives an issue of kind `stat`, and its orphan record has `evidence_partial: true`.

## Data formatting

- **Plist:** decoded with `howett.net/plist` into maps and arrays, then normalized to a JSON-safe form. `[]byte` blobs (e.g. `additionalLaunchdPlistEntries`) become a `{sha1, hex, base64, length}` map; `time.Time` values become RFC3339Nano UTC strings. Maps and slices are walked in full.
- **Signing:** `binary.signing` exposes `signed`, `authorities`, `identifier`, `team_id`, and `source`. `binary.notarization` exposes `assessment_status`, `assessment_target`, `source`, `error`, and `notarized` only for a determinate assessment.
- **Categories:** the raw Apple category strings are kept in `categories`; `extension_types` holds the friendly suffixes (e.g. `network_extension`) with the `com.apple.system_extension.` prefix stripped.
- **Activation state:** the raw `state` string is preserved in `activation_state`; `activated`, `enabled`, `terminated`, and `pending` booleans are best-effort decodings of it. Kangal writes a derived field only when the state determines it (the sparse-record convention). For a state with no enabled or disabled disposition, such as a terminated extension, Kangal does not write `enabled`. Kangal writes `pending` only when it is true.

## Field reference

### `event_time`

**Source:** Database or bundle metadata; collection clock

UTC RFC3339Nano time. No rule proves extension installation or execution.

| Record shape | Time rule |
|---|---|
| Database entries and `database_file` | Database birth time, else modification time. `file creation time` or `file modification time`. |
| Orphan with successful `Lstat` | Bundle's own birth time, else modification time. The same two file-time descriptions. |
| Orphan stat failure | Database birth time, else modification time. The same two file-time descriptions. |
| No database metadata for that fallback | Collection-time placeholder in `noDBMeta.ModTime`. The value of `event_time_desc` is `file modification time`. This is not an observed file time. |
| `collection_error` | Collection time. `collection_time (source error)`. |
| Final status | Collection time. `collection_time (status record)`. |

### `event_time_desc`

**Source:** Derived — timestamp rule

Time-source label from the `event_time` table.

### `data.record_kind`

**Source:** Database entry or staged bundle observation

`system_extension`, `staged_bundle_orphan`, `database_file`, `collection_error`, or `collection_status`. Always.

### `data.bundle_identifier`

**Source:** Database `identifier` or orphan basename

Database `identifier` or orphan bundle basename. Always on extension/orphan records.

### `data.unique_id`

**Source:** Database `uniqueID` or orphan parent-directory name

Database `uniqueID` or orphan parent directory name. Always on extension/orphan records.

### `data.team_id`

**Source:** Database `teamID` or signing fallback

Database `teamID`, or signing team fallback. Always on database entries, possibly empty. On orphans only when available.

### `data.team_id_source`

**Source:** Database entry or staged bundle observation

`codesign` only when signing supplies a missing team ID.

### `data.activation_state`

**Source:** Database `state`

Database `state`, possibly empty. Only database entries.

### `data.activated`

**Source:** Database `state`

True when the non-empty database state starts with `activated`, without a case distinction.

### `data.terminated`

**Source:** Database `state`

True when the non-empty database state contains `terminated`, without a case distinction.

### `data.enabled`

**Source:** Database `state`

Only when state contains an enabled/disabled disposition.

### `data.pending`

**Source:** Database `state`

Only when the state parser finds a pending/waiting token. Kangal includes this field only with `true`.

### `data.bundle_short_version`

**Source:** Database `bundleVersion.CFBundleShortVersionString`

Non-empty database `bundleVersion.CFBundleShortVersionString`. Database entries only.

### `data.bundle_version`

**Source:** Database `bundleVersion.CFBundleVersion`

Non-empty database `bundleVersion.CFBundleVersion`. Database entries only.

### `data.categories`

**Source:** Database category strings

Non-empty source category strings. Database entries only.

### `data.extension_types`

**Source:** Derived — database category strings

Category strings without the `com.apple.system_extension.` prefix. Database entries only.

### `data.origin_path`

**Source:** Database `originPath`

Database `originPath`. Always on database entries, possibly empty.

### `data.owning_application`

**Source:** Database entry or staged bundle observation

Container path, origin path, or references. Only when any exist. See Owning application.

### `data.staged_bundle_url`

**Source:** Database `stagedBundleURL`

Nonempty database `stagedBundleURL.relative`, or direct source string.

### `data.staged_bundle_path`

**Source:** Database entry or staged bundle observation

Resolved or attempted disk bundle path. Only when a path is available.

### `data.staged_bundle_file`

**Source:** Database entry or staged bundle observation

Bundle `Lstat` metadata. Only after successful stat.

### `data.staged_bundle_missing`

**Source:** Database entry or staged bundle observation

`true` when no bundle path resolves or bundle stat fails. Otherwise omitted.

### `data.staged_bundle_error`

**Source:** Database entry or staged bundle observation

Bundle stat or metadata-service diagnostic. Only on error.

### `data.code_signing_unavailable`

**Source:** Database entry or staged bundle observation

Executable could not be resolved. Only on that error.

### `data.binary`

**Source:** Database entry or staged bundle observation

Executable observation, hash, signing, and bundle assessment. Only when an executable reference exists.

### `data.anomalous`

**Source:** Database entry or staged bundle observation

Heuristic result on extension and orphan records.

### `data.anomaly_reasons`

**Source:** Derived — bundle, database, and signing comparison

Heuristic reasons, included when non-empty. They do not prove maliciousness, execution, or cryptographic signature validity.[^source]

| Reason | Condition |
|---|---|
| `missing_team_id` | No team ID, unless an Apple authority match suppresses this check. |
| `unsigned` | Resolved bundle path, no signing error, and no reported certificate authority. |
| `signature_check_failed` | Resolved bundle path and a signing-display or executable-resolution error. |
| `staged_bundle_not_in_database` | Disk bundle has no matching collected database entry. Always on an orphan. |

Apple suppression compares every reported signing authority with
`Apple Mac OS Application Signing` and `Software Signing`. An exact match
suppresses the team-ID and signature reasons. The comparison does not check only
the leaf certificate. `Apple Root CA` and `Developer ID Certification Authority`
do not match. Signing display does not verify the signature.[^source]

A missing, unreadable, non-regular, or unparseable database leaves an empty match
set for the disk scan. All discovered bundles can then appear as orphans.
Check database errors before you interpret the mismatch.[^source].

### `data.database`

**Source:** Database entry or staged bundle observation

Database summary. Only database extension records.

### `data.extension`

**Source:** Full normalised database member

Full normalised source entry. Malformed member becomes `{unexpected_entry: <value>}`. Only database entries. Unknown source keys are kept. Dates use UTC RFC3339Nano. Nested byte values use objects with `sha1`, `hex`, `base64`, and byte `length`; other source values, including null, are kept.

### `data.canonical_source_path`

**Source:** Database entry or staged bundle observation

Resolved source path, with original path fallback. Only extension/orphan records.

### `data.staged`

**Source:** Database entry or staged bundle observation

Orphan path contains a `.staging` component. Only orphans.

### `data.source_mismatch_reason`

**Source:** Database entry or staged bundle observation

`staged system extension bundle is not recorded in db.plist`. Only orphans.

### `data.stat_error`

**Source:** Database entry or staged bundle observation

Orphan bundle stat failure. Only on that branch. The record then also has `evidence_partial: true`.

### `data.evidence_partial`

**Source:** Staged bundle observation

`true` on an orphan record whose bundle Kangal cannot stat. Kangal omits it on other records.

### `data.file`

**Source:** Database entry or staged bundle observation

Orphan bundle metadata, or database metadata on a `database_file` record. An orphan stat placeholder has default metadata values.

### `data.owning_application.bundle_path`

**Source:** Database source entry

Non-empty `container.bundlePath`.

### `data.owning_application.origin_path`

**Source:** Database source entry

Non-empty `originPath`.

### `data.owning_application.references`

**Source:** Database source entry

Nonempty source reference list, with malformed members.

### `data.owning_application.references[].app_identifier`

**Source:** Database source entry

Source `appIdentifier`. Included on dictionary references; can be empty.

### `data.owning_application.references[].app_ref`

**Source:** Database source entry

Source `appRef`. Included on dictionary references; can be empty.

### `data.owning_application.references[].team_id`

**Source:** Database source entry

Source `teamID`. Included on dictionary references; can be empty.

### `data.owning_application.references[].raw`

**Source:** Database source entry

Full normalised source dictionary. Only dictionary references. Unknown source keys are kept with the same date/byte normalisation as `data.extension`.

### `data.owning_application.references[].parse_error`

**Source:** Database source entry

`reference member is not a dictionary`. Only malformed references.

### `data.owning_application.references[].raw_reference`

**Source:** Database source entry

Normalised malformed member. Only malformed references.

### `data.database.source_path`

**Source:** System-extension database

Database path. Always.

### `data.database.developer_mode`

**Source:** System-extension database

Converted `developerMode`. Defaults to `false`. Always.

### `data.database.version`

**Source:** System-extension database

Converted schema `version`. Defaults to zero. Always.

### `data.database.policy_count`

**Source:** System-extension database

Length of parsed `extensionPolicies`. Always.

### `data.database.file`

**Source:** System-extension database

Database file metadata. Always.

### `data.database.file_sha1`

**Source:** System-extension database

SHA-1 of source database bytes. Always.

### `data.database.file_length`

**Source:** System-extension database

Source database bytes. Always.

### `data.database.boot_uuid`

**Source:** System-extension database

Source `bootUUID`. Only when nonempty.

### `data.database.extension_policies`

**Source:** System-extension database

Full normalised policies. Only when nonempty. Unknown source keys are kept. Dates and byte values use the same normalisation as `data.extension`.

### `data.file.path`

**Source:** Filesystem metadata and owner lookup

Path of the observed file. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.mode`

**Source:** Filesystem metadata and owner lookup

File mode bits. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.hostname`

**Source:** Filesystem metadata and owner lookup

Host name for the metadata observation. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.size`

**Source:** Filesystem metadata and owner lookup

File size in bytes. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.uid`

**Source:** Filesystem metadata and owner lookup

Numeric file-owner user ID. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.gid`

**Source:** Filesystem metadata and owner lookup

Numeric file-owner group ID. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.owner_user`

**Source:** Filesystem metadata and owner lookup

Resolved file-owner account name. Empty when lookup fails. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.owner_group`

**Source:** Filesystem metadata and owner lookup

Resolved file-owner group name. Empty when lookup fails. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.mod_time`

**Source:** Filesystem metadata and owner lookup

UTC RFC3339Nano modification time. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.file.birth_time`

**Source:** Filesystem metadata and owner lookup

UTC creation time. Only when available.

### `data.file.symlink_target`

**Source:** Filesystem metadata and owner lookup

Only after a successful, nonempty `Readlink` result.

### `data.database.file.path`

**Source:** Filesystem metadata and owner lookup

Path of the observed file. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.mode`

**Source:** Filesystem metadata and owner lookup

File mode bits. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.hostname`

**Source:** Filesystem metadata and owner lookup

Host name for the metadata observation. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.size`

**Source:** Filesystem metadata and owner lookup

File size in bytes. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.uid`

**Source:** Filesystem metadata and owner lookup

Numeric file-owner user ID. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.gid`

**Source:** Filesystem metadata and owner lookup

Numeric file-owner group ID. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.owner_user`

**Source:** Filesystem metadata and owner lookup

Resolved file-owner account name. Empty when lookup fails. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.owner_group`

**Source:** Filesystem metadata and owner lookup

Resolved file-owner group name. Empty when lookup fails. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.mod_time`

**Source:** Filesystem metadata and owner lookup

UTC RFC3339Nano modification time. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.database.file.birth_time`

**Source:** Filesystem metadata and owner lookup

UTC creation time. Only when available.

### `data.database.file.symlink_target`

**Source:** Filesystem metadata and owner lookup

Only after a successful, nonempty `Readlink` result.

### `data.staged_bundle_file.path`

**Source:** Filesystem metadata and owner lookup

Path of the observed file. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.mode`

**Source:** Filesystem metadata and owner lookup

File mode bits. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.hostname`

**Source:** Filesystem metadata and owner lookup

Host name for the metadata observation. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.size`

**Source:** Filesystem metadata and owner lookup

File size in bytes. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.uid`

**Source:** Filesystem metadata and owner lookup

Numeric file-owner user ID. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.gid`

**Source:** Filesystem metadata and owner lookup

Numeric file-owner group ID. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.owner_user`

**Source:** Filesystem metadata and owner lookup

Resolved file-owner account name. Empty when lookup fails. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.owner_group`

**Source:** Filesystem metadata and owner lookup

Resolved file-owner group name. Empty when lookup fails. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.mod_time`

**Source:** Filesystem metadata and owner lookup

UTC RFC3339Nano modification time. Stat placeholders can have empty strings, zero values, and zero modification time.

### `data.staged_bundle_file.birth_time`

**Source:** Filesystem metadata and owner lookup

UTC creation time. Only when available.

### `data.staged_bundle_file.symlink_target`

**Source:** Filesystem metadata and owner lookup

Only after a successful, nonempty `Readlink` result.

### `data.binary.path`

**Source:** Shared executable and bundle-assessment services

Executable path. Always.

### `data.binary.size`

**Source:** Shared executable and bundle-assessment services

Executable bytes. Only when greater than zero.

### `data.binary.sha1`

**Source:** Shared executable and bundle-assessment services

SHA-1 hex digest. Only when available.

### `data.binary.stat_error`

**Source:** Shared executable and bundle-assessment services

Executable observation failure, when non-empty.

### `data.binary.checksum_error`

**Source:** Shared executable and bundle-assessment services

Executable digest failure, when non-empty.

### `data.binary.signing`

**Source:** Shared executable and bundle-assessment services

Executable signing-display result. Included in the binary object; display alone does not verify a signature.

### `data.binary.notarization`

**Source:** Shared executable and bundle-assessment services

Bundle execute-policy assessment. Included in the binary object.

### `data.binary.signing.signed`

**Source:** Shared executable and bundle-assessment services

Whether the signing tool reported certificate authorities. Always.

### `data.binary.signing.authorities`

**Source:** Shared executable and bundle-assessment services

Reported authorities. Only when nonempty.

### `data.binary.signing.identifier`

**Source:** Shared executable and bundle-assessment services

Reported code identifier, when non-empty.

### `data.binary.signing.team_id`

**Source:** Shared executable and bundle-assessment services

Reported team ID, when non-empty.

### `data.binary.signing.source`

**Source:** Shared executable and bundle-assessment services

Signing inspection source, when non-empty.

### `data.binary.signing.error`

**Source:** Shared executable and bundle-assessment services

Signing diagnostic, when non-empty.

### `data.binary.notarization.assessment_status`

**Source:** Shared executable and bundle-assessment services

`notarized`, `not_notarized`, `unsupported_target`, `assessment_error`, or `indeterminate`. Only when nonempty.

### `data.binary.notarization.assessment_target`

**Source:** Shared executable and bundle-assessment services

Bundle assessment target, when non-empty.

### `data.binary.notarization.source`

**Source:** Shared executable and bundle-assessment services

Assessment source, when non-empty.

### `data.binary.notarization.error`

**Source:** Shared executable and bundle-assessment services

Assessment diagnostic, when non-empty.

### `data.binary.notarization.notarized`

**Source:** Shared executable and bundle-assessment services

Kangal includes this field for `notarized`, `not_notarized`, or an empty legacy assessment status. Kangal omits it for other statuses.

### `data.source_root`

**Source:** Database or directory collection result

Scan root. Only `database_file` records.

### `data.path`

**Source:** Database or directory collection result

Database path. Only `database_file` records. On `collection_error`, it is the failed path.

### `data.parse_error`

**Source:** Database or directory collection result

Database decode diagnostic. Only `database_file` records.

### `data.raw_db`

**Source:** Database or directory collection result

All database bytes on a decode error. Only `database_file` records; a read failure gives a `collection_error` record. See Binary values.

### `data.raw_db.sha1`

**Source:** Captured database bytes

SHA-1 hex of the bytes. Always.

### `data.raw_db.hex`

**Source:** Captured database bytes

Hex representation. Always.

### `data.raw_db.base64`

**Source:** Captured database bytes

Base64 representation. Always.

### `data.raw_db.length`

**Source:** Captured database bytes

Number of bytes. Always.

## Example output

This synthetic selected-field excerpt uses anonymous identifiers. It does not
describe a real user or device. Some source and metadata fields are omitted. The binary and database size and SHA-1 fields describe the UTF-8 strings
`synthetic executable sample` and `synthetic database sample`. They do not describe an
executable or a database. The launchd data is a valid synthetic plist. Signing and
notarization fields show sample states only. This is not captured output.
No status record from the same run is available.

```json
{
  "module": "system_extensions",
  "category": "system",
  "collection_id": "00000000-0000-4000-8000-000000000201",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-06-10T17:41:48.144601Z",
  "event_time": "2026-05-27T17:28:23.845666066Z",
  "event_time_desc": "file creation time",
  "source_path": "/Library/SystemExtensions/db.plist",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "system_extension",
    "bundle_identifier": "com.example.network-monitoring",
    "unique_id": "44444444-4444-4444-8444-444444444444",
    "team_id": "EXAMPLE123",
    "activation_state": "activated_enabled",
    "activated": true,
    "enabled": true,
    "terminated": false,
    "bundle_short_version": "1.2.3",
    "bundle_version": "1234",
    "categories": ["com.apple.system_extension.network_extension"],
    "extension_types": ["network_extension"],
    "origin_path": "/Applications/ExampleSecurity/Example Extensions.app/Contents/Library/SystemExtensions/com.example.network-monitoring.systemextension",
    "owning_application": {
      "bundle_path": "/Applications/ExampleSecurity/Example Extensions.app",
      "origin_path": "/Applications/ExampleSecurity/Example Extensions.app/Contents/Library/SystemExtensions/com.example.network-monitoring.systemextension",
      "references": [
        {
          "app_identifier": "com.example.extensions-wrapper",
          "app_ref": "file:///.file/id=1234567.123456/",
          "team_id": "EXAMPLE123",
          "raw": {
            "appIdentifier": "com.example.extensions-wrapper",
            "appRef": "file:///.file/id=1234567.123456/",
            "teamID": "EXAMPLE123"
          }
        }
      ]
    },
    "staged_bundle_url": "file:///Library/SystemExtensions/44444444-4444-4444-8444-444444444444/com.example.network-monitoring.systemextension/",
    "staged_bundle_path": "/Library/SystemExtensions/44444444-4444-4444-8444-444444444444/com.example.network-monitoring.systemextension",
    "binary": {
      "path": "/Library/SystemExtensions/44444444-4444-4444-8444-444444444444/com.example.network-monitoring.systemextension/Contents/MacOS/com.example.network-monitoring",
      "size": 27,
      "sha1": "c2f87e3a3922ae90ab9b803f3b893d36f73e3a93",
      "signing": {
        "signed": true,
        "authorities": [
          "Developer ID Application: Example Security Inc. (EXAMPLE123)",
          "Developer ID Certification Authority",
          "Apple Root CA"
        ],
        "identifier": "com.example.network-monitoring",
        "team_id": "EXAMPLE123",
        "source": "codesign --display --verbose=4"
      },
      "notarization": {
        "notarized": true,
        "assessment_status": "notarized",
        "assessment_target": "/Library/SystemExtensions/44444444-4444-4444-8444-444444444444/com.example.network-monitoring.systemextension",
        "source": "Notarized Developer ID"
      }
    },
    "anomalous": false,
    "canonical_source_path": "/Library/SystemExtensions/db.plist",
    "database": {
      "source_path": "/Library/SystemExtensions/db.plist",
      "boot_uuid": "22222222-2222-4222-8222-222222222222",
      "developer_mode": false,
      "version": 1,
      "policy_count": 4,
      "file_sha1": "d898aaa7a2d4ee3f94a124aea98314d67edbf5c0",
      "file_length": 25,
      "file": {
        "path": "/Library/SystemExtensions/db.plist",
        "mode": "0644",
        "size": 25,
        "uid": 0,
        "gid": 0,
        "owner_user": "root",
        "owner_group": "wheel",
        "hostname": "john-mac",
        "mod_time": "2026-05-27T17:28:23.845666066Z"
      }
    },
    "extension": {
      "identifier": "com.example.network-monitoring",
      "teamID": "EXAMPLE123",
      "state": "activated_enabled",
      "uniqueID": "44444444-4444-4444-8444-444444444444",
      "bundleVersion": {
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "1234"
      },
      "additionalLaunchdPlistEntries": {
        "length": 66,
        "sha1": "b50d2d2affb79713634475514e3477ec59549995",
        "hex": "62706c6973743030d101025f101053796e7468657469634578616d706c6509080b1e000000000000010100000000000000030000000000000000000000000000001f",
        "base64": "YnBsaXN0MDDRAQJfEBBTeW50aGV0aWNFeGFtcGxlCQgLHgAAAAAAAAEBAAAAAAAAAAMAAAAAAAAAAAAAAAAAAAAf"
      }
    }
  }
}
```

## References

[^1]: [Apple Developer — System Extensions](https://developer.apple.com/documentation/systemextensions)
[^source]: [Kangal system extension collector](https://github.com/DataDog/kangal/blob/main/internal/modules/system/system_extensions.go) and [shared enrichment](https://github.com/DataDog/kangal/blob/main/internal/modules/system/enrichment.go) — fields, errors, timestamps, and status counters.
[^2]: [Objective-See — KnockKnock (`SystemExtensions` plugin)](https://github.com/objective-see/KnockKnock)
