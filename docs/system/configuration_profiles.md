---
alpha: true
---
# Configuration Profiles

**Category**: System<br>
**Evidence type**: `profiles show -all -output stdout-xml` CLI output (XML plist)<br>
**Default paths**: N/A — data is read from the `profiles` CLI, not directly from disk<br>
**Source code**: `internal/modules/system/configuration_profiles.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Configuration profiles contain device or user policies, including security and persistence settings.[^1][^2] Profile data can help explain managed changes, but does not identify who used a configured capability.

### What Kangal collects

Kangal reads XML plist output from `profiles show -all -output stdout-xml`. It emits profiles, malformed-source diagnostics and final counters; command or decode failures do not mean that no profiles exist.

## Record kinds

### `configuration_profile`

One profile dictionary from a device or user scope. Payload errors can leave some payload data unavailable.

### `collection_error`

The command failed, or Kangal could not decode its output. The record contains `error`.

### `collection_status`

Final counters and errors, including runs with no profiles. A callback failure can prevent this record.

### `malformed_scope`

A source scope value is not an array. Its profiles are unavailable.

### `malformed_profile_entry`

A source array member is not a profile dictionary. Its index identifies the skipped entry.

## Data formatting

- **Plist:** decoded with `howett.net/plist` from the XML output of `profiles show -all -output stdout-xml`. Profile string fields use source strings, or empty strings when missing or of another type. See the derived fields below.
- **Timestamps:** macOS emits `ProfileInstallDate` as a string in the format `"2006-01-02 15:04:05 -0700"` where the offset reflects the host's local timezone (not RFC3339). The collector parses this format first, with RFC3339 as a fallback, and normalises to UTC. The result is used directly as `event_time`.
- **Payloads:** `payload_items` keeps each payload dictionary. Kangal changes nine standard envelope keys to snake_case.
  Other envelope keys and keys below `payload_content` keep their source names. Each type occurs only once in `payload_types`.

Forensic considerations:

- The source artifact is the `profiles` CLI output, not files on disk. macOS does not expose profile storage files in a publicly documented, stable location — the `profiles` tool is the supported interface and its output is the authoritative source.
- `ProfileInstallDate` is used as `event_time` when present and parseable. Where this field is missing or unparseable, the record uses collection time as `event_time` and sets `install_date_known: false`.
- `payload_items` contains the full payload dictionaries from `ProfileItems`, including nested `PayloadContent`. Any plist `<data>` value is base64-encoded recursively so the record remains JSON serializable. If an assembled record would exceed the 920 KiB encoded-size guard, `payload_items` is omitted and the record carries `payload_items_omitted: true` plus `payload_items_bytes`.
- `notable_payload_types` is a pre-filtered subset of `payload_types` highlighting payloads directly relevant to persistence, MDM control, and privilege escalation investigations. It is a convenience field; `payload_types` always contains the complete list of payloads that expose a `PayloadType` string.
- Per-user profiles (profiles targeting a specific user account) are collected alongside device profiles. The `scope` field distinguishes them: `"device"` for `_computerlevel` profiles, or the username string for user-scoped profiles. The `username` field on the record is set to the username for user-scoped profiles and is empty for device-scoped profiles.

## Field reference

### `event_time`

**Source:** profiles command output or Kangal derivation

Parsed `ProfileInstallDate`, in UTC RFC3339. Otherwise collection time, including errors, status, and malformed records.

### `event_time_desc`

**Source:** profiles command output or Kangal derivation

`profile_install_date` for a known install date. `collection_time (install date unknown)` for an unknown profile date. Error/status: `configuration_profiles collection status at collection time`. Malformed scope: `configuration_profiles malformed scope at collection time`. Malformed entry: `configuration_profiles malformed profile entry at collection time`.

### `data.record_kind`

**Source:** profiles command output or Kangal derivation

Derived kind. See Record kinds.

**configuration_profile conditions**

See the status counters.

**collection_error conditions**

A decode failure also gives the output byte count and a text preview.

**collection_status conditions**

Zero `profiles_emitted` alone does not mean no profiles are installed. Check command, decode, context, skip, omission, and count-mismatch fields before you interpret the result.

**malformed_scope conditions**

Other scopes can produce records.

### `data.profile_identifier`

**Source:** profiles command output or Kangal derivation

`ProfileIdentifier`. Profile author identifier for comparisons across collections.

### `data.profile_uuid`

**Source:** profiles command output or Kangal derivation

`ProfileUUID`. Profile UUID for comparisons across collections.

### `data.profile_display_name`

**Source:** profiles command output or Kangal derivation

`ProfileDisplayName`. Source display name.

### `data.profile_organization`

**Source:** profiles command output or Kangal derivation

`ProfileOrganization`. Source organisation name.

### `data.profile_description`

**Source:** profiles command output or Kangal derivation

`ProfileDescription`. Source description.

### `data.profile_type`

**Source:** profiles command output or Kangal derivation

`ProfileType`. Source type, commonly `Configuration`.

### `data.profile_version`

**Source:** profiles command output or Kangal derivation

`ProfileVersion`. Source value without numeric coercion. Missing or null values become integer `0`. Kangal keeps unexpected types unchanged.

### `data.signed`

**Source:** profiles command output or Kangal derivation

`ProfileVerificationState`. Source verification state, such as `verified` or `unsigned`.

### `data.is_removable`

**Source:** profiles command output or Kangal derivation

Inverse of Boolean `ProfileRemovalDisallowed`. For strings, only `true` gives false. Missing/other types give true. This field does not describe automatic removal.

### `data.install_date_known`

**Source:** profiles command output or Kangal derivation

True when `ProfileInstallDate` gives a non-zero date. Otherwise false.

### `data.scope`

**Source:** profiles command output or Kangal derivation

`device` for `_computerlevel`, or the user scope key. Malformed-scope records keep the original source key.

### `data.profile_extra_fields`

**Source:** profiles command output or Kangal derivation

Other profile keys with unchanged names and source values. Kangal does not include this field when no extra keys exist.

### `data.payload_types`

**Source:** profiles command output or Kangal derivation

Non-duplicate non-empty string `ProfileItems[*].PayloadType` values, in source order. Null when no type matches.

### `data.payload_items`

**Source:** profiles command output or Kangal derivation

Normalised dictionaries from `ProfileItems`. Null for missing/wrong-shape `ProfileItems`. An array can give an empty array. Kangal removes this field only on size omission.

### `data.notable_payload_types`

**Source:** profiles command output or Kangal derivation

Selected types from `payload_types`. Null when none match. This does not prove the profile is safe.

| Payload type | Subject |
|---|---|
| `com.apple.mdm` | MDM enrolment |
| `com.apple.security.scep` | Certificate enrolment |
| `com.apple.loginitems` | Login items |
| `com.apple.TCC.configuration-profile-policy` | Privacy permissions |
| `com.apple.system-extension-policy` | System extensions |
| `com.apple.webcontent-filter` | Web content filtering |
| `com.apple.proxy.managed` | Network proxy settings |

### `data.payload_items_omitted`

**Source:** profiles command output or Kangal derivation

True when the original encoded record is more than 920 KiB. Otherwise Kangal does not include this field. Kangal removes `payload_items` in this case.

Number of profile records with size-based payload omission. Unlike the per-profile field, this is a count.

### `data.payload_items_bytes`

**Source:** profiles command output or Kangal derivation

Size of the original full encoded record, including all record fields and payloads. Kangal includes this field only on size omission.

### `data.error`

**Source:** profiles command output or Kangal derivation

Command/decode failure. Always on `collection_error`, Kangal does not include this field on other kinds.

### `data.raw_output_bytes`

**Source:** profiles command output or Kangal derivation

Full stdout byte count. Only on decode failures.

### `data.raw_output_preview`

**Source:** profiles command output or Kangal derivation

UTF-8-safe stdout prefix, up to 512 bytes before invalid UTF-8 replacement. Only on decode failures.

### `data.parse_error`

**Source:** profiles command output or Kangal derivation

Scope conversion error or `profile entry is not a dict`. Always on malformed records.

### `data.got_type`

**Source:** profiles command output or Kangal derivation

Go type of the malformed source value. Always on malformed records.

### `data.index`

**Source:** profiles command output or Kangal derivation

Zero-based source array index. Only on `malformed_profile_entry`.

### `data.invocation`

**Source:** profiles command output or Kangal derivation

Command string: `profiles show -all -output stdout-xml`.

### `data.profiles_emitted`

**Source:** profiles command output or Kangal derivation

Profile records accepted by the output callback.

### `data.scopes_skipped`

**Source:** profiles command output or Kangal derivation

Source scope values that are not arrays.

### `data.entries_skipped`

**Source:** profiles command output or Kangal derivation

Scope array members that are not profile dictionaries.

### `data.payload_entries_skipped`

**Source:** profiles command output or Kangal derivation

Payload errors counted as described below.

### `data.command_error`

**Source:** profiles command output or Kangal derivation

Command failure. Kangal does not include this field when none occurs.

### `data.decode_error`

**Source:** profiles command output or Kangal derivation

Plist decode failure. Kangal does not include this field when none occurs.

### `data.context_error`

**Source:** profiles command output or Kangal derivation

Context cancellation/deadline detected during scope/profile iteration. Otherwise Kangal does not include this field.

### `data.profiles_reported`

**Source:** profiles command output or Kangal derivation

Count parsed from the CLI count comment. Kangal does not include this field when unavailable.

### `data.count_mismatch`

**Source:** profiles command output or Kangal derivation

Diagnostic when `profiles_reported` differs from `profiles_emitted + entries_skipped`. Otherwise Kangal does not include this field.

### `data`

**Source:** Module output

The tables use full JSON paths. The [module source](https://github.com/DataDog/kangal/blob/main/internal/modules/system/configuration_profiles.go) defines these fields.
No current live-test field inventory is available. This reference uses source and static tests.
Kangal includes optional fields only when their stated condition applies.

All profile fields above, except `profile_extra_fields`, occur on every `configuration_profile` record.
The string fields use an empty string if the source field is missing or is not a string.
`scope` also occurs on malformed records. The record `username` is empty for device scope and is the source username for user scope.
Automatic removal can apply even when `is_removable` is false. See [Retention period](#retention-period).[^5]

Known keys inside each `data.payload_items[]` object are:

Each known key occurs only when its source key exists. The module changes these nine names but does not coerce their values.
Other envelope keys keep their source names. Keys below `payload_content`, such as `AllowedSystemExtensions`, also keep their source names.
Kangal converts binary values to base64 strings through nested dictionaries and arrays, including unknown envelope keys.

`notable_payload_types` selects these exact values:

All paths below belong directly to `data` on `collection_status`. There is no nested status object.

The command string and five counters are always included on a status record.
`payload_entries_skipped` counts each wrong-shape `ProfileItems`, each non-dictionary payload member, and each dictionary without a non-empty string `PayloadType`.
Kangal keeps the last case in `payload_items`, although it does not enter `payload_types`. A missing `ProfileItems` does not increase the counter.

With zero profiles, check all counters and optional error fields. Command/decode failure means profile data is unavailable.
Skip counts mean some source data could not produce the expected fields. A missing status record leaves run completeness unverified.

### `data.payload_items[].payload_type`

**Source:** Source artifact

`PayloadType`. Payload type identifier when a string.

### `data.payload_items[].payload_version`

**Source:** Source artifact

`PayloadVersion`. Payload version.

### `data.payload_items[].payload_identifier`

**Source:** Source artifact

`PayloadIdentifier`. Payload identifier.

### `data.payload_items[].payload_uuid`

**Source:** Source artifact

`PayloadUUID`. Payload UUID.

### `data.payload_items[].payload_display_name`

**Source:** Source artifact

`PayloadDisplayName`. Display name.

### `data.payload_items[].payload_description`

**Source:** Source artifact

`PayloadDescription`. Description.

### `data.payload_items[].payload_organization`

**Source:** Source artifact

`PayloadOrganization`. Organisation name.

### `data.payload_items[].payload_content`

**Source:** Source artifact

`PayloadContent`. Payload settings.

### `data.payload_items[].payload_enabled`

**Source:** Source artifact

`PayloadEnabled`. Enabled setting.

## Retention period

A profile can stay installed until removal. However, macOS profiles can specify automatic removal through `DurationUntilRemoval` or `RemovalDate`.
When both exist, the earlier removal time applies. `PayloadExpirationDate` instead defines when the profile is no longer valid and an update button appears.
Expiration and removal are different conditions.[^5]

## Example output

This example uses example identifiers. Its live or fixture source is unverified.

```json
{
  "module": "configuration_profiles",
  "category": "system",
  "collection_id": "00000000-0000-4000-8000-000000000109",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-06-26T20:03:44.24021Z",
  "event_time": "2024-10-11T13:32:18Z",
  "event_time_desc": "profile_install_date",
  "source_path": "profiles show -all -output stdout-xml",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "is_removable": false,
    "notable_payload_types": [
      "com.apple.system-extension-policy"
    ],
    "payload_items": [
      {
        "payload_content": {
          "AllowedSystemExtensions": {
            "TEAMID1234": [
              "com.example.systemextension"
            ]
          }
        },
        "payload_identifier": "com.example.security.payload",
        "payload_type": "com.apple.system-extension-policy",
        "payload_uuid": "00000000-0000-4000-8000-000000000001",
        "payload_version": 1
      }
    ],
    "payload_types": [
      "com.apple.system-extension-policy"
    ],
    "profile_description": "Configures security policy for managed endpoints.",
    "profile_display_name": "Example Security App",
    "profile_identifier": "com.example.security.00000000-0000-4000-8000-000000000110",
    "profile_organization": "",
    "profile_type": "Configuration",
    "profile_uuid": "00000000-0000-4000-8000-000000000111",
    "profile_version": 1,
    "install_date_known": true,
    "record_kind": "configuration_profile",
    "scope": "device",
    "signed": "verified"
  }
}
```

## References

[^1]: [Apple Platform Deployment — About Apple device supervision](https://support.apple.com/guide/deployment/intro-to-mdm-profiles-dep1d89f0bff/web)
[^2]: [Apple Developer — Configuration Profile Reference (Profile-Specific Payload Keys)](https://developer.apple.com/documentation/devicemanagement/profile-specific_payload_keys)

- [Jamf — Malicious profiles: one of the most serious threats to mobile devices](https://www.jamf.com/blog/malicious-profiles-come/)
- [macOS Security Compliance Project (NIST) — What Are Configuration Profiles?](https://pages.nist.gov/macos_security/configuration-profiles/what-are-configuration-profiles/)

[^5]: [Apple Developer — TopLevel configuration profile properties](https://developer.apple.com/documentation/devicemanagement/toplevel?changes=la___2)
