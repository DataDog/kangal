# Chrome Extensions

**Category**: Browser<br>
**Evidence type**: Filesystem + JSON<br>
**Default paths**:

- `~/Library/Application Support/Google/Chrome/[Profile]/Extensions/[ID]/[Version]/manifest.json`
- `~/Library/Application Support/Google/Chrome/[Profile]/Preferences`
- Same layout under `Google/Chrome Canary`, `Google/Chrome Beta`, and `Chromium`

**Source code**: `internal/modules/browser/chrome/extensions.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Chrome extension manifests contain extension identity and function information.[^1] Settings and on-disk files can differ; neither proves execution.

### What Kangal collects

Kangal reads version manifests and per-extension settings from Chrome-family profiles at the default paths. It also emits settings-only records when no version record was written for an extension ID.

Kangal does not follow a symbolic link at `Preferences`, at the `Extensions` directory, at an extension or version directory, at a `manifest.json`, or at `_metadata` or `_metadata/verified_contents.json`, by design. Each link gives an `excluded_entry` record and does not set `partial`. Kangal opens `Preferences` and each `manifest.json` without following a symbolic link. The open file must be a regular file. Kangal does not read a FIFO or another file type. The error text names the file type. A file that becomes a symbolic link or another file after the `Lstat` is not excluded: its error text starts with `opened_file_mismatch`, and the failure sets `partial`. A symbolic link that changes after the `Lstat`, before Kangal reads its target, is not excluded either. It gives a `read` failure whose error text has `opened_file_mismatch`, and the failure sets `partial`. A `Preferences` link also marks a profile, also when its target does not exist: the link gives an `excluded_entry` record, and Kangal still collects the extensions on disk. Kangal opens the `Extensions` directory, each extension directory and each version directory once, with `O_NOFOLLOW` and `O_DIRECTORY`. The open directory must be the directory of the `Lstat` before it. Kangal lists each directory and opens its entries relative to the open directory, so a later change of a path has no effect. A directory that becomes a symbolic link or another directory after its `Lstat` is not followed: it gives a failure whose error text starts with `opened_file_mismatch`, and the failure sets `partial`. For the `Extensions` directory, this failure is a `read` failure. For an extension or version directory, it is an item error record with `extension_directory_error`. Kangal records each symbolic link in the `Extensions` directory, also a link whose name is not an extension ID. When `manifest.json` is a symbolic link, the extension record has no manifest mtime. Its `event_time` comes from `install_time` in `Preferences`, or it is empty with `event_time_desc` `unknown (manifest.json not read)`.

Kangal reads at most 8 MiB of a `manifest.json` and 32 MiB of a `Preferences` file. A larger file gives a record that keeps the bytes read, with `evidence_partial: true`.

## Artifacts used

| Artifact | Purpose |
|----------|---------|
| `Extensions/[ID]/[Version]/manifest.json` | Extension name, version, permissions, and all other manifest metadata |
| `Preferences` → `profile`, `account_info[0]` | Chrome profile display name, Google account email, GAIA ID |
| `Preferences` → `extensions.settings[ID]` | Per-extension install time, last update time, enabled state, webstore origin, install location, disable reasons, runtime permissions, and recorded path |
| `Extensions/[ID]/[Version]/_metadata/verified_contents.json` | `lstat` of `_metadata` relative to the open version directory, then `lstat` of `verified_contents.json` relative to the open `_metadata` directory; no symbolic link is followed; no content or signature check |

## Record kinds

### Parsed manifest records

`has_on_disk_files=true` means the collector read and parsed a version manifest. One record represents that version.

### Preferences-only records

`has_on_disk_files=false` means the collector wrote no version record for this ID in this run. The saved settings supply the available fields.

When the `Extensions` directory, the extension directory or a version directory is a symbolic link, Kangal does not read the files behind it. The Preferences-only record then has no `has_on_disk_files`, and has `manifest_excluded_reason: "symlink not followed"` and `verified_contents_note: "symbolic_link"`.

### Unparsed manifest records

A version manifest that Kangal read but could not parse as JSON gives an
extension record with `has_on_disk_files=true`. The record keeps all the
manifest bytes and the parse error, so it is not partial. Refer to
[`data.manifest_base64`](#datamanifest_base64).

### Truncated manifest records

A version manifest that is larger than the read limit gives an extension
record with `has_on_disk_files=true`. The record keeps the bytes read and has
`manifest_truncated: true` and `evidence_partial: true`. Refer to
[`data.manifest_truncated`](#datamanifest_truncated).

### Item error records

An extension or version directory that Kangal could not open or read gives an
item error record.
A version manifest that is absent, unreadable or not a regular file also gives
one. The record has
`has_on_disk_files=true`, an error field and `evidence_partial: true`. A
symbolic link at the manifest path is excluded by design: the extension record
has `manifest_excluded_reason: "symlink not followed"`, no manifest fields and
no `evidence_partial`, and an `excluded_entry` record names the link. Refer
to [`data.manifest_error`](#datamanifest_error) and
[`data.extension_directory_error`](#dataextension_directory_error).

### `preferences_file`

One record for a `Preferences` file that Kangal read but could not parse as
JSON. The record keeps all the file bytes and the parse error. A
`Preferences` file that is larger than the read limit also gives one record,
which keeps the bytes read. Refer to
[`preferences_file` records](#preferences_file-records).

### `collection_error`

One record for each whole source that failed: a Chrome directory, a
`Preferences` file or an `Extensions` directory that Kangal could not read.

### `excluded_entry`

One record for each symlinked profile directory. Kangal does not follow
profile symlinks, so the profile is out of scope by design. There is also one
record for each artifact path that is a symbolic link: `Preferences`, the `Extensions` directory, an extension or version directory, a `manifest.json`, `_metadata`, or `_metadata/verified_contents.json`. When the `Extensions` directory is a link, Kangal still writes the Preferences-only records. Refer to
[`excluded_entry` records](#excluded_entry-records) in the field reference.

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects) after EPERM at these steps:

- The listing of a Chrome variant directory, for example `~/Library/Application Support/Google/Chrome`. `data.read_error` is `profile_discovery: <error>`.
- The `lstat` of the `Preferences` entry of a profile. `data.read_error` is `profile_discovery: <error>`.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. It is `null` when Kangal could not read the file flags, and `data.uf_datavault_error` then gives the cause. `username` is the user of the home, as on the other records of the module. Such a path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags. A listing that fails after the open also stays a `collection_error` record.

### `collection_status`

The last record of the module. Refer to
[`collection_status`](#collection_status_1) in the field reference.

## Data formatting

The collector parses JSON objects. Source objects named `manifest`,
`prefs_manifest`, `active_permissions`, and `granted_permissions` keep unknown
keys unchanged. The last three exist only when their source values are objects.
This does not keep the full settings entry or arbitrary wrong-type values.

Parsed timestamp strings become `{value, formatted}` objects. `value` is a
string; `formatted` is RFC3339Nano UTC. Numeric JSON `state`, `location`, and
`disable_reasons` values are converted to integers. The decoded fields are
separate from those integers. Unknown location codes have no `location_name`.
The collector does not include other settings with the wrong source type.

Fields from `Preferences` are absent when the file is unreadable, unparseable, or does not contain an entry for the extension ID. An unreadable file also gives a `collection_error` record. An unparseable file gives a `preferences_file` record that keeps its bytes.

The reads are live and non-atomic. The module skips invalid extension IDs and
non-directory entries. An unreadable `Extensions` directory gives a
`collection_error` record. An unreadable extension directory and an absent or
unreadable manifest give an item error record. An invalid manifest gives an
unparsed manifest record. No current live-test field inventory is available; the
reference uses source and tests. No current live provenance record is available for these examples.

**Parsed manifest records collection conditions**

`has_on_disk_files=true` means the collector read and parsed a version manifest.
One record represents that version. It does not show full directory
coverage. The module does not add a `record_kind` field.

**Preferences-only records collection conditions**

`has_on_disk_files=false` means the collector wrote no version record for this ID in this run. The saved settings supply the available fields. These
records have no `manifest` or `version_dir`. A missing extension directory or
an unreadable `Extensions` directory can lead to this shape. It does not prove
deletion.
`source_path` is the expected ID directory, not a recorded version path.

When evidence is missing, the status record has `partial: true`. Empty output
with `partial: false` does not show that no extensions existed: a profile
outside the search paths is not read.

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

Extracted from the home directory path containing the Chrome profile. For example, for a path under `/Users/john.doe/Library/...`, the username is `john.doe`.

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

### `data.chrome_profile`

**Source:** `Preferences` → `profile`, `account_info[0]`

The collector creates this object; it is not a copy of a source object.

The collector does not add empty optional strings. Unreadable or invalid `Preferences` leaves
only `directory` and `browser`. Saved account metadata does not identify the
person who caused an event.

### `data.chrome_profile.directory`

**Source:** Profile directory name

Source profile directory

### `data.chrome_profile.browser`

**Source:** Matched browser root

Chrome-family browser name

### `data.chrome_profile.name`

**Source:** `Preferences.profile.name`; fallback `account_info[0].full_name`

Nonempty profile display name; can exist without an account

### `data.chrome_profile.email`

**Source:** `Preferences.account_info[0].email`

Nonempty saved account email

### `data.chrome_profile.gaia_id`

**Source:** `Preferences.account_info[0].gaia`

Nonempty saved Google account ID

### `data.has_on_disk_files`

**Source:** Derived — filesystem

`true` identifies a record from a version directory: a parsed manifest, or an
item error record. `false` identifies a
Preferences-only record with no written version for that ID in this run. It does
not prove deletion. Such records have no `manifest` or `version_dir`, but include
`has_verified_contents=false` and a classification note without a filesystem check.

**Conditional:** absent from a Preferences-only record when the files of the
extension are behind a symbolic link that Kangal excluded. The record has
`manifest_excluded_reason: "symlink not followed"`.

### `data.extension_id`

**Source:** Filesystem — extension directory name

The 32-character Chrome extension ID. Each character encodes 4 bits of the SHA-256 hash of the extension's public key using the alphabet `a=0 … p=15`.[^1] Can be looked up in the Chrome Web Store at `https://chromewebstore.google.com/detail/[ID]`.

### `data.version_dir`

**Source:** Filesystem — version subdirectory name

**Conditional:** absent for phantom records (`has_on_disk_files=false`)

The version directory name under the extension ID directory (e.g. `1.54.0_0`). The `_N` suffix is appended by Chrome during CRX unpacking to avoid directory name collisions.[^2] Chrome may keep multiple versions on disk across an update cycle; each version emits a separate record.

> **Needs more research:** Chrome possibly appends `_N` to prevent collisions during concurrent installs or in-place updates. This agrees with the on-disk behaviour. This review could not verify the authoritative source ([`extensions/browser/updater/extension_installer.cc`](https://source.chromium.org/chromium/chromium/src/+/main:extensions/browser/updater/extension_installer.cc)).

### `data.manifest`

**Source:** `manifest.json`

**Conditional:** absent for phantom records (`has_on_disk_files=false`)

Full parsed contents of the extension's `manifest.json`. All fields present in the file are preserved. Common fields:

> **Integrity warning:** `manifest.json` has **no integrity protection at rest**. Chrome's verifier explicitly skips `manifest.json` (unlike other extension files, which are covered by `_metadata/verified_contents.json`). Any process with filesystem write access can modify it without detection. The file mtime is the only on-disk indicator of tampering, and that can be reset with `touch`. Treat `manifest.json` fields as potentially modified if the system has been compromised. Use `manifest_prefs_match` to cross-reference against Chrome's cached copy in `Preferences`.

- `name`: Display name of the extension
- `version`: Extension version string
- `manifest_version`: Manifest format version — `2` (MV2, legacy) or `3` (MV3, current)[^3]
- `description`: Human-readable description
- `permissions`: Declared permissions (e.g. `tabs`, `storage`, `webRequest`)
- `host_permissions`: (MV3 only) URL patterns the extension can access
- `optional_permissions`: Permissions requested at runtime
- `background`: Background page or service worker configuration
- `content_scripts`: Scripts injected into matching web pages
- `update_url`: Update manifest URL; `https://clients2.google.com/service/update2/crx` indicates a Chrome Web Store extension[^4]
- `homepage_url`: Developer-provided homepage
- `author`: Extension author

Unknown or version-specific fields are preserved as-is.

Evidence and source context

Known manifest keys in this reference keep their source JSON types. The
collector does not validate a Chrome manifest schema. Values can be strings,
numbers, booleans, objects, arrays, or null. Kangal keeps unknown keys unchanged.
`manifest.json` containing JSON null can produce `manifest=null`.
`prefs_manifest` and the two permission containers require source objects.
Permission members `api`, `manifest_permissions`, `scriptable_host`, and
`explicit_host` keep their source JSON types, including wrong-type values and
null. These are source members, not other collector fields.

Each timestamp object is omitted if its source is not a string that parses as a
signed 64-bit integer. `state` and `location` require source numbers, not merely a
settings entry. `from_webstore` requires a boolean; `pref_path` requires a string.
The permission and cached-manifest fields require objects. Missing or wrong-type
settings do not produce null stand-ins.

### `data.prefs_manifest`

**Source:** `Preferences` → `extensions.settings[ID].manifest`

**Conditional:** Kangal includes this field only when the saved `manifest` is a JSON object

Saved manifest object from `Preferences`. All keys, including unknown keys,
stay unchanged. See `data.manifest` for known manifest keys. Compare the saved
and on-disk objects as one signal; a difference alone does not show tampering.

> **Note:** Chrome may normalise some fields when caching (e.g. reordering keys, stripping unknown fields). A mismatch is a signal for further investigation, not a definitive conclusion. See `manifest_prefs_match`.

### `data.manifest_prefs_match`

**Source:** Derived — comparison of `manifest` and `prefs_manifest`

**Conditional:** absent when either `manifest` or `prefs_manifest` is unavailable (including all phantom records)

Boolean. `true` if the on-disk `manifest.json` and the Preferences-cached manifest are identical (compared by canonical JSON marshaling, with map keys sorted). `false` indicates a divergence — either the on-disk file was modified after install, or Chrome normalised the cached copy differently from the original file.

### `data.install_time`

**Source:** `Preferences` → `extensions.settings[ID].install_time`

**Conditional:** Kangal includes this field only when the source value has the required type

Structured object preserving both the raw stored value and a human-readable formatted form:

Chrome stores `install_time` as a decimal JSON string.[^8] The collector accepts
any string that parses as a signed 64-bit integer, including zero and negative
values. Successful parsing selects `event_time` from this value. Missing,
wrong-type, invalid, or overflowing values cause the collector to exclude the timestamp object.

> **Tamper note:** `Preferences` fields are protected by a per-machine HMAC-SHA256 (Chrome's "Secure Preferences")[^9]. A modification without recalculating the HMAC will cause Chrome to warn and may reset the value on next launch. However, an attacker can get the HMAC seed from Chrome's binary, and the check only warns. An attacker with filesystem access can thus forge consistent modifications. A Secure Preferences HMAC mismatch is itself a forensic indicator.

### `data.install_time.value`

**Source:** Kangal record construction

Raw Chrome-epoch microsecond string as stored in `Preferences` (e.g. `"13375694621000000"`)[^5]

Original decimal timestamp string

### `data.install_time.formatted`

**Source:** Kangal record construction

UTC timestamp in RFC3339Nano format

UTC timestamp selected for `event_time`

### `data.last_update_time`

**Source:** `Preferences` → `extensions.settings[ID].last_update_time`

**Conditional:** Kangal includes this field only when the source value has the required type

Timestamp object with the same string members and parse conditions as
`install_time`. It contains the saved update time. Compare the saved values;
the collector does not enforce their order.

> **Tamper note:** See `install_time` tamper note above.

### `data.state`

**Source:** `Preferences` → `extensions.settings[ID].state`

**Conditional:** Kangal includes this field only when the source value has the required type

Integer representing the extension's enabled state.[^6] Known values:

| Value | Meaning |
|-------|---------|
| `0` | Disabled |
| `1` | Enabled |
| `2` | External extension uninstalled — may appear in older artifacts |

When `state` is `0`, the reason is captured in `disable_reasons` (see below).

> **Tamper note:** See `install_time` tamper note above.

### `data.from_webstore`

**Source:** `Preferences` → `extensions.settings[ID].from_webstore`

**Conditional:** Kangal includes this field only when the source value has the required type

Boolean. `true` if Chrome considers this extension to have been installed from the Chrome Web Store. `false` or absent may indicate a sideloaded, unpacked, or enterprise-deployed extension.

> **Tamper note:** See `install_time` tamper note above. `from_webstore` is the most reliable on-disk indicator of Web Store origin, but it is only as trustworthy as the Preferences file itself.

### `data.location`

**Source:** `Preferences` → `extensions.settings[ID].location`

**Conditional:** Kangal includes this field only when the source value has the required type

Integer representing where Chrome believes the extension was installed from.[^7] See `location_name` for the decoded string.

### `data.location_name`

**Source:** Derived — decoded from `location`

**Conditional:** Kangal includes this field only for converted location codes 0–10

Human-readable name of the install location. Full enum:

| Value | Name | Meaning | `verified_contents_note` when absent |
|-------|------|---------|-------------------------------------|
| `0` | `INVALID_LOCATION` | Not a valid location (sentinel) | `"absent"` |
| `1` | `INTERNAL` | Extension lives in the profile's Extensions directory — the normal install path for Web Store installs and user-confirmed CRX sideloads alike. Does **not** exclusively indicate a Web Store install; use `from_webstore` for that. | `"absent_suspicious"` |
| `2` | `EXTERNAL_PREF` | Installed via an external preferences JSON file (MDM, `external_extensions.json`) | `"absent_expected"` unless `from_webstore=true` |
| `3` | `EXTERNAL_REGISTRY` | Installed via the Windows registry (Windows only; will not appear on macOS) | `"absent_expected"` |
| `4` | `UNPACKED` | Loaded from a local directory via developer mode | `"absent_expected"` |
| `5` | `COMPONENT` | Built-in Chrome component extension (e.g. PDF viewer); not user-visible in chrome://extensions | `"absent_expected"` |
| `6` | `EXTERNAL_PREF_DOWNLOAD` | Installed via preferences file; Chrome downloads the CRX from a URL | `"absent_expected"` unless `from_webstore=true` |
| `7` | `EXTERNAL_POLICY_DOWNLOAD` | Deployed via enterprise policy; Chrome downloads the CRX from a URL | `"absent_expected"` unless `from_webstore=true` |
| `8` | `COMMAND_LINE` | Loaded via `--load-extension` command-line flag | `"absent_expected"` |
| `9` | `EXTERNAL_POLICY` | Deployed via enterprise policy; CRX already present locally | `"absent_expected"` unless `from_webstore=true` |
| `10` | `EXTERNAL_COMPONENT` | External component extension loaded via update URL (e.g. Widevine) | `"absent_expected"` |

Forensically notable values: `4`/`8` indicate developer/CLI sideloads; `2` may indicate MDM deployment or third-party installer; `7`/`9` indicate enterprise policy deployment. These integer values are fixed and must not be reordered per Chromium source.[^7]

> **Tamper note:** See `install_time` tamper note above.

### `data.disable_reasons`

**Source:** `Preferences` → `extensions.settings[ID].disable_reasons`

**Conditional:** Kangal includes this field when the source value is a JSON number

Raw bitmask integer encoding the reason(s) Chrome disabled this extension. See `disable_reasons_decoded` for the expanded form.

> **Tamper note:** See `install_time` tamper note above.

### `data.disable_reasons_decoded`

**Source:** Derived — decoded from `disable_reasons`

**Conditional:** Kangal includes this field when numeric `disable_reasons` is converted

Array of strings naming recognised set bits in the low 32 bits of `disable_reasons`.
Zero gives an empty array; a nonzero integer with no low-32-bit flags can give null. Values are derived directly from `extensions/browser/disable_reason.h`.[^10]

**Note:** The enum has non-consecutive bit positions. Several values were removed from the source over time, leaving gaps at bits 6, 7, 12, 17, and 18. Artifacts from older Chrome versions can have those bits set. The collector decodes them by their former names (suffixed `_removed`), not as a generic `"bitN"` string.

**Current values:**

| Bit | Value | Name | Description |
|-----|-------|------|-------------|
| 0 | `1` | `user_action` | User explicitly disabled the extension via `chrome://extensions` |
| 1 | `2` | `permissions_increase` | Extension requested new permissions; awaiting user re-approval |
| 2 | `4` | `reload` | Temporarily disabled for reload; Chrome re-enables automatically |
| 3 | `8` | `unsupported_requirement` | Extension requires hardware or OS features not present on this machine |
| 4 | `16` | `sideload_wipeout` | Disabled by Chrome's sideload wipeout policy (extensions installed outside the Web Store) |
| 5 | `32` | `unknown_from_sync` | *(deprecated in source)* Synced from another device where the extension was disabled; original reason unknown |
| 8 | `256` | `not_verified` | Failed Chrome's install-verification check — signature or `verified_contents.json` could not be validated |
| 9 | `512` | `greylist` | Placed on Chrome's internal greylist (enterprise policy enforcement) |
| 10 | `1024` | `corrupted` | Extension files failed integrity check (`verified_contents.json` hash mismatch) |
| 11 | `2048` | `remote_install` | Installed remotely (e.g. pushed from another synced device); not yet acknowledged by the user |
| 13 | `8192` | `external_extension` | Blocked by Chrome's external-extension policy |
| 14 | `16384` | `update_required_by_policy` | Policy requires a newer version than what is installed |
| 15 | `32768` | `custodian_approval_required` | Supervised-user extension awaiting custodian approval |
| 16 | `65536` | `blocked_by_policy` | Blocked by enterprise policy |
| 19 | `524288` | `reinstall` | Marked for reinstall (transient state during CRX replacement) |
| 20 | `1048576` | `not_allowlisted` | Disabled by Safe Browsing extension allowlist enforcement |
| 21 | `2097152` | `not_ash_keeplisted` | *(deprecated in source)* Chrome OS / Ash only; should not appear on macOS |
| 22 | `4194304` | `published_in_store_required_by_policy` | Policy requires the extension to be published in the Web Store; this one is unpublished |
| 23 | `8388608` | `unsupported_manifest_version` | Extension uses a manifest version (e.g. MV2) no longer supported by this Chrome version |
| 24 | `16777216` | `unsupported_developer_extension` | Unpacked/developer extension loaded while developer mode is disabled |
| 25 | `33554432` | `unknown` | Placeholder written at runtime when synced reasons from a newer Chrome version are not recognised locally |
| 26 | `67108864` | `blocked_by_cloud_policy_check` | Failed cloud policy checks (see `ExtensionInstallCloudPolicyChecksEnabled` policy) |

**Removed values** — commented out in current source; decoded by former name so older artifacts remain human-readable:

| Bit | Value | Name | When removed | Description |
|-----|-------|------|--------------|-------------|
| 6 | `64` | `permissions_consent_removed` | Early Chrome | Consent-flow permissions gate; never fully shipped |
| 7 | `128` | `known_disabled_removed` | Early Chrome | Catch-all for known-disabled state; replaced by specific reasons |
| 12 | `4096` | `inactive_ephemeral_app_removed` | Early Chrome | Inactive ephemeral (hosted) app; ephemeral app model was removed |
| 17 | `131072` | `blocked_mature_removed` | ~Mar 2020 | Mature-content block; feature was removed |
| 18 | `262144` | `remotely_for_malware_removed` | ~Oct 2021 | Remote malware disable; replaced by `not_allowlisted` (bit 20) |

Values are additive — a `disable_reasons` of `3` yields `["user_action", "permissions_increase"]`. Any bit not in the tables above is reported as `"bitN"` for future Chrome versions. Forensically relevant values: `not_verified` (bit 8), `corrupted` (bit 10), `blocked_by_policy` (bit 16), `not_allowlisted` (bit 20), `blocked_by_cloud_policy_check` (bit 26).

### `data.pref_path`

**Source:** `Preferences` → `extensions.settings[ID].path`

**Conditional:** Kangal includes this field only when the source value has the required type

Saved extension path, when the source value is a string. It can be absolute or
relative. Resolve a relative path against the applicable `Extensions` directory.
For an on-disk record, compare that version-directory path with the parent of
`source_path`, which names `manifest.json`. Use other evidence if there is a difference.
It does not alone show that files moved. A Preferences-only `source_path` is an expected ID directory, not a recorded version path.

> **Tamper note:** See `install_time` tamper note above.

### `data.active_permissions`

**Source:** `Preferences` → `extensions.settings[ID].active_permissions`

**Conditional:** Kangal includes this field only when the source value has the required type

Saved permission object. All source keys, including unknown keys, stay
unchanged. It does not show current runtime permissions. Known keys:

- `api`: Saved API permissions (for example `["tabs", "storage"]`)
- `manifest_permissions`: Permissions derived from the manifest
- `scriptable_host`: URL patterns the extension can script
- `explicit_host`: Explicitly granted host permissions

Compare the saved permission objects with the manifests. A difference requires
other evidence before a conclusion about runtime permissions.

### `data.granted_permissions`

**Source:** `Preferences` → `extensions.settings[ID].granted_permissions`

**Conditional:** Kangal includes this field only when the source value has the required type

Saved granted-permission object with the known keys listed under
`active_permissions`. All keys, including unknown keys, stay unchanged. It can
contain optional permissions; the saved object does not show current grants.

### `data.has_verified_contents`

**Source:** Filesystem — `_metadata/verified_contents.json` presence check

**Conditional:** Kangal always includes this field

`true` means that `_metadata` is a directory and that `verified_contents.json`
is in it, and that neither is a symbolic link. Kangal runs `lstat` on
`_metadata` relative to the open version directory, opens `_metadata` without
following a symbolic link, and runs `lstat` on `verified_contents.json`
relative to that open directory. It does not verify file type, origin, writer, signature, or contents.
Preferences-only records set this field to false without a filesystem check.

When `false`, see `verified_contents_note` for the reason and expectedness assessment.

A symbolic link at `_metadata` or at `verified_contents.json` gives `false`, the note `symbolic_link`, and an `excluded_entry` record. The success shows only that the path was there at that check.

### `data.verified_contents_note`

**Source:** Derived — OS stat result cross-referenced with `location` and `from_webstore`

**Conditional:** Kangal includes this field only when `has_verified_contents=false`

Collector classification when `has_verified_contents=false`. The expected and
suspicious labels are heuristics based on saved origin fields. Preferences-only
records use the same classification without observing a filesystem absence.

| Value | Meaning |
|-------|---------|
| `"absent_expected"` | Recorded `ENOENT` on on-disk records, or no stat on Preferences-only records; collector expects absence for this install type (`location` 2–10 without `from_webstore=true`) |
| `"absent_suspicious"` | Recorded `ENOENT` on on-disk records, or no stat on Preferences-only records. Also `from_webstore=true` **or** `location=1` (`INTERNAL`). The collector marks the result for further checks. This does not show deletion or tampering |
| `"absent"` | Recorded `ENOENT` on on-disk records, or no stat on Preferences-only records; missing or unknown location has no expectedness classification |
| `"symbolic_link"` | `_metadata`, `verified_contents.json`, or the `Extensions`, extension or version directory above them is a symbolic link. Kangal does not follow it, by design. The link gives an `excluded_entry` record and counts in `symlinks_excluded` |
| `"stat_error"` | `lstat` returned an error other than `ENOENT` (e.g. permission denied, I/O error), `_metadata` is not a directory, or `_metadata` or a link changed after the `lstat` (the error text starts with `opened_file_mismatch`; a changed `_metadata` or link is also a `read` failure that sets `partial`). See `verified_contents_stat_error` for the raw OS error message |

Note: `from_webstore=true` takes priority over `location` in the suspicion assessment — an extension with `from_webstore=true` and any `location` value emits `"absent_suspicious"`.

> The `"absent_suspicious"` value is a cross-reference signal, not a conclusion. It should trigger further review — checking other fields (`install_time`, `location`, `state`, `pref_path`) and comparing against other profiles or a known-good baseline.

### `data.verified_contents_stat_error`

**Source:** Derived — raw OS error from `stat`

**Conditional:** Kangal includes this field only when `verified_contents_note="stat_error"`

The raw error string of the check of `_metadata` or `verified_contents.json`. Provided separately from `verified_contents_note` so that programmatic filtering on the note field remains reliable (the note is a closed enum; the error message is freeform).

### `data.event_time_reliable`

**Source:** Derived

`true` means a parsed Preferences install time supplied `event_time`. `false`
means manifest mtime on an on-disk record, or unknown time on a Preferences-only
record.

This is a source-selection flag, not proof of accuracy or authenticity. A parsed
Preferences install time sets it to true, including zero or negative values.
False selects manifest mtime for on-disk records, or unknown time for
Preferences-only records. A display name from `profile.name` needs no account
sign-in and is not an authenticated actor identity.

### `event_time`

**Source:** Derived

| Condition | Value | Source |
|-----------|-------|--------|
| `install_time` string parses as a signed 64-bit integer | Extension install time (UTC) | `extensions.settings[ID].install_time` |
| No parsed `install_time` (on-disk record) | `manifest.json` filesystem mtime (UTC) | Filesystem stat of `manifest.json` |
| Preferences-only record with no parsed `install_time` | Zero time | — |

Without a parsed install time, a Preferences-only record uses
`0001-01-01T00:00:00Z`. This means unknown time; it does not date an install or
show deletion.

### `event_time_desc`

**Source:** Derived

| Value | Condition |
|-------|-----------|
| `"extension install_time from Preferences"` | `install_time` string parsed successfully |
| `"manifest.json mtime (may reflect last Chrome update, not install)"` | No parsed install time; manifest mtime used |
| `"unknown (no on-disk files)"` | Preferences-only record with no parsed `install_time` in `Preferences` |
| `"unknown (manifest not readable)"` | Item error record for a manifest, with no parsed `install_time` |
| `"unknown (extension_directory not readable)"` | Item error record for an extension directory, with no parsed `install_time` |

### `data.last_update_time.value`

**Source:** `Preferences.extensions.settings[ID].last_update_time`

Original decimal timestamp string

### `data.last_update_time.formatted`

**Source:** Chrome-epoch conversion

Converted saved update time

### `data.manifest_error`

**Source:** Filesystem — `manifest.json`

**Conditional:** only on an item error record for a version manifest

The error text of a version manifest that is absent, unreadable or not a
regular file.
The record has `extension_id`, `version_dir`, the `Preferences` fields of the
extension when they exist, and `evidence_partial: true`. `source_path` is the
manifest path. The failure counts in `manifest_errors` and is an issue of
kind `manifest` in the status record. An absent manifest in a version
directory is a possible sign of tampering.

### `data.manifest_base64`

**Source:** Filesystem — `manifest.json`

**Conditional:** only on an unparsed or a truncated manifest record

All the bytes of a version manifest that Kangal could not parse as JSON,
base64-encoded. On a truncated manifest record, it has the bytes that Kangal
read before the read limit. The record also has `manifest_sha1`,
`manifest_original_length` and `parse_error`. The record has no `manifest`
field and no `manifest_prefs_match` field. The manifest counts in
`manifest_unparsed_count`, which does not set `partial`. An invalid manifest
is a possible sign of tampering.

### `data.manifest_sha1`

**Source:** Derived from the manifest bytes

**Conditional:** only on an unparsed or a truncated manifest record

SHA-1 of the manifest bytes in `manifest_base64`, as lower-case hex.

### `data.manifest_original_length`

**Source:** Derived from the manifest bytes

**Conditional:** only on an unparsed or a truncated manifest record

The number of manifest bytes that Kangal read.

### `data.manifest_file_size`

**Source:** Filesystem — `manifest.json`

**Conditional:** only on a truncated manifest record

The size of the manifest file in bytes. When the file grew during the read,
it is the number of bytes that Kangal saw. It is a read-limit diagnostic beside the [file metadata object](../../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object.

### `data.manifest_truncated`

**Source:** Derived

**Conditional:** only on a truncated manifest record, always `true`

The manifest is larger than the read limit of 8 MiB. Kangal did not read the
rest of the file. The record has no `manifest` field and has
`evidence_partial: true`.

### `data.skip_reason`

**Source:** Derived

**Conditional:** only on a truncated manifest record or a truncated
`preferences_file` record

The reason that Kangal did not read the rest of the file, for example
`the file is larger than the read limit of 8388608 bytes`.

### `data.parse_error`

**Source:** JSON decoder

**Conditional:** only on an unparsed manifest record or a `preferences_file`
record

The parse error text.

### `data.extension_directory_error`

**Source:** Filesystem — `Extensions/[ID]` or `Extensions/[ID]/[Version]`

**Conditional:** only on an item error record for an extension or version directory

The error text of an extension or version directory that Kangal could not open
or read. The record has `extension_id`, the `Preferences` fields of the
extension when they exist, and `evidence_partial: true`. `source_path` is the
extension or version directory. A record for a version directory also has
`version_dir`. A directory that changed after its `Lstat` gives an error text
that starts with `opened_file_mismatch`.
The failure counts in `extension_directory_errors` and is an issue of kind
`extension_directory` in the status record.

### `data.evidence_partial`

**Source:** Derived

**Conditional:** only on an item error record or a truncated record, always
`true`

The record does not have all the evidence of the item. The status record
counts these records in `evidence_partial_emitted` and has `partial: true`.

### `collection_error` records

One record for each whole source that failed. The record has the shape of the
shared [`collection_error` record](../../output/status-record.md).
`source_path`, `data.source` and `data.path` are the path of the failed
source. The status record has a `source_errors` entry under the same path.
The record has no `username` and no `chrome_profile`: the path identifies the
profile.

| Field | Content |
|-------|---------|
| `data.record_kind` | `collection_error` |
| `data.source` | Path of the failed source |
| `data.path` | Path of the failed source |
| `data.error` | `<stage>: <error text>`. The stage is `profile_discovery` (a Chrome directory or a `Preferences` file that discovery could not read) or `read` (a `Preferences` file or an `Extensions` directory) |

### `preferences_file` records

One record for a `Preferences` file that Kangal read but could not parse as
JSON. The record does not set `partial`, and it counts in
`preferences_unparsed_count`. A `Preferences` file that is larger than the
read limit of 32 MiB also gives one record. That record keeps the bytes read
and has `evidence_partial: true`, so it sets `partial`. The extension records
of the profile then have no `Preferences` fields. The record uses the
collection time with `collection time`.

| Field | Content |
|-------|---------|
| `data.record_kind` | `preferences_file` |
| `data.path` | Path of the `Preferences` file |
| `data.preferences_base64` | All the file bytes that Kangal read, base64-encoded |
| `data.preferences_sha1` | SHA-1 of the bytes in `preferences_base64`, as lower-case hex |
| `data.preferences_original_length` | The number of file bytes that Kangal read |
| `data.parse_error` | The parse error text; only when the file did not parse |
| `data.preferences_file_size` | The file size in bytes; only when the file is larger than the read limit. It is a read-limit diagnostic beside the [file metadata object](../../output/record-schema.md#file-metadata-object), not a key of it, and can differ from the `logical_size` of that object. |
| `data.preferences_truncated` | `true`; only when the file is larger than the read limit |
| `data.skip_reason` | The read limit text; only when the file is larger than the read limit |
| `data.evidence_partial` | `true`; only when the file is larger than the read limit |

### `excluded_entry` records

One record for each symlinked profile directory. The record does not set
`partial`, and it counts in `profiles_excluded`.

| Field | Content |
|-------|---------|
| `data.record_kind` | `excluded_entry` |
| `data.path` | Path of the symlinked profile directory |
| `data.reason` | `symlinked profile directory; Kangal does not follow profile symlinks` |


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
| `data.file` | The [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat` (`source: fstatat` for an entry of an open directory), not of its target. Its `symlink_target` is the link target; when Kangal cannot read it, `symlink_target` is `null` and `symlink_target_error` gives the error |
| `data.chrome_profile` | `directory` and `browser` of the profile |

### `collection_status`

The module writes the standard [status record](../../output/status-record.md) as its last record.

This module adds:

- `profiles_count`: profiles that the module processed.
- `extensions_emitted`: written extension records, on-disk and
  Preferences-only.
- `artifacts_excluded`: absent `Extensions` directories and absent
  `Preferences` files.
- `profiles_excluded`: symlinked profile directories that the module does
  not follow. Each one has an `excluded_entry` record.
- `symlinks_excluded`: artifact paths that are symbolic links. Kangal does not
  follow them, by design. Each one has an `excluded_entry` record. This count
  does not set `partial`.
- `manifest_errors`: version manifests that are absent or unreadable. A
  value above 0 sets `partial`.
- `manifest_unparsed_count`: version manifests that did not parse. The
  record keeps their bytes, so this count does not set `partial`.
- `preferences_unparsed_count`: `Preferences` files that did not parse. The
  `preferences_file` record keeps their bytes, so this count does not set
  `partial`.
- `extension_directory_errors`: extension and version directories that Kangal
  could not open or read. A value above 0 sets `partial`.
- `source_issues` of kind `manifest` or `extension_directory`: one for each
  item error record.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

## Example output

These illustrative examples use anonymised account and collection values.
No current live provenance record is available for these examples. They do not
describe a real user or device. Public extension and protocol identifiers are kept
where they explain the format.

### Normal record (full Preferences data available)

```json
{
  "module": "chrome_extensions",
  "category": "browser",
  "collection_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-03-11T10:00:00Z",
  "event_time": "2024-11-10T06:43:41.123456Z",
  "event_time_desc": "extension install_time from Preferences",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.54.0_0/manifest.json",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "chrome_profile": {
      "directory": "Default",
      "browser": "Chrome",
      "email": "john.doe@example.org",
      "gaia_id": "100000000000000000001",
      "name": "Example"
    },
    "extension_id": "cjpalhdlnbpafiamejdnhcphjbkeiagm",
    "version_dir": "1.54.0_0",
    "has_on_disk_files": true,
    "install_time": {
      "value": "13375694621123456",
      "formatted": "2024-11-10T06:43:41.123456Z"
    },
    "last_update_time": {
      "value": "13375694700000000",
      "formatted": "2024-11-10T06:45:00Z"
    },
    "state": 1,
    "from_webstore": true,
    "location": 1,
    "location_name": "INTERNAL",
    "active_permissions": {
      "api": [
        "storage",
        "tabs"
      ],
      "manifest_permissions": [],
      "scriptable_host": [],
      "explicit_host": [
        "*://*/*"
      ]
    },
    "has_verified_contents": true,
    "event_time_reliable": true,
    "pref_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.54.0_0",
    "manifest": {
      "name": "uBlock Origin",
      "version": "1.54.0",
      "manifest_version": 3,
      "description": "Finally, an efficient blocker. Easy on CPU and memory.",
      "permissions": [
        "storage",
        "unlimitedStorage"
      ],
      "host_permissions": [
        "*://*/*"
      ],
      "update_url": "https://clients2.google.com/service/update2/crx"
    },
    "prefs_manifest": {
      "name": "uBlock Origin",
      "version": "1.54.0",
      "manifest_version": 3
    },
    "manifest_prefs_match": false
  }
}
```

### Preferences-only record (no version written)

```json
{
  "module": "chrome_extensions",
  "category": "browser",
  "event_time": "2024-11-10T06:43:41Z",
  "event_time_desc": "extension install_time from Preferences",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Extensions/nmmhkkegccagdldgiimedpiccmgmieda",
  "data": {
    "chrome_profile": {
      "directory": "Default",
      "browser": "Chrome"
    },
    "extension_id": "nmmhkkegccagdldgiimedpiccmgmieda",
    "has_on_disk_files": false,
    "install_time": {
      "value": "13375694621000000",
      "formatted": "2024-11-10T06:43:41Z"
    },
    "state": 1,
    "from_webstore": true,
    "location": 1,
    "location_name": "INTERNAL",
    "has_verified_contents": false,
    "verified_contents_note": "absent_suspicious",
    "event_time_reliable": true
  },
  "collection_id": "00000000-0000-4000-8000-000000000303",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-03-11T10:00:00Z",
  "tool": "kangal",
  "tool_version": "dev"
}
```

**Status record example.** This is an illustrative example with anonymised
values. One version manifest is absent, so `partial` is `true`.

```json
{
  "module": "chrome_extensions",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000301",
  "hostname": "john-mac",
  "collected": "2026-03-04T16:11:26.723815Z",
  "event_time": "2026-03-04T16:11:26.723815Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "artifacts_excluded": 1,
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 1,
    "extension_directory_errors": 0,
    "extensions_emitted": 42,
    "manifest_errors": 1,
    "manifest_unparsed_count": 0,
    "preferences_unparsed_count": 0,
    "profiles_count": 3,
    "profiles_excluded": 0,
    "partial": true,
    "protected_by_macos_excluded": 0,
    "record_kind": "collection_status",
    "records_emitted": 42,
    "source_issue_count": 1,
    "source_issues": [
      {
        "kind": "manifest",
        "path": "/Users/john.doe/Library/Application Support/Google/Chrome/Default/Extensions/aapocclcgogkmnckokdopfmhonfmgoek/0.10_0/manifest.json",
        "error": "open /Users/john.doe/Library/Application Support/Google/Chrome/Default/Extensions/aapocclcgogkmnckokdopfmhonfmgoek/0.10_0/manifest.json: no such file or directory"
      }
    ],
    "symlinks_excluded": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [`components/crx_file/id_util.cc`](https://source.chromium.org/chromium/chromium/src/+/main:components/crx_file/id_util.cc) — Extension identifiers.

[^2]: [`extensions/browser/updater/extension_installer.cc`](https://source.chromium.org/chromium/chromium/src/+/main:extensions/browser/updater/extension_installer.cc) — Version-directory suffix; source meaning needs more research.

[^3]: [What is Manifest V3?](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3) — Manifest V3.

[^4]: `https://clients2.google.com/service/update2/crx` — Chrome Web Store update endpoint.

[^5]: [`base/time/time.h`](https://source.chromium.org/chromium/chromium/src/+/main:base/time/time.h) — Chrome timestamp epoch.

[^6]: [`extensions/browser/extension_prefs.cc`](https://source.chromium.org/chromium/chromium/src/+/main:extensions/browser/extension_prefs.cc) — Legacy enabled state.

[^7]: [`extensions/common/mojom/manifest.mojom`](https://source.chromium.org/chromium/chromium/src/+/main:extensions/common/mojom/manifest.mojom) — Install location codes.

[^8]: [`extensions/browser/extension_prefs.cc`](https://source.chromium.org/chromium/chromium/src/+/main:extensions/browser/extension_prefs.cc) — Install-time encoding.

[^9]: [`services/preferences/tracked/`](https://source.chromium.org/chromium/chromium/src/+/main:services/preferences/tracked/) — Tracked preference protection.

[^10]: [`extensions/browser/disable_reason.h`](https://source.chromium.org/chromium/chromium/src/+/main:extensions/browser/disable_reason.h) — Disable-reason flags.
