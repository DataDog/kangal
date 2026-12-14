# Chrome Cookies

**Category**: Browser<br>
**Evidence type**: SQLite<br>
**Default paths**: The collector scans all four Chrome-family installations below. `[Profile]` is a profile directory such as `Default` or `Profile 1`.<br>

- `~/Library/Application Support/Google/Chrome/[Profile]/Cookies` (Chrome)<br>
- `~/Library/Application Support/Google/Chrome Canary/[Profile]/Cookies` (Chrome Canary)<br>
- `~/Library/Application Support/Google/Chrome Beta/[Profile]/Cookies` (Chrome Beta)<br>
- `~/Library/Application Support/Chromium/[Profile]/Cookies` (Chromium)<br>

Kangal also checks each path for `Extension Cookies` and `Safe Browsing Cookies` databases.<br>
**Source code**: `internal/modules/browser/chrome/cookies.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Chrome cookie rows contain values and host, path and partition scope.[^8] They do not prove that a person visited a host or that a cookie gives access to a session.

### What Kangal collects

Kangal reads rows from `Cookies`, `Extension Cookies` and `Safe Browsing Cookies` in Chrome-family profiles at the default paths. It adds profile metadata. It does not decrypt cookie values.[^1]

## Tables used

The collector reads this table in `Cookies`, `Extension Cookies`, and `Safe Browsing Cookies`:

- `cookies`
  - One event per stored cookie row per table
  - Kangal collects all columns dynamically and exports them with their original names

### Cookie uniqueness

Chrome enforces uniqueness on the following combination of columns:[^1][^5]

```
(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port)
```

So two cookies with the same `name` and `host_key` can coexist. They can differ in partition key (`top_frame_site_key`), cross-site context (`has_cross_site_ancestor`), scheme (`source_scheme`), or port (`source_port`). To correlate cookies across collections, use all uniqueness columns together.

## Record kinds

### Cookie rows

One record contains one readable cookie row and `data.chrome_profile`. A cookie
row has no `record_kind` field.

### `collection_error`

One record for each source that failed. A failed source is a Chrome directory
or a `Preferences` file that discovery could not read. It can also be a cookie
database that Kangal could not stat, copy, open or query.

### `excluded_entry`

One record for each symlinked profile directory. Kangal does not follow
profile symlinks, so the profile is out of scope by design. Kangal also writes one
record for each artifact path that is a symbolic link: a cookie database or one of its `-wal`, `-shm` and `-journal` sidecars. Refer to
[`excluded_entry` records](#excluded_entry-records) in the field reference.

Kangal also writes an `excluded_entry` record for a path that macOS protects. After EPERM at these steps, Kangal applies the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects):

- The listing of a Chrome variant directory, for example `~/Library/Application Support/Google/Chrome`. `data.read_error` is `profile_discovery: <error>`.
- The `lstat` of the `Preferences` entry of a profile. `data.read_error` is `profile_discovery: <error>`.

`data.path` is the denied path. When Kangal cannot read the file flags of that path and the home has the `UF_DATAVAULT` flag, `data.path` is the home. A data vault counts in `data_vaults_excluded`. Another protected path counts in `protected_by_macos_excluded`. `data.reason` gives the rule.

`data.uf_datavault` is `true` or `false`. It is `null` when Kangal could not read the file flags, and `data.uf_datavault_error` then gives the cause. `username` is the user of the home, as on the other records of the module.

A protected path does not set `partial`. It has no `collection_error` record and no `source_errors` entry.

Without root or Full Disk Access, EPERM stays a `collection_error` record. That record has `data.uf_datavault_error` when Kangal could not read the flags. A listing that fails after the open also stays a `collection_error` record.

### `collection_status`

The last record of the module. Refer to
[`collection_status`](#collection_status_1) in the field reference.

## Data formatting

The collector formats these data types:

- **Binary data** (`encrypted_value`): Exported as objects containing:
  - `hex`: Hexadecimal representation
  - `base64`: Base64-encoded string
  - `length`: Size in bytes

- **Timestamps** (`creation_utc`, `expires_utc`, `last_access_utc`, `last_update_utc`): Exported as objects containing:
  - `value`: Original Chrome epoch timestamp (microseconds since 1601-01-01)
  - `formatted`: RFC3339Nano UTC timestamp. A time outside the years 0-9999 has a null `formatted` and `formatted_error: "out of range"`.

  Integer zero becomes `null`, independently of `has_expires`. Other source types
  do not receive this timestamp conversion.

- **Enum fields** (`samesite`, `priority`, `source_scheme`, `source_type`): Exported as objects containing:
  - `value`: Original integer value
  - `decoded`: Human-readable string (see field reference below)

**Cookie rows collection conditions**

One record contains one readable cookie row and `data.chrome_profile`.
Collection is best effort. A failed source becomes a `collection_error` record,
and collection continues with the next source.

An absent database counts in `artifacts_excluded`. A database without a usable
`cookies` table becomes a source issue of kind `unsupported_schema`. A row that
SQLite cannot scan counts in `row_scan_errors`. When evidence is missing, the
status record has `partial: true`.

Empty output with `partial: false` does not prove an empty cookie database.
Kangal does not read a profile outside the search paths.

Profile discovery requires a `Preferences` entry in a standard browser directory.
A symbolic link at `Preferences` also marks a profile, also when its target
does not exist.
An unreadable browser root becomes a `collection_error` record. A linked
profile directory becomes an `excluded_entry` record. Custom
profile paths are outside this search. These records alone do not show that a person
visited a host or that a cookie gives access to a session.

Database staging copies the database and its `-wal`, `-shm` and `-journal` sidecars one after another. The result is not an atomic snapshot. Kangal opens each source file without following a symbolic link, and creates each copy as a new file.

A symbolic link at the database path or at a sidecar is excluded by design, also when its target does not exist. It gives an `excluded_entry` record and does not set `partial`. Kangal does not copy a sidecar link, and reads the database without it.

A database or a sidecar that becomes a symbolic link or another file after the `Lstat` is not excluded. The database gives a `stage` failure whose error text has `opened_file_mismatch`. The sidecar gives a `sidecar_copy` issue.

A symbolic link that changes after the `Lstat`, before Kangal reads its target, is not excluded either. At the database path, it gives a `stat` failure whose error text has `opened_file_mismatch`. At a sidecar, it gives a `sidecar_copy` issue.

A sidecar that exists and is not a symbolic link, but does not copy, adds to `sidecar_copy_errors` and gives a `sidecar_copy` issue. Both set `partial`, because the copy can then miss rows.

No current live-test field inventory is available for this page. The field
reference below uses the module source. No current live provenance record is available for these examples.

## Field reference

### `module`

**Source:** Module registration

Module name

### `category`

**Source:** Module registration

`browser`

### `collection_id`

**Source:** Kangal collection context

Collection identifier. Can be empty without that context.

### `hostname`

**Source:** Host lookup

Collected host name

### `username`

**Source:** Home directory

User name for the source path. It does not identify the actor.

Kangal takes the username from the home directory path that contains the Chrome Cookies file. For example, if the database is at `/Users/john.doe/Library/Application Support/Google/Chrome/Default/Cookies`, the username is `john.doe`.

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

**Source:** Module

Evidence and source context

The subsections below document the key fields. Kangal collects all columns from the `cookies` table dynamically, so other fields can appear in the output, depending on the Chrome schema version.

SQLite columns can have values that differ from their declared type. Other source values can stay a string,
number, null, or binary object. Columns missing from the source schema are not included.
Other source columns keep their source names. These rules also apply to
unknown source columns.

A NULL BLOB has null `hex` and `base64` members and length zero. The cookie
BLOB object has no `value` member. Empty strings stay empty. A nonempty string
of five or fewer code points receives the `*****` suffix.

The query requires `creation_utc`. Kangal quotes each column name, so it keeps a column with an unusual name. Schema changes can cause a query to fail.

### `data.cookie_db`

**Source:** Derived — source file name

The name of the SQLite database file that contains the cookie. Use this field to filter records by cookie store:

| Value | Description |
|-------|-------------|
| `Cookies` | Main Chrome cookie store |
| `Extension Cookies` | Cookies set by Chrome extensions |
| `Safe Browsing Cookies` | Cookies used by Chrome's Safe Browsing service <span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span> |

### `data.chrome_profile`

**Source:** Derived — Preferences JSON file

The collector builds this object. It is not a copy of a source object.

The collector does not add empty optional strings. When `Preferences` is unreadable or invalid,
the object has only `directory` and `browser`. Saved account metadata does not identify the
person who caused an event.

### `data.chrome_profile.directory`

**Source:** Profile directory name

Source profile directory

### `data.chrome_profile.browser`

**Source:** Matched browser root

Chrome-family browser name

### `data.chrome_profile.name`

**Source:** `Preferences.profile.name`; fallback `account_info[0].full_name`

Nonempty profile display name. Can exist without an account.

### `data.chrome_profile.email`

**Source:** `Preferences.account_info[0].email`

Nonempty saved account email

### `data.chrome_profile.gaia_id`

**Source:** `Preferences.account_info[0].gaia`

Nonempty saved Google account ID

### `data.creation_utc`

**Source:** Cookies - `cookies.creation_utc`

Chrome epoch timestamp (microseconds since 1601-01-01) of the first creation of the cookie. Kangal exports it as a structured timestamp object, and copies it to the root `event_time` field with `event_time_desc` set to "cookie creation time".

Integer zero `creation_utc` becomes `null`. Missing or non-integer creation time
also selects `1601-01-01T00:00:00Z` for `event_time`. A missing column stays absent.
A non-integer source value is unchanged in `data.creation_utc`. This fallback
does not show a cookie creation in 1601.

### `data.host_key`

**Source:** Cookies - `cookies.host_key`

The domain to which the cookie is scoped. Can start with a dot (for example `.example.com`) for cookies that all subdomains can access. Together with `name`, `path`, `top_frame_site_key`, `has_cross_site_ancestor`, `source_scheme`, and `source_port`, this forms the unique identity of a cookie.

### `data.top_frame_site_key`

**Source:** Cookies - `cookies.top_frame_site_key`

The scheme and registered site of the top-level frame when Chrome created the cookie.[^1] Empty string (`kEmptyCookiePartitionKey`) for unpartitioned cookies. Chrome uses this placeholder value for all cookies not set with the `Partitioned` attribute.[^2] When non-empty, this cookie is a CHIPS (Cookies Having Independent Partitioned State) partitioned cookie. Chrome sends it only when the top-level document matches this site.[^7] Partitioned cookies isolate third-party cookies per top-level site, so the same `host_key` + `name` combination can have different values for each embedding site.

### `data.name`

**Source:** Cookies - `cookies.name`

The cookie name as set by the `Set-Cookie` response header or JavaScript's `document.cookie`. Together with `host_key`, `path`, `top_frame_site_key`, `has_cross_site_ancestor`, `source_scheme`, and `source_port`, the name uniquely identifies a cookie.

Cookie names can carry security-enforced prefixes defined in RFC 6265bis:[^2][^9]

| Prefix | Security constraints enforced by Chrome |
|--------|----------------------------------------|
| `__Secure-` | Cookie must have the `Secure` attribute |
| `__Host-` | Cookie must have `Secure`, `path=/`, and no `Domain` attribute. In effect, this pins the cookie to the exact host. |

### `data.value`

**Source:** Cookies - `cookies.value`

Plaintext cookie value. Empty for cookies whose value Chrome encrypted (see `encrypted_value`). **Masked in output**: Kangal exports only the first 5 characters, followed by `*****`.

### `data.encrypted_value`

**Source:** Cookies - `cookies.encrypted_value`

AES-256-GCM encrypted cookie value. On macOS, the encryption key is stored in the Keychain under "Chrome Safe Storage". The encrypted blob format is: `v10`/`v11` prefix (3 bytes) + 12-byte random nonce + ciphertext + 16-byte GCM authentication tag.[^1] Exported as a binary data object with `hex`, `base64`, and `length` fields. **The collector does not decrypt this value.** **Masked in output**: Kangal cuts `hex` and `base64` to the first 5 characters, followed by `*****`. `length` shows the full original size.

> **Note on encrypted values**: On macOS, Chrome encrypts cookie values using AES-256-GCM. The macOS Keychain stores the encryption key under "Chrome Safe Storage", and the user's login password protects it. The encrypted blob starts with a 3-byte ASCII version prefix (`v10` or `v11`). A 12-byte random nonce, the ciphertext and a 16-byte GCM authentication tag follow it. Kangal exports the `encrypted_value` field as a binary data object (hex + base64 + length). **This collector does not decrypt cookie values.** The plaintext `value` field is empty for any cookie whose value is encrypted.[^1]

### `data.path`

**Source:** Cookies - `cookies.path`

The URL path scope for which the cookie is valid. Usually `/`, which matches all paths under the host.

### `data.expires_utc`

**Source:** Cookies - `cookies.expires_utc`

Chrome epoch timestamp (microseconds since 1601-01-01) when the cookie expires. Exported as a structured timestamp object. `null` when the original value is 0 (session cookies, see `has_expires`).

### `data.is_secure`

**Source:** Cookies - `cookies.is_secure`

Integer boolean (1/0). Shows the `Secure` attribute: the browser sends the cookie only over HTTPS connections.

### `data.is_httponly`

**Source:** Cookies - `cookies.is_httponly`

Integer boolean (1/0). Shows the `HttpOnly` attribute: JavaScript cannot access the cookie through `document.cookie`. Sites often set it on session and authentication cookies.

### `data.last_access_utc`

**Source:** Cookies - `cookies.last_access_utc`

Chrome epoch timestamp (microseconds since 1601-01-01) of the last time Chrome read this cookie and sent it with a request. Exported as a structured timestamp object. Use it to find the most recent access, independently of creation or update time.

### `data.has_expires`

**Source:** Cookies - `cookies.has_expires`

Stored integer flag (1/0) for an expiry time. The collector converts integer zero
`expires_utc` to null independently of this flag. A nonzero integer timestamp
stays a timestamp object even when `has_expires=0`. Keep inconsistent source
values as evidence. Chromium can store and restore session cookies. Session
lifetime does not guarantee deletion from disk at a browser restart.[^10]

### `data.is_persistent`

**Source:** Cookies - `cookies.is_persistent`

Stored integer persistence flag (1/0). Session cookies can stay in the database
and can be restored. This flag alone does not show when Chrome removed a
cookie from disk.[^10]

### `data.priority`

**Source:** Cookies - `cookies.priority`

Integer encoding the cookie eviction priority when the cookie store is full. Exported as a structured enum object.[^2]

| Value | `decoded` | Description |
|-------|-----------|-------------|
| 0 | `low` | Evicted first when the store is full |
| 1 | `medium` | Default priority (`COOKIE_PRIORITY_DEFAULT`) |
| 2 | `high` | Evicted last |

### `data.samesite`

**Source:** Cookies - `cookies.samesite`

Integer encoding the `SameSite` attribute. Exported as a structured enum object.[^2]

| Value | `decoded` | Description |
|-------|-----------|-------------|
| -1 | `unspecified` | No `SameSite` attribute set. Chrome 80+ treats it as `Lax`, with one exception. For the first 2 minutes after creation, Chrome also sends the cookie on unsafe top-level cross-site requests.[^2] `kLaxAllowUnsafeMaxAge` controls this "Lax+POST" window. |
| 0 | `none` | Sent on all requests, including cross-site requests. Requires the `Secure` attribute (enforced by `NONLEGACY` access semantics).[^2] |
| 1 | `lax` | Sent on same-site requests and safe top-level cross-site navigations (GET). Not sent on cross-site subrequests. |
| 2 | `strict` | Only sent on same-site requests. Never sent cross-site, even on top-level navigations. |
| 3 | *(reserved)* | Was `EXTENDED_MODE`, deprecated and removed. Should not appear in current Chrome databases.[^2] |

### `data.source_scheme`

**Source:** Cookies - `cookies.source_scheme`

Integer encoding the scheme of the request that originally set this cookie. Exported as a structured enum object.[^2]

| Value | `decoded` | Description |
|-------|-----------|-------------|
| 0 | `unset` | Scheme not recorded |
| 1 | `non_secure` | Cookie was set over HTTP |
| 2 | `secure` | Cookie was set over HTTPS |

### `data.source_port`

**Source:** Cookies - `cookies.source_port`

Port of the request that set the cookie. `-1` means unspecified or unknown,
including older migrated rows. It does not show the standard port.[^10]
This column is part of the cookie identity.

### `data.last_update_utc`

**Source:** Cookies - `cookies.last_update_utc`

Chrome epoch timestamp (microseconds since 1601-01-01) of the most recent time Chrome wrote or updated the cookie (for example, a refresh through a new `Set-Cookie` header). Exported as a structured timestamp object. Different from `creation_utc`, which Chrome sets once and does not change.

### `data.source_type`

**Source:** Cookies - `cookies.source_type`

Integer encoding how the cookie was last set or updated. Exported as a structured enum object.[^1]

| Value | `decoded` | Description |
|-------|-----------|-------------|
| 0 | `unknown` | Used for cookies set in tests, or cookies that existed before this column was added to the schema.[^2] |
| 1 | `http` | Set through an HTTP `Set-Cookie` response header. |
| 2 | `script` | Set through JavaScript `document.cookie`. |
| 3 | `other` | Set through browser login, iOS, WebView APIs, Extension APIs, or DevTools.[^2] |

### `data.has_cross_site_ancestor`

**Source:** Cookies - `cookies.has_cross_site_ancestor`

Integer boolean (1/0). Shows whether the frame tree had a cross-site ancestor frame when the cookie was set.[^1] Chrome derives it from a comparison of `top_frame_site_key` and `host_key`. Relevant for CHIPS partitioned cookies. Part of the unique identity constraint.

### `event_time`

**Source:** Derived — `cookies.creation_utc`

Cookie creation time from an integer `cookies.creation_utc`, in RFC3339Nano UTC.
Missing, zero, or non-integer values select the 1601 conversion fallback described
above. They do not show an event in 1601. Kangal cannot encode a creation time
after the year 9999. In that case, `event_time` is the collection time, with
`event_time_desc` `collection time; cookie creation time is outside the years 0-9999`.

### `event_time_desc`

**Source:** Derived

Label describing `event_time`: "cookie creation time", or the out-of-range label above.

### `data.encrypted_value.hex`

**Source:** BLOB bytes

Uppercase hexadecimal, masked to five Unicode code points plus `*****`. Empty bytes give an empty string.

### `data.encrypted_value.base64`

**Source:** BLOB bytes

Base64 with the same masking rule

### `data.encrypted_value.length`

**Source:** BLOB byte count

Full length. Zero for NULL and empty bytes.

### `data.creation_utc.value`

**Source:** Corresponding timestamp column

Original nonzero microseconds since 1601

### `data.expires_utc.value`

**Source:** Corresponding timestamp column

Original nonzero microseconds since 1601

### `data.last_access_utc.value`

**Source:** Corresponding timestamp column

Original nonzero microseconds since 1601

### `data.last_update_utc.value`

**Source:** Corresponding timestamp column

Original nonzero microseconds since 1601

### `data.creation_utc.formatted`

**Source:** Timestamp conversion

RFC3339Nano UTC; `<timestamp>` is one of the four timestamp columns above

### `data.expires_utc.formatted`

**Source:** Timestamp conversion

RFC3339Nano UTC; `<timestamp>` is one of the four timestamp columns above

### `data.last_access_utc.formatted`

**Source:** Timestamp conversion

RFC3339Nano UTC; `<timestamp>` is one of the four timestamp columns above

### `data.last_update_utc.formatted`

**Source:** Timestamp conversion

RFC3339Nano UTC; `<timestamp>` is one of the four timestamp columns above

### `data.samesite.value`

**Source:** Corresponding enum column

Original code; `<enum>` is `priority`, `samesite`, `source_scheme`, or `source_type`

### `data.priority.value`

**Source:** Corresponding enum column

Original code; `<enum>` is `priority`, `samesite`, `source_scheme`, or `source_type`

### `data.source_scheme.value`

**Source:** Corresponding enum column

Original code; `<enum>` is `priority`, `samesite`, `source_scheme`, or `source_type`

### `data.source_type.value`

**Source:** Corresponding enum column

Original code; `<enum>` is `priority`, `samesite`, `source_scheme`, or `source_type`

### `data.samesite.decoded`

**Source:** Module lookup

Known label or `unknown(N)`

### `data.priority.decoded`

**Source:** Module lookup

Known label or `unknown(N)`

### `data.source_scheme.decoded`

**Source:** Module lookup

Known label or `unknown(N)`

### `data.source_type.decoded`

**Source:** Module lookup

Known label or `unknown(N)`

### `collection_error` records

One record for each source that failed. The record has the shape of the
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
| `data.error` | `<stage>: <error text>`. The stage is the step that failed: `profile_discovery` (a Chrome directory or a `Preferences` file), `stat`, `stage` (temporary copy), `open` or `query` |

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
| `data.file` | The [file metadata object](../../output/record-schema.md#file-metadata-object) of the link, from its `lstat`, not of its target. Its `symlink_target` is the link target. When Kangal cannot read it, `symlink_target` is `null` and `symlink_target_error` gives the error |
| `data.chrome_profile` | `directory` and `browser` of the profile |

### `collection_status`

The module writes the standard [status record](../../output/status-record.md) as its last record.

This module adds:

- `profiles_count`: profiles that the module processed.
- `profiles_excluded`: symlinked profile directories that the module does
  not follow. Each one has an `excluded_entry` record.
- `symlinks_excluded`: artifact paths that are symbolic links. Kangal does not
  follow them, by design. Each one has an `excluded_entry` record. This count
  does not set `partial`.
- `cookies_emitted`: written cookie records.
- `artifacts_excluded`: cookie databases that are absent from a profile.
- `row_scan_errors`: cookie rows that SQLite could not scan. A value above 0
  sets `partial`.
- `sidecar_copy_errors`: database sidecar files that exist but did not copy.
  Each file also gives a `sidecar_copy` issue. A value above 0 sets `partial`.
- `source_issues` of kind `unsupported_schema`: a database without a usable
  `cookies` table.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

## Example output

This is an illustrative example with anonymised account and collection values.
Live provenance is unverified. The values do not
describe a real user or device. The example keeps public extension and protocol
identifiers where they explain the format. The cookie bytes are synthetic sample bytes,
not actual encrypted cookie data.

```json
{
  "module": "chrome_cookies",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000301",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-03-04T16:11:26.723815Z",
  "event_time": "2026-03-04T15:05:58.218209Z",
  "event_time_desc": "cookie creation time",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 2/Cookies",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "cookie_db": "Cookies",
    "chrome_profile": {
      "browser": "Chrome",
      "directory": "Profile 2",
      "email": "john.doe@example.org",
      "gaia_id": "100000000000000000001",
      "name": "Example"
    },
    "creation_utc": {
      "value": 13417110358218209,
      "formatted": "2026-03-04T15:05:58.218209Z"
    },
    "encrypted_value": {
      "base64": "c3lud*****",
      "hex": "73796*****",
      "length": 22
    },
    "expires_utc": {
      "value": 13448646357218209,
      "formatted": "2027-03-04T15:05:57.218209Z"
    },
    "has_cross_site_ancestor": 1,
    "has_expires": 1,
    "host_key": ".example.org",
    "is_httponly": 1,
    "is_persistent": 1,
    "is_secure": 1,
    "last_access_utc": {
      "value": 13417110358218209,
      "formatted": "2026-03-04T15:05:58.218209Z"
    },
    "last_update_utc": {
      "value": 13417110358218248,
      "formatted": "2026-03-04T15:05:58.218248Z"
    },
    "name": "example_cookie",
    "path": "/",
    "priority": {
      "value": 1,
      "decoded": "medium"
    },
    "samesite": {
      "value": 1,
      "decoded": "lax"
    },
    "source_port": 443,
    "source_scheme": {
      "value": 2,
      "decoded": "secure"
    },
    "source_type": {
      "value": 1,
      "decoded": "http"
    },
    "top_frame_site_key": "",
    "value": ""
  }
}
```

**Status record example.** This is an illustrative example with anonymised
values. One source failed, so `partial` is `true`.

```json
{
  "module": "chrome_cookies",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000301",
  "hostname": "john-mac",
  "collected": "2026-03-04T16:11:26.723815Z",
  "event_time": "2026-03-04T16:11:26.723815Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "artifacts_excluded": 4,
    "cookies_emitted": 1842,
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "profiles_count": 3,
    "profiles_excluded": 0,
    "protected_by_macos_excluded": 0,
    "row_scan_errors": 0,
    "sidecar_copy_errors": 0,
    "partial": true,
    "record_kind": "collection_status",
    "records_emitted": 1843,
    "source_errors": {
      "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 2/Cookies": "stage: open /Users/john.doe/Library/Application Support/Google/Chrome/Profile 2/Cookies: operation not permitted"
    },
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [Chromium source — net/extras/sqlite/sqlite_persistent_cookie_store.cc](https://chromium.googlesource.com/chromium/src/net/+/master/extras/sqlite/sqlite_persistent_cookie_store.cc)
[^2]: [Chromium source — net/cookies/cookie_constants.h](https://chromium.googlesource.com/chromium/src/+/main/net/cookies/cookie_constants.h)

- [SQLite PRAGMA journal_mode](https://www.sqlite.org/pragma.html#pragma_journal_mode) — [Go sqlite3 with journal_mode WAL gives "database is locked" error](https://stackoverflow.com/questions/57118674/go-sqlite3-with-journal-mode-wal-gives-database-is-locked-error)
- [Forensics Wiki — Google Chrome: Extension Cookies](https://forensics.wiki/google_chrome/#extension-cookies)

[^5]: [Chromium source — net/cookies/cookie_monster.cc](https://github.com/adobe/chromium/blob/master/net/cookies/cookie_monster.cc)

- [Google Chrome Help — Safe Browsing](https://support.google.com/chrome/answer/9890866?hl=en&co=GENIE.Platform%3DAndroid#zippy=%2Cenhanced-protection)

[^7]: [Privacy CG — CHIPS (Cookies Having Independent Partitioned State)](https://github.com/privacycg/CHIPS)
[^8]: [RFC 6265 — HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265.html)
[^9]: [RFC 6265bis — Cookies: HTTP State Management Mechanism (draft)](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22)

[^10]: [Chromium cookie store](https://chromium.googlesource.com/chromium/src/+/main/net/extras/sqlite/sqlite_persistent_cookie_store.cc) — session-cookie storage and restoration; version-13 source-port migration.
