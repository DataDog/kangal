# Chrome History 

**Category**: Browser<br>
**Evidence type**: SQLite<br>
**Default paths**: The collector scans all four Chrome-family installations below. `[Profile]` is a profile directory such as `Default` or `Profile 1`.<br>

- `~/Library/Application Support/Google/Chrome/[Profile]/History` (Chrome)<br>
- `~/Library/Application Support/Google/Chrome Canary/[Profile]/History` (Chrome Canary)<br>
- `~/Library/Application Support/Google/Chrome Beta/[Profile]/History` (Chrome Beta)<br>
- `~/Library/Application Support/Chromium/[Profile]/History` (Chromium)<br>

**Source code**: `internal/modules/browser/chrome/history.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Chrome history contains visit rows and URL metadata. These rows do not show all browser activity.

### What Kangal collects

Kangal reads inner-joined `visits` and `urls` rows from Chrome-family profiles at the default paths. Unmatched visit and URL rows are outside this collection.

## Tables used

The collector reads these tables in `History`:

- `urls` (alias `u`)
  - Canonical URL row for a visited resource
  - Kangal collects all columns dynamically and adds the `u_` prefix in the output
- `visits` (alias `v`)
  - Individual visit entries and visit metadata
  - Kangal collects all columns dynamically and adds the `v_` prefix in the output

Kangal joins on `visits.url = urls.id`, so each record has both URL and visit information.

## Record kinds

### Joined visit rows

One record contains a visit joined to its URL row and `data.chrome_profile`. A visit row has no `record_kind` field.

### `collection_error`

One record for each source that failed. A failed source is a Chrome directory
or a `Preferences` file that discovery could not read. It can also be a History
database that Kangal could not stat, copy, open or query.

### `excluded_entry`

One record for each symlinked profile directory. Kangal does not follow
profile symlinks, so the profile is out of scope by design. Kangal also writes one
record for each artifact path that is a symbolic link: the History database or one of its `-wal`, `-shm` and `-journal` sidecars. Refer to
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

- **Binary data**: Exported as objects containing:
  - `hex`: Hexadecimal representation
  - `base64`: Base64-encoded string
  - `length`: Size in bytes
  - `value`: Byte data converted to a JSON string; not a lossless byte encoding

  Use `hex` or `base64` for exact bytes. NULL BLOBs have null `value`, `hex`,
  and `base64`, with `length=0`. Empty non-null bytes have empty strings and
  `length=0`.
  
- **Timestamps** (for example `v_visit_time`): Exported as objects containing:
  - `value`: Original Chrome epoch timestamp (microseconds since 1601-01-01)
  - `formatted`: RFC3339Nano UTC timestamp. A time outside the years 0-9999 has a null `formatted` and `formatted_error: "out of range"`.
  
- **Transition** (`v_transition`): Exported as an object containing:
  - `value`: Integer value
  - `hex`: Hexadecimal representation (for example `0x10000001`)
  - `core_type`: Decoded transition type (see [Transition types](#transition-types))
  - `qualifiers`: Array of strings, or null when no recognised flags are set

  Kangal creates the transition object only for integer source values. Other source
  types are unchanged. Unknown core types use `unknown(N)`.

**Joined visit rows collection conditions**

One record contains a visit joined to its URL row and `data.chrome_profile`.
A failed source becomes a `collection_error` record, and collection continues
with the next profile.

An absent History database counts in `artifacts_excluded`. A database without
usable `urls` and `visits` tables becomes a source issue of kind
`unsupported_schema`. A row that SQLite cannot scan counts in `row_scan_errors`. When evidence is missing, the status
record has `partial: true`.

Discovery uses standard Chrome-family roots and requires `Preferences`. An unreadable
root becomes a `collection_error` record, and a linked profile directory
becomes an `excluded_entry` record. Custom paths are outside this search.

Database staging copies the database and its `-wal`, `-shm` and `-journal` sidecars one after another. The result is not an atomic snapshot. Kangal opens each source file without following a symbolic link, and creates each copy as a new file.

A symbolic link at the database path or at a sidecar is excluded by design, also when its target does not exist. It gives an `excluded_entry` record and does not set `partial`. Kangal does not copy a sidecar link, and reads the database without it.

A database or a sidecar that becomes a symbolic link or another file after the `Lstat` is not excluded. The database gives a `stage` failure whose error text has `opened_file_mismatch`. The sidecar gives a `sidecar_copy` issue.

A symbolic link that changes after the `Lstat`, before Kangal reads its target, is not excluded either. At the database path, it gives a `stat` failure whose error text has `opened_file_mismatch`. At a sidecar, it gives a `sidecar_copy` issue.

A sidecar that exists and is not a symbolic link, but does not copy, adds to `sidecar_copy_errors` and gives a `sidecar_copy` issue. Both set `partial`, because the copy can then miss rows.

No current live-test field inventory is available. This reference uses source
and tests. No current live provenance record is available for this example.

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

Kangal takes the username from the home directory path that contains the Chrome History file. For example, if the database is at `/Users/john.doe/Library/Application Support/Google/Chrome/Default/History`, the username is `john.doe`.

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

The subsections below document the key fields. Kangal collects all columns from both tables dynamically, so other fields can appear in the output, depending on the Chrome schema version.

SQLite columns can have values that differ from their declared type. Other source values can stay a string,
number, null, or binary object. Columns missing from the source schema are not included.
Other source columns keep their source names. These rules also apply to
unknown source columns.

Other `urls` and `visits` columns keep their names with `u_` and `v_`
prefixes. Kangal includes them if they exist in the source schema. This rule includes legacy
columns. Current Chromium does not have to define every old column.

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

### `data.u_id`

**Source:** History - `urls.id`

Primary key for the URL entry. `visits.url` uses it as a foreign key to join visits to URLs.[^3]

### `data.u_url`

**Source:** History - `urls.url`

Full URL of the visited resource. Use it to find which URL or IP address the browser accessed.

### `data.u_title`

**Source:** History - `urls.title`

Page title captured for this URL. Chrome can update it on later visits.[^3]

### `data.u_visit_count`

**Source:** History - `urls.visit_count`

Stored visit count used for autocomplete ranking. It can differ from the
number of visit rows because Chrome excludes some transitions from this count.[^3]

### `data.u_typed_count`

**Source:** History - `urls.typed_count`

Stored typed count for this URL. This counter alone does not show the
person or exact input action. Compare the visit transitions.[^1]

### `data.u_last_visit_time`

**Source:** History - `urls.last_visit_time`

Chrome epoch timestamp (microseconds since 1601-01-01) of the most recent visit to this URL. Exported as an object containing:

- `value`: Original Chrome epoch timestamp
- `formatted`: RFC3339Nano UTC timestamp

`null` when the original value is 0.

The timestamp object members exist only when the timestamp object exists.
For `u_last_visit_time`, integer zero becomes null. Non-integer values stay
unchanged. The `v_visit_time` fallback differs as described above.

### `data.u_hidden`

**Source:** History - `urls.hidden`

Stored flag that hides this URL from autocomplete. It does not indicate a person or
an intent.[^3]

### `data.v_id`

**Source:** History - `visits.id`

Primary key for a specific visit entry. Use this stable handle to correlate visit relationships such as `from_visit`.[^2]

### `data.v_url`

**Source:** History - `visits.url`

Foreign key referencing `urls.id`. Links this visit to its canonical URL entry.[^2]

### `data.v_visit_time`

**Source:** History - `visits.visit_time`

Chrome epoch timestamp (microseconds since 1601-01-01). Exported as an object containing:

- `value`: Original Chrome epoch timestamp
- `formatted`: RFC3339Nano UTC timestamp

For a nonzero integer, the formatted timestamp also supplies `event_time`. Zero
or any non-integer source value produces `data.v_visit_time=null` and
`event_time=1601-01-01T00:00:00Z`. The parser overwrites a malformed raw value.
The description stays `browser visit time`. This value is a conversion fallback,
not evidence of a visit in 1601. Kangal cannot encode a visit time after the
year 9999. In that case, `event_time` is the collection time, with `event_time_desc`
`collection time; browser visit time is outside the years 0-9999`.

### `data.v_from_visit`

**Source:** History - `visits.from_visit`

Local referring or redirecting visit ID. Zero means no recorded local referring
visit. It does not prove direct entry or typing. Inspect `v_external_referrer_url`
for a referrer without a visit row. Originator IDs refer to another device. Do not
join them directly to local visit IDs.[^2]

### `data.v_transition`

**Source:** History - `visits.transition`

Bitfield encoding how the user navigated to this URL. Exported as an object containing:

- `value`: Raw integer value
- `hex`: Hexadecimal representation
- `core_type`: Decoded transition type (link, typed, bookmark, etc.)
- `qualifiers`: Array of applicable qualifier flags

For the complete decoding reference, see [Transition types](#transition-types) and [Transition qualifiers](#transition-qualifiers).

### `data.v_segment_id`

**Source:** History - `visits.segment_id`

Refers to the segments table, which groups related visits. Chrome uses it internally for visit clustering.

### `data.v_visit_duration`

**Source:** History - `visits.visit_duration`

Recorded visit duration in microseconds. It includes active and inactive time
during the visit. Duration alone does not show focus.[^2]

### `data.v_incremented_omnibox_typed_score`

**Source:** History - `visits.incremented_omnibox_typed_score`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Boolean that shows if this visit contributed to the omnibox (address bar) typed score. Chrome uses it for autocomplete ranking.[^2]

### `data.v_opener_visit`

**Source:** History - `visits.opener_visit`

ID of the visit that opened this page (for example, through window.open or target="_blank"). Different from `from_visit`, which tracks the navigation origin.[^2]

### `data.v_originator_cache_guid`

**Source:** History - `visits.originator_cache_guid`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Saved client ID for a visit from another device. It is not proof that sync
is currently enabled or that the event occurred on this host.[^2]

### `data.v_originator_visit_id`

**Source:** History - `visits.originator_visit_id`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Visit ID on the originating device. Use it with `originator_cache_guid`, not
as a local visit ID. Older sync clients can supply zero.[^2]

### `data.v_originator_from_visit`

**Source:** History - `visits.originator_from_visit`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Referring-visit ID on the originating device. It refers to originator visit
IDs, not local visit IDs.[^2]

### `data.v_originator_opener_visit`

**Source:** History - `visits.originator_opener_visit`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Opener-visit ID on the originating device. It refers to originator visit IDs,
not local visit IDs.[^2]

### `data.v_is_known_to_sync`

**Source:** History - `visits.is_known_to_sync`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Stored flag for a visit known to Chrome Sync. It can identify a remote visit
received here or a local visit sent to sync.[^2]

### `data.v_consider_for_ntp_most_visited`

**Source:** History - `visits.consider_for_ntp_most_visited`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Stored flag for consideration in New Tab Page Most Visited tiles. Other
requirements apply. This flag does not prove that Chrome showed a tile.[^2]

### `data.v_publicly_routable`

**Source:** History - `visits.publicly_routable`

<span class="chip chip--warning" style="background-color:#c25100;color:#ffffff;font-weight:700;">Further research needed</span>

Legacy source field. Its meaning depends on the version and is not resolved. The field
name alone does not prove network reachability. Further research is needed.

### `event_time`

**Source:** Derived — `visits.visit_time`

Time from a nonzero integer `visits.visit_time`. Otherwise it is the 1601
conversion fallback described under `data.v_visit_time`. This value is not the
collection time and does not show a visit in 1601.

### `event_time_desc`

**Source:** Derived

Label for `event_time`. Always "browser visit time" for Chrome history records.

### `data.v_app_id`

**Source:** `History.visits.app_id`

Saved app package name for an Android Custom Tab, when known. It does not show a local macOS app launch.[^2]

### `data.v_external_referrer_url`

**Source:** `History.visits.external_referrer_url`

Referrer URL without a corresponding visit row. Use it when a local referring visit is absent.[^2]

### `data.v_visited_link_id`

**Source:** `History.visits.visited_link_id`

Link to VisitedLinkDatabase. Several visits can share this ID.[^2]

### `data.v_visit_time.value`

**Source:** Corresponding source timestamp

Nonzero Chrome-epoch microseconds

### `data.u_last_visit_time.value`

**Source:** Corresponding source timestamp

Nonzero Chrome-epoch microseconds

### `data.v_visit_time.formatted`

**Source:** Timestamp conversion

RFC3339Nano UTC

### `data.u_last_visit_time.formatted`

**Source:** Timestamp conversion

RFC3339Nano UTC

### `data.v_transition.value`

**Source:** `visits.transition`

Stored transition bitfield

### `data.v_transition.hex`

**Source:** Low 32 bits of transition

Eight uppercase hexadecimal digits with `0x` prefix

### `data.v_transition.core_type`

**Source:** Low eight bits

Decoded label for the low eight bits, or `unknown(N)` for an unknown core type.

<span id="transition-types"></span>

**Transition types**

Chrome encodes how a user navigated to a URL in the lower 8 bits of the `transition` field. The collector decodes these bits into strings.[^1]

| Value | Core Type | Description |
|-------|-----------|-------------|
| 0 | `link` | User clicked a link |
| 1 | `typed` | Typed URL or another explicit navigation action. Not proof of literal typing[^1] |
| 2 | `auto_bookmark` | User navigated through a bookmark or similar UI element |
| 3 | `auto_subframe` | Subframe navigation that the user did not request (for example, ad frames) |
| 4 | `manual_subframe` | User explicitly requested subframe navigation |
| 5 | `generated` | Chrome generated the URL (for example, from a typed search query) |
| 6 | `auto_toplevel` | Chrome loaded the page automatically (for example, the homepage on startup) |
| 7 | `form_submit` | User submitted a form |
| 8 | `reload` | Reload, session restore, or undo tab close. Not proof of a manual reload[^1] |
| 9 | `keyword` | URL generated from a keyword search |
| 10 | `keyword_generated` | URL generated from a keyword search with replacement |

### `data.v_transition.qualifiers`

**Source:** Recognised high bits

Decoded high-bit flags. Null when no recognised flags exist.

<span id="transition-qualifiers"></span>

**Transition qualifiers**

The higher bits of the `transition` field encode more navigation context as flags:

| Flag | Hex Value | Qualifier | Description |
|------|-----------|-----------|-------------|
| Blocked | `0x00800000` | `blocked` | Navigation was blocked |
| Forward/Back | `0x01000000` | `forward_back` | User used forward/back buttons |
| From Address Bar | `0x02000000` | `from_address_bar` | User started navigation from address bar |
| Home Page | `0x04000000` | `home_page` | Navigation to homepage |
| From API | `0x08000000` | `from_api` | Navigation started through an API |
| Chain Start | `0x10000000` | `chain_start` | First navigation in a redirect chain |
| Chain End | `0x20000000` | `chain_end` | Last navigation in a redirect chain |
| Client Redirect | `0x40000000` | `client_redirect` | Client-side redirect (JavaScript, meta refresh) |
| Server Redirect | `0x80000000` | `server_redirect` | Server-side redirect (HTTP 3xx) |

### `data.<BLOB column>.value`

**Source:** Source BLOB bytes

JSON string conversion. Not a lossless byte encoding.

### `data.<BLOB column>.hex`

**Source:** Source BLOB bytes

Exact uppercase hexadecimal bytes

### `data.<BLOB column>.base64`

**Source:** Source BLOB bytes

Exact base64 bytes

### `data.<BLOB column>.length`

**Source:** Source byte count

Zero for both NULL and empty bytes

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
- `visits_emitted`: written visit records.
- `artifacts_excluded`: profiles without a History database.
- `row_scan_errors`: joined rows that SQLite could not scan. A value above 0
  sets `partial`.
- `sidecar_copy_errors`: database sidecar files that exist but did not copy.
  Each file also gives a `sidecar_copy` issue. A value above 0 sets `partial`.
- `source_issues` of kind `unsupported_schema`: a database without usable
  `urls` and `visits` tables.
- `data_vaults_excluded` and `protected_by_macos_excluded`: paths that macOS protects. Each one is also an `excluded_entry` record. These counters are always present, also when they are 0. They do not set `partial`.

## Example output

This illustrative example uses anonymised account and collection values.
No current live provenance record is available for this example. These values do not
describe a real user or device. The example keeps public extension and protocol
identifiers where they explain the format.

```json
{
  "module": "chrome_history",
  "collection_id": "00000000-0000-4000-8000-000000000302",
  "category": "browser",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-01-07T19:06:51.630517Z",
  "event_time": "2025-09-25T13:45:51.295622Z",
  "event_time_desc": "browser visit time",
  "source_path": "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 4/History",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "chrome_profile": {
      "browser": "Chrome",
      "directory": "Profile 4",
      "email": "john.doe@example.org",
      "gaia_id": "100000000000000000001",
      "name": "Example"
    },
    "u_hidden": 1,
    "u_id": 1,
    "u_last_visit_time": {
      "formatted": "2025-09-25T13:45:51.295622Z",
      "value": 13403281551295622
    },
    "u_title": "Example page",
    "u_typed_count": 1,
    "u_url": "https://example.org/history-example",
    "u_visit_count": 1,
    "v_app_id": "",
    "v_consider_for_ntp_most_visited": 1,
    "v_external_referrer_url": "",
    "v_from_visit": 0,
    "v_id": 1,
    "v_incremented_omnibox_typed_score": 1,
    "v_is_known_to_sync": 0,
    "v_opener_visit": 0,
    "v_originator_cache_guid": "",
    "v_originator_from_visit": 0,
    "v_originator_opener_visit": 0,
    "v_originator_visit_id": 0,
    "v_segment_id": 1,
    "v_transition": {
      "core_type": "typed",
      "hex": "0x12000001",
      "qualifiers": ["from_address_bar", "chain_start"],
      "value": 301989889
    },
    "v_url": 1,
    "v_visit_duration": 0,
    "v_visit_time": {
      "formatted": "2025-09-25T13:45:51.295622Z",
      "value": 13403281551295622
    },
    "v_visited_link_id": 0
  }
}
```

**Status record example.** This is an illustrative example with anonymised
values. One source failed, so `partial` is `true`.

```json
{
  "module": "chrome_history",
  "category": "browser",
  "collection_id": "00000000-0000-4000-8000-000000000301",
  "hostname": "john-mac",
  "collected": "2026-03-04T16:11:26.723815Z",
  "event_time": "2026-03-04T16:11:26.723815Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "artifacts_excluded": 0,
    "data_vaults_excluded": 0,
    "evidence_partial_emitted": 0,
    "profiles_count": 3,
    "profiles_excluded": 0,
    "protected_by_macos_excluded": 0,
    "row_scan_errors": 0,
    "sidecar_copy_errors": 0,
    "symlinks_excluded": 0,
    "visits_emitted": 25110,
    "partial": true,
    "record_kind": "collection_status",
    "records_emitted": 25111,
    "source_errors": {
      "/Users/john.doe/Library/Application Support/Google/Chrome/Profile 2/History": "query: failed to get urls columns: file is not a database (26)"
    },
    "source_issue_count": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [Chromium page transition types](https://chromium.googlesource.com/chromium/src/+/main/ui/base/page_transition_types.h) — core types and qualifier flags.
[^2]: [Chromium VisitRow](https://chromium.googlesource.com/chromium/src/+/main/components/history/core/browser/history_types.h) — visit duration, local relationships, originator IDs, external referrers, and app/link fields. [Visit database](https://chromium.googlesource.com/chromium/src/+/main/components/history/core/browser/visit_database.cc) maps these fields to source columns.

[^3]: [Chromium URLRow](https://chromium.googlesource.com/chromium/src/+/main/components/history/core/browser/url_row.h) — saved URL metadata, autocomplete counters, and hidden flag. [URL database](https://chromium.googlesource.com/chromium/src/+/main/components/history/core/browser/url_database.cc) maps these values to source columns.
