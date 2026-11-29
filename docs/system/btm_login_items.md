# BTM Login Items

**Category**: System<br>
**Evidence type**: Background Task Manager keyed archive + filesystem + codesign<br>
**Default paths**: `/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm` and `~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm`<br>
**Source code**: `internal/modules/system/btm_login_items.go`<br>
**Last updated**: 2026-11-28

## Description

### Evidence context

Background Task Manager stores login-item and background-task state.[^1] Its enabled state does not prove execution. Versioned stores can contain repeated or stale observations of the same item.

### What Kangal collects

Kangal reads modern system BTM stores and legacy per-user archives. It emits item records and fallback records for source mismatches. Legacy login-item plists are outside this module.

User homes come from [shared home discovery](../output/coverage.md#home-discovery). Kangal continues with available homes when a discovery source fails. The status record gives the other home-discovery issues.

## Record kinds

### `item`

One modern item or one legacy `BackgroundItem`. Legacy items without a container also use this kind, with `source_mismatch_reason`.

### `container`

A legacy container without a reference to a `BackgroundItem`. Item-derived fields are missing.

### `file`

Each store that Kangal parses produces one `file` record first. Its `archive.top` is the full `$top` view, so values that have no record of their own (for example the legacy root version) are in the output once.

The `file` record has these keys: `record_kind`, `path`, `source_type`, `file` (the `Lstat` metadata), `archive`, and `source_home` and `btm_store_version` when they are known. The `file` record names the store, not a login item. Thus it has no `code_signing`.

A store that Kangal reads but cannot decode or parse produces a `file` record with `parse_error`. The record keeps all bytes of the store in `raw_btm_base64`, so no evidence is missing.

A store that Kangal does not read by design also produces a `file` record. The record has `read_error` and the `Lstat` metadata in `file`. Kangal does not read the content of these stores:

- A symbolic link. `integrity_issues` is `symbolic_link`, and `file.symlink_target` gives the target. When `Readlink` fails, `file.symlink_target_error` gives the error. Kangal does not follow the link, by design. The metadata of the link is the evidence, so the record has no `evidence_partial`. The link counts in `symlinks_excluded`, which does not set `partial`.
- A file that is not regular, for example a FIFO or a device. `integrity_issues` is `non_regular_file`, and the record has `evidence_partial: true`.
- A file that changed between `Lstat` and open. `integrity_issues` is `opened_file_mismatch`, and the record has `evidence_partial: true`. A store that becomes a symbolic link, a FIFO or another file after the `Lstat` is also in this group, because the `file` metadata is of the earlier file. A symbolic link that another symbolic link replaces, also while Kangal reads the link target, is in this group too. Then `file` has no `symlink_target`.

Kangal reads each store whole, at any size.

Kangal opens a store with `O_NOFOLLOW` and `O_NONBLOCK`, and it checks the open file with `Fstat`. Before Kangal reads a byte, the path must still be the file of the first `Lstat`. Thus the bytes that a `collection_error` record keeps after a read error come from that file. A per-user store is writable by its user, and Kangal reads it as root. `tal_apps_relaunch` reads its plists in the same way.

A store that Kangal cannot `Lstat` or read has no `file` record. It has a `collection_error` record.

### `unresolved_reference`

A legacy container reference does not resolve to a `BackgroundItem`, or a modern store has a structural or bucket-member error. The record gives `source_mismatch_reason` and the available source object.

### `collection_error`

A source failed. Kangal emits one record for each failed source. `data.error` gives the failure text as `<stage>: <error>`. `data.source` is one of these sources:

- `dscl`: home discovery (stage `exec`, `deadline` or `decode`).
- `/Users`: the listing of `/Users` (stage `list`). The record also has `data.path`.
- The path of a BTM store that exists but that Kangal cannot `Lstat` (stage `lstat`) or read (stage `read`). The record also has `data.path`, `data.source_type`, the store account as `username`, `data.source_home` for a store in a home, and `data.btm_store_version` for a versioned store. A store that Kangal can `Lstat` but cannot read also has `data.file`. When the read stops after some bytes, the record keeps these bytes in `data.raw_btm_prefix_base64`, with `data.raw_btm_prefix_sha1` and `data.raw_btm_truncated: true`.

The record uses the collection time as `event_time`. It has the shape of the shared [`collection_error` record](../output/status-record.md): `record_kind`, `source`, `error` and an optional `path`, and for a BTM store the fields above.

A BTM store record also has `data.uf_datavault_error` when the error is EPERM and Kangal could not read the file flags. A store that macOS protects has no `collection_error` record. See [`excluded_entry`](#excluded_entry).

### `excluded_entry`

One record for each candidate store path that does not exist. Most homes have no legacy store. No evidence is missing. `data.path` gives the path, and `data.reason` is `absent`. The record uses the collection time as `event_time`.

A path that macOS protects also gets an `excluded_entry` record. After EPERM, Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects). A path with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. A path with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

Kangal applies these rules at these steps:

- The no-follow `lstat` of a home in home discovery. `data.path` is the home, and `data.read_error` is `lstat: <error>`.
- The `Lstat` of a BTM store. `data.path` is the store, and `data.read_error` is `lstat: <error>`.
- The read of a BTM store. `data.path` is the store, and `data.read_error` is `read: <error>`. The record also has `data.file`, the file metadata object of the store from its `Lstat`.

For a store, when Kangal cannot read the file flags of the store and the home has the `UF_DATAVAULT` flag, `data.path` is the home. The record then has no `data.file`. The record of a store also has `data.source_type`, `data.source_home` and `data.btm_store_version`, as on the `collection_error` record.

The record also has `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. `username` is the account of the home, when the directory service gives one. Such a path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no `home_unreadable` issue.

In all other cases, EPERM stays a failure and sets `partial`. A home stays a `home_unreadable` issue. A store stays a `collection_error` record. A read error that kept some bytes of the store also stays a `collection_error` record, so that the record keeps these bytes.

### `collection_status`

The last record of the run. It uses the [standard status record](../output/status-record.md). This module adds:

- `stores_count`: the candidate BTM store paths, legacy and modern.
- `stores_excluded`: candidate paths that do not exist. Each one is also an `excluded_entry` record.
- `stores_unparsed_count`: stores that Kangal reads but cannot decode or parse. Each one is also a `file` record with `parse_error` and the raw bytes. This counter does not set `partial`.
- `symlinks_excluded`: stores that are a symbolic link. Each one is also a `file` record with `read_error`. Kangal does not follow a symbolic link, by design, so this counter does not set `partial`.
- `items_emitted`, `containers_emitted`, `files_emitted` and `unresolved_references_emitted`: the records of each kind.
- `accounts_excluded` and `homes_excluded`: accounts and homes that home discovery left out by design.
- `data_vaults_excluded` and `protected_by_macos_excluded`: homes and stores that macOS protects. Each one is also an `excluded_entry` record. They are present also when they are 0, and they do not set `partial`.

A failed GeneratedUID-to-account-name lookup adds an issue of kind `enrichment` to `source_issues`. It does not set `partial` or emit a `collection_error`. Modern records keep their UUID values; `username` gives the scope when no account name is available. Home-discovery failures remain source errors.

## Data formatting

- **BTM archive:** decoded with `howett.net/plist` into maps and arrays. UID references are preserved with `uid` and `class_name` metadata where possible.
- **Bookmarks:** top-level `bookmark` contains `path`, `paths`, `length`, `sha1`, and `base64`.
- **Signing:** when a login item path can be resolved, the collector uses the
  collection-scoped code-signing service and exposes `code_signing`. A valid
  absolute canonical `executable_path` is assessed first. Otherwise, the
  collector falls back to the primary item path. For an app bundle, the shared
  bundle-metadata service safely resolves the executable from
  `Contents/Info.plist` and rejects an unsafe `CFBundleExecutable` value.
  Repeated file requests share bounded work only inside the current
  collection. `team_id` comes from the BTM record itself on modern records
  (`team_id_source: btm_record`); when absent it is backfilled from code-signing
  metadata (`team_id_source: codesign`).
- **Fallback records:** legacy fallback records and modern structural errors use `source_type: btm_unreconciled_object`. Use the source path and version fields to identify the store.

Forensic considerations:

- The source BTM files are never modified.
- Legacy `container` and both schemas' `item` hold archive object snapshots. Modern `container` is a string. `archive` holds a file summary.
- **Legacy** records use the deepest/last `.app` path from the bookmark blob for `path` and keep all candidates in `bookmark.paths`.
  The name uses the path basename without `.app`. **Modern** records first use the item's `NSURL` for `path`.
  An empty source name uses the path basename without `.app`.
- Kangal derives `enabled`/`enabled_state`/`autorun` from BTM `userElection` (legacy) or the `disposition` bitfield (modern). Kangal keeps the native value. Unknown legacy elections have no `enabled`, `autorun`, or `enabled_source`.
- The same physical item commonly appears once per versioned system file. Records are **not** deduplicated; use `btm_store_version` to filter to the live store (highest version present).

## Field reference

### `username`

**Source:** Home account identity, BTM user UUID lookup or file owner

Legacy home records use the account name from [shared home discovery](../output/coverage.md#home-discovery). An unnamed home has an empty value. The current user’s home keeps its account-database name when directory services fail.

Modern item and anomaly records use the account name mapped from their BTM user UUID. Without a name, they use the scope: `system`, `all_users`, `nobody`, `synthetic` or `unknown`.

File and fallback records outside a home use the file owner when no account name is available.

### `event_time`

**Source:** BTM archive or Kangal derivation

BTM file birth time, or modification time when birth time is unavailable. UTC RFC3339. A `collection_error` or `excluded_entry` record uses the collection time.

### `event_time_desc`

**Source:** BTM archive or Kangal derivation

`file creation time` or `file modification time`. `collection_time (source error)` on `collection_error` records. `collection_time (excluded entry)` on `excluded_entry` records. `collection_time (status record)` on the `collection_status` record.

### `data.record_kind`

**Source:** BTM archive or Kangal derivation

Derived: `item`, `container`, `file`, `unresolved_reference`, `collection_error`, `excluded_entry`, or `collection_status`. See Record kinds.

**file conditions**

Kangal includes all raw bytes with each decode failure, also for a 0-byte store. A read failure has no `file` record. A store that Kangal does not read by design has a `file` record with `read_error`.

**unresolved_reference conditions**

A missing file produces only an `excluded_entry` record. Valid empty stores and modern nil/`$null` padding can also produce no records. Use the `collection_status` record to see if the collection is complete.

### `data.source`

**Source:** Kangal derivation

The failed source: `dscl` (the directory service), `/Users` (the listing of `/Users`), or the path of a BTM store. Included only on `collection_error` records.

### `data.error`

**Source:** Kangal derivation

The failure text of the failed source, as `<stage>: <error>`. For `dscl`, the stage is one of these values:

- `exec`: the command failed.
- `deadline`: the command did not finish in time.
- `decode`: Kangal cannot decode the output.
- `list GeneratedUID`: the GeneratedUID list failed.

 For `/Users`, the stage is `list`. For a BTM store, the stage is `lstat` or `read`. For a `dscl` failure, the text can include the `dscl` standard error. Included only on `collection_error` records.

The text keeps all of the standard error. Valid UTF-8 text follows `stderr:` in quotes. Other bytes follow `stderr_base64:` as base64.

### `data.source_type`

**Source:** BTM archive or Kangal derivation

`btm_system_store` for modern items. `btm_user_file` for legacy items. `btm_unreconciled_object` for legacy fallback records and modern errors. File errors and BTM store `collection_error` records use the target source type. So does the `excluded_entry` record of a store that macOS protects.

### `data.canonical_source_path`

**Source:** BTM archive or Kangal derivation

Canonical BTM file path. Kangal includes this field on parsed records. Kangal does not include this field on `file` errors.

### `data.source_home`

**Source:** BTM archive or Kangal derivation

Target user home. Kangal includes this field only when the target has a home. It is also on a BTM store `collection_error` record. It is also on the `excluded_entry` record of a store that macOS protects.

### `data.btm_store_version`

**Source:** BTM archive or Kangal derivation

System filename suffix, such as `16`. Kangal includes this field on modern records, versioned file errors, and `collection_error` and `excluded_entry` records of versioned stores.

### `data.btm_schema_version`

**Source:** BTM archive or Kangal derivation

Modern archive schema version. Kangal does not include this field when zero.

### `data.btm_user_uuid`

**Source:** BTM archive or Kangal derivation

Modern `itemsByUserIdentifier` key. Always on modern items, on errors only when known.

### `data.btm_user_scope`

**Source:** BTM archive or Kangal derivation

Derived UUID scope: `user`, `system`, `all_users`, `nobody`, `synthetic`, or `unknown`. Same condition as `btm_user_uuid`.

### `data.seen_in_container`

**Source:** BTM archive or Kangal derivation

Legacy container participation. False on modern records. Kangal includes this field on parsed records.

### `data.seen_as_item`

**Source:** BTM archive or Kangal derivation

Item participation. False on unresolved references and container-only records. Kangal includes this field on parsed records.

### `data.match_fingerprint`

**Source:** BTM archive or Kangal derivation

Derived identifier/UID match key. Kangal does not include this field when no usable identifier exists. This does not remove duplicate records.

### `data.source_mismatch_reason`

**Source:** BTM archive or Kangal derivation

Derived reason for a fallback or unresolved record. Kangal does not include this field when there is no source mismatch.

### `data.path`

**Source:** BTM archive or Kangal derivation

Modern URL, then executable path, first absolute `items` path, then bookmark path. Legacy bookmark path. Empty when no path resolves. On file errors, the BTM file path. On a `collection_error` record for `/Users` or a BTM store, the path of the failed source. On an `excluded_entry` record, the store path that does not exist, or the home or store that macOS protects.

### `data.reason`

**Source:** Kangal derivation

Why Kangal excluded the path: `absent` (the store does not exist), or one of the two reasons of a path that macOS protects (see [`excluded_entry`](#excluded_entry)). Included only on `excluded_entry` records.

### `data.read_error`

**Source:** Derived

The EPERM error of a path that macOS protects, as `<stage>: <error>`. The stage is `lstat` or `read`. Included only on `excluded_entry` records of such a path. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).

### `data.uf_datavault`

**Source:** Filesystem — file flags from the listing of the parent directory

`true` when the protected path has the `UF_DATAVAULT` flag, `false` when it has no flag. `null` when Kangal could not read the file flags. Included only on `excluded_entry` records of a path that macOS protects.

### `data.uf_datavault_error`

**Source:** Derived

Why Kangal could not read the file flags of the path after EPERM. Included on the `excluded_entry` record of a protected path, and on a `collection_error` record after EPERM, only when the flags lookup failed.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Derived — discovered homes and BTM stores

Counts of homes and stores that macOS protects. `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. They do not set `partial`. Included only on the `collection_status` record.

### `data.name`

**Source:** BTM archive or Kangal derivation

Modern `name`, or path basename when empty. Legacy path basename. The fallback removes a final `.app`.

### `data.item_id`

**Source:** BTM archive or Kangal derivation

Item UUID. Legacy bookmark identifier is the fallback. Can be empty.

### `data.item_type`

**Source:** BTM archive or Kangal derivation

Native item `type`. Available on modern and legacy item records.

### `data.container_id`

**Source:** BTM archive or Kangal derivation

Legacy container UUID, including unresolved references. Can be empty.

### `data.user_election`

**Source:** BTM archive or Kangal derivation

Legacy `userElection`, including unknown values. Requires container participation.

### `data.enabled_state`

**Source:** BTM archive or Kangal derivation

`enabled`, `disabled`, or `unknown`. Legacy requires container participation.

### `data.enabled`

**Source:** BTM archive or Kangal derivation

Derived enabled state. Kangal does not include this field for unknown legacy elections and item-only legacy fallback records.

### `data.autorun`

**Source:** BTM archive or Kangal derivation

Same value and field condition as `enabled`. This is BTM state, not proof of execution.

### `data.enabled_source`

**Source:** BTM archive or Kangal derivation

`btm_user_election` for known legacy elections. `btm_disposition` on modern items. Kangal does not include this field with unknown legacy state.

### `data.disposition`

**Source:** BTM archive or Kangal derivation

Modern `disposition` bitfield. Enabled uses bit `0x1`.

### `data.disposition_flags`

**Source:** BTM archive or Kangal derivation

Modern decoded bits: `enabled` (1), `allowed` (2), `hidden` (4), `notified` (8). Empty array for zero.

### `data.type_flags`

**Source:** BTM archive or Kangal derivation

Modern decoded type bits: `user_item`, `app`, `login_item`, `agent`, `daemon`, `developer`, `spotlight`, `quicklook`, `legacy`, `curated`. Empty array for zero.

### `data.generation`

**Source:** BTM archive or Kangal derivation

Modern `generation`. Kangal does not include this field when zero.

### `data.btm_item_class`

**Source:** BTM archive or Kangal derivation

Modern archive class name. Kangal does not include this field when empty.

### `data.btm_identifier`

**Source:** BTM archive or Kangal derivation

Modern `identifier`. Kangal does not include this field when empty.

### `data.developer_name`

**Source:** BTM archive or Kangal derivation

Modern `developerName`. Kangal does not include this field when empty.

### `data.bundle_identifier`

**Source:** BTM archive or Kangal derivation

Modern `bundleIdentifier`. Kangal does not include this field when empty.

### `data.container`

**Source:** BTM archive or Kangal derivation

Modern `container` string, including empty string. Legacy snapshot only with container participation. See snapshot fields.

### `data.url`

**Source:** BTM archive or Kangal derivation

Modern decoded `NSURL`. Kangal does not include this field when empty.

### `data.executable_path`

**Source:** BTM archive or Kangal derivation

Modern `executablePath`. Kangal does not include this field when empty.

### `data.items`

**Source:** BTM archive or Kangal derivation

Modern child identifiers or paths. Kangal does not include this field when empty. Bundle identifiers do not become paths.

### `data.associated_bundle_identifiers`

**Source:** BTM archive or Kangal derivation

Modern `associatedBundleIdentifiers`. Kangal does not include this field when empty.

### `data.program_arguments`

**Source:** BTM archive or Kangal derivation

Modern `programArguments`. Kangal does not include this field when empty.

### `data.bookmark`

**Source:** BTM archive or Kangal derivation

Decoded `Bookmark.data`. Kangal includes this field only for non-empty bookmark bytes.

### `data.bookmark.path`

**Source:** BTM archive or Kangal derivation

Selected deepest/last `.app` path. Kangal does not include this field when none resolves.

### `data.bookmark.paths`

**Source:** BTM archive or Kangal derivation

Extracted path candidates. Kangal does not include this field when empty.

### `data.bookmark.length`

**Source:** BTM archive or Kangal derivation

Bookmark byte count. Always in `bookmark`.

### `data.bookmark.sha1`

**Source:** BTM archive or Kangal derivation

SHA-1 of bookmark bytes. Always in `bookmark`.

### `data.bookmark.base64`

**Source:** BTM archive or Kangal derivation

Original bookmark bytes in base64. Always in `bookmark`.

### `data.item`

**Source:** BTM archive or Kangal derivation

Item snapshot. Kangal includes this field on modern items and legacy records with item participation.

### `data.archive`

**Source:** BTM archive or Kangal derivation

Archive summary. Kangal includes this field on parsed records and on the `file` record of a parsed store. Kangal does not include this field on file errors.

### `data.archive.object_count`

**Source:** BTM archive or Kangal derivation

Number of archive objects. Always in summary.

### `data.archive.file_sha1`

**Source:** BTM archive or Kangal derivation

SHA-1 of BTM file bytes. Always in summary.

### `data.archive.file_length`

**Source:** BTM archive or Kangal derivation

BTM file byte count. Always in summary.

### `data.archive.archiver`

**Source:** BTM archive or Kangal derivation

`$archiver`. Kangal does not include this field when empty.

### `data.archive.version`

**Source:** BTM archive or Kangal derivation

`$version`. Kangal does not include this field when zero.

### `data.archive.top`

**Source:** BTM archive or Kangal derivation

Normalised `$top`. Kangal does not include this field when empty. Known keys include `root`, `store`, and `version`. Other keys keep their names.

- On the `file` record of a parsed store, the view is full. Only an object that has its own record (a `BackgroundItem` or a container) is a reference with `uid` and `class_name`.
- On item, container and reference records, every UID reference keeps only `uid` and `class_name`. The `file` record holds the values.

### `data.container.unexpected_container_ref`

**Source:** BTM archive or Kangal derivation

Normalised non-UID `allContainers` member. Only on the corresponding legacy container fallback.

### `data.unexpected_internal_item_refs`

**Source:** BTM archive or Kangal derivation

Legacy `internalItems` members without a UID. Kangal does not include this field when none occur. Kangal also includes it in the container snapshot under the same name.

### `data.unexpected_internal_item_refs[].value`

**Source:** BTM archive or Kangal derivation

Normalised original member. Always in each entry.

### `data.item.object_uid`

**Source:** BTM archive or Kangal derivation

Injected archive object index on item/container snapshots. Missing on non-UID container fallback snapshots. A source key with this name can replace it.

### `data.container.object_uid`

**Source:** BTM archive or Kangal derivation

Injected archive object index on item/container snapshots. Missing on non-UID container fallback snapshots. A source key with this name can replace it.

### `data.<archive_object>.object_uid`

**Source:** BTM archive or Kangal derivation

Injected archive object index on item/container snapshots. Missing on non-UID container fallback snapshots. A source key with this name can replace it.

### `data.item.class_name`

**Source:** BTM archive or Kangal derivation

Injected decoded class name when available. A source key with this name can replace it.

### `data.container.class_name`

**Source:** BTM archive or Kangal derivation

Injected decoded class name when available. A source key with this name can replace it.

### `data.<archive_object>.class_name`

**Source:** BTM archive or Kangal derivation

Injected decoded class name when available. A source key with this name can replace it.

### `data.item.uid`

**Source:** BTM archive or Kangal derivation

UID reference wrapper. Keeps the object index, including invalid references.

### `data.container.uid`

**Source:** BTM archive or Kangal derivation

UID reference wrapper. Keeps the object index, including invalid references.

### `data.<archive_object>.uid`

**Source:** BTM archive or Kangal derivation

UID reference wrapper. Keeps the object index, including invalid references.

### `data.item.value`

**Source:** BTM archive or Kangal derivation

The resolved object of the UID, at any depth. It is absent when the object has its own record, for example a background item or a container. It is also absent when the object was resolved earlier in the same view, so a cycle ends. Then the reference keeps only `uid` and `class_name`.

### `data.container.value`

**Source:** BTM archive or Kangal derivation

The resolved object of the UID, at any depth. It is absent when the object has its own record, for example a background item or a container. It is also absent when the object was resolved earlier in the same view, so a cycle ends. Then the reference keeps only `uid` and `class_name`.

### `data.<archive_object>.value`

**Source:** BTM archive or Kangal derivation

The resolved object of the UID, at any depth. It is absent when the object has its own record, for example a background item or a container. It is also absent when the object was resolved earlier in the same view, so a cycle ends. Then the reference keeps only `uid` and `class_name`.

### `data.file`

**Source:** BTM archive or Kangal derivation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the BTM store, from its `lstat`. On parsed records and on `file` records. Also on the `collection_error` record of a store that Kangal can `lstat` but cannot read. It is also on the `excluded_entry` record of a store that macOS protects at the read.

### `data.file.symlink_target` and `data.file.symlink_target_error`

**Source:** BTM archive or Kangal derivation

Only for a store that is a symbolic link (`object_type` is `symlink`). `symlink_target` is the link target from `Readlink`. When `Readlink` fails, `symlink_target_error` gives the error. When the path is not the same symbolic link after `Readlink`, `symlink_target` is `null`, `symlink_target_error` is `"changed after lstat"` and the record has `integrity_issues: ["opened_file_mismatch"]`.

### `data.team_id`

**Source:** BTM archive or Kangal derivation

Modern `teamIdentifier`, or signing result when missing. Kangal does not include this field when neither supplies it.

### `data.team_id_source`

**Source:** BTM archive or Kangal derivation

`btm_record` or `codesign`. Kangal includes this field with `team_id`.

### `data.code_signing`

**Source:** BTM archive or Kangal derivation

Signing-service result when Kangal assesses a resolved item path. Signing metadata alone is not an integrity verdict.

### `data.code_signing.signed`

**Source:** BTM archive or Kangal derivation

Signing result. Always in `code_signing`.

### `data.code_signing.authorities`

**Source:** BTM archive or Kangal derivation

Certificate authorities. Kangal does not include this field when empty.

### `data.code_signing.identifier`

**Source:** BTM archive or Kangal derivation

Signing identifier. Kangal does not include this field when empty.

### `data.code_signing.team_id`

**Source:** BTM archive or Kangal derivation

Signing team ID. Kangal does not include this field when empty.

### `data.code_signing.source`

**Source:** BTM archive or Kangal derivation

Signing metadata source. Kangal does not include this field when empty.

### `data.code_signing.error`

**Source:** BTM archive or Kangal derivation

Signing error. Kangal does not include this field when empty.

### `data.bundle_metadata_error`

**Source:** BTM archive or Kangal derivation

Bundle metadata or executable-resolution error. Kangal does not include this field when none occurs. Separate from signing errors.

### `data.parse_error`

**Source:** BTM archive or Kangal derivation

Decode or parse error. Only on `file` records. The record also has `raw_btm_sha1` and `raw_btm_base64`.

### `data.read_error`

**Source:** Kangal derivation

Why Kangal did not read the store content. See [`file`](#file) for the causes. Only on `file` records. Except for a symbolic link, the record also has `evidence_partial: true`.

### `data.integrity_issues`

**Source:** Kangal derivation

`symbolic_link`, `non_regular_file` or `opened_file_mismatch`. Only on `file` records with `read_error`.

### `data.evidence_partial`

**Source:** Kangal derivation

`true` on a `file` record with `read_error` for a store that is not a symbolic link. Kangal did not read all of the store content, so the status is `partial`. The status counts these records in `evidence_partial_emitted`.

### `data.raw_btm_truncated`

**Source:** Kangal derivation

`true` when a read stops after some bytes: the record keeps only these bytes. Only on `collection_error` records of stage `read`.

### `data.raw_btm_prefix_sha1`

**Source:** Kangal derivation

SHA-1 of the bytes that Kangal read before the read error. It is not the SHA-1 of the full file. Same condition as `raw_btm_truncated`.

### `data.raw_btm_prefix_base64`

**Source:** BTM archive

The bytes that Kangal read before the read error, in base64. Kangal does not decode these bytes. Same condition as `raw_btm_truncated`.

### `data.raw_btm_sha1`

**Source:** BTM archive or Kangal derivation

SHA-1 of all bytes of a store that does not decode, also when it has 0 bytes. Otherwise Kangal does not include this field.

### `data.raw_btm_base64`

**Source:** BTM archive or Kangal derivation

Those bytes in base64. Same condition as `raw_btm_sha1`.

### `data.referenced_item_uid`

**Source:** BTM archive or Kangal derivation

Legacy unresolved object index. Only on legacy unresolved-reference records.

### `data.referenced_object`

**Source:** BTM archive or Kangal derivation

Available normalised unresolved value. Kangal does not include this field when unavailable.

### `data.bucket_position`

**Source:** BTM archive or Kangal derivation

Modern bucket index. Kangal includes this field on errors with a user UUID. Kangal does not include this field on store-wide structural errors.

### `data`

**Source:** Module output

The tables use full JSON paths. Kangal includes optional fields only when their stated condition applies.
The [record builders](https://github.com/DataDog/kangal/blob/main/internal/modules/system/btm_login_items.go) define these fields.
No current live-test field inventory is available. This reference uses source and static tests.

Legacy item-derived fields require `seen_as_item: true`. Legacy container-derived fields require `seen_in_container: true`.
Modern item records always contain the primary path, name, item ID, type, disposition, container string, and enabled-state fields.

Unknown bit values appear as `unknown_0x...` flags. Kangal keeps the numeric bitfields.
The legacy election mapping is empirical, from Ventura/Sonoma archives: `0` means enabled, `1` means disabled, and other values mean unknown.

Snapshots keep source keys, including `$class`, `identifier`, `userElection`, `internalItems`, `type`, `bookmark`, and `Bookmark.data`.
Modern item source keys include `uuid`, `identifier`, `name`, `developerName`, `teamIdentifier`, `bundleIdentifier`, `container`, `executablePath`, `type`, and `disposition`.
They also include `flags`, `generation`, `url`, `items`, `associatedBundleIdentifiers`, `programArguments`, and `bookmark`.
Other source keys also keep their names. Values use the rules below. They are not copies of the encoded archive bytes.

The following relative paths apply to `data.item`, legacy `data.container`, and nested archive object values:

Binary-value objects always contain all four binary fields. Other source values keep their JSON-compatible types.

Except for the stated optional fields, Kangal includes every `data.file` key when `data.file` exists.

### `data.item.<binary_value>.length`

**Source:** BTM archive or Kangal derivation

Byte count in a binary-value object.

### `data.item.<binary_value>.sha1`

**Source:** BTM archive or Kangal derivation

SHA-1 of the original binary value.

### `data.item.<binary_value>.hex`

**Source:** BTM archive or Kangal derivation

Original bytes in hexadecimal.

### `data.item.<binary_value>.base64`

**Source:** BTM archive or Kangal derivation

Original bytes in base64.

### `data.container.<binary_value>.length`

**Source:** BTM archive or Kangal derivation

Byte count in a binary-value object.

### `data.container.<binary_value>.sha1`

**Source:** BTM archive or Kangal derivation

SHA-1 of the original binary value.

### `data.container.<binary_value>.hex`

**Source:** BTM archive or Kangal derivation

Original bytes in hexadecimal.

### `data.container.<binary_value>.base64`

**Source:** BTM archive or Kangal derivation

Original bytes in base64.

### `data.<archive_object>.<binary_value>.length`

**Source:** BTM archive or Kangal derivation

Byte count in a binary-value object.

### `data.<archive_object>.<binary_value>.sha1`

**Source:** BTM archive or Kangal derivation

SHA-1 of the original binary value.

### `data.<archive_object>.<binary_value>.hex`

**Source:** BTM archive or Kangal derivation

Original bytes in hexadecimal.

### `data.<archive_object>.<binary_value>.base64`

**Source:** BTM archive or Kangal derivation

Original bytes in base64.

## Example output

These selected-field excerpts use example identifiers. No current live or fixture provenance record is available for these examples.
They do not include `collection_id`, `canonical_source_path`, `file`, `archive`, and `item`.
The legacy excerpt also does not include `container`, `source_home`, and `team_id_source: codesign`. The legacy bookmark bytes contain two synthetic paths for the path parser. They
are not a macOS bookmark. The length and SHA-1 match these bytes.

### Modern system store (`btm_system_store`)

```json
{
  "module": "btm_login_items",
  "category": "system",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-06-02T10:31:40.807818Z",
  "event_time": "2025-06-01T15:50:00Z",
  "event_time_desc": "file modification time",
  "source_path": "/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v16.btm",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "item",
    "source_type": "btm_system_store",
    "btm_store_version": "16",
    "btm_user_uuid": "00000000-0000-4000-8000-000000000105",
    "btm_user_scope": "user",
    "path": "/Applications/Example.app",
    "name": "Example.app",
    "item_id": "00000000-0000-4000-8000-000000000106",
    "item_type": 2,
    "type_flags": ["app"],
    "disposition": 3,
    "disposition_flags": ["enabled", "allowed"],
    "enabled": true,
    "enabled_state": "enabled",
    "autorun": true,
    "enabled_source": "btm_disposition",
    "bundle_identifier": "com.example.app",
    "developer_name": "Example, Inc.",
    "team_id": "ABCDE12345",
    "team_id_source": "btm_record",
    "container": "Example, Inc.",
    "seen_in_container": false,
    "seen_as_item": true,
    "match_fingerprint": "item=00000000-0000-4000-8000-000000000106"
  }
}
```

### Legacy per-user store (`btm_user_file`)

```json
{
  "module": "btm_login_items",
  "category": "system",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-05-28T12:31:40.807818Z",
  "event_time": "2024-12-16T10:41:58.226745046Z",
  "event_time_desc": "file creation time",
  "source_path": "/Users/john.doe/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "item",
    "source_type": "btm_user_file",
    "path": "/applications/example.app/contents/library/loginitems/examplehelper.app",
    "name": "examplehelper",
    "bookmark": {
      "path": "/applications/example.app/contents/library/loginitems/examplehelper.app",
      "paths": [
        "/applications/example.app",
        "/applications/example.app/contents/library/loginitems/examplehelper.app"
      ],
      "length": 97,
      "sha1": "bac6db1c54096da79f7e5e6701758842f7e7a6d7",
      "base64": "L2FwcGxpY2F0aW9ucy9leGFtcGxlLmFwcDsvYXBwbGljYXRpb25zL2V4YW1wbGUuYXBwL2NvbnRlbnRzL2xpYnJhcnkvbG9naW5pdGVtcy9leGFtcGxlaGVscGVyLmFwcA=="
    },
    "container_id": "00000000-0000-4000-8000-000000000107",
    "item_id": "00000000-0000-4000-8000-000000000108",
    "user_election": 0,
    "enabled_state": "enabled",
    "enabled": true,
    "enabled_source": "btm_user_election",
    "autorun": true,
    "team_id": "ABCDE12345",
    "seen_in_container": true,
    "seen_as_item": true,
    "match_fingerprint": "container=00000000-0000-4000-8000-000000000107|item=00000000-0000-4000-8000-000000000108"
  }
}
```

### Status record

```json
{
  "module": "btm_login_items",
  "category": "system",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-06-04T11:30:00.000000000Z",
  "event_time": "2026-06-04T11:30:00.000000000Z",
  "event_time_desc": "collection_time (status record)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": true,
    "records_emitted": 10,
    "stores_count": 4,
    "stores_excluded": 2,
    "stores_unparsed_count": 0,
    "items_emitted": 5,
    "containers_emitted": 0,
    "files_emitted": 2,
    "unresolved_references_emitted": 0,
    "accounts_excluded": 0,
    "homes_excluded": 0,
    "data_vaults_excluded": 0,
    "protected_by_macos_excluded": 0,
    "evidence_partial_emitted": 0,
    "source_issue_count": 0,
    "source_errors": {
      "/var/root/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm": "lstat: lstat /var/root/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm: permission denied"
    }
  }
}
```

## References

[^1]: [Objective-See, 2018, Block Blocking Login Items](https://objective-see.org/blog/blog_0x31.html)
