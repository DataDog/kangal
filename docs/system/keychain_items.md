# Keychain Items

**Category**: System<br>
**Evidence type**: Security.framework item attributes + filesystem metadata + per-user `com.apple.security.plist` preferences<br>
**Default paths**: Per-user configured search list in `~/Library/Preferences/com.apple.security.plist`, with `~/Library/Keychains/*.keychain-db` and `~/Library/Keychains/*.keychain` as filesystem fallbacks<br>
**Source code**: `internal/modules/system/keychain_items.go`, `internal/modules/system/keychain_items_search_list.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Keychain metadata can identify accounts, services, certificates and key capabilities.[^1] It does not prove secret usability, theft or exfiltration.

### What Kangal collects

Kangal requests attributes for five item classes through Security.framework.[^2][^3] It does not request secret data or references, and it rejects results with secret-data or reference keys. Kangal records binary attributes as length and digest metadata, without the raw bytes.

For each user, Kangal also reads the configured keychain search list from `~/Library/Preferences/com.apple.security.plist` and writes one `search_list` record. Each keychain in the list is a store candidate. Kangal reads the file directly as root. No process runs as the user. See [Configured search list](#configured-search-list).

## Record kinds

### `search_list`

Kangal writes one `search_list` record for each user, with the keychain search list from `com.apple.security.plist` (see [Configured search list](#configured-search-list)). A failure to open or read the file gives `read_error`, and a decode failure gives `parse_error`.

### `keychain_item`

One API-visible item attribute dictionary from one store and class. Binary attributes contain summaries, not raw bytes.

### `class_query`

One class query that failed for one store. The record has `item_class`, `os_status`, `query_error`, `authentication_ui` and `evidence_partial: true`. The other classes of the store can still give items.

### `discovery_issue`

One discovery item that failed. Examples are a keychain candidate that failed validation, a home entry that is not a directory, and a `dscl` row without a UID. The record has `stage`, `discovery_error`, `source_user_uid`, `file` and `evidence_partial: true`.

### `collection_partial`

One attribute-conversion issue. The parent `keychain_item` record has `evidence_partial: true`. The record has `stage`, `item_index`, `attribute_path`, `source_type` and `message`.

### `excluded_entry`

One unsupported store that Kangal does not query by design: a data-protection or iCloud `keychain-2.db` store, or a symlinked keychain directory entry. The record has the standard `path` and `reason` fields. `reason` is the discovery message. The record has the account that owns the store as `username`. It also has these fields:

- `discovery_stage`: the discovery step that found the store, for example `filesystem_discovery`.
- `source_user_uid`: the UID of that account.
- `file`: the [file metadata object](../output/record-schema.md#file-metadata-object) of the store path, or null.

This record does not set `partial`.

A discovery path that macOS protects also gets an `excluded_entry` record. After EPERM, Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects). A path with the `UF_DATAVAULT` flag is a data vault. Its `reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. When Kangal runs as root with Full Disk Access, a path with no flag is protected by macOS. Its `reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

Kangal applies these rules at these steps:

- The `lstat` of a `/Users` home or of `/var/root`. `data.read_error` is `lstat: <error>`.
- The listing of a `~/Library/Keychains` directory. `data.read_error` is `list: <error>`.
- The `lstat` of a data-protection `keychain-2.db` store. `data.read_error` is `lstat: <error>`.

`path` is the path that got EPERM. If Kangal cannot read the file flags of a path in a home, and the home has the `UF_DATAVAULT` flag, `path` is the home. The record also has `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. `username` is the account of the store owner, when discovery knows it. The record has no `file`.

Such a path does not set `partial`. It has no `discovery_issue` record, no `collection_error` record, no `source_issues` entry, and it does not count in `discovery_errors`. A protected home does not set `user_discovery_complete` to `false`. In all other cases, EPERM stays a discovery failure and sets `partial`.

### `collection_error`

One whole source that failed. The record has the standard shape: `source`, `error` and an optional `path`. The `error` text starts with the stage. The source is one of these:

- the store path, when Kangal cannot open the store (`source_open`) or cannot complete the integrity check after the queries (`source_integrity_finalize`)
- `dscl`, when the user discovery command fails or its output does not decode
- `/Users` or a `~/Library/Keychains` directory, when Kangal cannot read the directory

A store record (`source_open` or `source_integrity_finalize`) has the store account as `username`. It also has `source_user_uid`, `file`, `link_target_file` (only for a symbolic link), `source_store_aliases` and `source_discovery_provenance`. These fields have the same values as on the item records of that store. A `source_open` record also has `integrity_issues`: the integrity checks that failed, or null when there are none. A `source_integrity_finalize` record also has `source_integrity_verified: false`.

A failed discovery source of one user is a `~/Library/Keychains` directory. Its record has that user as `username` and the user UID as `source_user_uid`. When the discovery step recorded file metadata, the record also has `file`.

A `dscl` command that fails but prints output that Kangal can use adds only a `source_errors` entry.

The record of a `~/Library/Keychains` directory also has `data.uf_datavault_error` when the error is EPERM and Kangal could not read the file flags.

### `collection_status`

The module writes one standard status record as its last record. See [Status record](../output/status-record.md) for the standard fields.

This module adds:

- the fixed query settings: `strategy`, `classes_requested`, `secret_values_requested`, `references_requested`, `persistent_references_requested`, `authentication_ui`, `match_limit` and `search_list`
- the scope limits: `data_protection_keychains_supported`, `data_protection_keychains_reason`, `acl_metadata_supported` and `acl_metadata_reason`
- the discovery result: `user_discovery_complete`, `search_lists_attempted_count`, `search_lists_succeeded_count`, `search_list_errors`, `discovery_errors`, `stores_discovered_count`, `symlinks_discovered_count` and `unsupported_stores_excluded`
- the paths that macOS protects: `data_vaults_excluded` and `protected_by_macos_excluded`. They are present also when they are 0.
- the query result: `stores_queried_count`, `store_errors`, `class_queries_attempted_count`, `class_queries_succeeded_count`, `class_queries_empty_count`, `class_query_errors`, `conversion_errors` and `class_outcomes`
- the record count: `items_emitted`

Each failed class query, failed discovery item, attribute-conversion issue and store integrity issue is also a `source_issues` entry. The kinds are `class_query`, the discovery stage (for example `store_validation`), `attribute_conversion` and `source_integrity`. A search list that Kangal cannot open, read or decode is a `configured_search_list` entry with the preferences file as its path.

The Field reference below describes each field.

## Data formatting

- **Dynamic attributes:** source keys without a reserved prefix keep their names under `data.attributes`. Arrays and dictionaries keep their structure after safe conversion.
  Reserved source keys and non-string keys use wrappers. Conversion failures can leave values unavailable. See the wrapper reference below.
- **Dates:** Core Foundation dates become an object with `value` and UTC `formatted` values. `event_time` prefers `mdat`, then `cdat`, then collection time.
- **Binary attributes:** Kangal emits these as `{"type":"data","length":N,"sha1":"…","raw_value_emitted":false}`. Kangal never emits password data, key material, certificate DER or arbitrary binary bytes.
- **Unknown values:** Kangal traverses arrays and dictionaries recursively. Kangal represents unsupported Core Foundation values and non-string dictionary keys structurally, and adds a `collection_partial` record. The item record then has `evidence_partial: true`.
- **Four-character values:** legacy file-based keychains can return short strings such as `htps`, `genp`, and `priv`. Kangal preserves them exactly. `endpoint.url` expands only a small known protocol set.

### Configured search list

Security.framework reads the user-domain search list from `$HOME/Library/Preferences/com.apple.security.plist` itself. It does not use `cfprefsd` or managed preferences for this file. Kangal reads the same file of each user and applies the same rules.

The Kangal developers found these rules in a test on macOS 26. The test recorded the file calls of `SecKeychainCopyDomainSearchList`. It also compared the Kangal list with `security list-keychains -d user` for many temporary homes.

- **Entries:** each dictionary in `DLDBSearchList` with a string `DbName`, a GUID string and, when present, a numeric `SubserviceType` is one entry. The GUID string must start with a canonical GUID in braces, in the form `{8-4-4-4-12}` hexadecimal digits. Text after the closing brace is permitted. Security.framework ignores other entries. Kangal lists them in `invalid_entries`.
- **Empty list:** an empty `DLDBSearchList` array gives an empty list, and `search_list_source` is `preferences`.
- **Default list:** Security.framework uses its default list in these conditions, and `search_list_source` is then `default`:
    - the file is absent;
    - `DLDBSearchList` is absent or is not an array;
    - `DLDBSearchList` has no valid entry.
- **Default list entries:** the default list is the first `DefaultKeychain` entry. When `DefaultKeychain` is absent, is not an array, or has a first entry that is not valid, the list is `~/Library/Keychains/login.keychain`. This entry is in the list only when that file or `login.keychain-db` exists. An empty `DefaultKeychain` array gives an empty list.
- **Path names:** `~/` at the start of `DbName` is the user home. A path that contains `/Library/Keychains` gets the `-db` name, but not a path that starts with `/Library/Keychains` or `/System/Library/Keychains`. The exception is a path whose old name exists and whose `-db` name does not exist. Security.framework writes `DbName` without `-db`, so `login.keychain` in the file is usually `login.keychain-db` on disk. The result is in `search_list_entries[].resolved_path`.
- **Duplicates:** two entries for the same file, for example `login.keychain` and `login.keychain-db`, are two list entries. Security.framework also shows both.

Kangal does not follow symbolic links in any path component of the file path. A symbolic link is a `read_error`, with `symlink_component_path` and `symlink_target`. A file that is absent is not an error.

Kangal reads and decodes the whole file, with no size limit. A large file cannot hide its entries. The output writer writes a large record as [linked chunk records](../guide/output.md#large-output-records). A file that Kangal cannot open, read or decode increases `search_list_errors`, which sets `partial`. The record then keeps the bytes that Kangal read, if any, and the module uses no configured entry for that user. The filesystem scan of `~/Library/Keychains` still finds the stores in that folder.

Kangal and Security.framework can give different lists in these conditions:

- **Symbolic link:** Security.framework follows a symbolic link to the file or to a folder in its path. Kangal uses no configured entry from that file.
- **File that does not decode, or a file at a folder position in the path:** Security.framework uses its default list. Kangal uses no configured entry for that user.
- **GUID text:** Security.framework also accepts some GUID text that is not canonical. Examples are a `+` sign, a `0x` prefix, and no hyphen between the last two groups. Kangal lists these entries in `invalid_entries` and does not use them.
- **Symbolic links in entry paths:** Security.framework shows the path after it resolves symbolic links, for example `/private/tmp/a.keychain` for `/tmp/a.keychain`. Kangal keeps the configured path in `resolved_path`. The item records of the store give the resolved file.

The record shows the search list on disk. When a process changes its search list only in memory, the record does not show that change.

### Source snapshots and authentication

Kangal opens each discovered file-based keychain read-only, with symlink and identity checks. Kangal creates a mode-`0600` data-and-metadata snapshot inside a mode-`0700` temporary directory. A byte-only copy does not keep the enumeration behaviour of Security.framework.

Kangal checks source identity, timestamps, size, and SHA-1 before and after the query. Before it releases records, Kangal attempts the final checks and the snapshot removal.
After a finalisation error, Kangal can release buffered records with `source_integrity_verified: false`.
It then emits a `collection_error` record and continues with the next store.

Cancellation or a callback error can interrupt this sequence. `source_integrity_verified: false` can mean a cleanup failure or an integrity failure. Kangal never unlocks or modifies the original keychain.

Kangal disables authentication UI with `kSecUseAuthenticationUIFail`. Kangal keeps this deprecated file-keychain control because an out-of-contract `LAContext`-only forced-secret probe displayed password UI and exceeded a 10-second timeout. The native guard also rejects secret and reference requests before it opens a keychain.

Apple specifies that the fail mode returns `errSecInteractionNotAllowed` when authentication would be required.[^4] Such failures become `class_query` records with `evidence_partial: true`. Kangal never prompts. Kangal excludes ACL metadata because its safety proof-of-concept triggered interactive authorisation. Data-protection/iCloud `keychain-2.db` stores are also outside this file-based collection path. Kangal writes an `excluded_entry` record for each one.

## Field reference

### `event_time`

**Source:** Security.framework attributes or source-store observation; `com.apple.security.plist` on `search_list` records

Non-zero `mdat` date, then non-zero `cdat`, then collection time. A `search_list` record uses the modification time of `com.apple.security.plist`, or collection time when Kangal has no stat of the file. Other kinds use collection time. UTC RFC3339.

### `event_time_desc`

**Source:** Security.framework attributes or source-store observation; `com.apple.security.plist` on `search_list` records

`keychain item modification date`, `keychain item creation date`, `collection time (keychain item dates unavailable)`, or `collection time`. On `search_list` records: `com.apple.security.plist modification time; last write of the keychain preferences, not proven to be a search-list change`, or `collection_time (keychain preferences file modification time unavailable)`.

### `source_path`

**Source:** Security.framework attributes or source-store observation; `com.apple.security.plist` on `search_list` records

Original store path, not the snapshot. On `search_list` records: the path of `com.apple.security.plist`. An empty source path can be absent from the JSON, including on status records.

### `data.preferences_present`

**Source:** `com.apple.security.plist`

On `search_list` records: true when the preferences file exists, also as a symbolic link. It is false when the file, or a folder in its path, does not exist. Then `missing_component_path` gives the first path that does not exist. The record does not have this field when Kangal cannot tell. Examples are a folder in the path that is a symbolic link, and a file at a folder position, such as a file at `~/Library/Preferences`.

### `data.missing_component_path`

**Source:** `com.apple.security.plist`

On `search_list` records with `preferences_present: false`: the first path, from the root, that does not exist. It is the file path when only the file is absent.

### `data.preferences`

**Source:** `com.apple.security.plist`

On `search_list` records: the decoded root dictionary with all source keys, for example `DLDBSearchList` and `DefaultKeychain`, and unknown keys. A value that JSON cannot hold is a stand-in: a data value is base64 text, and a NaN or infinite real is text. A date is text in the RFC 3339 form, in UTC. `preferences_values` describes each stand-in, and each date outside years 0–9999. The record does not have this field when the file is absent, or when Kangal cannot open, read or decode the file.

### `data.preferences_values`

**Source:** `com.apple.security.plist`

On `search_list` records: a map from the JSON Pointer of each stand-in value in `preferences` to its details (`value_type`, and `sha1` and `original_length` for bytes, or `error`). The record has this field only when `preferences` has a stand-in value.

### `data.preferences_sha1`

**Source:** `com.apple.security.plist`

On `search_list` records: the SHA-1 of the whole file. The record does not have this field after a failure to open or read the file. After a failure while Kangal reads the open file, it has `preferences_prefix_sha1` instead.

### `data.preferences_prefix_sha1`

**Source:** `com.apple.security.plist`

On `search_list` records after a failure while Kangal reads the open file: the SHA-1 of the bytes that Kangal read before the failure. It is not the SHA-1 of the whole file.

### `data.preferences_original_length`

**Source:** `com.apple.security.plist`

On `search_list` records: the length of the whole file in bytes, as Kangal read it. The record does not have this field after a failure to open or read the file. After a failure while Kangal reads the open file, `file.logical_size` gives the size from `fstat`.

### `data.preferences_base64`

**Source:** `com.apple.security.plist`

On `search_list` records: the bytes that Kangal read, base64-encoded. The record has this field when the file does not decode, after a failure while Kangal reads the open file, or when `plist_normalized` is true.

### `data.parse_error`

**Source:** `com.apple.security.plist`

On `search_list` records: the decode error, or a root that is not a dictionary.

### `data.plist_normalized`

**Source:** `com.apple.security.plist`

On `search_list` records: true when the file decoded only after Kangal repaired a relaxed Apple XML header.

### `data.preferences_truncated`

**Source:** `com.apple.security.plist`

On `search_list` records: true after a failure while Kangal reads the open file, so the record keeps only part of the file. `preferences_base64` has the bytes that Kangal read before the failure, and `preferences_prefix_sha1` is their SHA-1. The record also has `read_error` and `evidence_partial: true`.

### `data.symlink_component_path`

**Source:** `com.apple.security.plist`

On `search_list` records: the path component that is a symbolic link. Kangal did not follow it.

### `data.symlink_target`

**Source:** `com.apple.security.plist`

On `search_list` records: the target of that symbolic link.

### `data.search_list_source`

**Source:** `com.apple.security.plist`

On `search_list` records: `preferences` when the entries come from `DLDBSearchList`, or `default` when Security.framework uses its default list. `search_list_default_reason` gives the reason for `default`. The record does not have this field when Kangal cannot open, read or decode the file. Then Kangal does not know the list, and the record also does not have `search_list_entries`.

### `data.search_list_default_reason`

**Source:** `com.apple.security.plist`

On `search_list` records with `search_list_source: default`: `preferences file absent`, `DLDBSearchList absent`, `DLDBSearchList is <type>, not an array`, or `no valid DLDBSearchList entry`.

### `data.search_list_entries`

**Source:** `com.apple.security.plist`

On `search_list` records: the effective search list, in order, with duplicates. Each entry has `entry_source` (`DLDBSearchList`, `DefaultKeychain` or `login_keychain`), `entry_index` (the position in the source array, not for `login_keychain`), `db_name` (the configured value) and `resolved_path`. `resolved_path` is the path after the `~/` and `-db` rules of [Configured search list](#configured-search-list). Kangal does not resolve symbolic links in it. `resolved_path` is present only for an absolute path. A relative `db_name` is also a `discovery_issue` record.

### `data.invalid_entries`

**Source:** `com.apple.security.plist`

On `search_list` records: the entries that Security.framework ignores, with `entry_source`, `entry_index` and `reason`.

### `data.read_error`

**Source:** `com.apple.security.plist`

On `search_list` records: the error when Kangal cannot open or read the preferences file, for example a symbolic link. The record then has `evidence_partial: true`.

### `data.record_kind`

**Source:** Security.framework attributes or source-store observation; `com.apple.security.plist` on `search_list` records

Derived kind. See Record kinds.

**keychain_item conditions**

A `keychain_item` record does not prove secret access or secret usability.

**collection_status conditions**

A callback failure can prevent the release of the status record. Zero items alone does not prove there are no items. `partial`, the `_errors` and `_skipped` counters, and class outcomes show gaps in collection. A status that is not partial covers API-visible metadata within this module's scope. It does not cover secrets, ACLs, or data-protection stores.

### `data.item_class`

**Source:** Security.framework attributes or source-store observation

Query class name from the class table. Store-wide errors use `all`. Discovery/status records have no class field.

| `item_class` | Security.framework class | Investigative use |
|---|---|---|
| `generic_password` | `kSecClassGenericPassword` | Application/service and account inventory |
| `internet_password` | `kSecClassInternetPassword` | Server, protocol, port, path, and account pivots |
| `certificate` | `kSecClassCertificate` | Certificate subject, issuer, serial, and key identifiers |
| `key` | `kSecClassKey` | Key type, size, class, permanence, and permitted operations |
| `identity` | `kSecClassIdentity` | Certificate/private-key pair presence; Apple defines an identity as a certificate paired with its associated private key[^5] |

### `data.item_index`

**Source:** Security.framework attributes or source-store observation

Zero-based store/class result index on item and conversion-partial records. Not a persistent identifier.

### `data.attributes`

**Source:** Security.framework attributes or source-store observation

Safe conversion of the returned attribute dictionary. Only on item records. Source values can be string, number, boolean, null, array, or object.

| Attribute code | Apple attribute | Meaning |
|---|---|---|
| `class` | `kSecClass` | Item class |
| `acct` | `kSecAttrAccount` | Account name |
| `svce` | `kSecAttrService` | Generic-password service |
| `srvr` | `kSecAttrServer` | Internet-password server |
| `sdmn` | `kSecAttrSecurityDomain` | Security domain |
| `ptcl` | `kSecAttrProtocol` | Network protocol |
| `atyp` | `kSecAttrAuthenticationType` | Authentication scheme |
| `port` | `kSecAttrPort` | Network port |
| `path` | `kSecAttrPath` | Internet-password path |
| `cdat` / `mdat` | creation/modification date | Item timestamps |
| `labl` | `kSecAttrLabel` | Human-readable label |
| `desc` / `icmt` | description/comment | Author-supplied context |
| `crtr` / `type` | creator/type | Four-character creator and type values |
| `invi` / `nega` | invisible/negative | Visibility and password-validity flags |
| `gena` | `kSecAttrGeneric` | Application-defined generic attribute; binary content is summarised, not emitted |
| `ctyp` / `cenc` | certificate type/encoding | Certificate format identifiers |
| `subj` / `issr` | subject/issuer | Encoded certificate names; binary content is summarised |
| `slnr` / `skid` / `pkhh` | serial/subject-key-ID/public-key-hash | Certificate correlation identifiers; binary content is summarised |
| `kcls` | `kSecAttrKeyClass` | Public, private, or symmetric key class |
| `klbl` / `atag` | application label/tag | Application key identifiers; binary content is summarised |
| `bsiz` / `esiz` | key/effective size | Key sizes in bits |
| `perm` | `kSecAttrIsPermanent` | Whether the key is permanent |
| `encr`, `decr`, `drve`, `sign`, `vrfy`, `wrap`, `unwp` | key-usage attributes | Permitted cryptographic operations |

These mappings follow Apple's item-attribute reference.[^6] Source applications control many string values. Use them as pivots. Do not trust them as identity assertions.

### `data.secret_value_requested`

**Source:** Security.framework attributes or source-store observation

Fixed false on each item.

### `data.reference_requested`

**Source:** Security.framework attributes or source-store observation

Fixed false on each item.

### `data.persistent_reference_requested`

**Source:** Security.framework attributes or source-store observation

Fixed false on each item.

### `data.endpoint`

**Source:** Security.framework attributes or source-store observation

Derived Internet-password endpoint. Only when class is `internet_password` and `srvr` is a non-empty string.

### `data.endpoint.server`

**Source:** Security.framework attributes or source-store observation

Source `srvr`. Always in endpoint.

### `data.endpoint.protocol`

**Source:** Security.framework attributes or source-store observation

Source `ptcl`. Kangal does not include this field when empty.

### `data.endpoint.port`

**Source:** Security.framework attributes or source-store observation

Positive source port supported by the integer converter. Otherwise Kangal does not include this field.

### `data.endpoint.path`

**Source:** Security.framework attributes or source-store observation

Source path. Kangal does not include this field when empty.

### `data.endpoint.url`

**Source:** Security.framework attributes or source-store observation

URL from the supported protocol mapping. Kangal does not include this field for unknown protocols. Not proof of a visit or successful authentication.

### `data.attributes.<attribute>`

**Source:** Source artifact

The following relative paths apply inside `data.attributes`, including nested values. They describe Kangal-created objects, not source attributes.
Unsupported values also produce `collection_partial` diagnostics with `attribute_path`, `source_type`, and `message`.

Kangal renames non-string keys to `__kangal_non_string_key_<index>` and stores `key_cf_type_id`, `key`, and `value` in the wrapper.
Source keys beginning with `__kangal_` become `__kangal_escaped_source_key_<index>` with `key` and `value` wrappers.
As a result, these source keys are not literal dictionary keys. A nested conversion failure uses `source_type` and `value_emitted`, not the whole-item marker.

### `data.attributes.<attribute>.value`

**Source:** Security.framework attributes or source-store observation

Date object: JSON timestamp from the Core Foundation date.

Non-string/reserved-key wrapper: converted source value.

### `data.attributes.<attribute>.formatted`

**Source:** Security.framework attributes or source-store observation

Date object: UTC RFC3339Nano timestamp. Kangal includes both date fields.

### `data.attributes.<attribute>.type`

**Source:** Security.framework attributes or source-store observation

Binary object: fixed `data`.

### `data.attributes.<attribute>.length`

**Source:** Security.framework attributes or source-store observation

Binary object: full source byte count.

### `data.attributes.<attribute>.sha1`

**Source:** Security.framework attributes or source-store observation

Binary object: full source byte digest.

### `data.attributes.<attribute>.raw_value_emitted`

**Source:** Security.framework attributes or source-store observation

Binary object: fixed false. Kangal includes all four binary fields.

### `data.attributes.<attribute>.source_type`

**Source:** Security.framework attributes or source-store observation

Unsupported object: `core_foundation`, `unsupported_cf_type`, or a Go type name.

### `data.attributes.<attribute>.value_emitted`

**Source:** Security.framework attributes or source-store observation

Unsupported object: fixed false. The source value is unavailable.

### `data.attributes.<attribute>.cf_type_id`

**Source:** Security.framework attributes or source-store observation

Unsupported Core Foundation object: native type ID. Only with `source_type: unsupported_cf_type`.

### `data.attributes.<attribute>.key_cf_type_id`

**Source:** Security.framework attributes or source-store observation

Non-string dictionary-key wrapper: native key type ID.

### `data.attributes.<attribute>.key`

**Source:** Security.framework attributes or source-store observation

Non-string-key wrapper: converted key. Reserved-source-key wrapper: original key string.

### `data.source_user_uid`

**Source:** Security.framework attributes or source-store observation; `com.apple.security.plist` on `search_list` records

Directory-service UID associated with the store, or with the user on a `search_list` record. A `search_list` record has that user as `username`. Kangal includes this field on items, diagnostics, `excluded_entry` and `search_list` records. It is also on the `collection_error` record of a failed store or of a failed discovery source of one user.

### `data.file`

**Source:** Source-store observation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the configured store path, from its `lstat`. On items, diagnostics, `excluded_entry` records and the `collection_error` record of a failed store. On a `discovery_issue` record and a discovery `collection_error` record, the object is of the path that failed (for example a home directory). `null` when discovery has no metadata. On a `search_list` record, the object is of `com.apple.security.plist`, from the `fstat` of the descriptor that Kangal read, with `sha1` when the read was complete. A `search_list` record has no `file` when the file is absent or Kangal could not open it.

### `data.link_target_file`

**Source:** Source-store observation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the resolved regular file, from a `stat` that follows links (`source: stat`). Its `path` is the safely resolved path. Only when the configured store path is a symbolic link or passes through one. On the same records as `data.file` of a store.

### `data.source_store_aliases`

**Source:** Security.framework attributes or source-store observation

Store aliases on items, store-based diagnostics and the `collection_error` record of a failed store. Not on discovery diagnostics or status.

### `data.source_store_aliases[].path`

**Source:** Security.framework attributes or source-store observation

Original discovery path.

### `data.source_store_aliases[].resolved_path`

**Source:** Security.framework attributes or source-store observation

Resolved store path.

### `data.source_store_aliases[].provenance`

**Source:** Security.framework attributes or source-store observation

Discovery source for this alias.

### `data.source_store_aliases[].is_symlink`

**Source:** Security.framework attributes or source-store observation

Whether this alias is a symlink.

### `data.source_store_aliases[].file`

**Source:** Source-store observation

The [file metadata object](../output/record-schema.md#file-metadata-object) of this alias path, from its `lstat`.

### `data.source_store_aliases[].link_target_file`

**Source:** Source-store observation

The [file metadata object](../output/record-schema.md#file-metadata-object) of the resolved regular file, from a `stat` that follows links (`source: stat`). Only when the alias is a symbolic link or passes through one.

### `data.source_was_symlink`

**Source:** Security.framework attributes or source-store observation

True if any selected alias is a symlink. Only on item records.

### `data.source_discovery_provenance`

**Source:** Security.framework attributes or source-store observation

Discovery sources, such as `configured_search_list` and `filesystem_scan`. On item records and on the `collection_error` record of a failed store.

### `data.source_integrity_verified`

**Source:** Security.framework attributes or source-store observation

Result of finalisation before buffered record release. False can mean integrity or cleanup failure. Kangal includes this field on released `keychain_item` and `class_query` records, and as `false` on a `source_integrity_finalize` `collection_error` record.

### `data.stage`

**Source:** Security.framework attributes or source-store observation

Diagnostic phase on `discovery_issue` and `collection_partial` records: `user_discovery`, `filesystem_discovery`, `store_validation`, `store_discovery`, or `attribute_conversion`.

### `data.discovery_error`

**Source:** Security.framework attributes or source-store observation

Error text on `discovery_issue` records.

### `data.query_error`

**Source:** Security.framework attributes or source-store observation

Error text on `class_query` records.

### `data.evidence_partial`

**Source:** Derived

`true` on a record that keeps only part of its evidence: a `keychain_item` record with an attribute-conversion issue, a `class_query` record and a `discovery_issue` record. Each such record sets `partial` on the status. On a `search_list` record: Kangal could not open or read the preferences file. A `search_list` record with a `parse_error` keeps the whole file, so it does not have `evidence_partial`. `search_list_errors` sets `partial` for these records.

### `data.message`

**Source:** Security.framework attributes or source-store observation

Attribute-conversion detail on `collection_partial` records.

### `data.os_status`

**Source:** Security.framework attributes or source-store observation

Security.framework status on `class_query` records.

### `data.authentication_ui`

**Source:** Security.framework attributes or source-store observation

Fixed `fail` on `class_query` records and status.

### `data.attribute_path`

**Source:** Security.framework attributes or source-store observation

Conversion-partial location in the attribute tree.

### `data.source_type`

**Source:** Security.framework attributes or source-store observation

Conversion-partial source type name.

### `data`

**Source:** Source artifact

Alias identity uses path plus provenance. Two discovery sources for the same path can therefore produce two aliases.

The [record builders and converters](https://github.com/DataDog/kangal/blob/main/internal/modules/system/keychain_items.go) define these fields.
No current live-test inventory is available. This reference uses source and static tests.
The tables use full paths unless they state a container prefix. Kangal includes optional fields only when the stated condition applies.

Known source attribute keys and their meanings follow. Kangal also keeps other source keys after conversion.[^6]

All paths below are directly inside `data` on `collection_status`. Kangal always includes these fields.

Each `data.class_outcomes[]` object contains:

| Outcome | Meaning |
|---|---|
| `success` | Query processing completed with items |
| `success_empty` | Successful query with no items, including `errSecItemNotFound` |
| `error` | Query error or unsuccessful Security.framework status |
| `not_attempted_source_open_failed` | Source preparation failed before this query |
| `not_attempted_context_canceled` | Context cancellation prevented this query |
| `not_attempted_collection_stopped` | A previous store stopped collection before this query |
| `not_processed_context_canceled` | Query returned, but cancellation prevented result processing |
| `partially_processed_context_canceled` | Cancellation interrupted item processing, possibly before the first item |

A query can finish before cancellation prevents buffered record release. As a result, class outcomes and query counts can include items not released in `items_emitted`.
A status that is not partial does not cover secrets, ACLs, or data-protection/iCloud stores.

### `hostname`

**Source:** Security.framework attributes or source-store observation

Collection host name.

### `data.strategy`

**Source:** Security.framework attributes or source-store observation

Fixed `Security.framework SecItemCopyMatching`.

### `data.classes_requested`

**Source:** Security.framework attributes or source-store observation

The five requested class names.

### `data.user_discovery_complete`

**Source:** Security.framework attributes or source-store observation

Structured directory discovery and fallback coverage result.

### `data.search_lists_attempted_count`

**Source:** Security.framework attributes or source-store observation

Users whose search-list preferences Kangal tried to read. When the run is cancelled, this count can be lower than the number of files that Kangal read. It can also include users with no `search_list` record.

### `data.search_lists_succeeded_count`

**Source:** Security.framework attributes or source-store observation

Users whose search list Kangal read, or whose preferences file is absent.

### `data.search_list_errors`

**Source:** Security.framework attributes or source-store observation

Users whose `com.apple.security.plist` Kangal could not open, read or decode. A value above 0 sets `partial`.

### `data.discovery_errors`

**Source:** Security.framework attributes or source-store observation

Discovery issues that are not unsupported stores: `discovery_issue` records and failed discovery sources. A path that macOS protects does not count here. A value above 0 sets `partial`.

### `data.stores_discovered_count`

**Source:** Security.framework attributes or source-store observation

Distinct discovered file stores.

### `data.stores_queried_count`

**Source:** Security.framework attributes or source-store observation

Stores successfully prepared for class queries.

### `data.store_errors`

**Source:** Security.framework attributes or source-store observation

Stores with a source, class query, or finalisation failure. A value above 0 sets `partial`.

### `data.symlinks_discovered_count`

**Source:** Security.framework attributes or source-store observation

Queried stores with at least one symlink alias.

### `data.unsupported_stores_excluded`

**Source:** Security.framework attributes or source-store observation

Unsupported stores that Kangal found and did not query by design. Each one has an `excluded_entry` record. It does not set `partial`.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Derived — keychain discovery paths

Counts of discovery paths that macOS protects: homes, `~/Library/Keychains` directories and data-protection stores. `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. They do not set `partial`. See [`excluded_entry`](#excluded_entry).

### `data.read_error`

**Source:** Derived

The EPERM error of a path that macOS protects, as `<stage>: <error>`. The stage is `lstat` or `list`. Included only on `excluded_entry` records of such a path. See [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects).

### `data.uf_datavault`

**Source:** Filesystem — file flags from the listing of the parent directory

`true` when the protected path has the `UF_DATAVAULT` flag, `false` when it has no flag. `null` when Kangal could not read the file flags. Included only on `excluded_entry` records of a path that macOS protects.

### `data.uf_datavault_error`

**Source:** Derived

Why Kangal could not read the file flags of the path after EPERM. Included on the `excluded_entry` record of a protected path, and on a `~/Library/Keychains` directory `collection_error` record after EPERM, only when the flags lookup failed.

### `data.class_queries_attempted_count`

**Source:** Security.framework attributes or source-store observation

Class queries started.

### `data.class_queries_succeeded_count`

**Source:** Security.framework attributes or source-store observation

Queries completed successfully, including empty results.

### `data.class_queries_empty_count`

**Source:** Security.framework attributes or source-store observation

Successful queries with no items.

### `data.class_query_errors`

**Source:** Security.framework attributes or source-store observation

Class query errors. A value above 0 sets `partial`.

### `data.items_emitted`

**Source:** Security.framework attributes or source-store observation

Item records accepted by the output callback.

### `data.conversion_errors`

**Source:** Security.framework attributes or source-store observation

Conversion issues found during query processing. A value above 0 sets `partial`.

### `data.class_outcomes`

**Source:** Security.framework attributes or source-store observation

Per-store/class processing results. An empty array when none exist.

### `data.secret_values_requested`

**Source:** Security.framework attributes or source-store observation

Fixed false.

### `data.references_requested`

**Source:** Security.framework attributes or source-store observation

Fixed false.

### `data.persistent_references_requested`

**Source:** Security.framework attributes or source-store observation

Fixed false.

### `data.match_limit`

**Source:** Security.framework attributes or source-store observation

Fixed `all`.

### `data.search_list`

**Source:** Security.framework attributes or source-store observation

Fixed `one explicit file-based keychain per query`.

### `data.data_protection_keychains_supported`

**Source:** Security.framework attributes or source-store observation

Fixed false.

### `data.data_protection_keychains_reason`

**Source:** Security.framework attributes or source-store observation

Diagnostic for the excluded `keychain-2.db` collection path.

### `data.acl_metadata_supported`

**Source:** Security.framework attributes or source-store observation

Fixed false.

### `data.acl_metadata_reason`

**Source:** Security.framework attributes or source-store observation

Diagnostic for the excluded ACL collection path.

### `data.class_outcomes[].source_path`

**Source:** Security.framework attributes or source-store observation

Original store path.

### `data.class_outcomes[].source_user_uid`

**Source:** Security.framework attributes or source-store observation

Source user UID.

### `data.class_outcomes[].username`

**Source:** Security.framework attributes or source-store observation

Source username.

### `data.class_outcomes[].item_class`

**Source:** Security.framework attributes or source-store observation

Requested class.

### `data.class_outcomes[].os_status`

**Source:** Security.framework attributes or source-store observation

Query status, or zero when not attempted.

### `data.class_outcomes[].item_count`

**Source:** Security.framework attributes or source-store observation

Items processed for this query, not necessarily released to output.

### `data.class_outcomes[].outcome`

**Source:** Security.framework attributes or source-store observation

Processing outcome from the list below.

### `data.class_outcomes[].message`

**Source:** Security.framework attributes or source-store observation

Error/context diagnostic. Kangal does not include this field when empty.

### `data.attributes.__kangal_item_sanitization_error`

**Source:** Security.framework attributes or source-store observation

Whole-item conversion failure: fixed true. The original item attributes are unavailable.

### `data.attributes.decode_error`

**Source:** Security.framework attributes or source-store observation

Whole-item conversion diagnostic. Kangal includes this field with the whole-item marker.

## Retention period

This page asserts no fixed retention period. Items can remain until a user, application, administrator, synchronisation process or keychain replacement removes them. Treat the output as a point-in-time inventory. If an item is absent in a later collection, that absence does not show when or why the item disappeared.

## Example output

This example uses example identifiers. No current live or fixture provenance record is available for this example.

```json
{
  "module": "keychain_items",
  "category": "system",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "john.doe",
  "collected": "2026-08-11T15:25:01Z",
  "event_time": "2026-08-10T07:06:11Z",
  "event_time_desc": "keychain item modification date",
  "source_path": "/Users/john.doe/Library/Keychains/login.keychain-db",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "keychain_item",
    "item_class": "internet_password",
    "item_index": 0,
    "attributes": {
      "acct": "analyst@example.com",
      "class": "inet",
      "labl": "Example Login",
      "mdat": {
        "value": "2026-08-10T07:06:11Z",
        "formatted": "2026-08-10T07:06:11Z"
      },
      "port": 443,
      "ptcl": "htps",
      "srvr": "login.example.invalid"
    },
    "endpoint": {
      "server": "login.example.invalid",
      "protocol": "htps",
      "port": 443,
      "url": "https://login.example.invalid:443"
    },
    "secret_value_requested": false,
    "reference_requested": false,
    "persistent_reference_requested": false,
    "source_user_uid": 502,
    "file": {
      "access_mask": 420,
      "accessed_time": "2026-08-11T14:47:00Z",
      "accessed_time_raw": "1786459620.000000000",
      "birth_time": null,
      "birth_time_raw": null,
      "changed_time": "2026-08-11T14:47:00Z",
      "changed_time_raw": "1786459620.000000000",
      "device": 16777234,
      "flags": 0,
      "gid": 20,
      "inode": 16112048,
      "link_count": 1,
      "logical_size": 333944,
      "mode": 33188,
      "modified_time": "2026-08-11T14:47:00Z",
      "modified_time_raw": "1786459620.000000000",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "john.doe",
      "path": "/Users/john.doe/Library/Keychains/login.keychain-db",
      "source": "lstat",
      "stat_generation": 0,
      "uid": 502,
      "write_generation": null
    },
    "source_store_aliases": [
      {
        "path": "/Users/john.doe/Library/Keychains/login.keychain-db",
        "resolved_path": "/Users/john.doe/Library/Keychains/login.keychain-db",
        "provenance": "filesystem_scan",
        "is_symlink": false,
        "file": {
          "access_mask": 420,
          "accessed_time": "2026-08-11T14:47:00Z",
          "accessed_time_raw": "1786459620.000000000",
          "birth_time": null,
          "birth_time_raw": null,
          "changed_time": "2026-08-11T14:47:00Z",
          "changed_time_raw": "1786459620.000000000",
          "device": 16777234,
          "flags": 0,
          "gid": 20,
          "inode": 16112048,
          "link_count": 1,
          "logical_size": 333944,
          "mode": 33188,
          "modified_time": "2026-08-11T14:47:00Z",
          "modified_time_raw": "1786459620.000000000",
          "object_type": "regular",
          "owner_group": "staff",
          "owner_user": "john.doe",
          "path": "/Users/john.doe/Library/Keychains/login.keychain-db",
          "source": "lstat",
          "stat_generation": 0,
          "uid": 502,
          "write_generation": null
        }
      }
    ],
    "source_was_symlink": false,
    "source_discovery_provenance": [
      "filesystem_scan"
    ],
    "source_integrity_verified": true
  }
}
```

## References

[^1]: [Apple, Item class keys and values](https://developer.apple.com/documentation/security/item-class-keys-and-values) — the five keychain item classes queried by this module.
[^2]: [Apple, `kSecReturnAttributes`](https://developer.apple.com/documentation/security/ksecreturnattributes) — attribute dictionaries and their unencrypted nature.
[^3]: [Apple, Item return result keys](https://developer.apple.com/documentation/security/item-return-result-keys) — distinction between attributes, actual data, item references, and persistent references.
[^4]: [Apple, `kSecUseAuthenticationUIFail`](https://developer.apple.com/documentation/security/ksecuseauthenticationuifail) — disallows authentication UI and returns an interaction-not-allowed error when authentication is needed.
[^5]: [Apple, `kSecClassIdentity`](https://developer.apple.com/documentation/security/ksecclassidentity) — identity composition and certificate/key relationship.
[^6]: [Apple, Item attribute keys and values](https://developer.apple.com/documentation/security/item-attribute-keys-and-values) — attribute meanings and per-class applicability.
