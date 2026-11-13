---
new: true
---
# Keychain Items

**Category**: System<br>
**Evidence type**: Security.framework item attributes + filesystem metadata<br>
**Default paths**: Per-user Security.framework configured search-list paths, with `~/Library/Keychains/*.keychain-db` and `~/Library/Keychains/*.keychain` as filesystem fallbacks<br>
**Source code**: `internal/modules/system/keychain_items.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

Keychain metadata can identify accounts, services, certificates and key capabilities.[^1] It does not prove secret usability, theft or exfiltration.

### What Kangal collects

Kangal requests attributes for five item classes through Security.framework.[^2][^3] It does not request secret data or references, and it rejects results with secret-data or reference keys. Binary attributes have length and digest metadata, without raw bytes.

## Record kinds

### `keychain_item`

One API-visible item attribute dictionary from one store and class. Binary attributes contain summaries, not raw bytes.

### `collection_error`

A discovery, source, query, or finalisation error. Use `stage`, the diagnostic, and the status counters to identify missing evidence.

### `collection_partial`

An unsupported store or an attribute-conversion issue. A parent item can exist while some source values are unavailable.

### `collection_status`

Final counters and class outcomes. Kangal attempts this record on cancellation and source-finalisation failure when output stays usable.

## Data formatting

- **Dynamic attributes:** source keys without a reserved prefix keep their names under `data.attributes`. Arrays and dictionaries keep their structure after safe conversion.
  Reserved source keys and non-string keys use wrappers. Conversion failures can leave values unavailable. See the wrapper reference below.
- **Dates:** Core Foundation dates become an object with `value` and UTC `formatted` values. `event_time` prefers `mdat`, then `cdat`, then collection time.
- **Binary attributes:** emitted as `{"type":"data","length":N,"sha1":"…","raw_value_emitted":false}`. Password data, key material, certificate DER, and arbitrary binary bytes are never emitted.
- **Unknown values:** arrays and dictionaries are traversed recursively. Unsupported Core Foundation values and non-string dictionary keys are represented structurally and accompanied by a `collection_partial` record.
- **Four-character values:** legacy file-based keychains can return short strings such as `htps`, `genp`, and `priv`. Kangal preserves them exactly. `endpoint.url` expands only a small known protocol set.

### Source snapshots and authentication

Each discovered file-based keychain is opened read-only with symlink and identity checks. Kangal creates a mode-`0600` data-and-metadata snapshot inside a mode-`0700` temporary directory because a byte-only copy does not preserve Security.framework enumeration behavior.

Kangal checks source identity, timestamps, size, and SHA-1 before and after the query. It attempts final checks and snapshot removal before record release.
After a finalisation error, Kangal can release buffered records with `source_integrity_verified: false`.
It then emits an error and status and stops later stores.

Cancellation or a callback error can interrupt this sequence. False can mean a cleanup failure or an integrity failure. The original keychain is never unlocked or modified.

Authentication UI is disabled with `kSecUseAuthenticationUIFail`. Kangal retains this deprecated file-keychain control because an out-of-contract `LAContext`-only forced-secret probe displayed password UI and exceeded a 10-second timeout. The native guard also rejects secret and reference requests before it opens a keychain.

Apple specifies that the fail mode returns `errSecInteractionNotAllowed` when authentication would be required.[^4] Such failures become `collection_error` records; Kangal never prompts. ACL metadata is excluded because its safety proof-of-concept triggered interactive authorization. Data-protection/iCloud `keychain-2.db` stores are also outside this file-based collection path and are surfaced as unsupported partial evidence.

## Field reference

### `event_time`

**Source:** Security.framework attributes or source-store observation

Non-zero `mdat` date, then non-zero `cdat`, then collection time. Other kinds use collection time. UTC RFC3339.

### `event_time_desc`

**Source:** Security.framework attributes or source-store observation

`keychain item modification date`, `keychain item creation date`, `collection time (keychain item dates unavailable)`, or `collection time`.

### `source_path`

**Source:** Security.framework attributes or source-store observation

Original store path, not the snapshot. Empty source paths can be missing from JSON, including status records.

### `data.record_kind`

**Source:** Security.framework attributes or source-store observation

Derived kind. See Record kinds.

**keychain_item conditions**

This does not prove secret access or secret usability.

**collection_status conditions**

A callback failure can prevent its release. Zero items alone does not prove there are no items. `api_visible_metadata_complete`, errors, and class outcomes show gaps in collection. Completeness covers API-visible metadata within this module's scope, not secrets, ACLs, or excluded stores.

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
| `gena` | `kSecAttrGeneric` | Application-defined generic attribute; binary content is summarized, not emitted |
| `ctyp` / `cenc` | certificate type/encoding | Certificate format identifiers |
| `subj` / `issr` | subject/issuer | Encoded certificate names; binary content is summarized |
| `slnr` / `skid` / `pkhh` | serial/subject-key-ID/public-key-hash | Certificate correlation identifiers; binary content is summarized |
| `kcls` | `kSecAttrKeyClass` | Public, private, or symmetric key class |
| `klbl` / `atag` | application label/tag | Application key identifiers; binary content is summarized |
| `bsiz` / `esiz` | key/effective size | Key sizes in bits |
| `perm` | `kSecAttrIsPermanent` | Whether the key is permanent |
| `encr`, `decr`, `drve`, `sign`, `vrfy`, `wrap`, `unwp` | key-usage attributes | Permitted cryptographic operations |

These mappings follow Apple's item-attribute reference.[^6] Source applications control many string values; treat them as pivots, not trusted identity assertions.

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
Thus, these source keys are not literal dictionary keys. A nested conversion failure uses `source_type` and `value_emitted`, not the whole-item marker.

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

**Source:** Security.framework attributes or source-store observation

Directory-service UID associated with the store. Kangal includes this field on items and diagnostics.

### `data.source_store_metadata`

**Source:** Security.framework attributes or source-store observation

Discovered filesystem metadata on items and diagnostics. Can be null when discovery has no metadata.

### `data.source_store_aliases`

**Source:** Security.framework attributes or source-store observation

Store aliases on items and store-based diagnostics. Not on discovery diagnostics or status.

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

### `data.source_store_aliases[].metadata`

**Source:** Security.framework attributes or source-store observation

Filesystem metadata for this alias. Kangal includes all five alias keys.

### `data.source_was_symlink`

**Source:** Security.framework attributes or source-store observation

True if any selected alias is a symlink. Only on item records.

### `data.source_discovery_provenance`

**Source:** Security.framework attributes or source-store observation

Discovery sources, such as `configured_search_list` and `filesystem_scan`. On items and source-open errors.

### `data.source_integrity_verified`

**Source:** Security.framework attributes or source-store observation

Result of finalisation before buffered record release. False can mean integrity or cleanup failure. Kangal includes this field on released buffered records and finalisation errors.

### `data.stage`

**Source:** Security.framework attributes or source-store observation

Diagnostic phase: `user_discovery`, `configured_search_list`, `filesystem_discovery`, `store_validation`, `store_discovery`, `source_open`, `source_integrity_finalize`, `sec_item_copy_matching`, or `attribute_conversion`.

### `data.error`

**Source:** Security.framework attributes or source-store observation

Error detail on query/source/finalisation errors.

### `data.message`

**Source:** Security.framework attributes or source-store observation

Discovery diagnostic or attribute-conversion detail.

### `data.os_status`

**Source:** Security.framework attributes or source-store observation

Security.framework status on query errors.

### `data.authentication_ui`

**Source:** Security.framework attributes or source-store observation

Fixed `fail` on query errors and status.

Fixed `fail`.

### `data.integrity_issues`

**Source:** Security.framework attributes or source-store observation

Source-open mismatches. Always on source-open errors, including null when no specific issue is available.

### `data.attribute_path`

**Source:** Security.framework attributes or source-store observation

Conversion-partial location in the attribute tree.

### `data.source_type`

**Source:** Security.framework attributes or source-store observation

Conversion-partial source type name.

### `data`

**Source:** Source artifact

The metadata table below applies to `data.source_store_metadata`, each `data.source_store_aliases[].metadata`, and their `resolved_target` objects.

All metadata keys except the stated optional keys occur when a metadata object is available.
Alias identity uses path plus provenance. Two discovery sources for the same path can therefore produce two aliases.

The [record builders and converters](https://github.com/DataDog/kangal/blob/main/internal/modules/system/keychain_items.go) define these fields.
No current live-test inventory is available. This reference uses source and static tests.
The tables use full paths unless they state a container prefix. Kangal includes optional fields only when the stated condition applies.

Known source attribute keys and their meanings follow. Kangal also keeps other source keys after conversion.[^6]

All paths below are directly inside `data` on `collection_status`. Kangal always includes these fields, including empty strings or null arrays where stated.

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

A query can finish before cancellation prevents buffered record release. Thus, class outcomes and query counts can include items not released in `items_emitted`.
Completeness does not extend to secrets, ACLs, or data-protection/iCloud stores.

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

### `data.configured_search_lists_attempted`

**Source:** Security.framework attributes or source-store observation

Per-user search-list requests attempted.

### `data.configured_search_lists_succeeded`

**Source:** Security.framework attributes or source-store observation

Successful search-list requests.

### `data.configured_search_lists_failed`

**Source:** Security.framework attributes or source-store observation

Failed search-list requests.

### `data.discovery_errors`

**Source:** Security.framework attributes or source-store observation

Non-unsupported discovery issues processed.

### `data.stores_discovered`

**Source:** Security.framework attributes or source-store observation

Distinct discovered file stores.

### `data.stores_queried`

**Source:** Security.framework attributes or source-store observation

Stores successfully prepared for class queries.

### `data.stores_failed`

**Source:** Security.framework attributes or source-store observation

Stores with a source, query, or finalisation failure.

### `data.symlinks_discovered`

**Source:** Security.framework attributes or source-store observation

Queried stores with at least one symlink alias.

### `data.unsupported_stores`

**Source:** Security.framework attributes or source-store observation

Unsupported discovery issues processed.

### `data.class_queries_attempted`

**Source:** Security.framework attributes or source-store observation

Class queries started.

### `data.class_queries_succeeded`

**Source:** Security.framework attributes or source-store observation

Queries completed successfully, including empty results.

### `data.class_queries_empty`

**Source:** Security.framework attributes or source-store observation

Successful queries with no items.

### `data.class_queries_failed`

**Source:** Security.framework attributes or source-store observation

Class query errors.

### `data.items_emitted`

**Source:** Security.framework attributes or source-store observation

Item records accepted by the output callback.

### `data.conversion_issues`

**Source:** Security.framework attributes or source-store observation

Conversion issues found during query processing.

### `data.partial_records_emitted`

**Source:** Security.framework attributes or source-store observation

Partial records accepted by the output callback.

### `data.error_records_emitted`

**Source:** Security.framework attributes or source-store observation

Error records accepted by the output callback.

### `data.context_error`

**Source:** Security.framework attributes or source-store observation

Context error, or empty after collection completes.

### `data.class_outcomes`

**Source:** Security.framework attributes or source-store observation

Per-store/class processing results. Null when none exist.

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

### `data.api_visible_metadata_complete`

**Source:** Security.framework attributes or source-store observation

Overall in-scope result. False for discovery, unsupported-store, source, query, conversion, or cancellation gaps, or no stores.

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

### `data.source_store_metadata.path`

**Source:** Security.framework attributes or source-store observation

Filesystem path.

### `data.source_store_metadata.resolved_target.path`

**Source:** Security.framework attributes or source-store observation

Filesystem path.

### `data.source_store_aliases[].metadata.path`

**Source:** Security.framework attributes or source-store observation

Filesystem path.

### `data.source_store_aliases[].metadata.resolved_target.path`

**Source:** Security.framework attributes or source-store observation

Filesystem path.

### `data.source_store_metadata.mode`

**Source:** Security.framework attributes or source-store observation

Permission bits in octal.

### `data.source_store_metadata.resolved_target.mode`

**Source:** Security.framework attributes or source-store observation

Permission bits in octal.

### `data.source_store_aliases[].metadata.mode`

**Source:** Security.framework attributes or source-store observation

Permission bits in octal.

### `data.source_store_aliases[].metadata.resolved_target.mode`

**Source:** Security.framework attributes or source-store observation

Permission bits in octal.

### `data.source_store_metadata.size`

**Source:** Security.framework attributes or source-store observation

File byte count.

### `data.source_store_metadata.resolved_target.size`

**Source:** Security.framework attributes or source-store observation

File byte count.

### `data.source_store_aliases[].metadata.size`

**Source:** Security.framework attributes or source-store observation

File byte count.

### `data.source_store_aliases[].metadata.resolved_target.size`

**Source:** Security.framework attributes or source-store observation

File byte count.

### `data.source_store_metadata.mod_time`

**Source:** Security.framework attributes or source-store observation

UTC RFC3339Nano modification time.

### `data.source_store_metadata.resolved_target.mod_time`

**Source:** Security.framework attributes or source-store observation

UTC RFC3339Nano modification time.

### `data.source_store_aliases[].metadata.mod_time`

**Source:** Security.framework attributes or source-store observation

UTC RFC3339Nano modification time.

### `data.source_store_aliases[].metadata.resolved_target.mod_time`

**Source:** Security.framework attributes or source-store observation

UTC RFC3339Nano modification time.

### `data.source_store_metadata.uid`

**Source:** Security.framework attributes or source-store observation

Owner UID.

### `data.source_store_metadata.resolved_target.uid`

**Source:** Security.framework attributes or source-store observation

Owner UID.

### `data.source_store_aliases[].metadata.uid`

**Source:** Security.framework attributes or source-store observation

Owner UID.

### `data.source_store_aliases[].metadata.resolved_target.uid`

**Source:** Security.framework attributes or source-store observation

Owner UID.

### `data.source_store_metadata.gid`

**Source:** Security.framework attributes or source-store observation

Owner GID.

### `data.source_store_metadata.resolved_target.gid`

**Source:** Security.framework attributes or source-store observation

Owner GID.

### `data.source_store_aliases[].metadata.gid`

**Source:** Security.framework attributes or source-store observation

Owner GID.

### `data.source_store_aliases[].metadata.resolved_target.gid`

**Source:** Security.framework attributes or source-store observation

Owner GID.

### `data.source_store_metadata.hostname`

**Source:** Collection host, through `os.Hostname()`

Collection host name; empty if the hostname lookup fails. Kangal includes this field when `data.source_store_metadata` contains filesystem metadata.
This value does not identify the file owner or an actor.

### `data.source_store_metadata.resolved_target.hostname`

**Source:** Collection host, through `os.Hostname()`

Collection host name; empty if the hostname lookup fails. Kangal includes this field when the source metadata has a `resolved_target` object.
This value does not identify the file owner or an actor.

### `data.source_store_aliases[].metadata.hostname`

**Source:** Collection host, through `os.Hostname()`

Collection host name; empty if the hostname lookup fails. Kangal includes this field in the filesystem metadata for each store alias.
This value does not identify the file owner or an actor.

### `data.source_store_aliases[].metadata.resolved_target.hostname`

**Source:** Collection host, through `os.Hostname()`

Collection host name; empty if the hostname lookup fails. Kangal includes this field when the alias metadata has a `resolved_target` object.
This value does not identify the file owner or an actor.

### `data.source_store_metadata.owner_user`

**Source:** Security.framework attributes or source-store observation

Resolved owner name, or empty string.

### `data.source_store_metadata.resolved_target.owner_user`

**Source:** Security.framework attributes or source-store observation

Resolved owner name, or empty string.

### `data.source_store_aliases[].metadata.owner_user`

**Source:** Security.framework attributes or source-store observation

Resolved owner name, or empty string.

### `data.source_store_aliases[].metadata.resolved_target.owner_user`

**Source:** Security.framework attributes or source-store observation

Resolved owner name, or empty string.

### `data.source_store_metadata.owner_group`

**Source:** Security.framework attributes or source-store observation

Resolved group name, or empty string.

### `data.source_store_metadata.resolved_target.owner_group`

**Source:** Security.framework attributes or source-store observation

Resolved group name, or empty string.

### `data.source_store_aliases[].metadata.owner_group`

**Source:** Security.framework attributes or source-store observation

Resolved group name, or empty string.

### `data.source_store_aliases[].metadata.resolved_target.owner_group`

**Source:** Security.framework attributes or source-store observation

Resolved group name, or empty string.

### `data.source_store_metadata.birth_time`

**Source:** Security.framework attributes or source-store observation

Positive birth time in UTC RFC3339Nano. Otherwise Kangal does not include this field.

### `data.source_store_metadata.resolved_target.birth_time`

**Source:** Security.framework attributes or source-store observation

Positive birth time in UTC RFC3339Nano. Otherwise Kangal does not include this field.

### `data.source_store_aliases[].metadata.birth_time`

**Source:** Security.framework attributes or source-store observation

Positive birth time in UTC RFC3339Nano. Otherwise Kangal does not include this field.

### `data.source_store_aliases[].metadata.resolved_target.birth_time`

**Source:** Security.framework attributes or source-store observation

Positive birth time in UTC RFC3339Nano. Otherwise Kangal does not include this field.

### `data.source_store_metadata.symlink_target`

**Source:** Security.framework attributes or source-store observation

Readlink target when available. Otherwise Kangal does not include this field.

### `data.source_store_metadata.resolved_target.symlink_target`

**Source:** Security.framework attributes or source-store observation

Readlink target when available. Otherwise Kangal does not include this field.

### `data.source_store_aliases[].metadata.symlink_target`

**Source:** Security.framework attributes or source-store observation

Readlink target when available. Otherwise Kangal does not include this field.

### `data.source_store_aliases[].metadata.resolved_target.symlink_target`

**Source:** Security.framework attributes or source-store observation

Readlink target when available. Otherwise Kangal does not include this field.

### `data.source_store_metadata.resolved_path`

**Source:** Security.framework attributes or source-store observation

Safely resolved regular-file path. Only on symlink source metadata.

### `data.source_store_metadata.resolved_target.resolved_path`

**Source:** Security.framework attributes or source-store observation

Safely resolved regular-file path. Only on symlink source metadata.

### `data.source_store_aliases[].metadata.resolved_path`

**Source:** Security.framework attributes or source-store observation

Safely resolved regular-file path. Only on symlink source metadata.

### `data.source_store_aliases[].metadata.resolved_target.resolved_path`

**Source:** Security.framework attributes or source-store observation

Safely resolved regular-file path. Only on symlink source metadata.

### `data.source_store_metadata.resolved_target`

**Source:** Security.framework attributes or source-store observation

Metadata of that regular file. Only on symlink source metadata.

### `data.source_store_metadata.resolved_target.resolved_target`

**Source:** Security.framework attributes or source-store observation

Metadata of that regular file. Only on symlink source metadata.

### `data.source_store_aliases[].metadata.resolved_target`

**Source:** Security.framework attributes or source-store observation

Metadata of that regular file. Only on symlink source metadata.

### `data.source_store_aliases[].metadata.resolved_target.resolved_target`

**Source:** Security.framework attributes or source-store observation

Metadata of that regular file. Only on symlink source metadata.

### `data.attributes.__kangal_item_sanitization_error`

**Source:** Security.framework attributes or source-store observation

Whole-item conversion failure: fixed true. The original item attributes are unavailable.

### `data.attributes.decode_error`

**Source:** Security.framework attributes or source-store observation

Whole-item conversion diagnostic. Kangal includes this field with the whole-item marker.

## Retention period

No fixed retention period is asserted. Items can remain until a user, application, administrator, synchronization process, or keychain replacement removes them. Treat the output as a point-in-time inventory; absence in a later collection does not establish when or why an item disappeared.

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
    "source_store_metadata": {
      "path": "/Users/john.doe/Library/Keychains/login.keychain-db",
      "mode": "0644",
      "size": 333944,
      "mod_time": "2026-08-11T14:47:00Z",
      "uid": 502,
      "gid": 20,
      "owner_user": "john.doe",
      "owner_group": "staff",
      "hostname": "john-mac"
    },
    "source_store_aliases": [
      {
        "path": "/Users/john.doe/Library/Keychains/login.keychain-db",
        "resolved_path": "/Users/john.doe/Library/Keychains/login.keychain-db",
        "provenance": "filesystem_scan",
        "is_symlink": false,
        "metadata": {
          "path": "/Users/john.doe/Library/Keychains/login.keychain-db",
          "mode": "0644",
          "size": 333944,
          "mod_time": "2026-08-11T14:47:00Z",
          "uid": 502,
          "gid": 20,
          "owner_user": "john.doe",
          "owner_group": "staff",
          "hostname": "john-mac"
        }
      }
    ],
    "source_was_symlink": false,
    "source_discovery_provenance": ["filesystem_scan"],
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
