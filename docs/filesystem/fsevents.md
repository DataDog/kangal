# FSEvents

**Category**: Filesystem<br>
**Evidence type**: Multi-member gzip + binary Disk Log Stream (DLS)<br>
**Default paths**: `/.fseventsd`, `/System/Volumes/Data/.fseventsd`, and `<local-volume-root>/.fseventsd`<br>
**Source code**: `internal/modules/filesystem/fsevents.go`<br>
**Last updated**: 2026-11-27

!!! warning "Large output"
    `fsevents`, `unifiedlogs` and `filesystem_timeline` can write tens of GB.
    Keep compression on (do not use `--no-compression`) or send the output
    with `--tcp`.

## Description

### Evidence context

FSEvents is the macOS log of file and folder changes on each volume. An event shows that a path was created, removed, renamed or modified, or that its permissions, owner or extended attributes changed. The journals keep paths of files that were deleted later, and event identifiers put the changes in order.[^1][^2]

FSEvents journals contain paths, event identifiers and change flags.[^1][^3] They do not identify the user or process, give exact operation times, or prove that a file exists. Changes can be combined, history can be removed, and logging can be disabled.[^1][^2]

### What Kangal collects

Kangal reads journals from live, mounted local volumes. It emits events, source structure and diagnostics without reading the files named by events. Large journals can produce millions of records.

## Record kinds

### `volume_store`

Metadata for a store, a companion entry, a store-open failure, or a failed source with known file metadata. `entry_kind` identifies the shape. A record whose evidence is missing or incomplete has `evidence_partial: true`.

### `gzip_member`

One gzip member from the event-collection pass, with header fields, byte ranges, and completion state.

### `journal_page`

One DLS page with header values and counts. An incomplete or unsupported page can have a page record.

### `fsevent`

One fully parsed event from a supported DLS layout. Its timestamp is the journal modification time, not the operation time.

### `malformed_record`

A gzip, page, or event parse failure, with the available raw evidence. `parser_pass` identifies the read that found it. When the raw bytes are cut at the 4 KiB preview limit, the record has `evidence_partial: true`.

### `unsupported_page`

An unsupported page signature or a declared page size above the parser limit. The parser decodes no events from that page. When the raw bytes are cut at the 4 KiB preview limit, the record has `evidence_partial: true`.

### `excluded_entry`

A candidate store path that the module does not collect by design. The path does not exist, or it is an alias of a store that the module already collected. An alias has the same device and inode. `path` is the path and `reason` tells why. It does not set `partial`.

### `collection_error`

One failed source: a failed mount enumeration, store, store entry, or journal. `source` is the key in `source_errors`: `mount_enumeration`, or the path of the store, entry, or journal. `error` is `<stage>: <error text>`. The stage names the failed operation (see [`data.stage`](#datastage)). When file metadata is available, a `volume_store` record with `entry_kind: source_error` keeps it before the `collection_error` record.

### `collection_status`

The module writes one standard [status record](../output/status-record.md) as its last record, also when the run stops early.

This module adds:

- Discovery: [`store_paths`](#datastore_paths), [`store_candidates_count`](#datastore_candidates_count), [`discovery_errors`](#datadiscovery_errors).
- Stores: [`stores_found_count`](#datastores_found_count), [`stores_absent_excluded`](#datastores_absent_excluded), [`stores_deduplicated_excluded`](#datastores_deduplicated_excluded), [`store_errors`](#datastore_errors), [`store_entries_count`](#datastore_entries_count), [`store_unknown_entries_count`](#datastore_unknown_entries_count).
- Journals: [`journals_found_count`](#datajournals_found_count), [`journals_opened_count`](#datajournals_opened_count), [`journal_errors`](#datajournal_errors), [`journal_changes_count`](#datajournal_changes_count).
- Parsed content: [`gzip_members_emitted`](#datagzip_members_emitted), [`pages_emitted`](#datapages_emitted), [`events_emitted`](#dataevents_emitted), [`malformed_emitted`](#datamalformed_emitted), [`malformed_truncated_skipped`](#datamalformed_truncated_skipped), [`unsupported_pages_emitted`](#dataunsupported_pages_emitted), [`unsupported_pages_truncated_skipped`](#dataunsupported_pages_truncated_skipped), [`uuid_unparsed_count`](#datauuid_unparsed_count), [`invalid_utf8_paths_count`](#datainvalid_utf8_paths_count), [`unknown_flag_emitted`](#dataunknown_flag_emitted), [`date_anchors_count`](#datadate_anchors_count).
- Evidence limits: [`event_time_semantics`](#dataevent_time_semantics), [`actor_attribution`](#dataactor_attribution), [`global_order_guaranteed`](#dataglobal_order_guaranteed), [`note`](#datanote).

Each failed source gets an entry in `source_errors`, under `mount_enumeration` or under the path of the store, store entry, or journal. A deduplicated alias of a store whose directory listing failed partway gets a `source_issues` entry of kind `store_deduplicated_incomplete`. A parser record whose raw bytes are cut gets a `source_issues` entry of kind `malformed_record_raw_truncated` or `unsupported_page_raw_truncated`. A failed symbolic link target read gets a `source_issues` entry of kind `symlink_target`.

## Data formatting

- **Integers:** DLS header and record integers are decoded little-endian. `event_id_hex` preserves each 64-bit event ID as an exact fixed-width string. `dls3_trailing` is one little-endian `uint32`.
- **Flags:** `event_flags` contains the original `uint32`, decoded reason names, decoded object types, and unknown bits as a numeric mask. The numeric values remain authoritative.[^3]
- **Gzip headers:** `header.flags`, `header.mtime`, `header.extra_flags`, and `header.os` preserve the exact source header values as unsigned integers. Optional extra bytes use base64.
- **Binary data:** Diagnostics retain the length and SHA-256 of captured bytes, with a bounded base64 preview when bytes are available. Small captured values can also include `raw_b64`. These are not automatically whole-journal hashes or copies. Invalid UTF-8 path bytes use `length`, uppercase `hex`, and `base64`.
- **Paths:** Valid UTF-8 is emitted unchanged. Invalid UTF-8 is rendered with replacement characters in `path` while the original bytes remain in `path_raw`.
- **Times:** Filesystem times use RFC3339 UTC strings with fractional seconds when available. Approximate dates use `YYYY-MM-DD` and are never marked exact.
- **Traversal:** Stores and journals are deterministic within one run. Records are not globally sorted by event ID across volumes.

## Field reference

### `event_time`

**Source:** Derived — source filesystem metadata or collection clock

For `gzip_member`, `fsevent`, `journal_page`, and parser-diagnostic records, this is the source journal modification time. For store records, it is the store or entry modification time. A `source_error` store record without a modification time uses collection time. For `excluded_entry`, `collection_error`, and `collection_status` records, it is collection time. Kangal never gives it as the FSEvent occurrence time.

### `event_time_desc`

**Source:** Derived

States the exact provenance of `event_time`, including the “not FSEvent occurrence time” warning on journal-derived records.

### `source_path`

**Source:** Live filesystem path

The store, store entry, or journal associated with the record.

### `username`

**Source:** Not available in FSEvents

Always empty for module records. A DLS3 trailing field is not used as actor attribution because its semantics are disputed by existing parsers.[^4][^5]

### `data.record_kind`

**Source:** Derived — emitted shape

One of `volume_store`, `gzip_member`, `journal_page`, `fsevent`, `malformed_record`, `unsupported_page`, `excluded_entry`, `collection_error`, or `collection_status`.

**collection_error conditions**

The affected evidence can be missing even when other stores supply events.

**collection_status conditions**

Its `event_time` is the module start time. Check `partial`, `source_errors`, `discovery_errors`, `store_errors`, `journal_errors`, `malformed_emitted`, `malformed_truncated_skipped`, `unsupported_pages_emitted`, and `unsupported_pages_truncated_skipped` before you interpret zero events. If `events_emitted` is zero and one of those counters is positive, the status includes `note`. Zero counters do not establish complete historical coverage.

### `data.source_type`

**Source:** Derived — source role

Distinguishes `store`, `store_entry`, `dls_page`, and `parser_diagnostic`. It is absent from `gzip_member`, `fsevent`, `excluded_entry`, `collection_error`, and `collection_status`. Use `record_kind` for those records.

**Store and volume provenance**

### `data.volume_root`

**Source:** Derived — parent of `.fseventsd`

Volume root associated with the store. Use it with `volume_uuid` because event IDs are volume-scoped.[^2]

### `data.volume_uuid`

**Source:** `.fseventsd/fseventsd-uuid`

Validated string identifying the FSEvents stream. This is the FSEvents UUID, not a claim that it is the filesystem's volume UUID. A changed FSEvents UUID means stored event IDs must not be treated as belonging to the same continuing stream.[^8]

The field appears on store entries, store summaries, gzip members, events, pages, and parser diagnostics. It is empty if the UUID was absent, unreadable, malformed, or not yet known when the entry was emitted. `store_open_error` omits it because Kangal could not read the companion file. Do not merge unrelated records merely because both have an empty UUID.

### `data.no_log`

**Source:** Presence of `.fseventsd/no_log`

`true` when the marker was listed. Apple documents that this empty marker disables logging for the volume.[^1] This field appears on `store_summary`, `gzip_member`, `fsevent`, `journal_page`, and parser-diagnostic records associated with the store. Store-entry records do not carry it.

### `data.entry_kind`

**Source:** Derived — store entry name

For `volume_store` records, identifies `store_summary`, `store_open_error`, `source_error`, `fseventsd_uuid`, `no_log`, or `unrecognized_entry`. A `source_error` record keeps the file metadata of a failed store, UUID file, or journal; its `read_error` is `<stage>: <error text>`, and a `collection_error` record follows it.

### `data.entries_seen`

**Source:** Derived — verified store directory enumeration

Number of directory entries returned before normal EOF or a surfaced read error.

### `data.journal_candidates`

**Source:** Derived — 16-hex-name regular entries

Number of entries admitted as journal candidates after type and filename checks.

### `data.uuid`

**Source:** `.fseventsd/fseventsd-uuid`

Canonical UUID text when validation succeeds. It appears only on the `volume_store` record whose `entry_kind` is `fseventsd_uuid`; associated records use `volume_uuid`.

### `data.uuid_candidate`

**Source:** Raw UUID-file text, trimmed at its edges

Candidate text retained even when malformed. Check `valid` before using it as a correlation key.

### `data.valid`

**Source:** Derived — UUID syntax and complete-read result

`true` only when the companion file was completely read as UTF-8 and contains one canonical UUID.

**Source filesystem metadata**

### `data.file`

**Source:** `lstat(2)` / `fstatat(2)` / `fstat(2)` of the store, store entry or journal

The [file metadata object](../output/record-schema.md#file-metadata-object) of the record's source file. On `volume_store` records it describes the store directory or the store entry; on `gzip_member`, `journal_page` and parser-diagnostic records it describes the journal. `fsevent` records do not have it: one journal holds thousands of events with the same journal facts, so Kangal writes them once, on the journal's `gzip_member` and `journal_page` records. A journal that Kangal rejected or could not read has no such records; its object is on its `volume_store` record (`entry_kind: source_error`). To see the journal facts of an event, match its `source_path` with those records. The event's `event_time` is the journal modification time. It is metadata of the collected store file, not of the historical file named in an FSEvent.

`source` tells which stat gave the values:

- `fstat`: the opened store directory, `fseventsd-uuid` file or journal. For a journal, `logical_size` is the initial size of the fixed-size, read-only snapshot, and `modified_time` is the top-level `event_time` of every record from that journal.
- `fstatat`: a store entry that Kangal does not open (`no_log`, an unrecognized entry, or a journal or UUID file rejected before the open). The stat does not follow a symbolic link.
- `lstat`: a store path that Kangal could not open, or that is a symbolic link or not a directory.

Anchor discovery and event emission are separate reads of the same journal snapshot. A concurrent same-size, same-mtime in-place rewrite could therefore produce mismatched anchor context; Kangal emits `journal_changed_during_read` when size, modification time, device, or inode changes between the reads. Kangal compares `device` and `inode` to reject source substitution and duplicate stores.

`symlink_target` is the target text of a listed symbolic link; Kangal does not open the target. When Kangal could not read the target text, `symlink_target` is `null` and `symlink_target_error` has the error. Store-entry failures count in `store_errors`; rejected journal symlinks count in `journal_errors`.

`uid`, `gid`, `owner_user` and `owner_group` describe the store file, not the owner of the historical event path or the actor who changed it. The owner names come from the collecting host at collection time and are not proof of historical ownership.

**Journal provenance**

### `data.journal_path`

**Source:** `.fseventsd` journal entry

Absolute journal source path on page and parser-diagnostic records, as a string (the same value as `data.file.path`). The key was `journal_file`; a key that ends in `_file` is a file metadata object, so this path string ends in `_path`. A `fsevent` uses top-level `source_path`. A `gzip_member` uses top-level `source_path` and `data.file.path`.

### `data.journal_name`

**Source:** `.fseventsd` journal entry

Journal filename of 16 hexadecimal digits, on page and parser-diagnostic records. It encodes a journal boundary event ID for the approximate-date heuristic.[^4]

**Source gzip member fields**

These fields appear on `gzip_member`. Kangal emits these records only from the event-collection pass. The collection-status `gzip_members` count therefore equals the number of emitted member records when output completes.

### `data.member_index`

**Source:** Derived — source journal member order

Zero-based gzip member index within one journal.

### `data.compressed_offset`

**Source:** Source gzip byte stream

Zero-based byte offset of the gzip member in the compressed journal.

### `data.compressed_length`

**Source:** Source gzip byte stream

Number of compressed bytes consumed for the gzip member. An incomplete member does not prove that a valid trailer ends at this position.

### `data.decompressed_offset`

**Source:** Derived — continuous decompressed journal stream

Zero-based byte offset in the continuous decompressed journal stream. It gives the position of a gzip member, page or parser diagnostic.

Adjacent gzip members can have the same offset when the first member is empty.

### `data.decompressed_length`

**Source:** Derived — continuous decompressed journal stream

Decompressed byte length of a `gzip_member`. Empty members have length zero. Pages and parser diagnostics do not have this field.

### `data.complete`

**Source:** Derived — source gzip trailer verification or DLS page read result

On `gzip_member`, `true` means that decompression reached and verified the member trailer. `false` means the member ended with a gzip error, including truncation or a bad checksum. On `journal_page`, `true` means that all bytes declared by the DLS page header were available. Neither use certifies complete volume history.

### `data.header`

**Source:** Source gzip header

Decoded gzip header fields. Included on every `gzip_member`; optional header values follow the source flags.

### `data.header.flags`

**Source:** Source gzip FLG byte

Unsigned raw gzip flag byte. It includes optional-field bits and any reserved bits.[^9]

### `data.header.mtime`

**Source:** Source gzip MTIME bytes

Raw little-endian 32-bit gzip modification-time value. Zero means that the gzip header supplies no timestamp.[^9] Do not confuse it with the journal filesystem mtime in top-level `event_time`.

### `data.header.extra_flags`

**Source:** Source gzip XFL byte

Raw compressor-specific extra-flags byte.[^9]

### `data.header.os`

**Source:** Source gzip OS byte

Raw source operating-system identifier from the gzip header.[^9]

### `data.header.extra_b64`

**Source:** Source gzip FEXTRA bytes

Base64 for the complete optional extra field. It is present when the FEXTRA flag is set, including when the field is empty.

### `data.header.name`

**Source:** Source gzip FNAME and FCOMMENT fields

Optional gzip header name and comment text.[^9] A name is source-header metadata. It is not the verified journal path.

**DLS page fields**

### `data.header.comment`

**Source:** Source gzip FNAME and FCOMMENT fields

Optional gzip header name and comment text.[^9] A name is source-header metadata. It is not the verified journal path.

**DLS page fields**

### `data.page_index`

**Source:** Derived — page traversal order

Zero-based page index inside the decompressed journal stream.

### `data.dls_version`

**Source:** DLS magic

Integer `1`, `2`, or `3` for signatures `1SLD`, `2SLD`, or `3SLD`. `0` means Kangal could not identify a supported layout from the signature. It does not identify a specific future version. Such a page gets an `unsupported_page` diagnostic rather than decoded events. A supported signature can also produce `unsupported_page` when its declared size exceeds the parser limit.

### `data.magic`

**Source:** DLS header bytes 0–3

Four-byte page signature rendered as ASCII text, e.g. `1SLD`.[^3]

### `data.unknown_header_value`

**Source:** DLS header bytes 4–7

Numeric value of the DLS header word at bytes 4–7. Its meaning is not known.[^3]

### `data.unknown_header_hex`

**Source:** DLS header bytes 4–7

Hexadecimal form of `data.unknown_header_value`. Its meaning is not known.[^3]

### `data.declared_size`

**Source:** DLS header bytes 8–11

Integer byte count after decoding the little-endian header value, including the 12-byte header.[^3] It appears as a JSON number, for example `4096`, not as undecoded hex bytes.

### `data.available_size`

**Source:** Derived — bytes read for the declared page

Header plus payload bytes actually available. Compare with `declared_size` when `complete` is false.

### `data.events`

**Source:** Derived — page parse count

Number of full events in this page. Do not add this to page counts to estimate filesystem operations.

### `data.malformed_records`

**Source:** Derived — page parse count

Number of malformed or truncated records in this page.

The status can count one source defect twice if both reads find it. Use `parser_pass` to separate the observations. These counts are not unique source defects or missing-event counts. Read the diagnostics before you assess collection coverage.

### `data.record_offset`

**Source:** Derived — decompressed DLS layout

Zero-based byte offset of this event in the full decompressed journal stream. It is not relative to the page or compressed file.

For independent verification, work from a preserved copy of the same journal. Decompress it, then read the half-open range `[record_offset, record_offset + record_length)`. If working from an isolated page, subtract that page's `decompressed_offset` first. Compare the decoded bytes with the event fields. Kangal calculates these positions while parsing; it does not run a second independent verifier or export all original journal bytes. A later live copy may no longer match.

### `data.record_length`

**Source:** Derived — decompressed DLS layout

Byte length of this event, including the path, its NUL terminator and the fixed fields for that DLS version.

### `data.event_id_hex`

**Source:** DLS record 64-bit event identifier

Exact `0x`-prefixed string with 16 uppercase hexadecimal digits. Use it for ordering within one volume stream. It is not a timestamp.[^2][^3] Different volume histories can contain the same ID. A changed stream UUID invalidates continuity with previously stored IDs.[^8]

Group by stream identity before comparing IDs. Preserve host, collection, top-level `source_path`, and `record_offset` as provenance. Kangal does not detect cross-volume or cross-collection ID collisions. Do not deduplicate all output by `event_id_hex` alone, or assume IDs must be consecutive.

### `data.path`

**Source:** DLS NUL-terminated path bytes

Volume-relative path recorded by `fseventsd`. Invalid UTF-8 uses replacement characters only in this display field; consult `path_raw` for exact bytes.

Path of a failed source on `collection_error`, or of an excluded store path on `excluded_entry`. Event paths use the DLS source field documented above.

### `data.path_raw`

**Source:** Raw DLS path bytes

Present only for invalid UTF-8. `data.path_raw.length` is an integer byte count.
`data.path_raw.hex` and `data.path_raw.base64` are strings with the same source bytes.

### `data.path_decode_error`

**Source:** Derived — UTF-8 validation failure

Human-readable **string**, not a boolean. Present only when path bytes are invalid UTF-8. It explains why `path_raw` is present and the display `path` contains replacement characters.

### `data.event_flags`

**Source:** Source DLS event flags

Raw flags and decoded reason/object-type labels. Included on every `fsevent`; unknown bits remain in `unknown_value`.

### `data.event_flags.value`

**Source:** DLS 32-bit flag field

Original little-endian unsigned value. Preserve it when sharing evidence because decoded names can evolve with format research.[^3]

### `data.event_flags.reasons`

**Source:** Derived — canonical FSE bit positions

All known reason bits set: `created`, `removed`, `inode_metadata_modified`, `renamed`, `modified`, `exchange`, `finder_info_modified`, `directory_created`, `permission_changed`, `extended_attribute_modified`, `extended_attribute_removed`, `document_id_created`, `document_revision`, `unmount_pending`, `item_cloned`, `mode_clone`, `truncated_path`, `remote_directory_event`, `last_hardlink_removed`, `mount`, `unmount`, and `end_of_transaction`.[^3][^6]

### `data.event_flags.object_types`

**Source:** Derived — DLS type bits

All known object-type bits set: `hard_link`, `symbolic_link`, `file`, and `directory`.[^3]

### `data.event_flags.unknown_value`

**Source:** Derived — raw flag bits not in the known map

Unknown bits preserved as an unsigned numeric mask. A non-zero value means analysts should rely on the raw masks and may need newer format research.

### `data.node_id`

**Source:** DLS2/DLS3 signed 64-bit node identifier

Filesystem node ID used to correlate records that may refer to the same renamed or deleted object. Omitted for DLS1. Node reuse and volume scope limit attribution.[^3][^5]

### `data.dls3_trailing`

**Source:** DLS3 final 4 bytes

One little-endian unsigned 32-bit value. Existing parsers disagree on its meaning, so Kangal keeps the neutral `dls3_trailing` name.[^4][^5] Do not treat a plausible value, such as `501`, as an actor UID.

**Approximate occurrence bounds**

### `data.approximate_time`

**Source:** Derived — event-ID anchors and journal modification time

Estimated date range and its method, confidence and uncertainty. Included on every `fsevent`; it is not an exact operation time.

Strings containing inclusive UTC calendar dates inferred from the nearest anchor IDs on either side of this event. The range includes the earliest and latest dates retained by either selected anchor. An exact ID match uses only that anchor's date range. With only one neighboring anchor, Kangal uses its date range; with no anchors, it uses the current journal's modification date for both bounds. If dates run backwards between anchors, Kangal orders the dates for display.

For the same ID, dates from recognized paths take precedence over journal modification dates. When those path dates disagree, normalization retains their earliest and latest dates instead of selecting one path. Matching path dates do not cause a conflict.

The method is based on FSEventsParser's date-enrichment approach.[^4] These are estimated dates, not guaranteed bounds. Journal metadata and dated filenames can be changed, and a date in a filename is not an operation timestamp.

### `data.approximate_time.start_date`

**Source:** Derived — neighboring journal mtimes and embedded dated paths

Inclusive lower UTC calendar date of the estimated range. See the derivation and limits in [`data.approximate_time`](#dataapproximate_time).

### `data.approximate_time.end_date`

**Source:** Derived — neighboring journal mtimes and embedded dated paths

Inclusive upper UTC calendar date of the estimated range. See the derivation and limits in [`data.approximate_time`](#dataapproximate_time).

### `data.approximate_time.method`

**Source:** Derived — selected anchors

String naming the evidence used for the estimate, not an event action:

| Method component | Date source |
|---|---|
| `previous_journal_mtime` | Modification date of the preceding journal in numeric filename order, paired with its filename's boundary ID |
| `current_journal_mtime` | Modification date of this journal, paired with its filename's boundary ID; also the fallback when no anchors exist |
| `embedded_dated_path` | Date parsed from a recognized log path on an event with the `created` flag |

If the two selected anchors have different method names, Kangal joins them with `_to_`. For example, `previous_journal_mtime_to_embedded_dated_path` means the lower-ID anchor came from the preceding journal and the upper-ID anchor came from a dated path. If both names match, only one name appears. The method follows ID order even if the dates were reversed for display.

For a successfully opened journal, Kangal uses the modification time from the verified open file. It retains this metadata when the journal supplies a `previous_journal_mtime` anchor to the next journal. It does not revert to the earlier discovery-time modification date.

A journal supplies that anchor only after its read and post-read metadata check succeed. If entry inspection, opening, or identity verification fails, or the post-read check fails or detects a change, Kangal clears the previous-journal anchor. A rejected 16-hex-name entry keeps its place in journal order as a gap; it is not opened or counted as an admitted journal. The next journal can still use its own modification date and recognized dated paths. Kangal does not reuse an older journal's date across the rejected journal. Events already emitted before a post-read failure remain in the output; check the associated diagnostic before using their date estimates.

Recognized dated-path families include `private/var/log/asl/`, `private/var/log/DiagnosticMessages/`, `private/var/log/com.apple.clouddocs.asl/`, `private/var/audit/`, and `mobile/Library/Logs/CrashReporter/DiagnosticLogs/`. Kangal also recognizes `private/var/log/powermanagement/`. It does not use arbitrary dates found anywhere in a path.

### `data.approximate_time.confidence`

**Source:** Derived — anchor class and conflicting path dates

String `low` when a selected anchor contains conflicting path dates. Otherwise, it is `medium` when at least one selected anchor comes from a recognized dated path, or `low` when neither does. This is a collector-assigned category, not a measured probability. A path-derived date can still be misleading or user-controlled.

### `data.approximate_time.conflicting_dates`

**Source:** Derived — conflicting dated paths for the same event ID

Boolean present only as `true` when at least one selected anchor has different recognized path dates for the same ID. The estimate includes the full retained date range and uses `low` confidence. If the field is absent, the selected anchors have no such conflict; this does not prove that all dates in the journal agree. Reversed dates at different IDs do not set this flag.

### `data.approximate_time.uncertainty_days`

**Source:** Derived — FSEventsParser date heuristic

Inclusive calendar-day width from `start_date` through `end_date`, with a minimum of `1` for same-day bounds. This exposes a wide anchor window programmatically; it does not make either bound an exact source timestamp.[^4]

### `data.approximate_time.exact`

**Source:** Derived

Boolean fixed to `false`. It keeps the timing limitation with each exported event, including records separated from this documentation. Analysis tools must not treat a same-day range or `medium` confidence as an exact timestamp.

**Diagnostics and raw evidence**

### `data.parser_pass`

**Source:** Derived — journal read pass

Present on parser diagnostics. `anchor_discovery` identifies the first read, which finds approximate-date anchors. `event_collection` identifies the second read, which emits events and pages. A later successful read does not remove a first-pass diagnostic. The same source defect can produce one diagnostic in each pass.

### `data.stage`

**Source:** Derived — collection or parser operation

Machine-readable parser failure boundary on `malformed_record` and `unsupported_page` records. On `collection_error` records, the stage is the start of `error`, before the first `: `. The mount and store collection stages are `getfsstat` (mount enumeration), `store_lstat`, `store_symlink`, `store_type`, `store_open`, `store_readdir`, `no_log_stat`, and `unrecognized_entry_stat`. The UUID file collection stages are `uuid_lstat`, `uuid_type`, `uuid_open`, `uuid_integrity`, `uuid_read`, `uuid_post_stat`, and `uuid_changed_during_read`. The journal collection stages are `journal_lstat`, `journal_type`, `journal_name`, `journal_open`, `journal_integrity`, `journal_post_stat`, and `journal_changed_during_read`. Parser stages are `gzip_header`, `gzip_stream`, `dls_header`, `page_size`, `page_magic`, `page_payload`, `unparsed_tail`, `record_path`, and `record_suffix`.

### `data.error`

**Source:** Derived — operating-system, gzip, or parser error

Error message for a parser diagnostic. On `collection_error`, it is `<stage>: <error text>`.

### `data.read_error`

**Source:** Derived — operating-system, gzip, or parser error

Read-error message on a `volume_store` record when entry metadata is available but content is not.

### `data.parse_error`

**Source:** Derived — UUID validation

Present on the `fseventsd_uuid` record when the module read the whole UUID file, but the content is not one canonical UUID. The raw bytes stay in `raw_preview_b64`, so this is not an error. The status counts it in [`uuid_unparsed_count`](#datauuid_unparsed_count).

### `data.evidence_partial`

**Source:** Derived — collection result

`true` on a record whose evidence is missing or incomplete. One example is a `volume_store` record of a failed store, UUID file, or journal. Other examples are a store summary with a failed directory listing, and a parser record whose raw bytes stop at the preview limit. The status counts these records in `evidence_partial_emitted`.

### `data.integrity_issues`

**Source:** Derived — no-follow identity checks

List such as `device_changed`, `inode_changed`, `mode_changed`, `uid_changed`, `gid_changed`, `size_changed`, `opened_source_not_regular`, `opened_source_not_directory`, or `source_is_symlink`. The source is not parsed when these checks fail.

### `data.raw_length`

**Source:** Raw UUID or malformed/unsupported bytes

Number of bytes captured by the diagnostic or UUID read.

For DLS diagnostics, the evidence starts at the diagnostic's `decompressed_offset`. UUID evidence refers to bytes read from the companion file.

UUID reads stop after at most 4,097 bytes: the 4 KiB content limit plus one byte to detect an oversized file. An oversized UUID produces a `collection_error` with the `uuid_read` stage. Kangal does not accept it as a stream identity. Its length and hash describe only the captured prefix, not the whole file. The retained UUID text and base64 preview contain at most 4 KiB. The source file size remains in `data.file.logical_size`.

For `gzip_header` and `gzip_stream`, the evidence is the compressed journal from its start. The parser can stop before it reads the whole journal, so Kangal reads the journal again from the same open file, up to the 64 KiB raw diagnostic excerpt limit. Kangal does not read past that limit. A journal of 64 KiB or less is complete: `raw_length` equals `file.logical_size`, `raw_sha256` is the whole-file hash, and `raw_b64` holds all of the journal bytes. A larger journal keeps its first 64 KiB: `raw_length` is 65,536, `raw_sha256` and `raw_b64` cover only those bytes, the record has `evidence_partial: true`, and the status gets a `malformed_record_raw_truncated` issue that gives the number of bytes not read. If that read fails, the values describe only the consumed prefix, the record has `evidence_partial: true`, and the status gets a `malformed_record_raw_truncated` issue with the read error. A zero length means no bytes were captured; it does not prove the source was empty.

For `unparsed_tail`, the evidence starts immediately after a terminal undersized DLS page header. Kangal stops DLS interpretation because no safe next-page boundary is known, but it continues through the source gzip members. The diagnostic hashes the full remaining decompressed span and retains a bounded preview. It does not claim that a valid-looking later page was safely resynchronized or parsed.

### `data.raw_sha256`

**Source:** Raw UUID or malformed/unsupported bytes

Hexadecimal SHA-256 of the bytes counted by [`data.raw_length`](#dataraw_length). This hash has the same capture limits.

### `data.raw_preview_b64`

**Source:** Raw malformed or unsupported bytes

Base64 preview of up to 4 KiB of captured evidence.

A consumer can use `raw_preview_b64` for a bounded display on both small and large diagnostics. On small values it can equal `raw_b64`; on larger values it holds only a prefix. Keep `raw_length` and `raw_sha256` when comparing evidence beyond that prefix.

### `data.raw_preview_length`

**Source:** Raw malformed or unsupported bytes

Number of bytes in the preview. The preview has a limit of 4 KiB.

### `data.raw_preview_truncated`

**Source:** Raw malformed or unsupported bytes

True when the preview is shorter than the captured evidence. Otherwise, Kangal does not include this field. It does not show whether the full journal was read. A `gzip_header` or `gzip_stream` record can have this field and also `raw_b64`.

### `data.raw_b64`

**Source:** Complete malformed or unsupported value

Base64 string for captured bytes when the collector marks them untruncated and they fit the preview. It duplicates `raw_preview_b64` in that case. The two fields serve different uses: bounded display versus extraction of the captured value. Absence means a complete captured-value export is not available.

On a `gzip_header` or `gzip_stream` record, `raw_b64` holds the journal bytes that Kangal read, at most 64 KiB. If `raw_length` is less than `file.logical_size`, `raw_b64` holds only the start of the journal and the record has `evidence_partial: true`.

**Collection status**

These fields are on the `collection_status` record. They describe this module's run, not macOS activity. Count fields are integers. The summary helps identify collection gaps without reading every event. It does not replace individual diagnostics or establish complete historical coverage.

### `data.discovery_errors`

**Source:** Derived — local-mount enumeration failures

Number of errors reported while finding candidate stores. A nonzero value means discovery was incomplete, even if some stores produced events. Collection continues with the paths returned by discovery. Inspect the `collection_error` record with `source: mount_enumeration` for details. A failed enumeration also sets `source_errors["mount_enumeration"]`. If Kangal collected no events, this counter also causes the zero-event `note`.

### `data.store_candidates_count`

**Source:** Derived — fixed paths plus Darwin local-mount snapshot

Number of paths in [`data.store_paths`](#datastore_paths), including absent or inaccessible candidates.

### `data.store_paths`

**Source:** Derived — fixed paths plus Darwin local-mount snapshot

Ordered candidate paths for `.fseventsd` directories, after path deduplication. A candidate can be absent or inaccessible; this list does not prove readable stores.

### `data.stores_found_count`

**Source:** Derived — store discovery

Number of stores opened after identity checks. An existing store that cannot be opened adds an error instead.

### `data.stores_absent_excluded`

**Source:** Derived — store discovery

Number of candidate store paths that do not exist. Each one has an `excluded_entry` record.

### `data.stores_deduplicated_excluded`

**Source:** Derived — store discovery

Number of store aliases left out after device/inode comparison. The first path of the same store supplies its evidence. Each alias has an `excluded_entry` record.

### `data.store_errors`

**Source:** Derived — store and companion failures

Number of store, UUID, or store-entry errors surfaced during collection. A failed store, UUID file, or store entry also has an entry in `source_errors` under its path. A UUID file with valid read but invalid content is not an error; see [`uuid_unparsed_count`](#datauuid_unparsed_count). This includes failed symlink target-text reads. One entry can contribute more than one error, such as a failed target-text read and rejection of a UUID symlink.

### `data.store_entries_count`

**Source:** Derived — directory enumeration

Number of directory entries listed across the collected stores.

### `data.store_unknown_entries_count`

**Source:** Derived — directory enumeration

Number of listed entries with unrecognised names.

Recognized names are `fseventsd-uuid`, `no_log`, and 16-hex-digit journal names. An unexpected `notes.txt`, backup filename, or directory with another name is an unrecognized entry. Kangal emits its metadata as `volume_store` with `entry_kind: unrecognized_entry`; it does not parse the contents. A 16-hex-named entry of the wrong file type instead produces a journal-type diagnostic.

### `data.journals_found_count`

**Source:** Derived — journal admission and safe open

Counts regular files with a 16-hex-digit journal name.

### `data.journals_opened_count`

**Source:** Derived — journal admission and safe open

Counts journals that Kangal opened after the identity check.

### `data.journal_errors`

**Source:** Derived — journal failures and post-read metadata comparison

Counts journal-level errors. This includes journals that changed during the fixed-size snapshot read.

### `data.journal_changes_count`

**Source:** Derived — post-read metadata comparison

Counts journals whose size, modification time, device, or inode changed during the fixed-size snapshot read. Each one also counts in `journal_errors`.

### `data.gzip_members_emitted`

**Source:** Derived — source gzip members emitted during event collection

Integer count of emitted `gzip_member` records. It excludes the anchor-discovery pass. Compare it with record-kind counts to detect incomplete output handling.

### `data.pages_emitted`

**Source:** Derived — emitted supported content

Number of `journal_page` records from the event-collection pass, including unsupported or incomplete pages. Pages and events are different levels of the source hierarchy.

### `data.unsupported_pages_emitted`

**Source:** Derived — parser diagnostics

Number of `unsupported_page` records from both passes that keep all of their raw bytes. These include unknown signatures and declared page sizes above 64 MiB. It does not set `partial`.

This field has the same [two-pass count limits](#datamalformed_emitted).

### `data.unsupported_pages_truncated_skipped`

**Source:** Derived — parser diagnostics

Number of `unsupported_page` records from both passes whose raw bytes are cut at the 4 KiB preview limit. Each one has `evidence_partial: true`. A value above 0 sets `partial`.

This field has the same [two-pass count limits](#datamalformed_emitted).

### `data.invalid_utf8_paths_count`

**Source:** Derived — fidelity warnings

Counts event paths that are not valid UTF-8. Each one keeps its original bytes in `path_raw`.

### `data.unknown_flag_emitted`

**Source:** Derived — fidelity warnings

Counts emitted events with non-zero unknown flag bits.

### `data.date_anchors_count`

**Source:** Derived — per-journal enrichment pass

Integer count of date anchors retained after per-journal normalization, summed across processed journals. Each anchor pairs one ID with an inferred date or a retained range of conflicting path dates for `approximate_time`. Conflicting dates for one ID still count as one anchor. This is not an event count or a list of timestamps. The same boundary can contribute to neighboring journals; do not read this as a count of globally unique dates or as a confidence score.

### `data.event_time_semantics`

**Source:** Derived — evidence limitation

Reminders, present only on `collection_status`, that mtime is not operation time and FSEvents does not identify an actor.

### `data.actor_attribution`

**Source:** Derived — evidence limitation

Reminders, present only on `collection_status`, that mtime is not operation time and FSEvents does not identify an actor.

### `data.events_emitted`

**Source:** Derived — event-collection pass

Number of `fsevent` records from the event-collection pass.

### `data.malformed_emitted`

**Source:** Derived — parser diagnostics

Number of `malformed_record` records from both passes that keep all of their raw bytes. It does not set `partial`.

The status can count one source defect twice if both reads find it. Use `parser_pass` to separate the observations. These counts are not unique source defects or missing-event counts. Read the diagnostics before you assess collection coverage.

### `data.global_order_guaranteed`

**Source:** Derived — traversal contract

Always `false`. Sort downstream by `volume_uuid` and `event_id_hex` when volume-stream ordering is needed.

### `data.malformed_truncated_skipped`

**Source:** Derived — parser diagnostics

Number of `malformed_record` records from both passes whose raw bytes are cut at the 4 KiB preview limit. Each one has `evidence_partial: true`. A value above 0 sets `partial`. It has the same two-pass count limits as [`malformed_emitted`](#datamalformed_emitted).

### `data.uuid_unparsed_count`

**Source:** Derived — UUID validation

Number of UUID files that the module read in full, but whose content is not one canonical UUID. The raw bytes stay on the `fseventsd_uuid` record. It does not set `partial`.

### `data.note`

**Source:** Derived — zero-event failure summary

Present when no events were emitted and errors, malformed records, or unsupported pages explain the result.

### `data`

**Source:** Module output

`data.file`, `data.header`, `data.event_flags`, and `data.approximate_time` are objects.
Their fields and source conditions are listed below. A field for another record kind is not present.

Choose `data.record_kind` before interpreting a field. For example, `data.events` is an integer count on a page record; individual event objects have `record_kind: fsevent`. The reference uses the current output names. It does not introduce aliases such as `events_size` or `malformed_records_count`.

## Retention period

Do not assume a fixed retention window. Apple describes retained history as advisory: changes can be combined, events can be dropped, and root can purge records up to an event ID.[^2] A `no_log` marker disables logging for that volume.[^1] Deleted paths can remain in the retained history.[^1]

**This module cannot determine whether a purge occurred or when the last purge happened from one collection.** It emits no purge record or purge timestamp. Missing IDs alone do not prove deletion of history. A changed FSEvents UUID across independent observations signals a different stream, but does not distinguish purging from reformatting, ID wrap, or other stream changes.[^8]

`journal_changes_count` has a narrower meaning: journal metadata changed while Kangal read it. It is not a historical purge detector. A zero value does not establish uninterrupted retention. To investigate possible history loss, preserve previous collections and compare stream identity and retained ranges with independent host evidence.

## Example output

The event and gzip-member examples come from a privileged collection on 2026-10-06. The run emitted 13,999,020 events from 5,233 journals. It preserved 10,137 complete source gzip members with no boundary, parser, store, or journal errors. The error example comes from an unprivileged run on the same host and date.

Host, collection, stream, and event-path identifiers are anonymized with `jq`. The resulting JSON was validated. In the event example, `record_length` matches the anonymized path: 36 UTF-8 bytes, one NUL byte, and 24 bytes of DLS3 fields, for 61 bytes total.

The `file` object in the event and gzip-member examples is the journal. Its path, `logical_size` and `modified_time` come from the 2026-10-06 run; its other stat values show the shape and are not from that run.

The event preserves one path and the `mount` and `unmount` flags. These flags do not identify the actor or establish a precise sequence of separate operations. The date estimate uses the current journal's modification date. Top-level `event_time` remains the journal's own modification time.

```json
{
  "module": "fsevents",
  "category": "filesystem",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-06T16:18:44.383464Z",
  "event_time": "2026-09-15T09:08:50.398775701Z",
  "event_time_desc": "source journal modification time (not FSEvent occurrence time)",
  "source_path": "/System/Volumes/Data/.fseventsd/00000000191c9fc5",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "approximate_time": {
      "confidence": "low",
      "end_date": "2026-09-15",
      "exact": false,
      "method": "current_journal_mtime",
      "start_date": "2026-09-15",
      "uncertainty_days": 1
    },
    "dls3_trailing": 0,
    "dls_version": 3,
    "event_flags": {
      "object_types": [],
      "reasons": [
        "mount",
        "unmount"
      ],
      "unknown_value": 0,
      "value": 100663296
    },
    "event_id_hex": "0x00000000191C59EE",
    "no_log": false,
    "node_id": 0,
    "page_index": 0,
    "path": "Users/john.doe/Documents/example.txt",
    "record_kind": "fsevent",
    "record_length": 61,
    "record_offset": 12,
    "volume_root": "/System/Volumes/Data",
    "volume_uuid": "0F1E2D3C-4B5A-4697-8788-99AABBCCDDEE"
  }
}
```

This live `gzip_member` is the second member of the same anonymized journal. Its compressed and decompressed offsets start where member 0 ended. `complete: true` means that gzip trailer verification succeeded.

```json
{
  "module": "fsevents",
  "category": "filesystem",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-10-06T16:18:44.383464Z",
  "event_time": "2026-09-15T09:08:50.398775701Z",
  "event_time_desc": "source journal modification time (not FSEvent occurrence time)",
  "source_path": "/System/Volumes/Data/.fseventsd/00000000191c9fc5",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "complete": true,
    "compressed_length": 1975,
    "compressed_offset": 26518,
    "decompressed_length": 12396,
    "decompressed_offset": 262032,
    "file": {
      "access_mask": 384,
      "accessed_time": "2026-10-06T16:18:47.120554032Z",
      "accessed_time_raw": "1791303527.120554032",
      "birth_time": "2026-09-15T09:08:20.155210375Z",
      "birth_time_raw": "1789463300.155210375",
      "changed_time": "2026-09-15T09:08:50.398775701Z",
      "changed_time_raw": "1789463330.398775701",
      "device": 16777231,
      "flags": 0,
      "gid": 0,
      "inode": 84132907,
      "link_count": 1,
      "logical_size": 28493,
      "mode": 33152,
      "modified_time": "2026-09-15T09:08:50.398775701Z",
      "modified_time_raw": "1789463330.398775701",
      "object_type": "regular",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Volumes/Data/.fseventsd/00000000191c9fc5",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "header": {
      "extra_flags": 0,
      "flags": 0,
      "mtime": 0,
      "os": 19
    },
    "member_index": 1,
    "no_log": false,
    "record_kind": "gzip_member",
    "volume_root": "/System/Volumes/Data",
    "volume_uuid": "0F1E2D3C-4B5A-4697-8788-99AABBCCDDEE"
  }
}
```

This `volume_store` record and the `collection_error` after it show the failure shape when the protected Data-volume store is present but inaccessible. The values come from an unprivileged run on 2026-11-24. The `volume_store` record with `entry_kind: store_open_error` keeps the `lstat` file object of the store.

```json
{
  "module": "fsevents",
  "category": "filesystem",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-24T11:44:55.114187Z",
  "event_time": "2026-11-24T11:43:36.582033972Z",
  "event_time_desc": "FSEvents store modification time",
  "source_path": "/System/Volumes/Data/.fseventsd",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "entry_kind": "store_open_error",
    "evidence_partial": true,
    "file": {
      "access_mask": 448,
      "accessed_time": "2026-11-22T03:54:22.637399591Z",
      "accessed_time_raw": "1795319662.637399591",
      "birth_time": "2024-07-01T21:17:29.413061874Z",
      "birth_time_raw": "1719868649.413061874",
      "changed_time": "2026-11-24T11:43:36.582033972Z",
      "changed_time_raw": "1795520616.582033972",
      "device": 16777231,
      "flags": 0,
      "gid": 0,
      "inode": 17043,
      "link_count": 49246,
      "logical_size": 1575872,
      "mode": 16832,
      "modified_time": "2026-11-24T11:43:36.582033972Z",
      "modified_time_raw": "1795520616.582033972",
      "object_type": "directory",
      "owner_group": "wheel",
      "owner_user": "root",
      "path": "/System/Volumes/Data/.fseventsd",
      "source": "lstat",
      "stat_generation": 0,
      "uid": 0,
      "write_generation": null
    },
    "read_error": "open directory /System/Volumes/Data/.fseventsd without following symlinks: permission denied",
    "record_kind": "volume_store",
    "source_type": "store",
    "volume_root": "/System/Volumes/Data"
  }
}
```

```json
{
  "module": "fsevents",
  "category": "filesystem",
  "collection_id": "00000000-0000-4000-8000-000000000001",
  "hostname": "john-mac",
  "username": "",
  "collected": "2026-11-24T11:44:55.114187Z",
  "event_time": "2026-11-24T11:44:55.114187Z",
  "event_time_desc": "collection_time (source error)",
  "source_path": "/System/Volumes/Data/.fseventsd",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "error": "store_open: open directory /System/Volumes/Data/.fseventsd without following symlinks: permission denied",
    "path": "/System/Volumes/Data/.fseventsd",
    "record_kind": "collection_error",
    "source": "/System/Volumes/Data/.fseventsd"
  }
}
```

## References

[^1]: [Apple, File System Event Security](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/FileSystemEventSecurity/FileSystemEventSecurity.html) — root-only per-volume gzip stores, deleted-path persistence, mutable on-disk format, and `no_log`.
[^2]: [Apple, Using the File System Events Framework](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/UsingtheFSEventsFramework/UsingtheFSEventsFramework.html) — per-disk event-ID scope, coalescing, dropped events, purge behavior, and device UUID interpretation.
[^3]: [libyal, MacOS File System Events Disk Log Stream format](https://github.com/libyal/dtformats/blob/main/documentation/MacOS%20File%20System%20Events%20Disk%20Log%20Stream%20format.asciidoc) — multi-member gzip, little-endian DLS1/DLS2 headers, event layouts, and flag values.
[^4]: [David Cowen and contributors, FSEventsParser v4.1](https://github.com/dlcowen/FSEventsParser/blob/master/FSEParser_V4.1.py) — DLS1–DLS3 parsing, output fields, journal filenames, and approximate-date enrichment.
[^5]: [Yogesh Khatri, mac_apt FSEvents plugin](https://github.com/ydkhatri/mac_apt/blob/master/plugins/fsevents.py) — independent little-endian DLS1–DLS3 layouts and neutral `Log_Unknown` DLS3 field.
[^6]: [Apple XNU, `bsd/sys/fsevents.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fsevents.h) — canonical event constants and mode-bit semantics.
[^8]: [Apple, FSEventsCopyUUIDForDevice](https://developer.apple.com/documentation/coreservices/1444453-fseventscopyuuidfordevice) — event-stream UUID changes and invalidation of previously stored event IDs.
[^9]: [RFC 1952, GZIP file format specification](https://www.rfc-editor.org/rfc/rfc1952) — gzip member boundaries, fixed header bytes, optional header fields, and trailer verification.
