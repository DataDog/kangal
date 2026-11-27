# Connected Devices

**Category**: System<br>
**Evidence type**: Live system state — `system_profiler` (displays/audio/Thunderbolt) + `ioreg` (USB); plus the windowserver display-history plist and retained unified-log physical-device lifecycle events<br>
**Default paths**: CLIs `system_profiler` / `ioreg`; shared `/usr/bin/log show`; `/Library/Preferences/com.apple.windowserver.displays.plist` and every resolved user's `~/Library/Preferences/ByHost/com.apple.windowserver.displays.*.plist`<br>
**Source code**: `internal/modules/system/connected_devices.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Device observations can show current attachment, saved display history or retained-log activity. Historical records do not prove current attachment, and live state does not give a full connection history.

### What Kangal collects

Kangal collects displays, audio devices, Thunderbolt buses, USB devices, saved WindowServer data and relevant Unified Logs. It keeps source failures so missing data is visible.

**Known limitation:** Kangal opens the `ByHost` directory and each plist without following a symlink at the last path component only. Kangal does not detect a symlink in a parent directory of that path. The planned fix opens each path one component at a time relative to a directory descriptor (`openat`).

## Record kinds

### `display`

One live display observation.

### `display_adapter`

One live GPU observation.

### `display_history`

One saved WindowServer display-history summary.

### `display_history_mappings`

One saved WindowServer mapping value.

### `display_history_display`

One display from saved WindowServer data.

### `display_history_identity`

One display identity from saved WindowServer data.

### `display_history_set`

One display set from saved WindowServer data.

### `display_history_config`

One display configuration from saved WindowServer data.

### `audio_device`

One live audio device observation.

### `audio_device_filtered`

One live audio device observation that is not included in plugged-device evidence. The record is kept in output.

### `thunderbolt_bus`

One live Thunderbolt bus observation.

### `usb_device`

One live USB device observation.

### `device_log_event`

One matched retained-log entry.

### `device_log_stream_trailer`

One focused-query summary.

### `malformed_entry`

A source value has an unexpected shape. The record keeps the complete value and does not set `partial`. Only a log line that the Unified Log provider cut has `evidence_partial: true`. `event_time` is the collection time, also for a display-history value.

### `source_evidence`

The evidence that the module holds for a failed source: the raw command output, or the metadata and the raw bytes of a display-history plist. The record has `source`, `stage` when known, and the raw or file fields. It comes right before the `collection_error` record of the same source. When a display-history plist read fails, the record keeps the bytes read before the error and has `evidence_partial: true`.

### `excluded_entry`

A path that macOS protects also gets an `excluded_entry` record. Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects) after EPERM in these steps:

- The no-follow `lstat` of a home in home discovery. `data.path` is the home, and `data.read_error` is `lstat: <error>`.
- The listing of the `ByHost` directory of a home. `data.path` is the directory, and `data.read_error` is `read_dir: <error>`. Kangal checks only a failed open. A listing that fails after the open stays a failure. When Kangal cannot read the file flags of the path and the home has the `UF_DATAVAULT` flag, `data.path` is the home.

A path with the `UF_DATAVAULT` flag is a data vault. Its `data.reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it", and it counts in `data_vaults_excluded`. A path with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS. Its `data.reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it", and it counts in `protected_by_macos_excluded`.

The record also has `data.uf_datavault`. When Kangal could not read the file flags, `data.uf_datavault` is `null` and the record has `data.uf_datavault_error`. `username` is the account of the home, when the directory service gives one. Such a path does not set `partial`. It has no `collection_error` record, no `source_errors` entry and no `home_unreadable` issue. In all other cases, EPERM stays a failure and sets `partial`. When Kangal could not read the file flags, the failure record then has `data.uf_datavault_error`.

### `collection_error`

One whole source that failed. This does not mean the source contained no devices. The record has the standard shape: `source`, `error` and an optional `path`. The `error` text starts with the stage. The source is one of these:

- `system_profiler`, with the data type in the stage, for example `SPDisplaysDataType decode: …`
- `ioreg`
- a display-history plist path or a `ByHost` directory path
- `dscl` or `/Users`, for a failed home-discovery source. The `dscl` stage is `exec`, `deadline` or `decode`.
- `unified_log`, with the stage `consume`, for a shared-handle `Consume` error

A command that fails but prints output that Kangal can decode adds only a `source_errors` entry, and the module parses the output.

### `collection_status`

The module writes one standard status record as its last record. See [Status record](../output/status-record.md) for the standard fields, [Unified Log status keys](../output/status-record.md#unified-log-status-keys) for the shared Unified Log fields and [Home discovery](../output/coverage.md#home-discovery) for the home discovery fields.

This module adds:

- the live and history counts: `displays_emitted`, `display_adapters_emitted`, `display_history_emitted`, `audio_emitted`, `audio_excluded`, `audio_excluded_by_scope`, `thunderbolt_emitted`, `usb_emitted` and `display_history_homes_excluded`
- the retained-log counts: `device_log_events_emitted`, `lines_read_count`, `events_returned_count`, `events_excluded` and `trailers_emitted`
- the malformed counts: `malformed_emitted` and `malformed_truncated_skipped`
- `device_log_filter_version`, `device_log_source_combined` and `note`
- `system_profiler_stderr`: a map from each `system_profiler` data type to the full stderr of its run. Kangal keeps the stderr on success and on failure. When the stderr is not valid UTF-8, the bytes are in `system_profiler_stderr_base64`.
- `ioreg_stderr`: the full stderr of the `ioreg` run, on success and on failure. When the stderr is not valid UTF-8, the bytes are in `ioreg_stderr_base64`.
- issue kind `stderr`: one line of stderr from a `system_profiler` or `ioreg` run that succeeded. This issue does not set `partial`.
- the classification fields `evidence_scope`, `connection_scope`, `physical_external` and `plugged_external`, with diagnostic values
- `data_vaults_excluded` and `protected_by_macos_excluded`: homes and `ByHost` directories that macOS protects. Each one is also an `excluded_entry` record. They are present when home discovery ran, also when they are 0, and they do not set `partial`.

Each failed source has an entry in `source_errors`, keyed by its path or by the command name (`system_profiler`, `ioreg`). A failed shared `log show` uses `unified_log` and the text `<phase>: <error>`. A shared-handle `Consume` error uses `unified_log` and the text `consume: <error>`. An unavailable shared handle uses `unified_log` and the text `acquire: <error>`, and the module then stops with termination `failed`. A failed home-discovery source uses `dscl` or `/Users`.

The Field reference below describes the fields that this module adds.

## Data formatting

- **system_profiler:** `-json` decoded into `map[string]any`; every field preserved verbatim; nested binary base64-encoded.
- **ioreg:** `-a` XML plist decoded with `howett.net/plist`; `<data>` base64-encoded.
- In decoded plist values, a NaN or infinite real, or a date outside the years 0-9999, is kept as text (for example `NaN`), so the record encodes.
- **windowserver plist / device log:** plist decoded with `howett.net/plist`;
  display-history data is normalized into semantic records. The shared provider
  parses each Unified Log NDJSON line once with `json.Number` precision. The module
  filters its routed candidates and keeps the full decoded entry in
  `event_fields`. A focused-only query can emit its summary as
  `device_log_stream_trailer`. A broad shared trailer is source-global and is
  not emitted as a focused device trailer.
- The module emits each record whole. The output writer splits a record that is too large for one line. See [large output records](../guide/output.md#large-output-records).
- A malformed log line keeps its retained bytes in `raw_base64`, with its original length and SHA-1.
- A `source_evidence` record keeps the whole raw output in `raw_b64`, with `raw_length` and `raw_sha1`.

**Collection scope**

`connected_devices` collects physically attached peripherals on a Mac. It
covers **live state**, **historical display evidence**, and retained
**physical-device lifecycle events**. It answers what is attached now, what
display hardware was attached before, and which recent plug/unplug events macOS
still retains. The module owns its live-state and plist parsing. It consumes its
retained-log candidates from the collection-scoped Unified Log provider.

The module uses source-specific evidence rather than treating every source as the same kind of "connected device" signal:

1. **Live inventory answers what is attached now.** `system_profiler` and `ioreg` records are current-state observations. These are the only records that can set `plugged_external: true`, because they describe devices present at collection time.
2. **WindowServer display history answers what display configurations and UUIDs macOS has saved before.** The display-history plists are historical/persisted state. They are good for display UUIDs, saved layout and resolution context, and identity tuples. They do not prove alone that a display is attached now. They do not give precise attach or detach timestamps.
3. **Retained Unified Log entries answer when lifecycle events happened.** Unified Log rows provide timestamped hotplug/configuration/identity evidence when macOS still retains the relevant log entries. They are timeline evidence, not a complete inventory.
4. **Correlation is explicit and conservative.** A retained-log display event can give the human name or EDID-like tuple (`vendor_id`, `product_id`, `serial_number`). The WindowServer plist can give only a UUID and layout. The module keeps both and promotes fields where possible. It does not invent a UUID-to-log-event mapping unless the source gives enough information.

For example, an external display connected over USB-C may appear as:

- a live `display` record if still attached at collection time;
- a `display_history_display` and `display_history_config` entry with a historical display UUID, saved layout, and `historical_external_candidate: true`;
- a `device_log_event` sequence with hotplug in/out timestamps, display id, display name, EDID-like vendor/product/serial fields, and configuration-save scope if the Unified Log retained those rows.

**Live state:**

- **Displays** — `system_profiler SPDisplaysDataType`:[^1] EDID identity (serial number, product/vendor id), connection type, resolution. A capture/adapter dongle presents a distinctive or spoofed EDID here.
- **Audio devices** — `SPAudioDataType`: transport and manufacturer for cabled or docked external audio endpoints. The module emits display, USB and HDMI audio as plugged endpoints. Built-in, Bluetooth, virtual and other non-plugged audio rows are emitted as filtered rows. Analysts can see what the plugged-device view excludes.
- **Thunderbolt / USB4** — `SPThunderboltDataType`: bus topology and attached-device identity.
- **USB devices** — `ioreg -a -r -c IOUSBHostDevice -l`:[^2] vendor/product ids, serial, speed. Read from the IORegistry because `system_profiler SPUSBDataType` is empty on Apple Silicon.

**Historical and retained evidence:**

- **Display history** — `com.apple.windowserver.displays.plist` (the system plist plus every **resolved** user's per-host `ByHost` variant, discovered via the shared home enumeration). The module parses observed Apple windowserver keys such as `DisplayUUIDMappings_v3.UsedUUIDs`, UUID→identity mappings and saved configuration sets. These keys are private implementation details, not stable public API.

    User homes come from [shared home discovery](../output/coverage.md#home-discovery). Failed sources have `collection_error` records and `source_errors` entries. The status fields describe other discovery results.

    Kangal reads only an allowlist of homes that it treats as local: homes under `/Users/`, plus the root homes `/var/root` and `/private/var/root`. The same paths under `/System/Volumes/Data` are also local. The comparison is case-sensitive. Kangal does not verify the locality of other homes, so it does not read them. The status record counts these homes in `display_history_homes_excluded`, but it does not name them. An excluded home does not set `partial`.

    Treat a display UUID as a strong correlation key across hosts and time, not standalone proof of one physical monitor. Corroborate it with serial, vendor/product, identity tuple, saved resolution/layout, and retained-log lifecycle context. Emitted as concise semantic records: source summary, display rows, identity mapping rows, display-set metadata, and one row per saved display configuration. Identity-backed historical rows are marked as `historical_external_candidate: true` and `physical_external: true`, but remain `plugged_external: false`.

- **Device attach/detach (unified log)** — a bounded stream of retained local
  log candidates whose messages indicate USB, Thunderbolt/USB4,
  display/EDID/HDMI/DisplayPort, or physical audio lifecycle events.[^3]

  The orchestrator takes one collection-start snapshot and starts one
  `/usr/bin/log show --style ndjson --info --debug` process. The macOS `log`
  command accepts a whole-second `--end` value. Kangal therefore uses the first
  whole second that does not precede the snapshot. This fixed boundary can be
  less than one second after the exact snapshot. It avoids loss from the
  snapshot's fractional second.

  If this is the only selected Unified Log interest, the command also uses the
  physical-device candidate predicate. If `unifiedlogs` is selected, the
  command is broad. If another focused interest is selected, the command uses
  an OR-combined predicate. For a broad or combined command, the provider
  applies the same field-scoped candidate rules after one central JSON decode. The module then applies its stricter relevance
  filter. Bluetooth discovery and wireless colocation evidence belong to the
  wireless module, not this one.

  Matched records are emitted as `device_log_event` with the full decoded entry.
  Unrelated candidates are counted and are not emitted. The
  provider uses `HOME=/var/empty`, so a user `.logrc` cannot change the query.
  Focused and broad queries have no provider-specific timeout. They run until
  `log show` finishes or the collection context is canceled by the caller.
  Each module has a fixed-capacity queue. If this module finishes its five live
  and plist sources more slowly than Unified Log candidates arrive, bounded
  back-pressure can pause the one log process. It cannot create an unbounded
  result set. **Access:** requires the privileges needed to read the unified log
  (root in practice). **Retention:** limited to the on-device store.

Each source runs and fails independently: a hard source failure emits a `collection_error` record and the others still run. If the shared `log show` fails in any phase, routed retained-log records are kept. The failure is recorded only in `collection_status.source_errors.unified_log`, not as a `collection_error`. A shared-handle Consume error emits a `collection_error` with the source `unified_log`. The orchestrator also marks each module that required the failed shared source as failed in the final collection statistics. Live records use the collection time as `event_time`. Display-history semantic records use the source plist's mtime. Display-history integrity, read and decode errors and display-history `malformed_entry` records use the collection time. The error records keep the plist metadata, with its mtime, in `data.file` when it is available. `device_log_event` records use the log entry's own timestamp. One trailing `collection_status` record summarises per-source counts on every exit. On cancellation, the module returns the context cause. The status record does not reach output when the callback rejects records.

## Field reference

### `data.record_kind`

**Source:** Device source observation or Kangal derivation

Kangal record kind and classification. Included on each record.

The value is one of the record kinds below. `"display_adapter"` is the GPU parent, always emitted per GPU. `"display_history"` is one summary per display-history plist. `"audio_device_filtered"` keeps non-plugged audio rows with `filter_reason`.

`"display"`, `"display_adapter"`, `"display_history"`, `"display_history_mappings"`, `"display_history_display"`, `"display_history_identity"`, `"display_history_set"`, `"display_history_config"`, `"audio_device"`, `"audio_device_filtered"`, `"thunderbolt_bus"`, `"usb_device"`, `"device_log_event"`, `"device_log_stream_trailer"`, `"malformed_entry"`, `"source_evidence"`, `"excluded_entry"`, `"collection_error"`, or `"collection_status"`. See the source-specific fields for diagnostic record contents.

### `data.evidence_scope`

**Source:** Device source observation or Kangal derivation

Kangal record kind and classification. Included on each record.

Every record carries classification fields so analysts can separate current plugged endpoints from historical context and collection diagnostics without reverse-engineering each source:

- **data.evidence_scope** — `current_live_state`, `historical`, `retained_log`, or `diagnostic`.
- **data.connection_scope** — `plugged_external`, `wireless_external`, `built_in`, `virtual`, `host_adapter`, `bus_controller`, `historical`, `retained_log_event`, `diagnostic`, or `unknown`.
- **data.physical_external** — `true` when the record is for a physical device outside the Mac. Bluetooth audio rows from live audio inventory are kept as `audio_device_filtered` but are not plugged-device evidence; wireless colocation belongs to the wireless investigation lane.
- **data.plugged_external** — `true` only when live state supports a cabled or docked external endpoint. Examples are a USB device, an external display, or display/USB/HDMI audio. It is `false` for Bluetooth, virtual devices, built-in hardware, Thunderbolt bus controller rows, display-history rows, retained-log rows, and diagnostics.
- **data.historical_external_candidate** — included on display-history rows when a WindowServer identity tuple maps a historical display UUID. This is persisted historical evidence for an external display candidate, not proof of current attachment.

For the current plugged endpoint list, use `data.evidence_scope == "current_live_state" AND data.plugged_external == true` and restrict `data.record_kind` to `display`, `audio_device`, or `usb_device`. For previous display evidence, use `data.evidence_scope == "historical"` with `data.historical_external_candidate == true` or `data.contains_external_candidate == true`. Keep historical rows, retained-log rows, and diagnostic rows when reconstructing device context, timeline, or collection fullness.

### `data.connection_scope`

**Source:** Device source observation or Kangal derivation

Kangal record kind and classification. Included on each record.

### `data.physical_external`

**Source:** Device source observation or Kangal derivation

Kangal physical/plugged classification. Included on each record; historical candidates do not prove current attachment.

### `data.plugged_external`

**Source:** Device source observation or Kangal derivation

Kangal physical/plugged classification. Included on each record; historical candidates do not prove current attachment.

### `data.gpu`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.display_name`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.name`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.serial_number`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.product_id`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.vendor_id`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.connection_type`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.resolution`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.pixels`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.display_type`

**Source:** Device source observation or Kangal derivation

Live display source fields and normalised aliases. Not included when the source cannot supply the value. `gpu` and `display_name` can be empty.

### `data.display_id`

**Source:** Device source observation or Kangal derivation

Live display ID is a string; retained-log display ID is an integer. Not included when unavailable.

### `data.manufactured_week`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.manufactured_year`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.ambient_brightness_enabled`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.main`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.mirror`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.online`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.rotation`

**Source:** Device source observation or Kangal derivation

Normalised live display state or date. Week/year can also come from retained logs. Not included when unavailable.

### `data.display_fields`

**Source:** Device source observation or Kangal derivation

Verbatim display object or GPU object without `spdisplays_ndrvs`. Other source keys are kept verbatim. Binary values use base64.

- **data.display_name / name**, **data.gpu** — display and GPU context (`name` is the osquery-style alias; `display_name` is retained for compatibility).
- **data.serial_number / product_id / vendor_id** — EDID identity. **data.display_id**, **data.manufactured_week / manufactured_year**, **data.pixels**, **data.resolution**, **data.connection_type**, **data.display_type**.
- External-display classification uses `connection_type` / `display_type` when macOS provides them, then falls back to current online EDID identity. AirPlay, Sidecar, wireless, and explicit virtual-display rows are not treated as plugged physical endpoints. Some physical external monitors are reported without explicit connection fields.
- **data.ambient_brightness_enabled / main / mirror / online / rotation** — normalized integer display state fields when included in `system_profiler`.
- **data.display_fields** — full verbatim ndrv object (`_spdisplays_displayID`, `-week`/`-year`, `_spdisplays_pixels`, `spdisplays_main`/`mirror`/`online`, `spdisplays_display_type`, `spdisplays_ambient_brightness`, future keys).
- **data.gpu_fields** (adapter) — the verbatim GPU object minus `spdisplays_ndrvs` (`spdisplays_vendor`, `sppci_model`/`bus`/`cores`, `spdisplays_mtlgpufamilysupport`, …).

### `data.gpu_fields`

**Source:** Device source observation or Kangal derivation

Verbatim display object or GPU object without `spdisplays_ndrvs`. Other source keys are kept verbatim. Binary values use base64.

### `data.top_level_keys`

**Source:** Device source observation or Kangal derivation

Sorted root keys from the WindowServer plist. Included on `display_history`.

### `data.sets`

**Source:** Device source observation or Kangal derivation

Sorted names of configuration sets that contain this display UUID. Included on `display_history_display`.

### `data.display_uuids`

**Source:** Device source observation or Kangal derivation

Non-empty string UUIDs from dictionary entries in this configuration’s `DisplayConfig` array. Included on `display_history_config` when that array can be decoded.

### `data.external_candidate_display_uuids`

**Source:** Device source observation or Kangal derivation

Configuration display UUIDs with a non-empty identity in the history inventory. Included only when this list is non-empty.

### `data.display_count`

**Source:** Device source observation or Kangal derivation

Number of inventory displays on `display_history`, or decoded display dictionaries on `display_history_config`.

### `data.set_count`

**Source:** Device source observation or Kangal derivation

Number of configuration sets in the history inventory. Included on `display_history`.

### `data.config_count`

**Source:** Device source observation or Kangal derivation

Number of configurations: across all sets on `display_history`, for one display on `display_history_display`, or in one `display_history_set`.

### `data.identity_count`

**Source:** Device source observation or Kangal derivation

Number of decoded mapping identities. Included on `display_history`.

### `data.file`

**Source:** `fstat` of the opened display-history plist, or its `lstat` when the open failed

The [file metadata object](../output/record-schema.md#file-metadata-object) of the display-history plist. `source` is `fstat` after the module opened the plist, or `lstat` when it refused or failed before the open completed (for example a symbolic link or a directory). Included on the `display_history` summary and on display-history `source_evidence` records when the module has a stat.

### `data.config_index`

**Source:** Device source observation or Kangal derivation

Zero-based configuration index within its set. Included on `display_history_config`.

### `data.metadata_fields`

**Source:** Device source observation or Kangal derivation

History root fields other than `DisplayUUIDMappings_v3`, `DisplayAnyUserSets` and `DisplaySets`. Source keys are kept verbatim.

### `data.set_fields`

**Source:** Device source observation or Kangal derivation

Set fields other than `Configs`, with source keys kept verbatim. Included on `display_history_set`.

### `data.mapping_fields`

**Source:** Device source observation or Kangal derivation

Encoded source `DisplayUUIDMappings_v3` value on `display_history_mappings`. It keeps unknown keys and unexpected scalar values.

### `data.config_fields`

**Source:** Device source observation or Kangal derivation

Encoded source configuration value on `display_history_config`. It keeps unknown keys and unexpected scalar values.

### `data.entry_key`

**Source:** Device source observation or Kangal derivation

Source mapping key for a `display_history_identity` record.

### `data.identity`

**Source:** Device source observation or Kangal derivation

Decoded identity string on `display_history_identity`; it can be empty. Included on `display_history_display` only when an identity is available.

### `data.display_uuid`

**Source:** Device source observation or Kangal derivation

Display UUID from the history inventory. Included on `display_history_display` and `display_history_identity`.

### `data.set_name`

**Source:** Device source observation or Kangal derivation

Source set name on `display_history_set` and `display_history_config`.

### `data.identity_tuple`

**Source:** Device source observation or Kangal derivation

Complete `UUIDEntryMap` tuple, including other source values.

### `data.tuple_index`

**Source:** Device source observation or Kangal derivation

Source tuple element 2 on an identity record, when the tuple has at least three elements. Kangal keeps null.

### `data.config_version`

**Source:** Device source observation or Kangal derivation

Non-null source `ConfigVersion` value. Its source type is kept; it is not forced to an integer.

### `data.default_config_version`

**Source:** Device source observation or Kangal derivation

Non-null source `DefaultConfigVersion` value. Its source type is kept; it is not forced to an integer.

### `data.seen_in_used_uuids`

**Source:** Device source observation or Kangal derivation

History UUID membership or identity-backed candidate flag. Candidate flags are not included unless true.

### `data.historical_external_candidate`

**Source:** Device source observation or Kangal derivation

History UUID membership or identity-backed candidate flag. Candidate flags are not included unless true.

### `data.contains_external_candidate`

**Source:** Device source observation or Kangal derivation

History UUID membership or identity-backed candidate flag. Candidate flags are not included unless true.

### `data.displays`

**Source:** Device source observation or Kangal derivation

History summary/display configuration rows. Known row keys are documented below.

- **`display_history`** — source-level summary: `top_level_keys`, `display_count`, `displays`, `set_count`, `config_count`, `identity_count`, `metadata_fields`, and `file`. The nested `displays` summary includes `historical_external_candidate: true` when a UUID has a mapped identity.
- **`display_history_display`** — one row per UUID seen in `UsedUUIDs` or display configs: `display_uuid`, `identity` when mapped, `historical_external_candidate` when identity-backed, `seen_in_used_uuids`, `config_count`, and `sets`.
- **`display_history_identity`** — one row per `UUIDEntryMap` tuple: `entry_key`, `identity`, `display_uuid`, `historical_external_candidate` when identity-backed, `tuple_index`, and `identity_tuple`.
- **`display_history_set`** — non-`Configs` fields from `DisplayAnyUserSets` or `DisplaySets`, such as `Underscan`, `Version`, and future keys.
- **`display_history_config`** — one row per saved config, with full `config_fields`. The promoted fields are `config_version`, `default_config_version`, `display_count`, `display_uuids`, `contains_external_candidate` and `external_candidate_display_uuids`. Each display can have `display_uuid`, `identity`, `historical_external_candidate`, `master_uuid`, `rotation`, `current_info` and `unmirror_info`.
- Display-history rows use the source plist's mtime as `event_time`, so they indicate when the persisted display configuration file last changed. They do not provide precise connect/disconnect times.
- Display-history `source_evidence` records may include **data.file** and **data.integrity_issues** when the plist exists but cannot be trusted or decoded.

### `data.displays[].display_uuid`

**Source:** Device source observation or Kangal derivation

Summary UUIDs are strings. Configuration rows keep non-null source `UUID` values without type conversion. Kangal does not include this key for missing or null configuration values.

### `data.displays[].identity`

**Source:** Device source observation or Kangal derivation

Mapped identity. Kangal includes this key only when a mapped identity is available.

### `data.displays[].seen_in_used_uuids`

**Source:** Device source observation or Kangal derivation

Summary membership; candidate flag is included only for a mapped identity.

### `data.displays[].historical_external_candidate`

**Source:** Device source observation or Kangal derivation

Summary membership; candidate flag is included only for a mapped identity.

### `data.displays[].config_count`

**Source:** Device source observation or Kangal derivation

Summary configuration count.

### `data.displays[].sets`

**Source:** Device source observation or Kangal derivation

Summary set names.

### `data.displays[].master_uuid`

**Source:** Device source observation or Kangal derivation

Configuration row source values from `MasterUUID`, `Rotation`, `CurrentInfo`, and `UnmirrorInfo`. Included only for non-null source values.

### `data.displays[].rotation`

**Source:** Device source observation or Kangal derivation

Configuration row source values from `MasterUUID`, `Rotation`, `CurrentInfo`, and `UnmirrorInfo`. Included only for non-null source values.

### `data.displays[].current_info`

**Source:** Device source observation or Kangal derivation

Configuration row source values from `MasterUUID`, `Rotation`, `CurrentInfo`, and `UnmirrorInfo`. Included only for non-null source values.

### `data.displays[].unmirror_info`

**Source:** Device source observation or Kangal derivation

Configuration row source values from `MasterUUID`, `Rotation`, `CurrentInfo`, and `UnmirrorInfo`. Included only for non-null source values.

### `data.transport`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.manufacturer`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.device_name`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.group_name`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.bus_name`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.vendor_name`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.domain_uuid`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.filter_reason`

**Source:** Device source observation or Kangal derivation

Audio or Thunderbolt names, transport, group, identity, or filter reason. `vendor_name` on USB instead keeps its source JSON type.

### `data.group_fields`

**Source:** Device source observation or Kangal derivation

Audio group without `_items`, or full Thunderbolt bus. Other source keys are kept verbatim.

### `data.bus_fields`

**Source:** Device source observation or Kangal derivation

Audio group without `_items`, or full Thunderbolt bus. Other source keys are kept verbatim.

- **data.vendor_name / device_name / domain_uuid**, **data.bus_name**, **data.bus_fields** (verbatim, incl. `receptacle_N_tag` state).

### `data.device_fields`

**Source:** Device source observation or Kangal derivation

Complete audio or USB object. Source keys are kept verbatim.

- **data.transport / manufacturer / device_name**, **data.device_fields** (full verbatim device object).
- **data.group_name / group_fields** — the parent group's `_name` and its non-`_items` keys, carried on each child so no group-level field is lost.
- Cabled or docked external endpoints are emitted as `audio_device` with `plugged_external: true`.
- Built-in, Bluetooth, virtual, and otherwise non-plugged rows are emitted as `audio_device_filtered` with `plugged_external: false` and `filter_reason: non_plugged_audio_device`. They are kept for collection transparency but should not be included in the current plugged endpoint list.

- **Compatibility/promoted fields:** **data.vendor_name / product_name / serial_number / id_vendor / id_product**, **data.device_name**.
- **Normalised osquery-style fields:** **data.vendor / model / serial**, **data.vendor_id / model_id**, **data.usb_address / usb_port**, **data.version**, **data.class / subclass / protocol** and **data.removable**. `vendor_id` and `model_id` are zero-padded hex from `idVendor` and `idProduct`. `version` is the decoded BCD `bcdDevice`. `removable` is `0` for `non-removable=yes`, otherwise `1`.
- **data.interface_count / interface_classes** — Kangal-derived count of immediate `IORegistryEntryChildren` objects whose `IOObjectClass` is exactly `IOUSBHostInterface`, plus one descriptor summary for each counted interface. Each summary contains the available `class`, `subclass`, and `protocol` values from `bInterfaceClass`, `bInterfaceSubClass`, and `bInterfaceProtocol`. The values use the same decimal-string format as the device-level class fields. Both fields are not included when the child array is not included or has no matching interface. A counted interface can have an empty or partial summary when its descriptor values are not included or cannot be normalized.
- `IORegistryEntryChildren` can have an unexpected shape that is not an array. Then Kangal emits a `malformed_entry` diagnostic with the original value. It still emits the `usb_device` with its full `device_fields`.
- **data.device_fields** — full verbatim IORegistry entry, including `IORegistryEntryChildren` and `IOCFPlugInTypes`. Interface promotion does not change or remove `IORegistryEntryChildren`.

### `data.product_name`

**Source:** Device source observation or Kangal derivation

USB source values copied without type conversion. Non-null values only. USB `vendor_name` and `serial_number` use the same source-type rule.

### `data.id_vendor`

**Source:** Device source observation or Kangal derivation

USB source values copied without type conversion. Non-null values only. USB `vendor_name` and `serial_number` use the same source-type rule.

### `data.id_product`

**Source:** Device source observation or Kangal derivation

USB source values copied without type conversion. Non-null values only. USB `vendor_name` and `serial_number` use the same source-type rule.

### `data.vendor`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.model`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.serial`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.model_id`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.version`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.class`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.subclass`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.protocol`

**Source:** Device source observation or Kangal derivation

Normalised USB names, hex IDs, BCD version, or decimal byte-class strings. Not included when conversion fails.

### `data.usb_address`

**Source:** Device source observation or Kangal derivation

Integer from source `USB Address`, when Kangal can convert the source value to an integer.

### `data.usb_port`

**Source:** Device source observation or Kangal derivation

Integer from source `PortNum`, when Kangal can convert the source value to an integer.

### `data.removable`

**Source:** Device source observation or Kangal derivation

USB removability flag: `0` when source `non-removable` is true or text equal to `yes`; otherwise `1`.

The text comparison is case-insensitive and removes spaces at both ends.

### `data.interface_count`

**Source:** Device source observation or Kangal derivation

Number of immediate `IOUSBHostInterface` children. Kangal does not include this field when no matching children exist.

### `data.interface_classes`

**Source:** Device source observation or Kangal derivation

One object per counted interface. String `class`, `subclass`, and `protocol` are conditional; an object can be empty.

### `data.device_family`

**Source:** Device source observation or Kangal derivation

Retained-log family and filter reason. Applies to `device_log_event`.

### `data.match_reason`

**Source:** Device source observation or Kangal derivation

Retained-log family and filter reason. Applies to `device_log_event`.

### `data.message`

**Source:** Device source observation or Kangal derivation

Non-null retained-log source values.

### `data.subsystem`

**Source:** Device source observation or Kangal derivation

Non-null retained-log source values.

### `data.category`

**Source:** Device source observation or Kangal derivation

Non-null retained-log source values.

### `data.process`

**Source:** Device source observation or Kangal derivation

Non-null retained-log source values.

### `data.event_fields`

**Source:** Device source observation or Kangal derivation

Full decoded log entry or focused trailer. Source keys are kept verbatim.

- **source_path** — identifies the actual query form. A focused query identifies
  the physical-device predicate. A shared broad query identifies the shared
  command and does not claim that the predicate ran.
- **data.message / subsystem / category / process** — promoted from the log entry.
- **data.device_family / match_reason** — why the entry passed the physical connected-device lifecycle filter (`usb_thunderbolt`, `display`, or `audio`).
- **data.event_fields** — the full verbatim unified-log entry. `event_time` is the entry's timestamp.
- Display lifecycle rows may also promote **data.display_id**, **data.display_hotplug_state**, **data.display_hotplug_connected**, **data.display_config_action**, **data.display_config_saved**, **data.display_config_save_scope**, and **data.display_config_permanent_store**.
- Display identity rows may promote **data.display_name / name**, **data.display_slot**, **data.vendor_id**, **data.vendor_code**, **data.product_id**, **data.serial_number**, **data.manufactured_year**, **data.manufactured_week**, and **data.display_persist_flags** when SkyLight/WindowServer logs expose those values. These fields are retained-log observations; correlate them with live display or display-history UUID evidence when possible.
- The module emits a focused-query line that it cannot decode as `malformed_entry`.
  It contains **data.context**, **data.got_type**, **data.parse_error**,
  **data.raw_base64**, **data.raw_original_length**, and **data.raw_sha1**. It
  also contains **data.raw** when the bytes are valid UTF-8. A line over the
  provider limit also contains **data.evidence_partial**, **data.raw_truncated**
  and **data.raw_prefix_sha1**. Its **data.raw_original_length** and
  **data.raw_sha1** then describe the whole line. On a combined query, the line
  reaches this module and carries **data.device_log_source_combined**. A broad malformed line cannot be
  classified as device evidence, so the provider counts it in
  the status key `unroutable_malformed` instead of routing it to this module.
- **`device_log_stream_trailer`** — keeps the focused `log show` summary
  object, including `reported_count`, when only the connected-device Unified Log
  interest selected the command. A shared broad trailer is not a device count.

### `data.reported_count`

**Source:** Device source observation or Kangal derivation

Focused trailer count; not a broad-source device count.

### `data.display_hotplug_state`

**Source:** Device source observation or Kangal derivation

Selected retained-log display observations. Not included unless matching message syntax supplies them.

### `data.display_config_action`

**Source:** Device source observation or Kangal derivation

Selected retained-log display observations. Not included unless matching message syntax supplies them.

### `data.display_config_save_scope`

**Source:** Device source observation or Kangal derivation

Selected retained-log display observations. Not included unless matching message syntax supplies them.

### `data.display_slot`

**Source:** Device source observation or Kangal derivation

Selected retained-log display observations. Not included unless matching message syntax supplies them.

### `data.vendor_code`

**Source:** Device source observation or Kangal derivation

Selected retained-log display observations. Not included unless matching message syntax supplies them.

### `data.display_persist_flags`

**Source:** Device source observation or Kangal derivation

Selected retained-log display observations. Not included unless matching message syntax supplies them.

### `data.display_hotplug_connected`

**Source:** Device source observation or Kangal derivation

Selected retained-log display state flags. Not included unless matching message syntax supplies them.

### `data.display_config_saved`

**Source:** Device source observation or Kangal derivation

Selected retained-log display state flags. Not included unless matching message syntax supplies them.

### `data.display_config_permanent_store`

**Source:** Device source observation or Kangal derivation

Selected retained-log display state flags. Not included unless matching message syntax supplies them.

### `data.source`

**Source:** Device source observation or Kangal derivation

Diagnostic source, error, or malformed context/type. Included only on the applicable error path.

### `data.error`

**Source:** Device source observation or Kangal derivation

Diagnostic source, error, or malformed context/type. Included only on the applicable error path.

### `data.path`

**Source:** Kangal derivation

The failed path on a `collection_error` record: a display-history plist, a `ByHost` directory, or the home or `/Users` for a `/Users` failure. Not included for a command or the Unified Log.

### `data.stage`

**Source:** Kangal derivation

`source_evidence` only. The step that failed, for example `SPDisplaysDataType run`, `SPDisplaysDataType decode`, `open`, `read` or `decode`.

### `data.context`

**Source:** Device source observation or Kangal derivation

Diagnostic source, error, or malformed context/type. Included only on the applicable error path.

### `data.got_type`

**Source:** Device source observation or Kangal derivation

Diagnostic source, error, or malformed context/type. Included only on the applicable error path.

### `data.parse_error`

**Source:** Device source observation or Kangal derivation

Diagnostic source, error, or malformed context/type. Included only on the applicable error path.

### `data.raw`

**Source:** Device source observation or Kangal derivation

Complete malformed source value. Source keys are kept verbatim. A malformed log line has its text here when it is valid UTF-8.

### `data.integrity_issues`

**Source:** Device source observation or Kangal derivation

Display-history read integrity signals, when detected: `source_is_symlink`, `source_not_regular_file`, `opened_file_not_regular`, `opened_file_dev_mismatch`, `opened_file_ino_mismatch`, `opened_file_uid_mismatch`, `opened_file_gid_mismatch` or `opened_file_size_mismatch`.

### `data.raw_original_length`

**Source:** Device source observation or Kangal derivation

Malformed log line only. Byte length of the complete line.

### `data.raw_length`

**Source:** Device source observation or Kangal derivation

`source_evidence` only. Byte length of the raw command output or plist bytes.

### `data.raw_b64`

**Source:** Device source observation or Kangal derivation

`source_evidence` only. Complete command output or plist bytes in base64.

### `data.raw_sha1`

**Source:** Device source observation or Kangal derivation

SHA-1 of the full raw error payload, or of the complete malformed log line.

### `data.raw_prefix_sha1`

**Source:** Device source observation or Kangal derivation

Malformed log line only, with `raw_truncated`. SHA-1 of the retained prefix. The provider kept only this prefix.

### `data.raw_base64`

**Source:** Device source observation or Kangal derivation

Malformed log line only. The retained line bytes.

### `data.evidence_partial`

**Source:** Derived — set when the record does not keep all of its evidence

Included only when true. The record does not keep all of its evidence. A malformed log line that the Unified Log provider cut has it, with `raw_truncated`. A display-history `source_evidence` record of a failed read also has it. Such a record sets the status `partial` to `true`.

### `data.raw_truncated`

**Source:** Device source observation or Kangal derivation

Included only when true: a malformed log line that the Unified Log provider cut.

### `data.displays_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Live display records from `SPDisplaysDataType`.

### `data.display_adapters_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. GPU parent records from `SPDisplaysDataType`.

### `data.display_history_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Display-history records from windowserver plists.

### `data.audio_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Live plugged audio records.

### `data.audio_excluded`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Non-plugged audio rows that the plugged-device view leaves out. Kangal emits them as `audio_device_filtered` records.

### `data.thunderbolt_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Thunderbolt/USB4 records.

### `data.usb_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. USB records.

### `data.device_log_events_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Matched `device_log_event` records.

### `data.lines_read_count`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Log items consumed by this module.

### `data.events_returned_count`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Log entries received before the relevance filter.

### `data.events_excluded`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Log entries rejected by the relevance filter. They are out of scope and do not set `partial`.

### `data.trailers_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Focused summary trailers emitted as `device_log_stream_trailer`.

### `data.malformed_emitted`

**Source:** Device source observation or Kangal derivation

Status only. Always included. `malformed_entry` records that keep the complete raw value or line. It does not set `partial`.

### `data.malformed_truncated_skipped`

**Source:** Device source observation or Kangal derivation

Status only. Always included. `malformed_entry` records of a log line that the Unified Log provider cut. A value above 0 sets `partial`.

### `data.device_log_filter_version`

**Source:** Device source observation or Kangal derivation

Status only. Always included. Physical-device lifecycle log filter version for this run.

### `data.note`

**Source:** Device source observation or Kangal derivation

Status only. Included when the shared `log` command reports a diagnostic and returns no Unified Log entries. It tells you that the local log store can be inaccessible.

### `data.device_log_source_combined`

**Source:** Device source observation or Kangal derivation

Status or malformed log line. Included only when true: the query combines more than one focused interest. Source counts describe the shared command. The provider sends each malformed line to every focused consumer that is reading. Its interest and device relevance are unknown.

### `data.audio_excluded_by_scope`

**Source:** Device source observation or Kangal derivation

Status only. Counts of filtered audio rows by `connection_scope`. Not included when empty.

### `data.accounts_excluded`

**Source:** Kangal derivation — display-history home discovery

Status only. Included when home discovery ran. Count of directory-service accounts and home values that give no home. The causes are no home value, `/var/empty`, a relative path, or a path that does not exist. The home of the user that runs Kangal also counts when the account database gives an empty or relative home.

### `data.homes_excluded`

**Source:** Kangal derivation — display-history home discovery

Status only. Included when home discovery ran. Count of `/Users` entries that are not homes: `/Users/Shared` and entries that are neither directories nor symlinks.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Kangal derivation — home discovery

Status only. Included when home discovery ran, also when the counts are 0. Counts of homes and `ByHost` directories that macOS protects. `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. They do not set `partial`. See [`excluded_entry`](#excluded_entry).

### `data.display_history_homes_excluded`

**Source:** Kangal derivation — display-history home discovery

Status only. Included when home discovery ran. Count of discovered homes outside the local-home allowlist: `/Users/`, `/var/root` and `/private/var/root`, also under `/System/Volumes/Data`. Kangal does not read display history in these homes. The count does not set `partial`.

### `event_time`

**Source:** Derived

Live records use collection time. Display-history semantic records use the source plist modification time. `device_log_event` records use the log timestamp, or collection time when that timestamp cannot be parsed. `device_log_stream_trailer` records use collection time.

Display-history integrity, read and decode errors and display-history `malformed_entry` records use collection time. The source modification time stays in the `display_history` summary or in `data.file.modified_time`.

### `event_time_desc`

**Source:** Derived

Label for the selected time: `collection_time (live system state)`, `windowserver display-history plist mtime`, or `unified log entry timestamp`.

A device-log timestamp failure uses `collection_time (log timestamp unknown)`. Diagnostic records use `log show stream trailer (collection time)`, `malformed entry at collection time` or `collection_time (source evidence)`.

### `data`

**Source:** Module output

These fields use full JSON paths. Conditional keys are not included unless their stated condition applies. Source values can have unexpected JSON types. The module keeps these values instead of forcing a normal type. The [module source](https://github.com/DataDog/kangal/blob/main/internal/modules/system/connected_devices.go) defines the record paths.

## Example output

**Example provenance:** Selected-field excerpt. No current live provenance record is available for this example.

```json
{
  "module": "connected_devices",
  "category": "system",
  "event_time": "2026-07-02T12:49:45Z",
  "event_time_desc": "windowserver display-history plist mtime",
  "source_path": "/Library/Preferences/com.apple.windowserver.displays.plist",
  "tool": "kangal",
  "data": {
    "record_kind": "display_history_config",
    "display_count": 2,
    "display_uuids": [
      "11111111-1111-4111-8111-111111111111",
      "55555555-5555-4555-8555-555555555555"
    ],
    "contains_external_candidate": true,
    "external_candidate_display_uuids": [
      "55555555-5555-4555-8555-555555555555"
    ],
    "displays": [
      {
        "display_uuid": "11111111-1111-4111-8111-111111111111",
        "current_info": {"Wide": 1800, "High": 1169, "Hz": 120, "Scale": 2}
      },
      {
        "display_uuid": "55555555-5555-4555-8555-555555555555",
        "identity": "0001-000000000001",
        "historical_external_candidate": true,
        "current_info": {"Wide": 3360, "High": 1890, "Hz": 60, "Scale": 2}
      }
    ]
  }
}
```

## References

[^1]: [`system_profiler(8)` macOS manual](https://keith.github.io/xcode-man-pages/system_profiler.8.html)
[^2]: [`ioreg(8)` macOS manual](https://keith.github.io/xcode-man-pages/ioreg.8.html)
[^3]: [`log(1)` macOS manual](https://keith.github.io/xcode-man-pages/log.1.html)
