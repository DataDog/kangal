# Wireless (WiFi & Bluetooth)

**Category**: Network<br>
**Evidence type**: Preferences plists (binary)[^plist] + `system_profiler SPBluetoothDataType`[^system-profiler]<br>
**Default paths**: `/Library/Preferences/com.apple.wifi.known-networks.plist`, `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`, `/Library/Preferences/com.apple.Bluetooth.plist` (+ Bluetooth via CLI)<br>
**Source code**: `internal/modules/network/wireless.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

WiFi and Bluetooth artifacts keep current state and retained device or network history. MAC addresses and source network signatures are correlation values. They do not authenticate a device or prove that hosts shared a physical location.[^plist][^system-profiler]

### What Kangal collects

Kangal reads known-network and Airport plists, live Bluetooth output, and Bluetooth history. It emits network, access-point, device, and full-source records. It does not run a live WiFi scan.[^corewlan] Each source can fail without stopping the others; malformed entries and decode bytes are kept.

## Record kinds

The discriminator is `data.record_kind`.

### `wifi_known_network`

One network from the current or Airport source.

### `wifi_bssid`

One BSSList object from the current WiFi source.

### `wifi_airport_prefs`

The full decoded Airport plist.

### `bluetooth_controller`

One live controller object.

### `bluetooth_device`

One device object from a live device group.

### `bluetooth_live_detail`

The full decoded system_profiler result.

### `bluetooth_paired`

One cached or paired history entry. Its device_fields can be null or another JSON value.

### `bluetooth_history_detail`

The full decoded Bluetooth history plist.

### `malformed_entry`

A source entry with the wrong shape. The record keeps its context, Go type, and raw value.

### `unparsed_source`

A source that Kangal read but could not decode: a plist file, or the `system_profiler` output. The record keeps all the bytes, so no evidence is missing.

### `unparsed_source_chunk`

One base64 part of the bytes of an `unparsed_source` record that is too large for one record.

### `excluded_entry`

An optional history plist (Airport, Bluetooth) that is not on the host. The record has `path` and `reason` (`file does not exist`).

### `collection_error`

A source failed: Kangal could not read a plist file, or `system_profiler` printed no output. The record has `source`, `path` and `error`. When `system_profiler` fails but prints output, Kangal parses the output and writes no `collection_error` record.

### `collection_status`

The last record of the run uses the standard fields of the [status record](../ARCHITECTURE.md#status-record). This module adds:

- `networks_emitted`, `bssids_emitted`, `airport_networks_emitted`: the number of current WiFi network, BSSID, and Airport network records written.
- `bt_controllers_emitted`, `bt_devices_emitted`, `bt_live_details_emitted`, `bt_paired_emitted`: the number of Bluetooth controller, live device, full live source, and history entry records written.
- `malformed_emitted`: the number of `malformed_entry` records written. Each record keeps the raw value, so this count does not set `partial`.
- `unparsed_sources_emitted`: the number of `unparsed_source` records written. Each record keeps all the bytes, so this count does not set `partial`.
- `artifacts_excluded`: the number of `excluded_entry` records written.

The `source_errors` key of a plist is its path, and the text starts with `read: `. The key of the Bluetooth command is `system_profiler`, and the text starts with `run: `. Read `source_errors`, `malformed_emitted` and `unparsed_sources_emitted` before you interpret zero counts.

## Data formatting

- **Plists:** decoded with `howett.net/plist`; every field preserved verbatim (`network_fields` / `bss_fields` / `prefs` / `plist` / `device_fields`); `<data>` values base64-encoded, `<date>` normalised to RFC3339Nano UTC.
- **Network signature:** `IPv4NetworkSignature` parsed into `router_ip` + `router_hardware_address`.
- **system_profiler (Bluetooth):** `-json` decoded into `map[string]any`; every field preserved in `bluetooth_live_detail.system_profiler_fields`.
- **Decode failures:** `unparsed_source` carries `parse_error`, `raw_b64`, `raw_length`, `raw_sha1`, and `raw_encoding: base64` when the encoded record fits within 1 MB. Kangal splits larger raw payloads into `unparsed_source_chunk` records with `raw_chunk_index`, `raw_chunk_count`, and `raw_chunk_offset`.

## Field reference

### `event_time`

**Source:** Source dates or collection time

The derived timestamp helper accepts decoded plist dates and valid RFC3339 strings only.
Missing, invalid, numeric, and zero-time values do not produce a derived timestamp. The original values stay in their source containers.

| Record | Timestamp rule | `event_time_desc` |
|---|---|---|
| Current `wifi_known_network` | Non-zero `AddedAt`, else collection time | `network_added_at` or `collection_time (added_at unknown)` |
| `wifi_bssid` | Non-zero `LastAssociatedAt`, else non-zero network `AddedAt`, else collection time | `bssid_last_associated_at`, `network_added_at (bssid last-associated unknown)`, or `collection_time (timestamps unknown)` |
| Airport network and prefs | Airport plist mtime | `airport preferences plist mtime` |
| Live Bluetooth records | Collection time | `collection_time (live system state)` |
| Bluetooth history records | Bluetooth plist mtime | `bluetooth plist mtime` |
| `malformed_entry` | Collection time for current WiFi/live Bluetooth; source mtime for Airport/Bluetooth history | Source-specific malformed-entry description |
| `unparsed_source` and chunks | Collection time, except Airport/Bluetooth plist decode failures use the already-read source mtime | `collection_time (unparsed source)`, `airport preferences plist mtime (decode failed)`, or `bluetooth plist mtime (decode failed)` |
| `excluded_entry` | Collection time | `collection_time (excluded entry)` |
| `collection_error` | Collection time | `collection_time (source error)` |
| `collection_status` | Collection time | `collection_time (status record)` |

### `event_time_desc`

**Source:** Derived — timestamp selection

Names the rule in the `event_time` table.

### `data.record_kind`

**Source:** Derived

Record classification.

### `data.ssid`

**Source:** WiFi map key / SSIDString

Network SSID from the map key or `SSIDString`.

### `data.raw_key`

**Source:** WiFi map key / SSIDString

Current WiFi-store map key. Not included on Airport network entries.

### `data.add_reason`

**Source:** AddReason

Current network reason, or empty string if not a string.

### `data.added_at`

**Source:** AddedAt / LastAssociatedAt / LocationTimestamp

UTC RFC3339Nano only for a non-zero parsed date.

### `data.last_associated_at`

**Source:** AddedAt / LastAssociatedAt / LocationTimestamp

UTC RFC3339Nano only for a non-zero parsed date.

### `data.location_timestamp`

**Source:** AddedAt / LastAssociatedAt / LocationTimestamp

UTC RFC3339Nano only for a non-zero parsed date.

### `data.bssid`

**Source:** BSSID

Source BSSID, or empty string if not a string.

### `data.router_ip`

**Source:** IPv4NetworkSignature

Non-empty IP component from `IPv4NetworkSignature`. This does not authenticate the router.

### `data.router_hardware_address`

**Source:** IPv4NetworkSignature

Non-empty hardware-address component from `IPv4NetworkSignature`. Use it with time and other evidence; it does not prove physical location.

### `data.channel`

**Source:** Channel

Copied value when the source key exists; no numeric type check.

### `data.location_latitude`

**Source:** LocationLatitude / LocationLongitude / LocationAccuracy

Copied values when source keys exist; no numeric type check.

### `data.location_longitude`

**Source:** LocationLatitude / LocationLongitude / LocationAccuracy

Copied values when source keys exist; no numeric type check.

### `data.location_accuracy`

**Source:** LocationLatitude / LocationLongitude / LocationAccuracy

Copied values when source keys exist; no numeric type check.

### `data.dhcp_server_id_hex`

**Source:** DHCPServerID bytes

Lower-case hexadecimal when the byte value is non-empty.

### `data.network_fields`

**Source:** Decoded source containers

All source keys kept with byte/date JSON conversion; includes unknown keys.

### `data.bss_fields`

**Source:** Decoded source containers

All source keys kept with byte/date JSON conversion; includes unknown keys.

### `data.prefs`

**Source:** Decoded source containers

Full Airport preferences plist, including MAC-randomisation settings, dates, preferred order, remembered networks, and version. Unknown keys are kept with byte/date JSON conversion.

### `data.plist`

**Source:** Decoded source containers

All source keys kept with byte/date JSON conversion; includes unknown keys.

### `data.controller_fields`

**Source:** Decoded source containers

All source keys kept with byte/date JSON conversion; includes unknown keys.

### `data.system_profiler_fields`

**Source:** Decoded source containers

Full decoded Bluetooth command output, including top-level fields not promoted into device or controller records. Unknown keys are kept.

### `data.device_fields`

**Source:** Decoded device entry

Object for live devices; arbitrary value for history, including null for PairedDevices entries.

### `data.device_name`

**Source:** Live object key / history Name, name, displayName, BSDName

Device label; history uses the first non-empty string.

### `data.state`

**Source:** Live device_ group key

Suffix after device_.

### `data.device_address`

**Source:** Live device_address / device_minorType

Live `device_address`, when it is a string.

### `data.device_type`

**Source:** Live device_address / device_minorType

Live `device_minorType`, when it is a string.

### `data.device_mac`

**Source:** History map key / PairedDevices element

Source identifier; empty if a paired array element is not a string.

### `data.controller_address`

**Source:** Controller properties

Controller address. Can be empty on device records.

### `data.controller_state`

**Source:** Controller properties

State from `controller_properties.controller_state`.

### `data.container`

**Source:** History container name

DeviceCache, PersistentPorts, or PairedDevices.

### `data.source`

**Source:** Derived

airport_preferences for legacy networks. The source path or command on `unparsed_source` and chunk records. The `source_errors` key (the path, or `system_profiler`) on `collection_error` records.

### `data.context`

**Source:** Derived malformed-entry diagnostic

Position of a malformed source entry.

### `data.got_type`

**Source:** Derived malformed-entry diagnostic

Go type of the malformed source value.

### `data.raw`

**Source:** Malformed source entry

Source value with byte/date JSON conversion.

### `data.error`

**Source:** Source failure

The stage and the error message on `collection_error` records, for example `read: open …: permission denied`.

### `data.path`

**Source:** Derived

The file path or the command string on `collection_error` records. The file path on `excluded_entry` records.

### `data.reason`

**Source:** Derived

Why Kangal did not collect the path, on `excluded_entry` records.

### `data.parse_error`

**Source:** Decoder

The decode error on `unparsed_source` records.

### `data.raw_b64`

**Source:** Failed decode bytes

Base64 of full failed-decode bytes, or one chunk. The parent `unparsed_source` record omits this field when full bytes do not fit. Group chunks by collection, source path, and `raw_sha1`; sort by index and join decoded bytes. Compare indices, offsets, count, length, and SHA-1 with the summary before you use the result.

### `data.raw_length`

**Source:** Derived

Full raw byte length, repeated on chunks.

### `data.raw_sha1`

**Source:** Derived

Lower-case SHA-1 of all raw bytes.

### `data.raw_encoding`

**Source:** Derived

base64.

### `data.raw_chunk_count`

**Source:** Derived

Total number of raw-evidence chunks. The parent `unparsed_source` record also has this field when the full bytes do not fit.

### `data.raw_chunk_index`

**Source:** Derived

Zero-based index of this raw-evidence chunk.

### `data.raw_chunk_offset`

**Source:** Derived

Byte offset of this chunk in the full captured source.

## Example output

This illustrative selected-field excerpt omits envelope fields and the original `bss_fields` source object. Its live provenance is unverified.

```json
{
  "module": "wireless_devices",
  "category": "network",
  "event_time": "2025-12-06T06:58:39Z",
  "event_time_desc": "bssid_last_associated_at",
  "source_path": "/Library/Preferences/com.apple.wifi.known-networks.plist",
  "tool": "kangal",
  "data": {
    "record_kind": "wifi_bssid",
    "ssid": "Example Network",
    "bssid": "00:00:5e:00:53:01",
    "channel": 36,
    "last_associated_at": "2025-12-06T06:58:39Z",
    "router_ip": "192.0.2.1",
    "router_hardware_address": "02:00:5e:00:53:02",
    "dhcp_server_id_hex": "c0000201",
    "location_latitude": 12.34,
    "location_longitude": -56.78
  }
}
```

## References

[^plist]: [Apple, About Property Lists](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/PropertyLists/Introduction/Introduction.html) — source values and plist format.
[^system-profiler]: [Apple, system_profiler manual](https://keith.github.io/xcode-man-pages/system_profiler.8.html) — live hardware output.
[^corewlan]: [Apple, CoreWLAN](https://developer.apple.com/documentation/corewlan) — WiFi framework and scanning.
