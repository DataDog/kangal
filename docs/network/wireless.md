# Wireless (WiFi & Bluetooth)

**Category**: Network<br>
**Evidence type**: Preferences plists (binary)[^plist] + `system_profiler SPBluetoothDataType`[^system-profiler]<br>
**Default paths**: `/Library/Preferences/com.apple.wifi.known-networks.plist`, `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`, `/Library/Preferences/com.apple.Bluetooth.plist` (+ Bluetooth via CLI)<br>
**Source code**: `internal/modules/network/wireless.go`<br>
**Last updated**: 2026-10-22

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

### `collection_error`

A source failure, with raw decode evidence when available.

### `collection_error_raw_chunk`

One base64 part of decode evidence that cannot fit in the parent error record.

### `collection_status`

One source-count and error summary. Output, encoding, or error-record size failure can prevent it.

## Data formatting

- **Plists:** decoded with `howett.net/plist`; every field preserved verbatim (`network_fields` / `bss_fields` / `prefs` / `plist` / `device_fields`); `<data>` values base64-encoded, `<date>` normalised to RFC3339Nano UTC.
- **Network signature:** `IPv4NetworkSignature` parsed into `router_ip` + `router_hardware_address`.
- **system_profiler (Bluetooth):** `-json` decoded into `map[string]any`; every field preserved in `bluetooth_live_detail.system_profiler_fields`.
- **Decode failures:** `collection_error` carries `raw_b64`, `raw_length`, `raw_sha1`, and `raw_encoding: base64` when the encoded record fits within 1 MB. Larger raw payloads are split into `collection_error_raw_chunk` records with `raw_chunk_index`, `raw_chunk_count`, and `raw_chunk_offset`.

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
| `collection_error` and raw chunks | Collection time, except Airport/Bluetooth plist decode errors use the already-read source mtime | `collection_error at collection time`, `airport preferences plist mtime (decode failed)`, or `bluetooth plist mtime (decode failed)` |
| `collection_status` | Collection time | `collection status at collection time` |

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

airport_preferences for legacy networks; source path/command on errors and chunks.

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

Error message on error and chunk records.

### `data.raw_b64`

**Source:** Failed decode bytes

Base64 of full failed-decode bytes, or one chunk. The parent error omits this field when full bytes do not fit. Group chunks by collection, source path, and `raw_sha1`; sort by index and join decoded bytes. Compare indices, offsets, count, length, and SHA-1 with the summary before you use the result.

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

Total number of raw-evidence chunks. Also included on the parent error when full bytes do not fit.

### `data.raw_chunk_index`

**Source:** Derived

Zero-based index of this raw-evidence chunk.

### `data.raw_chunk_offset`

**Source:** Derived

Byte offset of this chunk in the full captured source.

### `data.networks_emitted`

**Source:** Derived status

Number of current WiFi network records accepted by the output callback.

### `data.bssids_emitted`

**Source:** Derived status

Number of BSSID records accepted by the output callback.

### `data.airport_networks_emitted`

**Source:** Derived status

Number of Airport network records accepted by the output callback.

### `data.bt_controllers_emitted`

**Source:** Derived status

Number of Bluetooth controller records accepted by the output callback.

### `data.bt_devices_emitted`

**Source:** Derived status

Number of live Bluetooth device records accepted by the output callback.

### `data.bt_live_details_emitted`

**Source:** Derived status

Number of full live Bluetooth source records accepted by the output callback.

### `data.bt_paired_emitted`

**Source:** Derived status

Number of Bluetooth history entry records accepted by the output callback.

### `data.entries_skipped`

**Source:** Derived status

Malformed source entries reported separately.

### `data.source_errors`

**Source:** Derived status

Source names and error messages. Includes `context` when interruption is detected before the status attempt. Read this field and `entries_skipped` before you interpret zero counts; not included when empty.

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
