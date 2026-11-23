// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// wireless collects WiFi and Bluetooth evidence — current state plus the history
// macOS persists — for network-history and device-colocation analysis.
//
// WiFi:
//   - known networks — /Library/Preferences/com.apple.wifi.known-networks.plist:
//     one wifi_known_network record per network + one wifi_bssid record per
//     observed BSSID (AP MAC, router hardware address, last-associated time,
//     geolocation). Grouping wifi_bssid by router_hardware_address across hosts
//     surfaces machines that shared a physical router.
//   - airport preferences — /Library/Preferences/SystemConfiguration/
//     com.apple.airport.preferences.plist: the pre-macOS-13 remembered-networks
//     store and MAC-randomization settings/history (still present on newer macOS).
//
// Bluetooth:
//   - live — system_profiler SPBluetoothDataType: controller + connected/paired
//     devices (name, MAC, type).
//   - history — /Library/Preferences/com.apple.Bluetooth.plist: previously paired
//     / cached devices (MAC, name) that persist after disconnect.
//
// No live WiFi scan is needed (the airport CLI is gone on current macOS and
// CoreWLAN scanning needs Location Services). File-based sources are root-owned;
// collection needs root. Each source fails independently; one trailing
// collection_status record. Live records use the collection time; history records
// use the source artifact's timestamp (per-record where available, else mtime).
//
// The module is named "wireless_devices" so it can be selected directly with
// `-m wireless_devices` or through the broader `-m network` group.
const wirelessModuleName = "wireless_devices"

const (
	// systemProfilerTool is the source_errors key of system_profiler (R3).
	systemProfilerTool    = "system_profiler"
	bluetoothDataType     = "SPBluetoothDataType"
	systemProfilerTimeout = 30 * time.Second
	datadogLogSizeLimit   = 1_000_000
	collectionIDSizeCheck = "00000000-0000-0000-0000-000000000000"
	rawChunkSize          = 512_000
	ssidKeyPrefix         = "wifi.network.ssid."
)

// Source artifacts. Package vars so tests can point them at fixtures.
var (
	wifiKnownNetworksPath = "/Library/Preferences/com.apple.wifi.known-networks.plist"
	airportPrefsPath      = "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"
	bluetoothPlistPath    = "/Library/Preferences/com.apple.Bluetooth.plist"
)

// bluetoothSystemProfilerRunner invokes system_profiler for Bluetooth. Package var for tests.
var bluetoothSystemProfilerRunner = func(ctx context.Context, dataType string, timeout time.Duration) ([]byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "/usr/sbin/system_profiler", "-json", dataType)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		cause := err
		if ctxErr := runCtx.Err(); ctxErr != nil {
			cause = ctxErr
		}
		if s := strings.TrimSpace(stderr.String()); s != "" {
			return out, fmt.Errorf("system_profiler %s: %w; stderr: %s", dataType, cause, s)
		}
		return out, fmt.Errorf("system_profiler %s: %w", dataType, cause)
	}
	return out, nil
}

// errSystemProfilerNoOutput is the error for a system_profiler run that
// exits with success but prints no output.
var errSystemProfilerNoOutput = errors.New("system_profiler printed no output")

type wirelessModule struct{}

func (wirelessModule) Name() string     { return wirelessModuleName }
func (wirelessModule) Category() string { return netCategory }

func (wirelessModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }
func (wirelessModule) Description() string {
	return "Collect WiFi and Bluetooth evidence: known networks (BSSID, router MAC, geolocation, join times), airport preferences, and live plus previously-paired Bluetooth devices — for network-history and device-colocation analysis."
}

var _ registry.Module = wirelessModule{}

func init() { registry.Register(wirelessModule{}) }

type wirelessStats struct {
	networks        int
	bssids          int
	airportNetworks int
	btControllers   int
	btDevices       int
	btLiveDetails   int
	btPaired        int
	malformed       int
	unparsed        int
}

func (m wirelessModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	stats := &wirelessStats{}
	st := newNetworkStatus(wirelessModuleName, "network", collectedAt, fn)

	log.Debug().
		Msg("wireless_devices: starting collection")

	steps := []func() error{
		func() error { return m.collectWiFi(ctx, collectedAt, stats, st) },
		func() error { return m.collectAirportPrefs(ctx, collectedAt, stats, st) },
		func() error { return m.collectBluetooth(ctx, collectedAt, stats, st) },
		func() error { return m.collectBluetoothHistory(ctx, collectedAt, stats, st) },
	}
	var runErr error
	for _, step := range steps {
		if ctx.Err() != nil {
			break
		}
		// Each source fails on its own. Only a callback failure or a record
		// that the module cannot write stops the run.
		if err := step(); err != nil {
			runErr = err
			break
		}
	}
	log.Debug().
		Int("networks", stats.networks).
		Int("bssids", stats.bssids).
		Int("airport_networks", stats.airportNetworks).
		Int("bt_controllers", stats.btControllers).
		Int("bt_devices", stats.btDevices).
		Int("bt_live_details", stats.btLiveDetails).
		Int("bt_paired", stats.btPaired).
		Int("malformed", stats.malformed).
		Msg("wireless_devices: finished collection")
	st.Add("networks_emitted", stats.networks)
	st.Add("bssids_emitted", stats.bssids)
	st.Add("airport_networks_emitted", stats.airportNetworks)
	st.Add("bt_controllers_emitted", stats.btControllers)
	st.Add("bt_devices_emitted", stats.btDevices)
	st.Add("bt_live_details_emitted", stats.btLiveDetails)
	st.Add("bt_paired_emitted", stats.btPaired)
	st.Add("malformed_emitted", stats.malformed)
	st.Add("unparsed_sources_emitted", stats.unparsed)
	st.Add("artifacts_excluded", 0) // Excluded adds each absent file.
	return st.Finish(ctx, runErr)
}

// --- WiFi --------------------------------------------------------------------

func (m wirelessModule) collectWiFi(ctx context.Context, collectedAt time.Time, stats *wirelessStats, st *collection.Status) error {
	log.Debug().Str("source", wifiKnownNetworksPath).Msg("wireless_devices: reading WiFi known networks")
	out, err := os.ReadFile(wifiKnownNetworksPath)
	if err != nil {
		return m.sourceFailure(wifiKnownNetworksPath, err, st)
	}
	var root map[string]any
	if _, err := plist.Unmarshal(out, &root); err != nil {
		return m.unparsedSource(wifiKnownNetworksPath, err, out, collectedAt, collectedAt, "collection_time (unparsed source)", stats, st)
	}
	log.Debug().
		Str("source", wifiKnownNetworksPath).
		Int("bytes", len(out)).
		Int("entries", len(root)).
		Msg("wireless_devices: decoded WiFi known networks")
	hostname := cachedHostname()

	for key, raw := range root {
		if ctx.Err() != nil {
			return nil
		}
		network, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(wifiKnownNetworksPath, "wifi.known_networks:"+key, raw, collectedAt, collectedAt, "collection_time (malformed WiFi known-networks entry)", stats, st); err != nil {
				return err
			}
			continue
		}
		ssid := strings.TrimPrefix(key, ssidKeyPrefix)
		addedAt := parsePlistTime(network["AddedAt"])
		addReason, _ := network["AddReason"].(string)

		netEventTime, netEventDesc := addedAt, "network_added_at"
		if netEventTime.IsZero() {
			netEventTime, netEventDesc = collectedAt, "collection_time (added_at unknown)"
		}
		data := map[string]any{
			"record_kind":    "wifi_known_network",
			"ssid":           ssid,
			"raw_key":        key,
			"add_reason":     addReason,
			"network_fields": encodeValue(network),
		}
		if !addedAt.IsZero() {
			data["added_at"] = addedAt.Format(time.RFC3339Nano)
		}
		if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, netEventTime, netEventDesc, wifiKnownNetworksPath, hostname, "", data)); err != nil {
			return err
		}
		stats.networks++

		if rawBSS, present := network["BSSList"]; present {
			bssList, ok := asSlice(rawBSS)
			if !ok {
				// Present but not an array: surface, then skip (consistent with the
				// other malformed sites — don't fall through and process it).
				if err := m.malformed(wifiKnownNetworksPath, "wifi.bsslist", rawBSS, collectedAt, collectedAt, "collection_time (malformed WiFi known-networks entry)", stats, st); err != nil {
					return err
				}
				continue
			}
			for _, b := range bssList {
				if ctx.Err() != nil {
					return nil
				}
				bss, ok := b.(map[string]any)
				if !ok {
					if err := m.malformed(wifiKnownNetworksPath, "wifi.bsslist_entry", b, collectedAt, collectedAt, "collection_time (malformed WiFi known-networks entry)", stats, st); err != nil {
						return err
					}
					continue
				}
				if err := m.emitBSSID(st, bss, ssid, key, addedAt, collectedAt, hostname, stats); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (m wirelessModule) emitBSSID(st *collection.Status, bss map[string]any, ssid, rawKey string, addedAt, collectedAt time.Time, hostname string, stats *wirelessStats) error {
	bssid, _ := bss["BSSID"].(string)
	lastAssoc := parsePlistTime(bss["LastAssociatedAt"])

	eventTime, eventDesc := lastAssoc, "bssid_last_associated_at"
	if eventTime.IsZero() {
		if !addedAt.IsZero() {
			eventTime, eventDesc = addedAt, "network_added_at (bssid last-associated unknown)"
		} else {
			eventTime, eventDesc = collectedAt, "collection_time (timestamps unknown)"
		}
	}

	data := map[string]any{
		"record_kind": "wifi_bssid",
		"ssid":        ssid,
		"raw_key":     rawKey,
		"bssid":       bssid,
		"bss_fields":  encodeValue(bss),
	}
	if v, ok := bss["Channel"]; ok {
		data["channel"] = v
	}
	if !lastAssoc.IsZero() {
		data["last_associated_at"] = lastAssoc.Format(time.RFC3339Nano)
	}
	if sig, ok := bss["IPv4NetworkSignature"].(string); ok && sig != "" {
		if routerIP, routerMAC := parseIPv4NetworkSignature(sig); routerIP != "" || routerMAC != "" {
			if routerIP != "" {
				data["router_ip"] = routerIP
			}
			if routerMAC != "" {
				data["router_hardware_address"] = routerMAC
			}
		}
	}
	if h := hexEncode(bss["DHCPServerID"]); h != "" {
		data["dhcp_server_id_hex"] = h
	}
	if loc, ok := bss["Location"].(map[string]any); ok {
		if v, ok := loc["LocationLatitude"]; ok {
			data["location_latitude"] = v
		}
		if v, ok := loc["LocationLongitude"]; ok {
			data["location_longitude"] = v
		}
		if v, ok := loc["LocationAccuracy"]; ok {
			data["location_accuracy"] = v
		}
		if lt := parsePlistTime(loc["LocationTimestamp"]); !lt.IsZero() {
			data["location_timestamp"] = lt.Format(time.RFC3339Nano)
		}
	}

	if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, eventDesc, wifiKnownNetworksPath, hostname, "", data)); err != nil {
		return err
	}
	stats.bssids++
	return nil
}

// --- Bluetooth ---------------------------------------------------------------

func (m wirelessModule) collectBluetooth(ctx context.Context, collectedAt time.Time, stats *wirelessStats, st *collection.Status) error {
	src := "system_profiler -json " + bluetoothDataType
	log.Debug().Str("source", src).Msg("wireless_devices: collecting Bluetooth live state")
	out, err := bluetoothSystemProfilerRunner(ctx, bluetoothDataType, systemProfilerTimeout)
	if err != nil && !commandFailed(ctx, err) {
		return nil // ctx stopped the command; the status record has termination cancelled
	}
	if len(bytes.TrimSpace(out)) == 0 {
		// No usable output: the whole source failed (R2).
		if err == nil {
			err = errSystemProfilerNoOutput
		}
		log.Debug().Err(err).Str("source", src).Msg("wireless_devices: system_profiler gave no output")
		if ctx.Err() != nil {
			// The writer rejects new records after ctx stopped the run.
			st.SourceError(systemProfilerTool, "run: "+err.Error())
			return nil
		}
		return st.SourceFailure(systemProfilerTool, src, "run", err)
	}
	if err != nil {
		// The command failed but printed output. Parse the output (R2).
		log.Debug().Err(err).Str("source", src).Int("output_bytes", len(out)).Msg("wireless_devices: system_profiler failed but printed output; parsing anyway")
		st.SourceError(systemProfilerTool, "run: "+err.Error())
	}
	var rootMap map[string]any
	if err := json.Unmarshal(out, &rootMap); err != nil {
		return m.unparsedSource(src, err, out, collectedAt, collectedAt, "collection_time (unparsed source)", stats, st)
	}
	rawElements, present := rootMap[bluetoothDataType]
	if !present {
		// Valid JSON but the expected top-level key is gone (e.g. a macOS schema
		// change): surface the raw output rather than silently returning nothing,
		// so a live-Bluetooth key rename can't read as "no Bluetooth".
		return m.malformed(src, "bluetooth.root_key_absent", rootMap, collectedAt, collectedAt, "collection_time (live Bluetooth diagnostic)", stats, st)
	}
	elements, ok := asSlice(rawElements)
	if !ok {
		return m.malformed(src, "bluetooth.root", rawElements, collectedAt, collectedAt, "collection_time (live Bluetooth diagnostic)", stats, st)
	}
	log.Debug().
		Str("source", src).
		Int("bytes", len(out)).
		Int("elements", len(elements)).
		Msg("wireless_devices: decoded Bluetooth live state")
	hostname := cachedHostname()
	if ctx.Err() != nil {
		return nil
	}
	detail := map[string]any{
		"record_kind":            "bluetooth_live_detail",
		"system_profiler_fields": encodeValue(rootMap),
	}
	if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, collectedAt, "collection_time (live system state)", src, hostname, "", detail)); err != nil {
		return err
	}
	stats.btLiveDetails++

	for _, raw := range elements {
		if ctx.Err() != nil {
			return nil
		}
		el, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(src, "bluetooth.element", raw, collectedAt, collectedAt, "collection_time (live Bluetooth diagnostic)", stats, st); err != nil {
				return err
			}
			continue
		}
		var controllerAddr string
		if controller, ok := el["controller_properties"].(map[string]any); ok {
			controllerAddr, _ = controller["controller_address"].(string)
			data := map[string]any{"record_kind": "bluetooth_controller", "controller_fields": encodeValue(controller)}
			if controllerAddr != "" {
				data["controller_address"] = controllerAddr
			}
			if s, ok := controller["controller_state"].(string); ok {
				data["controller_state"] = s
			}
			if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, collectedAt, "collection_time (live system state)", src, hostname, "", data)); err != nil {
				return err
			}
			stats.btControllers++
		}
		// device_connected / device_not_connected / device_paired ...
		for key, v := range el {
			if !strings.HasPrefix(key, "device_") {
				continue
			}
			entries, ok := asSlice(v)
			if !ok {
				// A device_* key present but not an array: surface, don't drop.
				if err := m.malformed(src, "bluetooth."+key, v, collectedAt, collectedAt, "collection_time (live Bluetooth diagnostic)", stats, st); err != nil {
					return err
				}
				continue
			}
			state := strings.TrimPrefix(key, "device_")
			for _, e := range entries {
				if ctx.Err() != nil {
					return nil
				}
				entry, ok := e.(map[string]any)
				if !ok {
					if err := m.malformed(src, "bluetooth.device_entry", e, collectedAt, collectedAt, "collection_time (live Bluetooth diagnostic)", stats, st); err != nil {
						return err
					}
					continue
				}
				for name, propsRaw := range entry {
					props, okProps := propsRaw.(map[string]any)
					if !okProps {
						// Present but not a dict: surface (raw preserved in the
						// malformed record) rather than emit a degraded record.
						if err := m.malformed(src, "bluetooth.device_props", propsRaw, collectedAt, collectedAt, "collection_time (live Bluetooth diagnostic)", stats, st); err != nil {
							return err
						}
						continue
					}
					data := map[string]any{
						"record_kind":        "bluetooth_device",
						"device_name":        name,
						"state":              state,
						"controller_address": controllerAddr,
						"device_fields":      encodeValue(propsRaw),
					}
					if props != nil {
						if a, ok := props["device_address"].(string); ok {
							data["device_address"] = a
						}
						if ty, ok := props["device_minorType"].(string); ok {
							data["device_type"] = ty
						}
					}
					if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, collectedAt, "collection_time (live system state)", src, hostname, "", data)); err != nil {
						return err
					}
					stats.btDevices++
				}
			}
		}
	}
	return nil
}

// --- WiFi airport preferences (history) --------------------------------------

// collectAirportPrefs reads the airport preferences plist: the pre-macOS-13
// remembered-networks store plus MAC-randomization settings/history (the file is
// still present on newer macOS). Emits one wifi_known_network per legacy
// RememberedNetworks/PreferredOrder entry and one wifi_airport_prefs verbatim
// record. event_time is the plist mtime.
func (m wirelessModule) collectAirportPrefs(ctx context.Context, collectedAt time.Time, stats *wirelessStats, st *collection.Status) error {
	if ctx.Err() != nil {
		return nil
	}
	log.Debug().Str("source", airportPrefsPath).Msg("wireless_devices: reading airport preferences")
	fi, out, err := readArtifact(airportPrefsPath)
	if err != nil {
		if os.IsNotExist(err) {
			// The file is absent by design on many hosts.
			return st.Excluded("artifacts_excluded", airportPrefsPath, "file does not exist")
		}
		return m.sourceFailure(airportPrefsPath, err, st)
	}
	eventTime := fi.ModTime().UTC()
	var root map[string]any
	if _, derr := plist.Unmarshal(out, &root); derr != nil {
		return m.unparsedSource(airportPrefsPath, derr, out, collectedAt, eventTime, "airport preferences plist mtime (decode failed)", stats, st)
	}
	log.Debug().
		Str("source", airportPrefsPath).
		Int("bytes", len(out)).
		Int("keys", len(root)).
		Msg("wireless_devices: decoded airport preferences")
	hostname := cachedHostname()

	for _, containerKey := range []string{"RememberedNetworks", "PreferredOrder"} {
		raw, present := root[containerKey]
		if !present {
			continue
		}
		entries, ok := asSlice(raw)
		if !ok {
			if err := m.malformed(airportPrefsPath, "airport."+containerKey, raw, collectedAt, eventTime, "airport preferences plist mtime (malformed entry)", stats, st); err != nil {
				return err
			}
			continue
		}
		for _, e := range entries {
			if ctx.Err() != nil {
				return nil
			}
			net, ok := e.(map[string]any)
			if !ok {
				if err := m.malformed(airportPrefsPath, "airport."+containerKey+".entry", e, collectedAt, eventTime, "airport preferences plist mtime (malformed entry)", stats, st); err != nil {
					return err
				}
				continue
			}
			ssid, _ := net["SSIDString"].(string)
			data := map[string]any{
				"record_kind":    "wifi_known_network",
				"ssid":           ssid,
				"source":         "airport_preferences",
				"network_fields": encodeValue(net),
			}
			if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, "airport preferences plist mtime", airportPrefsPath, hostname, "", data)); err != nil {
				return err
			}
			stats.airportNetworks++
		}
	}

	// Full verbatim artifact (MAC-randomization keys/timestamps, and any fields
	// not modeled above).
	detail := map[string]any{"record_kind": "wifi_airport_prefs", "prefs": encodeValue(root)}
	return st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, "airport preferences plist mtime", airportPrefsPath, hostname, "", detail))
}

// --- Bluetooth history --------------------------------------------------------

// collectBluetoothHistory reads com.apple.Bluetooth.plist for previously-paired /
// cached devices that persist after disconnect. Emits one bluetooth_paired record
// per device in the recognized MAC-keyed containers plus a verbatim detail record.
// event_time is the plist mtime.
func (m wirelessModule) collectBluetoothHistory(ctx context.Context, collectedAt time.Time, stats *wirelessStats, st *collection.Status) error {
	if ctx.Err() != nil {
		return nil
	}
	log.Debug().Str("source", bluetoothPlistPath).Msg("wireless_devices: reading Bluetooth history")
	fi, out, err := readArtifact(bluetoothPlistPath)
	if err != nil {
		if os.IsNotExist(err) {
			// The file is absent by design on many hosts.
			return st.Excluded("artifacts_excluded", bluetoothPlistPath, "file does not exist")
		}
		return m.sourceFailure(bluetoothPlistPath, err, st)
	}
	eventTime := fi.ModTime().UTC()
	var root map[string]any
	if _, derr := plist.Unmarshal(out, &root); derr != nil {
		return m.unparsedSource(bluetoothPlistPath, derr, out, collectedAt, eventTime, "bluetooth plist mtime (decode failed)", stats, st)
	}
	log.Debug().
		Str("source", bluetoothPlistPath).
		Int("bytes", len(out)).
		Int("keys", len(root)).
		Msg("wireless_devices: decoded Bluetooth history")
	hostname := cachedHostname()

	emitDevice := func(mac, container string, info any) error {
		data := map[string]any{
			"record_kind":   "bluetooth_paired",
			"device_mac":    mac,
			"container":     container,
			"device_fields": encodeValue(info),
		}
		if im, ok := info.(map[string]any); ok {
			for _, k := range []string{"Name", "name", "displayName", "BSDName"} {
				if v, ok := im[k].(string); ok && v != "" {
					data["device_name"] = v
					break
				}
			}
		}
		if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, "bluetooth plist mtime", bluetoothPlistPath, hostname, "", data)); err != nil {
			return err
		}
		stats.btPaired++
		return nil
	}

	for _, containerKey := range []string{"DeviceCache", "PersistentPorts"} {
		raw, present := root[containerKey]
		if !present {
			continue
		}
		container, ok := raw.(map[string]any)
		if !ok {
			// Present but not a dict: surface rather than silently drop (parity
			// with the PairedDevices branch below).
			if err := m.malformed(bluetoothPlistPath, "bluetooth."+containerKey, raw, collectedAt, eventTime, "bluetooth plist mtime (malformed entry)", stats, st); err != nil {
				return err
			}
			continue
		}
		for mac, info := range container {
			if ctx.Err() != nil {
				return nil
			}
			if err := emitDevice(mac, containerKey, info); err != nil {
				return err
			}
		}
	}
	if raw, present := root["PairedDevices"]; present {
		if arr, ok := asSlice(raw); ok {
			for _, e := range arr {
				if ctx.Err() != nil {
					return nil
				}
				mac, _ := e.(string)
				if err := emitDevice(mac, "PairedDevices", nil); err != nil {
					return err
				}
			}
		} else if err := m.malformed(bluetoothPlistPath, "bluetooth.PairedDevices", raw, collectedAt, eventTime, "bluetooth plist mtime (malformed entry)", stats, st); err != nil {
			return err
		}
	}

	detail := map[string]any{"record_kind": "bluetooth_history_detail", "plist": encodeValue(root)}
	return st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, "bluetooth plist mtime", bluetoothPlistPath, hostname, "", detail))
}

// --- helpers: status / error / IO --------------------------------------------

// readArtifact stats and reads a file, returning its FileInfo and contents.
func readArtifact(path string) (os.FileInfo, []byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	out, err := os.ReadFile(path)
	if err != nil {
		return fi, nil, err
	}
	return fi, out, nil
}

// malformed emits a diagnostic record for a present-but-unexpected entry (wrong
// shape) so evidence is never silently dropped, and counts it.
func (wirelessModule) malformed(source, context string, raw any, collectedAt, eventTime time.Time, eventDesc string, stats *wirelessStats, st *collection.Status) error {
	if err := st.Emit(newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, eventDesc, source, cachedHostname(), "",
		map[string]any{
			"record_kind": "malformed_entry",
			"context":     context,
			"got_type":    fmt.Sprintf("%T", raw),
			"raw":         encodeValue(raw),
		})); err != nil {
		return err
	}
	stats.malformed++
	return nil
}

// sourceFailure records a source file that Kangal could not read (R1).
func (wirelessModule) sourceFailure(path string, cause error, st *collection.Status) error {
	log.Debug().Err(cause).Str("source", path).Msg("wireless_devices: source collection failed")
	return st.SourceFailure(path, path, "read", cause)
}

// unparsedSource writes the raw bytes of a source that Kangal read but could
// not decode. The unparsed_source record keeps all the bytes. When the
// record is too large, unparsed_source_chunk records keep the bytes. No
// evidence is missing, so the source does not set partial (R4).
func (wirelessModule) unparsedSource(source string, cause error, raw []byte, collectedAt, eventTime time.Time, eventDesc string, stats *wirelessStats, st *collection.Status) error {
	log.Debug().Err(cause).Str("source", source).Int("bytes", len(raw)).Msg("wireless_devices: source did not decode; emitted raw bytes")

	hash := rawSHA1(raw)
	data := map[string]any{
		"record_kind":  "unparsed_source",
		"source":       source,
		"parse_error":  cause.Error(),
		"raw_length":   len(raw),
		"raw_sha1":     hash,
		"raw_encoding": "base64",
		"raw_b64":      base64.StdEncoding.EncodeToString(raw),
	}
	rec := newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, eventDesc, source, cachedHostname(), "", data)
	fits, err := recordFitsDatadogLimit(rec)
	if err != nil {
		return err
	}
	if fits {
		if err := st.Emit(rec); err != nil {
			return err
		}
		stats.unparsed++
		return nil
	}

	delete(data, "raw_b64")
	chunkCount := (len(raw) + rawChunkSize - 1) / rawChunkSize
	data["raw_chunk_count"] = chunkCount
	parentRec := newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, eventDesc, source, cachedHostname(), "", data)
	if err := emitRecordWithinDatadogLimit(source, parentRec, st); err != nil {
		return err
	}
	stats.unparsed++
	for i := 0; i < chunkCount; i++ {
		start := i * rawChunkSize
		end := min(start+rawChunkSize, len(raw))
		chunkData := map[string]any{
			"record_kind":      "unparsed_source_chunk",
			"source":           source,
			"raw_encoding":     "base64",
			"raw_length":       len(raw),
			"raw_sha1":         hash,
			"raw_chunk_index":  i,
			"raw_chunk_count":  chunkCount,
			"raw_chunk_offset": start,
			"raw_b64":          base64.StdEncoding.EncodeToString(raw[start:end]),
		}
		chunkRec := newWirelessRecord(wirelessModuleName, "kangal", collectedAt, eventTime, eventDesc, source, cachedHostname(), "", chunkData)
		if err := emitRecordWithinDatadogLimit(source, chunkRec, st); err != nil {
			return err
		}
	}
	return nil
}

func rawSHA1(raw []byte) string {
	sum := sha1.Sum(raw)
	return fmt.Sprintf("%x", sum[:])
}

func emitRecordWithinDatadogLimit(source string, rec types.Record, st *collection.Status) error {
	fits, err := recordFitsDatadogLimit(rec)
	if err != nil {
		return err
	}
	if !fits {
		return fmt.Errorf("%s: unparsed source record for %s exceeds %d bytes", wirelessModuleName, source, datadogLogSizeLimit)
	}
	return st.Emit(rec)
}

func recordFitsDatadogLimit(rec types.Record) (bool, error) {
	if rec.CollectionID == "" {
		rec.CollectionID = collectionIDSizeCheck
	}
	line, err := rec.JSONLine()
	if err != nil {
		return false, fmt.Errorf("%s: encode record for size check: %w", wirelessModuleName, err)
	}
	return len(line) <= datadogLogSizeLimit, nil
}
