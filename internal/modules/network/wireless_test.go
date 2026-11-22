// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

// Device identifiers and coordinates below are synthetic test data.
var (
	testAddedAt   = time.Date(2025, 12, 5, 6, 55, 38, 0, time.UTC)
	testLastAssoc = time.Date(2025, 12, 6, 6, 58, 39, 0, time.UTC)
)

func writeWiFiFixture(t *testing.T, root map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	path := filepath.Join(t.TempDir(), "known-networks.plist")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	orig := wifiKnownNetworksPath
	wifiKnownNetworksPath = path
	t.Cleanup(func() { wifiKnownNetworksPath = orig })
}

func stubBluetooth(t *testing.T, out []byte, err error) {
	t.Helper()
	orig := bluetoothSystemProfilerRunner
	bluetoothSystemProfilerRunner = func(_ context.Context, _ string, _ time.Duration) ([]byte, error) {
		return out, err
	}
	// Keep the file-based history sources hermetic by default (point at
	// nonexistent paths → treated as absent). Tests exercising them override.
	origAir, origBt := airportPrefsPath, bluetoothPlistPath
	airportPrefsPath = filepath.Join(t.TempDir(), "no-airport.plist")
	bluetoothPlistPath = filepath.Join(t.TempDir(), "no-bt.plist")
	t.Cleanup(func() {
		bluetoothSystemProfilerRunner = orig
		airportPrefsPath, bluetoothPlistPath = origAir, origBt
	})
}

func requireRecordsByKind(t *testing.T, recs []types.Record, kind string, want int) []types.Record {
	t.Helper()
	got := recordsByKind(recs, kind)
	if len(got) != want {
		t.Fatalf("%s records = %d, want %d", kind, len(got), want)
	}
	return got
}

func requireWirelessStatus(t *testing.T, recs []types.Record) types.Record {
	t.Helper()
	return requireRecordsByKind(t, recs, "collection_status", 1)[0]
}

func oneNetworkFixture() map[string]any {
	return map[string]any{
		"wifi.network.ssid.TestNet": map[string]any{
			"AddedAt":   testAddedAt,
			"AddReason": "WiFi Menu",
			"BSSList": []any{
				map[string]any{
					"BSSID":                "00:00:5e:00:53:01",
					"Channel":              uint64(36),
					"LastAssociatedAt":     testLastAssoc,
					"IPv4NetworkSignature": "IPv4.Router=192.0.2.1;IPv4.RouterHardwareAddress=02:00:5e:00:53:02",
					"DHCPServerID":         []byte{0xc0, 0x00, 0x02, 0x01},
					"Location": map[string]any{
						"LocationLatitude":  12.34,
						"LocationLongitude": -56.78,
						"LocationAccuracy":  uint64(35),
						"LocationTimestamp": testLastAssoc,
					},
				},
			},
		},
	}
}

const btFixture = `{"SPBluetoothDataType":[{
	"controller_properties":{"controller_address":"00:00:5E:00:53:03","controller_state":"attrib_on"},
	"local_device_title":"Example Laptop",
	"device_connected":[{"Magic Keyboard":{"device_address":"00:00:5E:00:53:04","device_minorType":"Keyboard"}}],
	"device_not_connected":[{"Old Mouse":{"device_address":"11:22:33:44:55:66","device_minorType":"Mouse"}}]
}]}`

func TestWirelessStream(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(btFixture), nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	if got := len(recordsByKind(recs, "wifi_known_network")); got != 1 {
		t.Fatalf("wifi_known_network = %d, want 1", got)
	}
	bssids := recordsByKind(recs, "wifi_bssid")
	if len(bssids) != 1 {
		t.Fatalf("wifi_bssid = %d, want 1", len(bssids))
	}
	b := bssids[0]
	if b.Category != netCategory {
		t.Errorf("category = %q, want %q", b.Category, netCategory)
	}
	for k, want := range map[string]any{
		"router_ip":               "192.0.2.1",
		"router_hardware_address": "02:00:5e:00:53:02",
		"dhcp_server_id_hex":      "c0000201",
		"bssid":                   "00:00:5e:00:53:01",
	} {
		if b.Data[k] != want {
			t.Errorf("bssid data[%q] = %v, want %v", k, b.Data[k], want)
		}
	}
	if b.Data["location_latitude"] == nil {
		t.Error("expected geolocation on bssid record")
	}
	if !b.EventTime.Equal(testLastAssoc) {
		t.Errorf("event_time = %v, want %v", b.EventTime, testLastAssoc)
	}

	if got := len(recordsByKind(recs, "bluetooth_controller")); got != 1 {
		t.Errorf("bluetooth_controller = %d, want 1", got)
	}
	btDetails := requireRecordsByKind(t, recs, "bluetooth_live_detail", 1)
	root, ok := btDetails[0].Data["system_profiler_fields"].(map[string]any)
	if !ok {
		t.Fatalf("system_profiler_fields = %T, want map", btDetails[0].Data["system_profiler_fields"])
	}
	elements, ok := root[bluetoothDataType].([]any)
	if !ok || len(elements) != 1 {
		t.Fatalf("system_profiler_fields[%q] = %#v, want one element", bluetoothDataType, root[bluetoothDataType])
	}
	firstElement, ok := elements[0].(map[string]any)
	if !ok {
		t.Fatalf("Bluetooth element = %T, want map", elements[0])
	}
	if firstElement["local_device_title"] != "Example Laptop" {
		t.Errorf("live detail did not preserve extra top-level Bluetooth field: %#v", firstElement["local_device_title"])
	}
	btDevices := recordsByKind(recs, "bluetooth_device")
	if len(btDevices) != 2 {
		t.Fatalf("bluetooth_device = %d, want 2", len(btDevices))
	}
	states := map[string]bool{}
	for _, d := range btDevices {
		states[d.Data["state"].(string)] = true
		if d.Data["controller_address"] != "00:00:5E:00:53:03" {
			t.Errorf("bt device missing controller context: %v", d.Data["controller_address"])
		}
	}
	if !states["connected"] || !states["not_connected"] {
		t.Errorf("expected connected + not_connected states, got %v", states)
	}

	status := requireWirelessStatus(t, recs)
	if status.SourcePath != "network" {
		t.Errorf("status source_path = %q, want network", status.SourcePath)
	}
	if status.Data["bt_live_details_emitted"] != 1 {
		t.Errorf("bt_live_details_emitted = %v, want 1", status.Data["bt_live_details_emitted"])
	}
}

func TestWirelessSourceIsolation(t *testing.T) {
	// WiFi file missing, Bluetooth succeeds.
	orig := wifiKnownNetworksPath
	wifiKnownNetworksPath = filepath.Join(t.TempDir(), "nope.plist")
	t.Cleanup(func() { wifiKnownNetworksPath = orig })
	stubBluetooth(t, []byte(btFixture), nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recordsByKind(recs, "collection_error")) != 1 {
		t.Error("expected 1 collection_error for missing wifi file")
	}
	if len(recordsByKind(recs, "bluetooth_device")) != 2 {
		t.Error("bluetooth should still collect despite wifi failure")
	}
	status := requireWirelessStatus(t, recs)
	// The source_errors key of a file source is its path (R3).
	requireSourceError(t, status, wifiKnownNetworksPath, "read: ")
}

// TestWirelessMalformedEntry: a top-level plist key whose value is not a network
// dict must be emitted as a malformed_entry, not silently skipped.
func TestWirelessMalformedEntry(t *testing.T) {
	root := oneNetworkFixture()
	root["wifi.version"] = uint64(3) // a non-dict top-level entry
	writeWiFiFixture(t, root)
	stubBluetooth(t, []byte(btFixture), nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	mal := recordsByKind(recs, "malformed_entry")
	if len(mal) != 1 {
		t.Fatalf("expected 1 malformed_entry, got %d", len(mal))
	}
	if ctx, _ := mal[0].Data["context"].(string); ctx == "" {
		t.Error("malformed_entry missing context")
	}
	if mal[0].EventTimeDesc != "collection_time (malformed WiFi known-networks entry)" {
		t.Errorf("malformed event_time_desc = %q", mal[0].EventTimeDesc)
	}
	// The real network is still collected.
	if len(recordsByKind(recs, "wifi_known_network")) != 1 {
		t.Error("valid network should still be collected alongside the malformed entry")
	}
	status := requireWirelessStatus(t, recs)
	// The malformed_entry record keeps the raw value, so no evidence is missing.
	if status.Data["malformed_emitted"] != 1 || status.Data["partial"] != false {
		t.Errorf("malformed_emitted, partial = %v, %v; want 1, false", status.Data["malformed_emitted"], status.Data["partial"])
	}
	// stubBluetooth points both optional history plists at absent paths.
	if status.Data["artifacts_excluded"] != 2 {
		t.Errorf("artifacts_excluded = %v, want 2", status.Data["artifacts_excluded"])
	}
	excluded := requireRecordsByKind(t, recs, "excluded_entry", 2)
	for i, want := range []string{airportPrefsPath, bluetoothPlistPath} {
		if excluded[i].Data["path"] != want || excluded[i].Data["reason"] != "file does not exist" {
			t.Errorf("excluded_entry %d = %#v, want %s", i, excluded[i].Data, want)
		}
	}
}

func TestWirelessBluetoothError(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, nil, errors.New("bt failed"))

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recordsByKind(recs, "wifi_bssid")) != 1 {
		t.Error("wifi should still collect despite bluetooth failure")
	}
	errRec := requireRecordsByKind(t, recs, "collection_error", 1)[0]
	if errRec.Data["source"] != systemProfilerTool || errRec.Data["error"] != "run: bt failed" {
		t.Errorf("collection_error = %#v, want the system_profiler failure", errRec.Data)
	}
	status := requireWirelessStatus(t, recs)
	requireSourceError(t, status, systemProfilerTool, "run: bt failed")
}

// TestWirelessBluetoothErrorWithOutputParsesOutput: a system_profiler run
// that fails but prints output is parsed. Only source_errors keeps the
// failure (R2).
func TestWirelessBluetoothErrorWithOutputParsesOutput(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(btFixture), errors.New("bt warned"))

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if got := len(recordsByKind(recs, "bluetooth_device")); got != 2 {
		t.Errorf("bluetooth_device records = %d, want 2: the output is parsed", got)
	}
	requireRecordsByKind(t, recs, "collection_error", 0)
	status := requireWirelessStatus(t, recs)
	requireSourceError(t, status, systemProfilerTool, "run: bt warned")
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
}

func TestWirelessCallbackErrorAborts(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(btFixture), nil)
	want := errors.New("callback failed")

	module := wirelessModule{}
	calls := 0
	err := module.Stream(t.Context(), newTestCollectionRun(module), func(types.Record) error {
		calls++
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("Stream error = %v, want callback error %v", err, want)
	}
	if calls != 1 {
		t.Fatalf("callback calls = %d, want 1: no record after a callback failure", calls)
	}
}

func TestWirelessCancellationReturnsErrorAndStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var recs []types.Record
	module := wirelessModule{}
	err := module.Stream(ctx, newTestCollectionRun(module), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
	if status.Data["source_errors"] != nil {
		t.Errorf("source_errors = %#v, want none: cancellation is not a source failure", status.Data["source_errors"])
	}
}

func TestWirelessWiFiDecodeErrorPreservesRaw(t *testing.T) {
	raw := []byte("not a plist")
	p := filepath.Join(t.TempDir(), "bad-known-networks.plist")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	setPath(t, &wifiKnownNetworksPath, p)
	stubBluetooth(t, []byte(btFixture), nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	requireRecordsByKind(t, recs, "collection_error", 0)
	errs := requireRecordsByKind(t, recs, "unparsed_source", 1)
	if errs[0].Data["source"] != p || errs[0].Data["parse_error"] == "" {
		t.Errorf("unparsed_source = %#v, want source %s and a parse_error", errs[0].Data, p)
	}
	gotRaw, err := base64.StdEncoding.DecodeString(errs[0].Data["raw_b64"].(string))
	if err != nil {
		t.Fatalf("decode raw_b64: %v", err)
	}
	if !bytes.Equal(gotRaw, raw) {
		t.Fatalf("raw_b64 decoded to %q, want %q", gotRaw, raw)
	}
	if errs[0].Data["raw_length"] != len(raw) {
		t.Errorf("raw_length = %v, want %d", errs[0].Data["raw_length"], len(raw))
	}
	if errs[0].Data["raw_sha1"] != rawSHA1(raw) {
		t.Errorf("raw_sha1 = %v, want %s", errs[0].Data["raw_sha1"], rawSHA1(raw))
	}
	if fits, err := recordFitsDatadogLimit(errs[0]); err != nil || !fits {
		t.Fatalf("unparsed_source should fit final Datadog log shape: fits=%v err=%v", fits, err)
	}
	// The record keeps all the bytes, so no evidence is missing (R4).
	status := requireWirelessStatus(t, recs)
	if status.Data["unparsed_sources_emitted"] != 1 || status.Data["partial"] != false {
		t.Errorf("unparsed_sources_emitted, partial = %v, %v; want 1, false", status.Data["unparsed_sources_emitted"], status.Data["partial"])
	}
}

// TestWirelessBluetoothEmptyOutputIsSourceFailure: system_profiler output
// with no bytes has no usable evidence, so the whole source failed (R2).
func TestWirelessBluetoothEmptyOutputIsSourceFailure(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte{}, nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	errRec := requireRecordsByKind(t, recs, "collection_error", 1)[0]
	if errRec.Data["source"] != systemProfilerTool || errRec.Data["error"] != "run: "+errSystemProfilerNoOutput.Error() {
		t.Errorf("collection_error = %#v, want the no-output failure", errRec.Data)
	}
	requireRecordsByKind(t, recs, "unparsed_source", 0)
	status := requireWirelessStatus(t, recs)
	requireSourceError(t, status, systemProfilerTool, errSystemProfilerNoOutput.Error())
}

func TestWirelessWiFiDecodeErrorChunksRawAboveDatadogLimit(t *testing.T) {
	raw := bytes.Repeat([]byte("x"), 800_000)
	p := filepath.Join(t.TempDir(), "large-bad-known-networks.plist")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	setPath(t, &wifiKnownNetworksPath, p)
	stubBluetooth(t, []byte(btFixture), nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	requireRecordsByKind(t, recs, "collection_error", 0)
	errs := requireRecordsByKind(t, recs, "unparsed_source", 1)
	if _, ok := errs[0].Data["raw_b64"]; ok {
		t.Fatal("unparsed_source should omit raw_b64 when the full record exceeds the Datadog limit")
	}
	chunkCount, ok := errs[0].Data["raw_chunk_count"].(int)
	if !ok || chunkCount <= 1 {
		t.Fatalf("raw_chunk_count = %#v, want more than 1", errs[0].Data["raw_chunk_count"])
	}
	if fits, err := recordFitsDatadogLimit(errs[0]); err != nil || !fits {
		t.Fatalf("chunk parent should fit final Datadog log shape: fits=%v err=%v", fits, err)
	}
	chunks := requireRecordsByKind(t, recs, "unparsed_source_chunk", chunkCount)
	reassembled := make([]byte, 0, len(raw))
	for i, chunk := range chunks {
		if chunk.Data["raw_chunk_index"] != i {
			t.Fatalf("chunk index = %v, want %d", chunk.Data["raw_chunk_index"], i)
		}
		decoded, err := base64.StdEncoding.DecodeString(chunk.Data["raw_b64"].(string))
		if err != nil {
			t.Fatalf("decode chunk %d: %v", i, err)
		}
		reassembled = append(reassembled, decoded...)
		if fits, err := recordFitsDatadogLimit(chunk); err != nil || !fits {
			t.Fatalf("chunk %d should fit final Datadog log shape: fits=%v err=%v", i, fits, err)
		}
	}
	if !bytes.Equal(reassembled, raw) {
		t.Fatal("raw chunks did not reassemble to original artifact bytes")
	}
	requireWirelessStatus(t, recs)
}

// setPath overrides a package-level path var and restores it via t.Cleanup, so
// hermeticity does not depend on another helper's cleanup capturing the original.
func setPath(t *testing.T, p *string, v string) {
	t.Helper()
	orig := *p
	*p = v
	t.Cleanup(func() { *p = orig })
}

func writePlist(t *testing.T, name string, root map[string]any) string {
	t.Helper()
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWirelessBluetoothHistory: previously-paired/cached devices from
// com.apple.Bluetooth.plist are emitted as bluetooth_paired records + a detail.
func TestWirelessBluetoothHistory(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(btFixture), nil)
	setPath(t, &bluetoothPlistPath, writePlist(t, "com.apple.Bluetooth.plist", map[string]any{
		"DeviceCache":     map[string]any{"aa:bb:cc:dd:ee:ff": map[string]any{"Name": "Magic Keyboard"}},
		"PersistentPorts": map[string]any{"11:22:33:44:55:66": map[string]any{"BSDName": "BoseQCHeadphones"}},
		"PairedDevices":   []any{"77:88:99:aa:bb:cc"},
	}))

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	paired := recordsByKind(recs, "bluetooth_paired")
	if len(paired) != 3 {
		t.Fatalf("bluetooth_paired = %d, want 3 (2 dict + 1 array)", len(paired))
	}
	var gotKeyboard bool
	for _, r := range paired {
		if r.Data["device_mac"] == "aa:bb:cc:dd:ee:ff" && r.Data["device_name"] == "Magic Keyboard" {
			gotKeyboard = true
		}
	}
	if !gotKeyboard {
		t.Error("expected DeviceCache device with resolved name")
	}
	if len(recordsByKind(recs, "bluetooth_history_detail")) != 1 {
		t.Error("expected 1 bluetooth_history_detail record")
	}
	requireWirelessStatus(t, recs)
}

// TestWirelessAirportPrefs: legacy RememberedNetworks in the airport prefs plist
// are emitted as wifi_known_network records + a verbatim detail.
func TestWirelessAirportPrefs(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(btFixture), nil)
	setPath(t, &airportPrefsPath, writePlist(t, "com.apple.airport.preferences.plist", map[string]any{
		"RememberedNetworks": []any{map[string]any{"SSIDString": "OldNet"}},
		"PreferredOrder":     []any{},
	}))

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	var airportNet bool
	for _, r := range recordsByKind(recs, "wifi_known_network") {
		if r.Data["source"] == "airport_preferences" && r.Data["ssid"] == "OldNet" {
			airportNet = true
		}
	}
	if !airportNet {
		t.Error("expected a wifi_known_network from airport_preferences (OldNet)")
	}
	if len(recordsByKind(recs, "wifi_airport_prefs")) != 1 {
		t.Error("expected 1 wifi_airport_prefs detail record")
	}
	requireWirelessStatus(t, recs)
}

func TestWirelessAirportMalformedUsesPlistMTimeButCollectionTime(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(btFixture), nil)
	path := writePlist(t, "com.apple.airport.preferences.plist", map[string]any{
		"RememberedNetworks": "bad-shape",
	})
	mtime := time.Date(2024, 10, 3, 4, 5, 6, 0, time.UTC)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	setPath(t, &airportPrefsPath, path)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	mal := requireRecordsByKind(t, recs, "malformed_entry", 1)[0]
	if !mal.EventTime.Equal(mtime) {
		t.Errorf("malformed event_time = %v, want %v", mal.EventTime, mtime)
	}
	if mal.EventTimeDesc != "airport preferences plist mtime (malformed entry)" {
		t.Errorf("malformed event_time_desc = %q", mal.EventTimeDesc)
	}
	if !mal.Collected.After(mtime) {
		t.Errorf("malformed collected = %v, want collection time after plist mtime %v", mal.Collected, mtime)
	}
}

// TestWirelessBluetoothKeyAbsent: valid JSON that lacks the SPBluetoothDataType
// key (e.g. a schema change) must surface a malformed_entry, not silently drop.
func TestWirelessBluetoothKeyAbsent(t *testing.T) {
	writeWiFiFixture(t, oneNetworkFixture())
	stubBluetooth(t, []byte(`{"SomeOtherKey":[]}`), nil)

	recs, err := collectTestModule(t.Context(), wirelessModule{})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	mal := recordsByKind(recs, "malformed_entry")
	var found bool
	for _, r := range mal {
		if r.Data["context"] == "bluetooth.root_key_absent" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a malformed_entry for absent SPBluetoothDataType key, got %d malformed records", len(mal))
	}
	if len(recordsByKind(recs, "bluetooth_device")) != 0 {
		t.Error("no bluetooth_device records expected when key is absent")
	}
	requireWirelessStatus(t, recs)
}

func TestStatusContractWirelessDevices(t *testing.T) {
	writeWiFiFixture(t, map[string]any{})
	stubBluetooth(t, []byte(`{"SPBluetoothDataType":[]}`), nil)
	m := wirelessModule{}
	t.Run("completed", func(t *testing.T) {
		statustest.Completed(t, "wireless_devices", m, newTestCollectionRun(m))
	})
	t.Run("sink failure", func(t *testing.T) {
		statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
	})
}
