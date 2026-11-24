// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

// stubConnectedDevices returns a module with fake system_profiler/ioreg runners.
// spOut maps a data type to its JSON output; ioregOut is the USB XML plist. A
// data type absent from spOut (or ioregOut nil) returns spErr/ioregErr for that
// source. File sources are hermetic by default. The shared Unified Log source
// is installed in each test Run by collectConnectedDevices.
func stubConnectedDevices(t *testing.T, spOut map[string][]byte, spErr error, ioregOut []byte, ioregErr error) connectedDevicesModule {
	t.Helper()
	return connectedDevicesModule{
		systemProfilerRunner: func(_ context.Context, dataType string, _ time.Duration) ([]byte, []byte, error) {
			if out, ok := spOut[dataType]; ok {
				return out, nil, nil
			}
			if spErr != nil {
				return nil, nil, spErr
			}
			return nil, nil, errors.New("no fixture for " + dataType)
		},
		ioregRunner: func(_ context.Context, _ time.Duration) ([]byte, []byte, error) {
			if ioregErr != nil {
				return nil, nil, ioregErr
			}
			return ioregOut, nil, nil
		},
		displayHistoryPaths: func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) { return nil, nil, nil, 0 },
	}
}

type fakeUnifiedLogHandle struct {
	query         collection.UnifiedLogQuery
	items         []collection.UnifiedLogItem
	summary       collection.UnifiedLogSummary
	err           error
	beforeConsume func()
}

func (h *fakeUnifiedLogHandle) Query() collection.UnifiedLogQuery { return h.query }

func (h *fakeUnifiedLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	if h.beforeConsume != nil {
		h.beforeConsume()
	}
	// The real handle returns a zero summary with any error, and a source
	// failure as a summary with a nil error.
	for _, item := range h.items {
		if ctx.Err() != nil {
			return collection.UnifiedLogSummary{}, context.Cause(ctx)
		}
		if err := fn(item); err != nil {
			return collection.UnifiedLogSummary{}, err
		}
	}
	if ctx.Err() != nil {
		return collection.UnifiedLogSummary{}, context.Cause(ctx)
	}
	if h.err != nil {
		return collection.UnifiedLogSummary{}, h.err
	}
	return h.summary, nil
}

func emptyUnifiedLogHandle() *fakeUnifiedLogHandle {
	return &fakeUnifiedLogHandle{query: collection.UnifiedLogQuery{
		Scope:      collection.UnifiedLogInterestConnectedDevices,
		End:        time.Date(2026, 7, 3, 13, 8, 13, 0, time.UTC),
		Invocation: deviceLogSource(),
	}}
}

func collectConnectedDevices(t *testing.T, ctx context.Context, m connectedDevicesModule, handles ...collection.UnifiedLogHandle) ([]types.Record, error) {
	t.Helper()
	handle := collection.UnifiedLogHandle(emptyUnifiedLogHandle())
	if len(handles) > 0 {
		handle = handles[0]
	}
	if len(handles) > 1 {
		t.Fatalf("collectConnectedDevices got %d handles, want at most 1", len(handles))
	}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		connectedDevicesModuleName: m.Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	streams, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{
		connectedDevicesModuleName: handle,
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles: %v", err)
	}
	run := collection.NewRun(collection.NewSnapshot("test", time.Date(2026, 7, 3, 13, 8, 13, 0, time.UTC), "test-host"), plans, streams)
	var records []types.Record
	err = m.Stream(ctx, run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}

const testMaxUnifiedLogLineBytes = 8 << 20

func unifiedLogFixture(t *testing.T, scope collection.UnifiedLogInterest, ndjson string, terminal collection.UnifiedLogSummary, terminalErr error) *fakeUnifiedLogHandle {
	t.Helper()
	handle := &fakeUnifiedLogHandle{
		query: collection.UnifiedLogQuery{
			Scope:      scope,
			End:        time.Date(2026, 7, 3, 13, 8, 13, 0, time.UTC),
			Invocation: deviceLogSource(),
		},
		summary: terminal,
		err:     terminalErr,
	}
	for _, raw := range bytes.Split([]byte(ndjson), []byte{'\n'}) {
		raw = bytes.TrimSuffix(raw, []byte{'\r'})
		if len(raw) == 0 {
			continue
		}
		handle.summary.SourceLines++
		handle.summary.RoutedLines++
		if len(raw) > testMaxUnifiedLogLineBytes {
			retained := raw[:testMaxUnifiedLogLineBytes]
			rawInfo := collection.UnifiedLogRawEvidence{
				Truncated:      true,
				OriginalLength: len(raw),
				OriginalSHA1:   sha1Hex(raw),
			}
			item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, retained, "line exceeds test cap", rawInfo)
			if err != nil {
				t.Fatalf("NewUnifiedLogItem malformed: %v", err)
			}
			handle.items = append(handle.items, item)
			handle.summary.SourceMalformed++
			handle.summary.RoutedMalformed++
			continue
		}

		entry, err := decodeJSONObject(raw)
		if err != nil {
			item, itemErr := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, raw, err.Error(), collection.UnifiedLogRawEvidence{})
			if itemErr != nil {
				t.Fatalf("NewUnifiedLogItem malformed: %v", itemErr)
			}
			handle.items = append(handle.items, item)
			handle.summary.SourceMalformed++
			handle.summary.RoutedMalformed++
			continue
		}

		kind := collection.UnifiedLogItemEntry
		if _, trailer := entry["finished"]; trailer {
			kind = collection.UnifiedLogItemTrailer
			handle.summary.SourceTrailers++
			handle.summary.RoutedTrailers++
			if count, ok := deviceLogTrailerCount(entry); ok {
				handle.summary.SourceReportedCount = int64(count)
				handle.summary.SourceCountSet = true
			}
		} else {
			handle.summary.SourceEntries++
			handle.summary.RoutedEntries++
		}
		item, itemErr := collection.NewUnifiedLogItem(kind, entry, raw, "", collection.UnifiedLogRawEvidence{})
		if itemErr != nil {
			t.Fatalf("NewUnifiedLogItem %s: %v", kind, itemErr)
		}
		handle.items = append(handle.items, item)
	}
	return handle
}

func cdRecordsByKind(recs []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == kind {
			out = append(out, r)
		}
	}
	return out
}

func cdStatus(t *testing.T, recs []types.Record) types.Record {
	t.Helper()
	status := cdRecordsByKind(recs, "collection_status")
	if len(status) != 1 {
		t.Fatalf("collection_status = %d, want 1", len(status))
	}
	return status[0]
}

func assertClassification(t *testing.T, data map[string]any, evidenceScope, connectionScope string, physicalExternal, pluggedExternal bool) {
	t.Helper()
	for k, want := range map[string]any{
		"evidence_scope":    evidenceScope,
		"connection_scope":  connectionScope,
		"physical_external": physicalExternal,
		"plugged_external":  pluggedExternal,
	} {
		if got := data[k]; got != want {
			t.Fatalf("classification %s = %v, want %v in %v", k, got, want, data)
		}
	}
}

func assertRawPreview(t *testing.T, data map[string]any, prefix string, raw []byte) {
	t.Helper()
	if got := data[prefix+"_length"]; got != len(raw) {
		t.Fatalf("%s_length = %v, want %d", prefix, got, len(raw))
	}
	if got := data[prefix+"_sha1"]; got != sha1Hex(raw) {
		t.Fatalf("%s_sha1 = %v, want %s", prefix, got, sha1Hex(raw))
	}
	if len(raw) <= maxInlineErrorRawBytes {
		if got := data[prefix+"_b64"]; got != base64.StdEncoding.EncodeToString(raw) {
			t.Fatalf("%s_b64 = %v, want exact raw base64", prefix, got)
		}
		return
	}
	preview := raw[:maxInlineErrorRawBytes]
	if got := data[prefix+"_preview_b64"]; got != base64.StdEncoding.EncodeToString(preview) {
		t.Fatalf("%s_preview_b64 mismatch", prefix)
	}
	if got := data[prefix+"_preview_length"]; got != len(preview) {
		t.Fatalf("%s_preview_length = %v, want %d", prefix, got, len(preview))
	}
	if data[prefix+"_preview_truncated"] != true && data[prefix+"_inline_truncated"] != true {
		t.Fatalf("%s preview truncation marker missing: %v", prefix, data)
	}
}

func assertJSONPreview(t *testing.T, data map[string]any, prefix string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal preview value: %v", err)
	}
	if got := data[prefix+"_length"]; got != len(raw) {
		t.Fatalf("%s_length = %v, want %d", prefix, got, len(raw))
	}
	if got := data[prefix+"_sha1"]; got != sha1Hex(raw) {
		t.Fatalf("%s_sha1 = %v, want %s", prefix, got, sha1Hex(raw))
	}
	previewLen := len(raw)
	if previewLen > maxInlineErrorRawBytes {
		previewLen = maxInlineErrorRawBytes
	}
	if got := data[prefix+"_preview_b64"]; got != base64.StdEncoding.EncodeToString(raw[:previewLen]) {
		t.Fatalf("%s_preview_b64 mismatch", prefix)
	}
	if got := data[prefix+"_preview_length"]; got != previewLen {
		t.Fatalf("%s_preview_length = %v, want %d", prefix, got, previewLen)
	}
	if len(raw) > previewLen && data[prefix+"_preview_truncated"] != true {
		t.Fatalf("%s_preview_truncated missing: %v", prefix, data)
	}
}

func assertFilePrefixPreview(t *testing.T, data map[string]any, prefix string, raw []byte) {
	t.Helper()
	if got := data[prefix+"_length"]; got != int64(len(raw)) {
		t.Fatalf("%s_length = %v, want %d", prefix, got, len(raw))
	}
	preview := raw
	if len(preview) > maxInlineErrorRawBytes {
		preview = preview[:maxInlineErrorRawBytes]
	}
	if got := data[prefix+"_preview_sha1"]; got != sha1Hex(preview) {
		t.Fatalf("%s_preview_sha1 = %v, want %s", prefix, got, sha1Hex(preview))
	}
	if got := data[prefix+"_preview_b64"]; got != base64.StdEncoding.EncodeToString(preview) {
		t.Fatalf("%s_preview_b64 mismatch", prefix)
	}
	if got := data[prefix+"_preview_length"]; got != len(preview) {
		t.Fatalf("%s_preview_length = %v, want %d", prefix, got, len(preview))
	}
	if len(raw) > len(preview) && data[prefix+"_preview_truncated"] != true {
		t.Fatalf("%s_preview_truncated missing: %v", prefix, data)
	}
}

var cdFixtures = map[string][]byte{
	"SPDisplaysDataType": []byte(`{"SPDisplaysDataType":[{"_name":"Apple M3 Max","spdisplays_ndrvs":[
		{"_name":"DELL U2723QE","_spdisplays_display-serial-number":"SN123","_spdisplays_display-product-id":"a04e","_spdisplays_display-vendor-id":"610","_spdisplays_display-week":"12","_spdisplays_display-year":"2024","_spdisplays_displayID":"1","_spdisplays_pixels":"3840 x 2160","spdisplays_ambient_brightness":"spdisplays_yes","spdisplays_connection_type":"dp_dongle","spdisplays_display_type":"spdisplays_external","spdisplays_main":"spdisplays_yes","spdisplays_mirror":"spdisplays_off","spdisplays_online":"spdisplays_yes","spdisplays_rotation":"spdisplays_supported","_spdisplays_resolution":"3840 x 2160"}
	]}]}`),
	"SPAudioDataType": []byte(`{"SPAudioDataType":[{"_items":[
			{"_name":"DELL U2723QE","coreaudio_device_transport":"coreaudio_device_type_displayport","coreaudio_device_manufacturer":"DEL"},
			{"_name":"Bose QC Headphones","coreaudio_device_transport":"coreaudio_device_type_bluetooth","coreaudio_device_manufacturer":"Apple Inc."},
			{"_name":"ZoomAudioDevice","coreaudio_device_transport":"coreaudio_device_type_virtual","coreaudio_device_manufacturer":"Zoom"}
		]}]}`),
	"SPThunderboltDataType": []byte(`{"SPThunderboltDataType":[
		{"_name":"thunderboltusb4_bus_0","vendor_name_key":"Apple Inc.","device_name_key":"MacBook Pro","domain_uuid_key":"UUID-1"}
	]}`),
}

const cdUSBFixture = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
	<key>IORegistryEntryName</key><string>USB3.0 Hub</string>
	<key>USB Vendor Name</key><string>Acme</string>
	<key>USB Product Name</key><string>SuperHub</string>
	<key>USB Serial Number</key><string>USB-SN</string>
	<key>USB Address</key><integer>7</integer>
	<key>PortNum</key><integer>2</integer>
	<key>idVendor</key><integer>1234</integer>
	<key>idProduct</key><integer>5678</integer>
	<key>bcdDevice</key><integer>528</integer>
	<key>bDeviceClass</key><integer>9</integer>
	<key>bDeviceSubClass</key><integer>0</integer>
	<key>bDeviceProtocol</key><integer>1</integer>
	<key>non-removable</key><string>yes</string>
</dict></array></plist>`

func TestConnectedDevicesCollect(t *testing.T) {
	m := stubConnectedDevices(t, cdFixtures, nil, []byte(cdUSBFixture), nil)

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	counts := map[string]int{
		"display":               1,
		"audio_device":          1,
		"audio_device_filtered": 2,
		"thunderbolt_bus":       1,
		"usb_device":            1,
	}
	for kind, want := range counts {
		if got := len(cdRecordsByKind(recs, kind)); got != want {
			t.Fatalf("%s records = %d, want %d", kind, got, want)
		}
	}

	// A display_adapter (GPU parent) record is always emitted alongside displays.
	adapters := cdRecordsByKind(recs, "display_adapter")
	if got := len(adapters); got != 1 {
		t.Fatalf("display_adapter records = %d, want 1 (GPU parent always emitted)", got)
	}
	assertClassification(t, adapters[0].Data, evidenceScopeCurrent, connectionScopeHostAdapter, false, false)

	disp := cdRecordsByKind(recs, "display")[0]
	assertClassification(t, disp.Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if disp.Module != connectedDevicesModuleName || disp.Category != connectedDevicesCategory {
		t.Errorf("module/category = %q/%q", disp.Module, disp.Category)
	}
	if disp.Data["serial_number"] != "SN123" || disp.Data["product_id"] != "a04e" {
		t.Errorf("display promoted fields missing: %v", disp.Data)
	}
	for k, want := range map[string]any{
		"name":                       "DELL U2723QE",
		"display_id":                 "1",
		"pixels":                     "3840 x 2160",
		"display_type":               "spdisplays_external",
		"manufactured_week":          12,
		"manufactured_year":          2024,
		"ambient_brightness_enabled": 1,
		"main":                       1,
		"mirror":                     0,
		"online":                     1,
		"rotation":                   0,
	} {
		if got := disp.Data[k]; got != want {
			t.Errorf("display normalized %s = %v, want %v", k, got, want)
		}
	}
	if disp.Data["display_fields"] == nil {
		t.Error("display_fields missing after normalization")
	}
	if disp.SourcePath != "system_profiler -json SPDisplaysDataType" {
		t.Errorf("display source = %q", disp.SourcePath)
	}
	audio := cdRecordsByKind(recs, "audio_device")[0]
	assertClassification(t, audio.Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if audio.Data["device_name"] != "DELL U2723QE" {
		t.Errorf("audio device = %v, want only the plugged display audio endpoint", audio.Data["device_name"])
	}
	for _, filteredAudio := range cdRecordsByKind(recs, "audio_device_filtered") {
		scope, _ := filteredAudio.Data["connection_scope"].(string)
		assertClassification(t, filteredAudio.Data, evidenceScopeCurrent, scope, scope == connectionScopeWirelessExternal, false)
		if filteredAudio.Data["filter_reason"] != "non_plugged_audio_device" {
			t.Fatalf("filtered audio filter_reason = %v", filteredAudio.Data["filter_reason"])
		}
		if filteredAudio.Data["plugged_external"] != false {
			t.Fatalf("filtered audio should not be treated as plugged endpoint: %v", filteredAudio.Data)
		}
	}
	thunderbolt := cdRecordsByKind(recs, "thunderbolt_bus")[0]
	assertClassification(t, thunderbolt.Data, evidenceScopeCurrent, connectionScopeBusController, false, false)
	usb := cdRecordsByKind(recs, "usb_device")[0]
	assertClassification(t, usb.Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if usb.Data["vendor_name"] != "Acme" {
		t.Errorf("usb vendor_name = %v", usb.Data["vendor_name"])
	}
	for k, want := range map[string]any{
		"vendor":      "Acme",
		"model":       "SuperHub",
		"serial":      "USB-SN",
		"usb_address": 7,
		"usb_port":    2,
		"vendor_id":   "04d2",
		"model_id":    "162e",
		"version":     "2.10",
		"class":       "9",
		"subclass":    "0",
		"protocol":    "1",
		"removable":   0,
	} {
		if got := usb.Data[k]; got != want {
			t.Errorf("usb normalized %s = %v, want %v", k, got, want)
		}
	}
	if usb.Data["device_fields"] == nil || usb.Data["id_vendor"] == nil || usb.Data["id_product"] == nil {
		t.Errorf("usb raw/promoted fields missing after normalization: %v", usb.Data)
	}

	status := cdRecordsByKind(recs, "collection_status")
	if len(status) != 1 {
		t.Fatalf("expected 1 status record, got %d", len(status))
	}
	assertClassification(t, status[0].Data, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)
	for k, want := range map[string]int{
		"displays_emitted":            1,
		"display_adapters_emitted":    1,
		"display_history_emitted":     0,
		"audio_emitted":               1,
		"audio_excluded":              2,
		"thunderbolt_emitted":         1,
		"usb_emitted":                 1,
		"lines_read_count":            0,
		"events_returned_count":       0,
		"malformed_emitted":           0,
		"malformed_truncated_skipped": 0,
		"encode_errors":               0,
	} {
		if got := status[0].Data[k]; got != want {
			t.Errorf("status %s = %v, want %d", k, got, want)
		}
	}
	if status[0].Data["device_log_filter_version"] != deviceLogFilterVersion {
		t.Errorf("status device_log_filter_version = %v, want %s", status[0].Data["device_log_filter_version"], deviceLogFilterVersion)
	}
	filtered, ok := status[0].Data["audio_excluded_by_scope"].(map[string]int)
	if !ok {
		t.Fatalf("audio_filtered_by_scope = %T %v", status[0].Data["audio_excluded_by_scope"], status[0].Data["audio_excluded_by_scope"])
	}
	if filtered[connectionScopeWirelessExternal] != 1 || filtered[connectionScopeVirtual] != 1 {
		t.Fatalf("audio_filtered_by_scope = %v, want one wireless_external and one virtual", filtered)
	}
}

func TestUSBNormalizationHelpers(t *testing.T) {
	version, ok := usbBCDVersion(uint64(0x0201))
	if !ok || version != "2.1" {
		t.Fatalf("usbBCDVersion(0x0201) = %q/%v, want 2.1/true", version, ok)
	}
	id, ok := usbHexID(uint64(0x05ac))
	if !ok || id != "05ac" {
		t.Fatalf("usbHexID(0x05ac) = %q/%v, want 05ac/true", id, ok)
	}
}

func TestUSBInterfacePromotion(t *testing.T) {
	tests := []struct {
		name        string
		entry       map[string]any
		wantCount   int
		wantClasses []map[string]any
		wantErr     bool
	}{
		{
			name:  "children key absent",
			entry: map[string]any{},
		},
		{
			name: "children contain no interfaces",
			entry: map[string]any{
				"IORegistryEntryChildren": []any{
					map[string]any{"IOObjectClass": "IOUSBHostHub"},
				},
			},
		},
		{
			name: "children have wrong shape",
			entry: map[string]any{
				"IORegistryEntryChildren": "not an array",
			},
			wantErr: true,
		},
		{
			name: "interface descriptors are normalized",
			entry: map[string]any{
				"IORegistryEntryChildren": []any{
					map[string]any{
						"IOObjectClass":      "IOUSBHostInterface",
						"bInterfaceClass":    uint64(3),
						"bInterfaceSubClass": uint64(1),
						"bInterfaceProtocol": uint64(2),
					},
					map[string]any{
						"IOObjectClass":      "IOUSBHostInterface",
						"bInterfaceClass":    uint64(8),
						"bInterfaceSubClass": uint64(6),
						"bInterfaceProtocol": uint64(80),
					},
					map[string]any{
						"IOObjectClass":      "IOUSBHostInterface",
						"bInterfaceClass":    uint64(2),
						"bInterfaceProtocol": "*",
					},
					map[string]any{"IOObjectClass": "IOUSBHostDevice"},
				},
			},
			wantCount: 3,
			wantClasses: []map[string]any{
				{"class": "3", "subclass": "1", "protocol": "2"},
				{"class": "8", "subclass": "6", "protocol": "80"},
				{"class": "2"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := usbDeviceData(tt.entry, "fixture")
			if (err != nil) != tt.wantErr {
				t.Fatalf("usbDeviceData error = %v, want error %v", err, tt.wantErr)
			}
			if tt.wantCount == 0 {
				if _, ok := data["interface_count"]; ok {
					t.Fatalf("interface_count = %v, want absent", data["interface_count"])
				}
				if _, ok := data["interface_classes"]; ok {
					t.Fatalf("interface_classes = %v, want absent", data["interface_classes"])
				}
			} else {
				if got := data["interface_count"]; got != tt.wantCount {
					t.Fatalf("interface_count = %v, want %d", got, tt.wantCount)
				}
				got, ok := data["interface_classes"].([]map[string]any)
				if !ok || !slices.EqualFunc(got, tt.wantClasses, func(a, b map[string]any) bool {
					return maps.Equal(a, b)
				}) {
					t.Fatalf("interface_classes = %T %v, want %v", data["interface_classes"], data["interface_classes"], tt.wantClasses)
				}
			}

			if _, sourceHasChildren := tt.entry["IORegistryEntryChildren"]; sourceHasChildren {
				deviceFields, ok := data["device_fields"].(map[string]any)
				if !ok {
					t.Fatalf("device_fields = %T, want map", data["device_fields"])
				}
				if _, ok := deviceFields["IORegistryEntryChildren"]; !ok {
					t.Fatal("interface promotion removed IORegistryEntryChildren from device_fields")
				}
				if _, ok := tt.entry["IORegistryEntryChildren"]; !ok {
					t.Fatal("interface promotion mutated the source entry")
				}
			}
		})
	}
}

func TestUSBMalformedChildrenDiagnostic(t *testing.T) {
	fixture := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
	<key>IORegistryEntryName</key><string>Malformed Device</string>
	<key>IORegistryEntryChildren</key><string>not an array</string>
</dict></array></plist>`
	m := stubConnectedDevices(t, cdFixtures, errors.New("skip sp misses"), []byte(fixture), nil)

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if got := len(cdRecordsByKind(recs, "usb_device")); got != 1 {
		t.Fatalf("usb_device records = %d, want 1", got)
	}
	malformed := cdRecordsByKind(recs, "malformed_entry")
	found := false
	for _, record := range malformed {
		if record.Data["context"] == "usb_device.IORegistryEntryChildren" {
			found = true
			if record.Data["raw"] != "not an array" {
				t.Fatalf("malformed children raw = %v, want preserved value", record.Data["raw"])
			}
		}
	}
	if !found {
		t.Fatalf("missing malformed USB children diagnostic: %v", malformed)
	}
}

func TestAnyIntRejectsOverflow(t *testing.T) {
	tooLarge := uint64(math.MaxInt) + 1
	tests := []any{
		tooLarge,
		json.Number(strconv.FormatUint(tooLarge, 10)),
		float64(math.MaxInt) * 2,
		strconv.FormatUint(tooLarge, 10),
	}
	for _, tt := range tests {
		if got, ok := anyInt(tt); ok {
			t.Fatalf("anyInt(%T %[1]v) = %d/true, want false", tt, got)
		}
	}
}

// Device serials and UUIDs in these fixtures are synthetic. Public product and
// vendor identifiers remain to test manufacturer decoding.
func TestConnectedDevicesClassifiesDisplayAndAudio(t *testing.T) {
	displayScope, physical, plugged := classifyDisplaySource(map[string]any{"spdisplays_display_type": "spdisplays_internal"})
	if displayScope != connectionScopeBuiltIn || physical || plugged {
		t.Fatalf("internal display classification = %s/%v/%v, want built_in/false/false", displayScope, physical, plugged)
	}
	displayScope, physical, plugged = classifyDisplaySource(map[string]any{"spdisplays_display_type": "spdisplays_external"})
	if displayScope != connectionScopePluggedExternal || !physical || !plugged {
		t.Fatalf("external display classification = %s/%v/%v, want plugged_external/true/true", displayScope, physical, plugged)
	}
	displayScope, physical, plugged = classifyDisplaySource(map[string]any{
		"_name":                             "DELL U2723QE",
		"_spdisplays_display-serial-number": "abcd0001",
		"_spdisplays_display-product-id":    "4279",
		"_spdisplays_display-vendor-id":     "10ac",
		"spdisplays_online":                 "spdisplays_yes",
		"spdisplays_pixelresolution":        "spdisplays_2160p",
		"spdisplays_rotation":               "spdisplays_supported",
	})
	if displayScope != connectionScopePluggedExternal || !physical || !plugged {
		t.Fatalf("display with EDID but no display_type classification = %s/%v/%v, want plugged_external/true/true", displayScope, physical, plugged)
	}
	for _, tt := range []struct {
		name     string
		src      map[string]any
		scope    string
		physical bool
		plugged  bool
	}{
		{
			name:     "airplay",
			src:      map[string]any{"_name": "AirPlay Display", "spdisplays_connection_type": "spdisplays_airplay", "spdisplays_online": "spdisplays_yes"},
			scope:    connectionScopeWirelessExternal,
			physical: true,
		},
		{
			name:     "sidecar",
			src:      map[string]any{"_name": "Sidecar Display", "spdisplays_display_type": "spdisplays_external", "spdisplays_online": "spdisplays_yes"},
			scope:    connectionScopeWirelessExternal,
			physical: true,
		},
		{
			name:  "virtual",
			src:   map[string]any{"_name": "Virtual Display", "spdisplays_display_type": "spdisplays_virtual", "spdisplays_online": "spdisplays_yes"},
			scope: connectionScopeVirtual,
		},
	} {
		t.Run("display "+tt.name, func(t *testing.T) {
			scope, physical, plugged := classifyDisplaySource(tt.src)
			if scope != tt.scope || physical != tt.physical || plugged != tt.plugged {
				t.Fatalf("classification = %s/%v/%v, want %s/%v/%v", scope, physical, plugged, tt.scope, tt.physical, tt.plugged)
			}
		})
	}

	tests := []struct {
		transport string
		scope     string
		physical  bool
		plugged   bool
	}{
		{"coreaudio_device_type_builtin", connectionScopeBuiltIn, false, false},
		{"coreaudio_device_type_virtual", connectionScopeVirtual, false, false},
		{"coreaudio_device_type_bluetooth", connectionScopeWirelessExternal, true, false},
		{"coreaudio_device_type_displayport", connectionScopePluggedExternal, true, true},
		{"coreaudio_device_type_usb", connectionScopePluggedExternal, true, true},
	}
	for _, tt := range tests {
		scope, physical, plugged := classifyAudioSource(map[string]any{"coreaudio_device_transport": tt.transport})
		if scope != tt.scope || physical != tt.physical || plugged != tt.plugged {
			t.Fatalf("audio transport %q classification = %s/%v/%v, want %s/%v/%v", tt.transport, scope, physical, plugged, tt.scope, tt.physical, tt.plugged)
		}
	}
}

// TestConnectedDevicesMalformedEntry: a present-but-wrong-shape array element
// must be emitted as a malformed_entry record, never silently dropped.
func TestConnectedDevicesMalformedEntry(t *testing.T) {
	sp := map[string][]byte{
		// A non-dict element in the top-level array.
		"SPDisplaysDataType": []byte(`{"SPDisplaysDataType":["not-a-dict"]}`),
	}
	m := stubConnectedDevices(t, sp, errors.New("skip others"), nil, errors.New("skip usb"))

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	mal := cdRecordsByKind(recs, "malformed_entry")
	if len(mal) != 1 {
		t.Fatalf("expected 1 malformed_entry record, got %d", len(mal))
	}
	if mal[0].Data["context"] != "displays.gpu_entry" {
		t.Errorf("context = %v", mal[0].Data["context"])
	}
	if mal[0].Data["raw"] != "not-a-dict" {
		t.Errorf("raw = %v, want the original value preserved", mal[0].Data["raw"])
	}
	status := cdStatus(t, recs)
	// The record keeps the complete raw value, so it is a neutral count and
	// not partial evidence (R4).
	if status.Data["malformed_emitted"] != 1 || mal[0].Data["evidence_partial"] != nil {
		t.Fatalf("malformed_emitted/evidence_partial = %v/%v, want 1/absent", status.Data["malformed_emitted"], mal[0].Data["evidence_partial"])
	}
}

func TestConnectedDevicesMalformedEntryOversizedRawIsBounded(t *testing.T) {
	var recs []types.Record
	stats := cdTestStats(&recs)
	raw := map[string]any{"oversized": strings.Repeat("A", maxRecordEncodedBytes)}
	err := (connectedDevicesModule{}).malformed("test source", "display.large", raw, time.Now().UTC(), stats, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("malformed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	data := recs[0].Data
	if data["raw"] != nil {
		t.Fatal("oversized malformed_entry should not retain full raw value")
	}
	for _, key := range []string{"raw_length", "raw_sha1", "raw_preview_b64", "raw_preview_length", "record_original_bytes"} {
		if data[key] == nil {
			t.Fatalf("bounded malformed_entry missing %s: %v", key, data)
		}
	}
	if data["raw_truncated"] != true || data["raw_preview_truncated"] != true || data["evidence_partial"] != true {
		t.Fatalf("bounded malformed_entry truncation fields missing: %v", data)
	}
	encoded, err := recs[0].JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("bounded malformed_entry encoded to %d bytes, above %d", len(encoded), maxRecordEncodedBytes)
	}
}

// TestConnectedDevicesDisplayHistory: the windowserver display-history plist
// yields a concise source summary plus semantic display/mapping/set records,
// with event_time anchored to the plist mtime. The path list also covers
// unreadable ByHost dirs as collection_error.
func TestConnectedDevicesDisplayHistory(t *testing.T) {
	// Neutralize the live device sources; we only exercise history here.
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	root := map[string]any{
		"DisplayUUIDMappings_v3": map[string]any{
			"UsedUUIDs": []any{"UUID-AAA", "UUID-BBB"},
			"UUIDEntryMap": map[string]any{
				"K1": []any{[]any{"0F93-5A69417CA049", "UUID-AAA", uint64(3)}},
			},
		},
		"DisplayAnyUserSets": map[string]any{"Configs": []any{}},
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat display history fixture: %v", err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, map[string]error{"/some/unreadable/ByHost": errors.New("permission denied")}, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	hist := cdRecordsByKind(recs, "display_history")
	if len(hist) != 1 {
		t.Fatalf("display_history summaries = %d, want 1", len(hist))
	}
	rec := hist[0]
	assertClassification(t, rec.Data, evidenceScopeHistorical, connectionScopeHistorical, false, false)
	if !rec.EventTime.Equal(fi.ModTime().UTC()) {
		t.Errorf("event_time = %v, want plist mtime %v", rec.EventTime, fi.ModTime().UTC())
	}
	if rec.Data["display_count"] != 2 {
		t.Errorf("display_count = %v, want 2", rec.Data["display_count"])
	}
	if value, ok := rec.Data["source_file_bytes"]; ok {
		t.Errorf("source_file_bytes = %v, want the size only in file", value)
	}
	file, _ := rec.Data["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "display_history file", file)
	if file["path"] != path || file["source"] != "fstat" || file["logical_size"] != fi.Size() {
		t.Errorf("display_history file = %#v, want the fstat object of %s", file, path)
	}
	displays, ok := rec.Data["displays"].([]map[string]any)
	if !ok {
		t.Fatalf("displays has type %T, want []map[string]any", rec.Data["displays"])
	}
	if len(displays) != 2 {
		t.Fatalf("display entries = %d, want 2", len(displays))
	}
	if displays[0]["display_uuid"] != "UUID-AAA" || displays[0]["identity"] != "0F93-5A69417CA049" {
		t.Errorf("first display entry = %v", displays[0])
	}
	if displays[0]["historical_external_candidate"] != true {
		t.Errorf("first display entry should be marked as a historical external candidate: %v", displays[0])
	}
	if rec.Data["display_history_fields"] != nil {
		t.Error("display_history_fields should not be emitted as one giant plist blob")
	}
	histDisplays := cdRecordsByKind(recs, "display_history_display")
	if len(histDisplays) != 2 {
		t.Fatalf("display_history_display records = %d, want 2", len(histDisplays))
	}
	assertClassification(t, histDisplays[0].Data, evidenceScopeHistorical, connectionScopeHistorical, true, false)
	if histDisplays[0].Data["historical_external_candidate"] != true {
		t.Fatalf("identity-backed historical display should be marked as external candidate: %v", histDisplays[0].Data)
	}
	identityRecords := cdRecordsByKind(recs, "display_history_identity")
	if len(identityRecords) != 1 {
		t.Errorf("display_history_identity records = %d, want 1", len(identityRecords))
	} else {
		assertClassification(t, identityRecords[0].Data, evidenceScopeHistorical, connectionScopeHistorical, true, false)
		if identityRecords[0].Data["historical_external_candidate"] != true {
			t.Fatalf("identity row should be marked as external candidate: %v", identityRecords[0].Data)
		}
	}
	mappings := cdRecordsByKind(recs, "display_history_mappings")
	if len(mappings) != 1 {
		t.Fatalf("display_history_mappings records = %d, want 1", len(mappings))
	}
	if mappings[0].Data["mapping_fields"] == nil {
		t.Fatal("display_history_mappings should preserve the full mapping subtree")
	}
	mappingFields, ok := mappings[0].Data["mapping_fields"].(map[string]any)
	if !ok {
		t.Fatalf("mapping_fields = %T, want map[string]any", mappings[0].Data["mapping_fields"])
	}
	used, ok := mappingFields["UsedUUIDs"].([]any)
	if !ok || !slices.Equal(used, []any{"UUID-AAA", "UUID-BBB"}) {
		t.Fatalf("UsedUUIDs = %T %v, want exact UUID list", mappingFields["UsedUUIDs"], mappingFields["UsedUUIDs"])
	}
	entryMap, ok := mappingFields["UUIDEntryMap"].(map[string]any)
	if !ok {
		t.Fatalf("UUIDEntryMap = %T %v", mappingFields["UUIDEntryMap"], mappingFields["UUIDEntryMap"])
	}
	entries, ok := entryMap["K1"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("UUIDEntryMap[K1] = %T %v, want one tuple", entryMap["K1"], entryMap["K1"])
	}
	tuple, ok := entries[0].([]any)
	if !ok || !slices.Equal(tuple, []any{"0F93-5A69417CA049", "UUID-AAA", uint64(3)}) {
		t.Fatalf("mapping tuple = %T %v, want exact identity tuple", entries[0], entries[0])
	}
	if len(cdRecordsByKind(recs, "display_history_set")) != 1 {
		t.Errorf("display_history_set records = %d, want 1", len(cdRecordsByKind(recs, "display_history_set")))
	}
	// Unreadable ByHost dir surfaced as collection_error.
	var dirErr bool
	for _, r := range cdRecordsByKind(recs, "collection_error") {
		if r.Data["source"] == "/some/unreadable/ByHost" {
			dirErr = true
		}
	}
	if !dirErr {
		t.Error("expected a collection_error for the unreadable ByHost dir")
	}
}

func TestConnectedDevicesDisplayHistoryConfigs(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	root := map[string]any{
		"DisplayUUIDMappings_v3": map[string]any{
			"UsedUUIDs": []any{"UUID-AAA"},
			"UUIDEntryMap": map[string]any{
				"K1": []any{[]any{"ID-AAA", "UUID-AAA", uint64(3)}},
			},
		},
		"DisplaySets": map[string]any{
			"Version": 2,
			"Underscan": map[string]any{
				"UUID-AAA": uint64(1),
			},
			"Configs": []any{map[string]any{
				"ConfigVersion": uint64(1),
				"DisplayConfig": []any{
					map[string]any{
						"UUID":        "UUID-AAA",
						"Rotation":    uint64(0),
						"CurrentInfo": map[string]any{"Wide": uint64(1800), "High": uint64(1169)},
					},
					map[string]any{
						"UUID":        "UUID-CCC",
						"MasterUUID":  "UUID-AAA",
						"Rotation":    uint64(90),
						"CurrentInfo": map[string]any{"Wide": uint64(1920), "High": uint64(1080)},
					},
				},
			}},
		},
		"last_mode": "per-display",
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, nil, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	summary := cdRecordsByKind(recs, "display_history")
	if len(summary) != 1 {
		t.Fatalf("display_history summaries = %d, want 1", len(summary))
	}
	if summary[0].Data["display_count"] != 2 {
		t.Errorf("display_count = %v, want used UUID plus config-only UUID", summary[0].Data["display_count"])
	}
	metadata, ok := summary[0].Data["metadata_fields"].(map[string]any)
	if !ok || metadata["last_mode"] != "per-display" {
		t.Fatalf("metadata_fields = %v, want last_mode preserved", summary[0].Data["metadata_fields"])
	}
	configs := cdRecordsByKind(recs, "display_history_config")
	if len(configs) != 1 {
		t.Fatalf("display_history_config records = %d, want 1", len(configs))
	}
	if configs[0].Data["set_name"] != "DisplaySets" || configs[0].Data["config_version"] != uint64(1) {
		t.Errorf("config record = %v", configs[0].Data)
	}
	if configs[0].Data["config_fields"] == nil {
		t.Error("config_fields missing; full config should be preserved on the semantic config row")
	}
	assertClassification(t, configs[0].Data, evidenceScopeHistorical, connectionScopeHistorical, true, false)
	if configs[0].Data["contains_external_candidate"] != true {
		t.Fatalf("config should surface external display candidate: %v", configs[0].Data)
	}
	externalUUIDs, ok := configs[0].Data["external_candidate_display_uuids"].([]string)
	if !ok || !slices.Equal(externalUUIDs, []string{"UUID-AAA"}) {
		t.Fatalf("external_candidate_display_uuids = %T %v, want UUID-AAA", configs[0].Data["external_candidate_display_uuids"], configs[0].Data["external_candidate_display_uuids"])
	}
	configDisplays, ok := configs[0].Data["displays"].([]map[string]any)
	if !ok || len(configDisplays) != 2 {
		t.Fatalf("config displays = %T %v, want two shaped displays", configs[0].Data["displays"], configs[0].Data["displays"])
	}
	if configDisplays[0]["identity"] != "ID-AAA" || configDisplays[0]["historical_external_candidate"] != true {
		t.Fatalf("config display identity/candidate = %v", configDisplays[0])
	}
	sets := cdRecordsByKind(recs, "display_history_set")
	if len(sets) != 1 {
		t.Fatalf("display_history_set records = %d, want 1", len(sets))
	}
	setFields, ok := sets[0].Data["set_fields"].(map[string]any)
	if !ok || setFields["Underscan"] == nil || setFields["Configs"] != nil {
		t.Fatalf("set_fields = %v, want non-Config fields preserved", sets[0].Data["set_fields"])
	}
	status := cdStatus(t, recs)
	if got := status.Data["display_history_emitted"]; got != 7 {
		t.Fatalf("display_history_emitted = %v, want 7", got)
	}
}

func TestConnectedDevicesDisplayHistoryReadsBinaryPlist(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	root := map[string]any{"DisplayUUIDMappings_v3": map[string]any{"UsedUUIDs": []any{"UUID-AAA"}}}
	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := plist.NewEncoderForFormat(f, plist.BinaryFormat).Encode(root); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, nil, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if got := len(cdRecordsByKind(recs, "display_history_mappings")); got != 1 {
		t.Fatalf("display_history_mappings = %d, want 1 from binary plist", got)
	}
}

func TestConnectedDevicesJSONDecoderPreservesLargeNumbers(t *testing.T) {
	sp := map[string][]byte{
		"SPDisplaysDataType": []byte(`{"SPDisplaysDataType":[{"_name":"GPU","spdisplays_ndrvs":[{"_name":"Panel","spdisplays_display_type":"spdisplays_external","large_numeric_id":9007199254740993}]}]}`),
	}
	m := stubConnectedDevices(t, sp, errors.New("skip"), nil, errors.New("skip"))

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	displays := cdRecordsByKind(recs, "display")
	if len(displays) != 1 {
		t.Fatalf("display records = %d, want 1", len(displays))
	}
	fields, ok := displays[0].Data["display_fields"].(map[string]any)
	if !ok {
		t.Fatalf("display_fields = %T", displays[0].Data["display_fields"])
	}
	n, ok := fields["large_numeric_id"].(json.Number)
	if !ok || n.String() != "9007199254740993" {
		t.Fatalf("large_numeric_id = %T %v, want exact json.Number", fields["large_numeric_id"], fields["large_numeric_id"])
	}

	var logRecs []types.Record
	stats := cdTestStats(&logRecs)
	raw := []byte(`{"timestamp":"2026-06-30 12:00:00.000000-0700","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit","large_numeric_id":9007199254740993}`)
	entry, err := decodeJSONObject(raw)
	if err != nil {
		t.Fatalf("decodeJSONObject: %v", err)
	}
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemEntry, entry, raw, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem: %v", err)
	}
	if err := (connectedDevicesModule{}).handleDeviceLogItem(deviceLogSource(), collection.UnifiedLogInterestConnectedDevices, item, time.Now().UTC(), stats, func(r types.Record) error {
		logRecs = append(logRecs, r)
		return nil
	}); err != nil {
		t.Fatalf("handleDeviceLogItem: %v", err)
	}
	events := cdRecordsByKind(logRecs, "device_log_event")
	if len(events) != 1 {
		t.Fatalf("device_log_event = %d, want 1", len(events))
	}
	eventFields, ok := events[0].Data["event_fields"].(map[string]any)
	if !ok {
		t.Fatalf("event_fields = %T", events[0].Data["event_fields"])
	}
	n, ok = eventFields["large_numeric_id"].(json.Number)
	if !ok || n.String() != "9007199254740993" {
		t.Fatalf("log large_numeric_id = %T %v, want exact json.Number", eventFields["large_numeric_id"], eventFields["large_numeric_id"])
	}
}

func TestConnectedDevicesMalformedProfilerBranchesAreSurfaced(t *testing.T) {
	sp := map[string][]byte{
		"SPDisplaysDataType":    []byte(`{"SPDisplaysDataType":[]}`),
		"SPAudioDataType":       []byte(`{"SPAudioDataType":["not-an-element",{"_items":"not-a-list"},{"_items":["not-a-device"]}]}`),
		"SPThunderboltDataType": []byte(`{"SPThunderboltDataType":["not-a-bus"]}`),
	}
	m := stubConnectedDevices(t, sp, nil, []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array></array></plist>`), nil)

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	contexts := map[string]bool{}
	for _, rec := range cdRecordsByKind(recs, "malformed_entry") {
		contexts[fmt.Sprint(rec.Data["context"])] = true
	}
	for _, want := range []string{"audio.element", "audio._items", "audio.device_entry", "thunderbolt.bus_entry"} {
		if !contexts[want] {
			t.Fatalf("missing malformed context %q in %v", want, contexts)
		}
	}
	status := cdStatus(t, recs)
	if status.Data["malformed_emitted"] != 4 {
		t.Fatalf("malformed_emitted = %v, want 4", status.Data["malformed_emitted"])
	}
}

func TestConnectedDevicesMalformedDisplayBranchesAreSurfaced(t *testing.T) {
	tests := []struct {
		name        string
		displayJSON string
		wantContext string
	}{
		{
			name:        "ndrv list wrong shape",
			displayJSON: `{"SPDisplaysDataType":[{"_name":"GPU","spdisplays_ndrvs":"not-a-list"}]}`,
			wantContext: "displays.ndrvs",
		},
		{
			name:        "ndrv entry wrong shape",
			displayJSON: `{"SPDisplaysDataType":[{"_name":"GPU","spdisplays_ndrvs":["not-a-display"]}]}`,
			wantContext: "displays.ndrv_entry",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sp := map[string][]byte{
				"SPDisplaysDataType":    []byte(tt.displayJSON),
				"SPAudioDataType":       []byte(`{"SPAudioDataType":[]}`),
				"SPThunderboltDataType": []byte(`{"SPThunderboltDataType":[]}`),
			}
			m := stubConnectedDevices(t, sp, nil, []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array></array></plist>`), nil)

			recs, err := collectConnectedDevices(t, t.Context(), m)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			if got := len(cdRecordsByKind(recs, "display_adapter")); got != 1 {
				t.Fatalf("display_adapter records = %d, want 1", got)
			}
			malformed := cdRecordsByKind(recs, "malformed_entry")
			if len(malformed) != 1 {
				t.Fatalf("malformed_entry records = %d, want 1", len(malformed))
			}
			if got := malformed[0].Data["context"]; got != tt.wantContext {
				t.Fatalf("malformed context = %v, want %s", got, tt.wantContext)
			}
		})
	}
}

func TestConnectedDevicesDisplayHistoryMalformedSubtreesAreSurfaced(t *testing.T) {
	m := connectedDevicesModule{}
	var recs []types.Record
	stats := cdTestStats(&recs)
	at := time.Date(2026, 7, 3, 14, 0, 0, 0, time.UTC)
	root := map[string]any{
		"DisplayUUIDMappings_v3": map[string]any{
			"UsedUUIDs": "not-a-list",
			"UUIDEntryMap": map[string]any{
				"K1": []any{
					[]any{"ID-AAA", "UUID-AAA", uint64(3)},
					"not-a-tuple",
					[]any{"ID-NO-UUID", "", uint64(4)},
				},
			},
		},
		"DisplayAnyUserSets": map[string]any{
			"Configs": []any{
				map[string]any{"DisplayConfig": []any{map[string]any{"UUID": "UUID-AAA"}}},
			},
		},
		"DisplaySets": map[string]any{
			"Configs": []any{
				"not-a-config-map",
				map[string]any{"DisplayConfig": "not-a-display-list"},
				map[string]any{"DisplayConfig": []any{
					"not-a-display-map",
					map[string]any{"UUID": ""},
				}},
			},
		},
	}

	err := m.emitDisplayHistory(at, at, "/tmp/display-history.plist", collection.FileObjectNotObserved("/tmp/display-history.plist"), root, stats, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("emitDisplayHistory: %v", err)
	}
	contexts := map[string]bool{}
	for _, rec := range cdRecordsByKind(recs, "malformed_entry") {
		contexts[fmt.Sprint(rec.Data["context"])] = true
		assertClassification(t, rec.Data, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)
	}
	for _, want := range []string{
		"display_history.DisplayUUIDMappings_v3.UsedUUIDs",
		"display_history.DisplayUUIDMappings_v3.UUIDEntryMap.K1[1]",
		"display_history.DisplayUUIDMappings_v3.UUIDEntryMap.K1[2].uuid",
		"display_history.DisplaySets.Configs[0]",
		"display_history.DisplaySets.Configs[0].DisplayConfig",
		"display_history.DisplaySets.Configs[1].DisplayConfig[0]",
		"display_history.DisplaySets.Configs[1].DisplayConfig[1].UUID",
	} {
		if !contexts[want] {
			t.Fatalf("missing malformed context %q in %v", want, contexts)
		}
	}
	if len(cdRecordsByKind(recs, "display_history_display")) == 0 {
		t.Fatal("valid display-history siblings should still emit despite malformed entries")
	}
	if got := stats.malformedEmitted + stats.malformedTruncated; got != len(contexts) {
		t.Fatalf("malformed entries = %d, want %d", got, len(contexts))
	}
}

func TestConnectedDevicesDisplayHistoryOversizeRecordIsBounded(t *testing.T) {
	var recs []types.Record
	stats := cdTestStats(&recs)
	at := time.Date(2026, 7, 3, 14, 0, 0, 0, time.UTC)
	mtime := time.Date(2026, 7, 2, 14, 0, 0, 0, time.UTC)
	err := (connectedDevicesModule{}).emitSizedHistoryRecord(at, mtime, "/tmp/display-history.plist", collection.FileObjectNotObserved("/tmp/display-history.plist"), map[string]any{
		"record_kind": "display_history_config",
		"oversized":   strings.Repeat("A", maxRecordEncodedBytes),
	}, stats, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("emitSizedHistoryRecord: %v", err)
	}
	if len(recs) != 1 || recs[0].Data["record_kind"] != "display_history_config" {
		t.Fatalf("expected one bounded display_history_config, got %v", recs)
	}
	if !recs[0].EventTime.Equal(mtime) {
		t.Fatalf("bounded history record event_time = %v, want source mtime %v", recs[0].EventTime, mtime)
	}
	if recs[0].Data["oversized"] != nil {
		t.Fatalf("bounded history record should not retain full oversized field: %v", recs[0].Data)
	}
	for _, key := range []string{"oversized_length", "oversized_sha1", "oversized_preview_b64", "oversized_preview_length", "record_original_bytes"} {
		if recs[0].Data[key] == nil {
			t.Fatalf("bounded history record missing %s: %v", key, recs[0].Data)
		}
	}
	if recs[0].Data["oversized_truncated"] != true || recs[0].Data["evidence_partial"] != true {
		t.Fatalf("bounded history record missing truncation marker: %v", recs[0].Data)
	}
	if encoded, err := recs[0].JSONLine(); err != nil {
		t.Fatalf("JSONLine: %v", err)
	} else if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("bounded history record encoded to %d bytes, above %d", len(encoded), maxRecordEncodedBytes)
	}
}

func TestConnectedDevicesDisplayHistoryRejectsSymlink(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	root := map[string]any{"DisplayUUIDMappings_v3": map[string]any{"UsedUUIDs": []any{"UUID-AAA"}}}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.plist")
	if err := os.WriteFile(realPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "com.apple.windowserver.displays.host.plist")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{linkPath}, nil, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(cdRecordsByKind(recs, "display_history")) != 0 {
		t.Fatal("symlinked display-history plist should not be read")
	}
	if !cdHasSourceFailure(recs, linkPath) {
		t.Fatalf("expected collection_error for symlinked display-history plist, got %v", cdRecordsByKind(recs, "collection_error"))
	}
	rec, ok := cdSourceEvidence(recs, linkPath)
	if !ok || rec.Data["integrity_issues"] == nil {
		t.Fatalf("source_evidence missing integrity_issues: %v", rec.Data)
	}
	file, _ := rec.Data["file"].(map[string]any)
	if file["object_type"] != "symlink" || file["symlink_target"] != realPath {
		t.Errorf("file object_type, symlink_target = %#v, %#v; want symlink and the link text %s", file["object_type"], file["symlink_target"], realPath)
	}
}

func TestConnectedDevicesDisplayHistoryRejectsNonRegularPath(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, nil, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(cdRecordsByKind(recs, "display_history")) != 0 {
		t.Fatal("non-regular display-history path should not be read")
	}
	if !cdHasSourceFailure(recs, path) {
		t.Fatalf("expected collection_error for non-regular display-history path, got %v", cdRecordsByKind(recs, "collection_error"))
	}
	rec, _ := cdSourceEvidence(recs, path)
	if file, _ := rec.Data["file"].(map[string]any); file["source"] != "lstat" || file["object_type"] != "directory" {
		t.Errorf("file = %#v, want the lstat object of the directory", rec.Data["file"])
	}
	issues, ok := rec.Data["integrity_issues"].([]string)
	if !ok || !slices.Contains(issues, "source_not_regular_file") {
		t.Fatalf("integrity_issues = %T %v, want source_not_regular_file", rec.Data["integrity_issues"], rec.Data["integrity_issues"])
	}
}

func TestConnectedDevicesDisplayHistoryLargeInvalidSourcePreservesRawPreview(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	const largeDisplayHistoryFixtureBytes = 8<<20 + 1
	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	if err := os.WriteFile(path, bytes.Repeat([]byte("A"), largeDisplayHistoryFixtureBytes), 0o600); err != nil {
		t.Fatalf("write oversized plist: %v", err)
	}
	mtime := time.Date(2026, 7, 2, 14, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, nil, nil, 0
	}

	at := time.Now().UTC()
	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if !cdHasSourceFailure(recs, path) {
		t.Fatalf("expected collection_error for large invalid display-history source, got %v", cdRecordsByKind(recs, "collection_error"))
	}
	if rec, ok := cdSourceEvidence(recs, path); ok {
		if rec.EventTime.Before(at) || rec.EventTime.Equal(mtime) {
			t.Fatalf("oversized source source_evidence event_time = %v, want collection time", rec.EventTime)
		}
		file, _ := rec.Data["file"].(map[string]any)
		assertSystemFileObjectKeys(t, "source_evidence file", file)
		if file["modified_time"] != mtime.Format(time.RFC3339Nano) || file["source"] != "fstat" {
			t.Fatalf("file = %v, want the fstat object with modified_time %s", file, mtime.Format(time.RFC3339Nano))
		}
		if file["logical_size"] != int64(largeDisplayHistoryFixtureBytes) {
			t.Fatalf("large source metadata missing: %v", rec.Data)
		}
		for _, key := range []string{"source_mtime", "source_file_bytes"} {
			if value, ok := rec.Data[key]; ok {
				t.Errorf("%s = %v, want the value only in file", key, value)
			}
		}
		assertFilePrefixPreview(t, rec.Data, "raw", bytes.Repeat([]byte("A"), largeDisplayHistoryFixtureBytes))
		if rec.Data["evidence_partial"] != true {
			t.Fatalf("source_evidence with a cut raw prefix: evidence_partial = %v, want true", rec.Data["evidence_partial"])
		}
		return
	}
	t.Fatalf("expected source_evidence for large invalid display-history source, got %v", cdRecordsByKind(recs, "source_evidence"))
}

func TestConnectedDevicesDisplayHistoryOversizedSourceIsCappedBeforeDecode(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("bplist00"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Truncate(maxDisplayHistoryBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, nil, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if !cdHasSourceFailure(recs, path) {
		t.Fatalf("expected collection_error for oversized display-history source, got %v", cdRecordsByKind(recs, "collection_error"))
	}
	if rec, ok := cdSourceEvidence(recs, path); ok {
		file, _ := rec.Data["file"].(map[string]any)
		if file["logical_size"] != int64(maxDisplayHistoryBytes+1) || rec.Data["source_file_read_cap"] != maxDisplayHistoryBytes {
			t.Fatalf("oversized source metadata missing: %v", rec.Data)
		}
		issues, ok := rec.Data["integrity_issues"].([]string)
		if !ok || !slices.Contains(issues, "source_exceeds_size_cap") {
			t.Fatalf("integrity_issues = %T %v, want source_exceeds_size_cap", rec.Data["integrity_issues"], rec.Data["integrity_issues"])
		}
		if rec.Data["raw_preview_b64"] == nil || rec.Data["raw_preview_length"] == nil || rec.Data["raw_preview_sha1"] == nil {
			t.Fatalf("oversized source should include bounded raw prefix metadata: %v", rec.Data)
		}
		return
	}
	t.Fatalf("expected source_evidence for oversized display-history source, got %v", cdRecordsByKind(recs, "source_evidence"))
}

func TestConnectedDevicesDisplayHistoryReadErrorPreservesRawPrefix(t *testing.T) {
	var recs []types.Record
	stats := cdTestStats(&recs)
	at := time.Date(2026, 7, 3, 14, 0, 0, 0, time.UTC)
	raw := []byte("partial plist bytes")
	err := (connectedDevicesModule{}).sourceFailure("/tmp/display-history.plist", "/tmp/display-history.plist", "read", errors.New("read failed"), raw,
		map[string]any{"file": collection.FileObjectNotObserved("/tmp/display-history.plist")}, at, stats, func(r types.Record) error {
			recs = append(recs, r)
			return nil
		})
	if err != nil {
		t.Fatalf("sourceFailure: %v", err)
	}
	// The raw bytes go to a source_evidence record. The collection_error
	// record has only the standard keys (R1).
	if len(recs) != 2 || recs[0].Data["record_kind"] != "source_evidence" || recs[1].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("records = %v, want source_evidence then collection_error", recs)
	}
	data := recs[0].Data
	assertRawPreview(t, data, "raw", raw)
	if recs[1].Data["error"] != "read: read failed" || recs[1].Data["source"] != "/tmp/display-history.plist" {
		t.Fatalf("collection_error = %v", recs[1].Data)
	}
}

func TestDisplayHistoryMissingByHostDirIsExpected(t *testing.T) {
	_, err := readDisplayHistoryDirNoFollow(t.Context(), filepath.Join(t.TempDir(), "missing", "ByHost"), maxDisplayHistoryDirNames)
	if !os.IsNotExist(err) {
		t.Fatalf("readDisplayHistoryDirNoFollow missing dir error = %v, want os.IsNotExist", err)
	}
}

func TestDisplayHistoryByHostSymlinkDirIsRejected(t *testing.T) {
	realDir := t.TempDir()
	parent := t.TempDir()
	linkPath := filepath.Join(parent, "ByHost")
	if err := os.Symlink(realDir, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readDisplayHistoryDirNoFollow(t.Context(), linkPath, maxDisplayHistoryDirNames); err == nil {
		t.Fatal("readDisplayHistoryDirNoFollow should reject symlinked ByHost directory")
	}
}

func TestDisplayHistoryByHostDirCapsAndReturnsPartialNames(t *testing.T) {
	dir := t.TempDir()
	for i := range 3 {
		name := fmt.Sprintf("com.apple.windowserver.displays.%d.plist", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names, err := readDisplayHistoryDirNoFollow(t.Context(), dir, 2)
	if err == nil {
		t.Fatal("expected cap error")
	}
	if len(names) != 2 {
		t.Fatalf("names = %d, want partial capped names", len(names))
	}
}

func TestDisplayHistoryByHostDirHonorsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	names, err := readDisplayHistoryDirNoFollow(ctx, t.TempDir(), maxDisplayHistoryDirNames)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("readDisplayHistoryDirNoFollow canceled err = %v, want context.Canceled", err)
	}
	if len(names) != 0 {
		t.Fatalf("names = %v, want none after pre-canceled context", names)
	}
}

func TestPlausiblyLocalHome(t *testing.T) {
	tests := []struct {
		home string
		want bool
	}{
		{"/Users/alice", true},
		{"/var/root", true},
		{"/private/var/root", true},
		{"/Network/Servers/example/Users/alice", false},
		{"/Volumes/Home/alice", false},
		{"/mnt/nfs/alice", false},
		{"/Users/../Network/alice", false},
		{"/System/Volumes/Data/Users/alice", true},
		{"/System/Volumes/Data/var/root", true},
		{"/System/Volumes/Data/private/var/root", true},
		{"/System/Volumes/Data/Network/alice", false},
		{"/System/Volumes/Data/Users", false},
	}
	for _, tt := range tests {
		if got := plausiblyLocalHome(tt.home); got != tt.want {
			t.Fatalf("plausiblyLocalHome(%q) = %v, want %v", tt.home, got, tt.want)
		}
	}
}

func TestDefaultDisplayHistoryTargetsSkipsHomeOutsideAllowlist(t *testing.T) {
	outside := "/Network/Servers/srv/jssmgmt" // never under a local prefix, whatever TMPDIR is
	setHomeDiscoveryFixture(t, nil, nil, func() []userHome { return []userHome{{Home: outside, UID: 501}} })
	_, dirErrs, issues, skipped := defaultDisplayHistoryTargets(t.Context())
	if want := []dsclDiscoveryIssue{{Home: outside, UIDRaw: "501", Reason: "home_without_account"}}; !reflect.DeepEqual(issues, want) {
		t.Errorf("issues = %+v, want the discovery issues %+v", issues, want)
	}
	// A home outside the allowlist is a scope exclusion (OUT-4), not a
	// source failure: no collection_error, no partial.
	if len(dirErrs) != 0 || skipped != 1 {
		t.Fatalf("dirErrs = %v, skipped = %d; want none and 1 home skipped", dirErrs, skipped)
	}
}

func TestConnectedDevicesDisplayHistoryErrorUsesCollectionTime(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))

	path := filepath.Join(t.TempDir(), "com.apple.windowserver.displays.plist")
	if err := os.WriteFile(path, []byte("not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return []string{path}, nil, nil, 0
	}

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if !cdHasSourceFailure(recs, path) {
		t.Fatalf("expected collection_error for invalid display-history plist, got %v", cdRecordsByKind(recs, "collection_error"))
	}
	for _, kind := range []string{"collection_error", "source_evidence"} {
		for _, rec := range cdRecordsByKind(recs, kind) {
			if rec.Data["source"] == path && rec.EventTime.Equal(mtime) {
				t.Fatalf("%s event_time = plist mtime %v, want collection time", kind, rec.EventTime)
			}
		}
	}
	rec, ok := cdSourceEvidence(recs, path)
	file, _ := rec.Data["file"].(map[string]any)
	if !ok || file["modified_time"] != mtime.Format(time.RFC3339Nano) {
		t.Fatalf("file = %v, want modified_time %s", rec.Data["file"], mtime.Format(time.RFC3339Nano))
	}
	assertSystemFileObjectKeys(t, "source_evidence file", file)
}

// TestConnectedDevicesSourceIsolation: one failing source emits a
// collection_error but the others still produce records.
func TestConnectedDevicesSourceIsolation(t *testing.T) {
	// Only audio + thunderbolt succeed; displays missing from map and ioreg errors.
	sp := map[string][]byte{
		"SPAudioDataType":       cdFixtures["SPAudioDataType"],
		"SPThunderboltDataType": cdFixtures["SPThunderboltDataType"],
	}
	m := stubConnectedDevices(t, sp, errors.New("must be root"), nil, errors.New("ioreg failed"))

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(cdRecordsByKind(recs, "audio_device")) != 1 {
		t.Error("audio should still be collected despite other source failures")
	}
	if len(cdRecordsByKind(recs, "thunderbolt_bus")) != 1 {
		t.Error("thunderbolt should still be collected")
	}
	errRecs := cdRecordsByKind(recs, "collection_error")
	if len(errRecs) != 2 { // displays + usb
		t.Fatalf("expected 2 collection_error records (displays, usb), got %d", len(errRecs))
	}
	status := cdRecordsByKind(recs, "collection_status")[0]
	if se, ok := status.Data["source_errors"].(map[string]string); !ok || len(se) != 2 {
		t.Errorf("expected 2 source_errors in status, got %v", status.Data["source_errors"])
	}
}

func TestConnectedDevicesDeviceLogFailureIsIsolated(t *testing.T) {
	combined := []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices, collection.UnifiedLogInterestSudoCommands}
	queueKeys := []string{"queue_capacity", "backpressure_events", "backpressure_duration_ms"}
	sourceKeys := []string{"source_lines_read", "routed_lines", "unroutable_malformed"}
	for _, tc := range []struct {
		name       string
		summary    collection.UnifiedLogSummary
		consumeErr error
		scopes     []collection.UnifiedLogInterest // nil: a source focused on this module
		// wantKey names the only source_errors entry; empty means the
		// handle's command, as for the module's own source failures.
		wantKey          string
		wantError        string
		wantErrorRecords int
		wantPartial      bool
	}{
		{
			name:    "start phase failure is recorded in status only",
			summary: collection.UnifiedLogSummary{StartError: "log unavailable", QueueCapacity: 16},
			wantKey: "unified_log", wantError: "start: log unavailable", wantPartial: true,
		},
		{
			name:    "prepare phase failure is recorded in status only",
			summary: collection.UnifiedLogSummary{PrepareError: "context canceled", QueueCapacity: 16},
			wantKey: "unified_log", wantError: "prepare: context canceled", wantPartial: true,
		},
		// A Consume error carries a zero summary and is the module's own failure.
		{name: "consume error emits collection_error", consumeErr: errors.New("log unavailable"), wantKey: "unified_log", wantError: "consume: log unavailable", wantErrorRecords: 1, wantPartial: true},
		{name: "combined source consume error exports no counts", consumeErr: errors.New("log unavailable"), scopes: combined, wantKey: "unified_log", wantError: "consume: log unavailable", wantErrorRecords: 1, wantPartial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := stubConnectedDevices(t, cdFixtures, nil, []byte(cdUSBFixture), nil)
			handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, "", tc.summary, tc.consumeErr)
			if tc.scopes != nil {
				handle.query.Scope = 0
				handle.query.Scopes = tc.scopes
			}
			wantKey := tc.wantKey
			if wantKey == "" {
				wantKey = deviceLogSourceForQuery(handle.query)
			}

			recs, err := collectConnectedDevices(t, t.Context(), m, handle)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			if len(cdRecordsByKind(recs, "display")) != 1 || len(cdRecordsByKind(recs, "audio_device")) != 1 || len(cdRecordsByKind(recs, "usb_device")) != 1 {
				t.Fatalf("sibling live sources should still emit records after a log failure")
			}
			errorRecords := 0
			for _, rec := range cdRecordsByKind(recs, "collection_error") {
				if rec.Data["source"] == deviceLogSourceForQuery(handle.query) || rec.Data["source"] == "unified_log" {
					errorRecords++
				}
			}
			if errorRecords != tc.wantErrorRecords {
				t.Errorf("log collection_error records = %d, want %d", errorRecords, tc.wantErrorRecords)
			}
			status := cdStatus(t, recs)
			sourceErrors, _ := status.Data["source_errors"].(map[string]string)
			if want := map[string]string{wantKey: tc.wantError}; !maps.Equal(sourceErrors, want) {
				t.Errorf("source_errors = %v, want %v", sourceErrors, want)
			}
			if got := status.Data["partial"] == true; got != tc.wantPartial {
				t.Errorf("status partial = %v, want %v", status.Data["partial"], tc.wantPartial)
			}
			// Only a delivered terminal summary is exported as counts.
			delivered := tc.consumeErr == nil
			for _, key := range queueKeys {
				if _, got := status.Data[key]; got != delivered {
					t.Errorf("%s present = %v, want %v", key, got, delivered)
				}
			}
			for _, key := range sourceKeys {
				if _, got := status.Data[key]; got != delivered {
					t.Errorf("%s present = %v, want %v", key, got, delivered)
				}
			}
		})
	}
}

// TestConnectedDevicesUSBSplit: an oversized USB record splits its heavy subtrees
// into linked records instead of deleting them.
func TestConnectedDevicesUSBSplit(t *testing.T) {
	large := strings.Repeat("A", maxRecordEncodedBytes/2)
	fixture := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
	<key>IORegistryEntryName</key><string>Fat Hub</string>
	<key>USB Vendor Name</key><string>Acme</string>
	<key>IORegistryEntryChildren</key><array>
		<dict>
			<key>IOObjectClass</key><string>IOUSBHostInterface</string>
			<key>bInterfaceClass</key><integer>3</integer>
			<key>bInterfaceSubClass</key><integer>1</integer>
			<key>bInterfaceProtocol</key><integer>2</integer>
		</dict>
		<dict>
			<key>IOObjectClass</key><string>IOUSBHostInterface</string>
			<key>bInterfaceClass</key><integer>8</integer>
			<key>bInterfaceSubClass</key><integer>6</integer>
			<key>bInterfaceProtocol</key><integer>80</integer>
		</dict>
		<dict><key>RawData</key><string>` + large + `</string></dict>
	</array>
	<key>IOCFPlugInTypes</key><string>` + large + `</string>
</dict></array></plist>`
	m := stubConnectedDevices(t, cdFixtures, errors.New("skip sp misses"), []byte(fixture), nil)

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	dev := cdRecordsByKind(recs, "usb_device")
	if len(dev) != 1 || dev[0].Data["device_fields_split"] != true {
		t.Fatalf("expected 1 usb_device with device_fields_split, got %d / %v", len(dev), dev)
	}
	if got := dev[0].Data["interface_count"]; got != 2 {
		t.Fatalf("split usb_device interface_count = %v, want 2", got)
	}
	classes, ok := dev[0].Data["interface_classes"].([]map[string]any)
	if !ok || len(classes) != 2 || classes[0]["class"] != "3" || classes[1]["class"] != "8" {
		t.Fatalf("split usb_device interface_classes = %T %v, want two summaries", dev[0].Data["interface_classes"], dev[0].Data["interface_classes"])
	}
	children := cdRecordsByKind(recs, "usb_device_children")
	if len(children) != 1 {
		t.Fatalf("expected 1 usb_device_children linked record, got %d", len(children))
	}
	assertClassification(t, children[0].Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if children[0].Data["parent"] == nil {
		t.Error("linked usb_device_children record missing parent identity")
	}
	// Evidence retained, not deleted: the child subtree must be present somewhere.
	if _, ok := children[0].Data["IORegistryEntryChildren"]; !ok {
		t.Error("IORegistryEntryChildren subtree should be retained in the linked record")
	}
	if _, ok := children[0].Data["interface_count"]; ok {
		t.Error("usb_device_children should not duplicate the promoted interface_count")
	}
	plugins := cdRecordsByKind(recs, "usb_device_plugins")
	if len(plugins) != 1 {
		t.Fatalf("expected 1 usb_device_plugins linked record, got %d", len(plugins))
	}
	assertClassification(t, plugins[0].Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if plugins[0].Data["parent"] == nil {
		t.Error("linked usb_device_plugins record missing parent identity")
	}
	if _, ok := plugins[0].Data["IOCFPlugInTypes"]; !ok {
		t.Error("IOCFPlugInTypes subtree should be retained in the linked record")
	}
	if encoded, err := plugins[0].JSONLine(); err != nil {
		t.Fatalf("encode usb_device_plugins: %v", err)
	} else if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("usb_device_plugins record = %d bytes, above cap %d", len(encoded), maxRecordEncodedBytes)
	}
}

func TestConnectedDevicesUSBLinkedSplitOverCapTruncates(t *testing.T) {
	huge := strings.Repeat("A", maxRecordEncodedBytes+2048)
	fixture := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
	<key>IORegistryEntryName</key><string>Fat Hub</string>
	<key>IORegistryEntryChildren</key><string>` + huge + `</string>
</dict></array></plist>`
	m := stubConnectedDevices(t, cdFixtures, errors.New("skip sp misses"), []byte(fixture), nil)

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	dev := cdRecordsByKind(recs, "usb_device")
	if len(dev) != 1 || dev[0].Data["device_fields_split"] != true {
		t.Fatalf("expected parent usb_device to still emit with truncated linked subtree, got %d / %v", len(dev), dev)
	}
	children := cdRecordsByKind(recs, "usb_device_children")
	if len(children) != 1 {
		t.Fatalf("usb_device_children records = %d, want 1 truncated linked record", len(children))
	}
	child := children[0]
	assertClassification(t, child.Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if child.Data["subtree_truncated"] != true || child.Data["evidence_partial"] != true {
		t.Fatalf("subtree_truncated/evidence_partial = %v/%v, want true/true", child.Data["subtree_truncated"], child.Data["evidence_partial"])
	}
	// The string where children belong is also a malformed_entry with its raw
	// value bounded, so two records lost evidence.
	if malformed := cdRecordsByKind(recs, "malformed_entry"); len(malformed) != 1 || malformed[0].Data["evidence_partial"] != true {
		partial := make([]any, len(malformed))
		for i, rec := range malformed {
			partial[i] = rec.Data["evidence_partial"]
		}
		t.Errorf("malformed_entry count = %d, evidence_partial = %v, want one record with evidence_partial: true", len(malformed), partial)
	}
	if got := cdStatus(t, recs).Data["evidence_partial_emitted"]; got != 2 {
		t.Errorf("partial_records_emitted = %v, want 2 (truncated linked subtree and bounded malformed_entry)", got)
	}
	if child.Data["parent"] == nil {
		t.Fatalf("truncated linked record missing parent: %v", child.Data)
	}
	subtreeRaw, err := json.Marshal(huge)
	if err != nil {
		t.Fatal(err)
	}
	if child.Data["subtree_original_bytes"] != len(subtreeRaw) {
		t.Fatalf("subtree_original_bytes = %v, want %d", child.Data["subtree_original_bytes"], len(subtreeRaw))
	}
	if child.Data["subtree_sha1"] != sha1Hex(subtreeRaw) {
		t.Fatalf("subtree_sha1 = %v, want %s", child.Data["subtree_sha1"], sha1Hex(subtreeRaw))
	}
	if child.Data["subtree_preview_b64"] != base64.StdEncoding.EncodeToString(subtreeRaw[:maxInlineErrorRawBytes]) {
		t.Fatalf("subtree_preview_b64 mismatch")
	}
	if child.Data["subtree_preview_length"] != maxInlineErrorRawBytes {
		t.Fatalf("subtree_preview_length = %v, want %d", child.Data["subtree_preview_length"], maxInlineErrorRawBytes)
	}
	if encoded, err := child.JSONLine(); err != nil {
		t.Fatalf("encode truncated child: %v", err)
	} else if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("truncated child record = %d bytes, above cap %d", len(encoded), maxRecordEncodedBytes)
	}
	for _, rec := range cdRecordsByKind(recs, "collection_error") {
		if rec.Data["source"] == usbSource && rec.Data["subtree"] == "IORegistryEntryChildren" {
			t.Fatalf("did not expect collection_error for truncatable linked subtree: %v", rec.Data)
		}
	}
}

func TestConnectedDevicesUSBUnknownOversizedFieldIsLinked(t *testing.T) {
	huge := strings.Repeat("A", maxRecordEncodedBytes+2048)
	fixture := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
	<key>IORegistryEntryName</key><string>Fat Hub</string>
	<key>HugeUnknownSubtree</key><string>` + huge + `</string>
</dict></array></plist>`
	m := stubConnectedDevices(t, cdFixtures, errors.New("skip sp misses"), []byte(fixture), nil)

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	dev := cdRecordsByKind(recs, "usb_device")
	if len(dev) != 1 {
		t.Fatalf("usb_device records = %d, want parent record", len(dev))
	}
	if dev[0].Data["device_fields_split"] != true {
		t.Fatalf("USB parent should mark split fields: %v", dev[0].Data)
	}
	assertClassification(t, dev[0].Data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	if encoded, err := dev[0].JSONLine(); err != nil {
		t.Fatalf("encode split usb_device: %v", err)
	} else if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("split usb_device record = %d bytes, above cap %d", len(encoded), maxRecordEncodedBytes)
	}
	fields := cdRecordsByKind(recs, "usb_device_field")
	if len(fields) != 1 {
		t.Fatalf("usb_device_field records = %d, want linked unknown oversized field", len(fields))
	}
	if fields[0].Data["field_path"] != "HugeUnknownSubtree" {
		t.Fatalf("field_path = %v, want HugeUnknownSubtree", fields[0].Data["field_path"])
	}
	if fields[0].Data["field_value_truncated"] != true || fields[0].Data["evidence_partial"] != true {
		t.Fatalf("oversized scalar field should be bounded with truncation metadata: %v", fields[0].Data)
	}
	if got := cdStatus(t, recs).Data["evidence_partial_emitted"]; got != 1 {
		t.Errorf("partial_records_emitted = %v, want 1 for the bounded field", got)
	}
	assertJSONPreview(t, fields[0].Data, "field_value", huge)
	for _, rec := range cdRecordsByKind(recs, "collection_error") {
		if rec.Data["source"] == usbSource && strings.Contains(fmt.Sprint(rec.Data["error"]), "remains") {
			t.Fatalf("did not expect collection_error for linked oversized field: %v", rec.Data)
		}
	}
}

// A USB parent that stays over the record cap after every split keeps only a
// device_fields preview, so the record is marked partial evidence.
func TestConnectedDevicesBoundedUSBParentIsPartial(t *testing.T) {
	m := connectedDevicesModule{}
	var recs []types.Record
	stats := cdTestStats(&recs)
	at := time.Date(2026, 7, 3, 14, 0, 0, 0, time.UTC)
	deviceFields := encodePayloadValue(map[string]any{"IORegistryEntryName": "Fat Hub", "Huge": strings.Repeat("A", maxRecordEncodedBytes)})
	data := map[string]any{"device_name": "Fat Hub", "device_fields": deviceFields}
	rec := m.item("usb_device", usbSource, at, data)
	err := m.emitBoundedUSBEntry(rec, data, map[string]any{"device_name": "Fat Hub"}, maxRecordEncodedBytes+1, maxRecordEncodedBytes+1, at, stats, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("emitBoundedUSBEntry: %v", err)
	}
	if len(recs) != 1 || stats.encodeErrors != 0 {
		t.Fatalf("records/encode errors = %d/%d, want one bounded usb_device and no encode error", len(recs), stats.encodeErrors)
	}
	got := recs[0].Data
	if got["device_fields"] != nil || got["device_fields_truncated"] != true || got["evidence_partial"] != true {
		t.Fatalf("bounded usb_device device_fields/truncated/evidence_partial = %v/%v/%v, want absent/true/true",
			got["device_fields"] != nil, got["device_fields_truncated"], got["evidence_partial"])
	}
}

// TestConnectedDevicesRawPreservingError: a decode failure preserves raw bytes.
func TestConnectedDevicesRawPreservingError(t *testing.T) {
	sp := map[string][]byte{"SPDisplaysDataType": []byte("not valid json")}
	m := stubConnectedDevices(t, sp, errors.New("skip"), nil, errors.New("skip"))

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	// The command key is the tool name (R3). The raw output goes to a
	// source_evidence record.
	if !cdHasSourceFailure(recs, "system_profiler") {
		t.Fatalf("expected a system_profiler collection_error for the bad SPDisplays output, got %v", cdRecordsByKind(recs, "collection_error"))
	}
	r, ok := cdSourceEvidence(recs, "system_profiler")
	if !ok || r.Data["raw_b64"] == nil || r.Data["raw_length"] == nil || r.Data["stage"] != "SPDisplaysDataType decode" {
		t.Errorf("source_evidence = %v, want raw_b64, raw_length and the SPDisplaysDataType decode stage", r.Data)
	}
}

func TestConnectedDevicesRawErrorPreview(t *testing.T) {
	sp := map[string][]byte{"SPDisplaysDataType": []byte(strings.Repeat("x", maxInlineErrorRawBytes+1))}
	m := stubConnectedDevices(t, sp, errors.New("skip"), nil, errors.New("skip"))

	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	r, ok := cdSourceEvidence(recs, "system_profiler")
	if !ok {
		t.Fatal("expected a system_profiler source_evidence record")
	}
	if r.Data["raw_inline_truncated"] != true || r.Data["evidence_partial"] != true {
		t.Fatalf("raw_inline_truncated/evidence_partial = %v/%v, want true/true", r.Data["raw_inline_truncated"], r.Data["evidence_partial"])
	}
	assertRawPreview(t, r.Data, "raw", []byte(strings.Repeat("x", maxInlineErrorRawBytes+1)))
}

func TestCappedReaderAllowsExactLimitAndErrorsPastLimit(t *testing.T) {
	exact := &cappedReadSeeker{rs: strings.NewReader("abcd"), max: 4}
	got, err := io.ReadAll(exact)
	if err != nil {
		t.Fatalf("exact cap read error = %v", err)
	}
	if string(got) != "abcd" {
		t.Fatalf("exact cap read = %q", got)
	}

	over := &cappedReadSeeker{rs: strings.NewReader("abcde"), max: 4}
	got, err = io.ReadAll(over)
	if err == nil {
		t.Fatal("over-cap read should error")
	}
	if string(got) != "abcd" {
		t.Fatalf("over-cap read prefix = %q, want abcd", got)
	}
}

func TestConnectedDevicesPlanDeclaresSharedUnifiedLog(t *testing.T) {
	plan := (connectedDevicesModule{}).Plan()
	want := []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}
	if !slices.Equal(plan.UnifiedLog, want) {
		t.Fatalf("Plan UnifiedLog = %v, want %v", plan.UnifiedLog, want)
	}
	if len(plan.Filesystem) != 0 || len(plan.Lazy) != 0 {
		t.Fatalf("Plan has unexpected requirements: %+v", plan)
	}
}

func TestConnectedDevicesRequiresSharedUnifiedLogBeforeSourceAcquisition(t *testing.T) {
	acquired := false
	m := connectedDevicesModule{
		systemProfilerRunner: func(context.Context, string, time.Duration) ([]byte, []byte, error) {
			acquired = true
			return nil, nil, errors.New("must not run")
		},
	}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		connectedDevicesModuleName: m.Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	run := collection.NewRun(
		collection.NewSnapshot("test", time.Unix(0, 0).UTC(), "test-host"),
		plans,
	)
	var recs []types.Record
	err = m.Stream(t.Context(), run, func(rec types.Record) error {
		recs = append(recs, rec)
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "shared Unified Log stream") {
		t.Fatalf("Stream error = %v, want missing shared Unified Log stream", err)
	}
	if acquired {
		t.Fatal("source acquisition started before shared Unified Log validation")
	}
	status := cdStatus(t, recs)
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if got := sourceErrors["unified_log"]; !strings.HasPrefix(got, "acquire: ") || !strings.Contains(got, "shared Unified Log stream") {
		t.Fatalf("source_errors[unified_log] = %q, want the shared-source access error", got)
	}
	if got := len(cdRecordsByKind(recs, "collection_error")); got != 0 {
		t.Fatalf("collection_error records = %d, want 0", got)
	}
	if status.Data["termination"] != "failed" || status.Data["partial"] != true {
		t.Errorf("termination/partial = %v/%v, want failed/true", status.Data["termination"], status.Data["partial"])
	}
	if status.Data["records_emitted"] != len(recs)-1 {
		t.Errorf("records_emitted = %v, want %d", status.Data["records_emitted"], len(recs)-1)
	}
}

func TestConnectedDevicesSharedUnifiedLogAccessErrorReturnsStatusCallbackError(t *testing.T) {
	m := connectedDevicesModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		connectedDevicesModuleName: m.Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	callbackErr := errors.New("status output failed")
	var callbackCalls int
	err = m.Stream(t.Context(), collection.NewRun(
		collection.NewSnapshot("test", time.Unix(0, 0).UTC(), "test-host"),
		plans,
	), func(rec types.Record) error {
		callbackCalls++
		if rec.Data["record_kind"] != "collection_status" {
			t.Fatalf("record_kind = %v, want collection_status", rec.Data["record_kind"])
		}
		return callbackErr
	})
	if !errors.Is(err, callbackErr) {
		t.Fatalf("Stream error = %v, want the callback error", err)
	}
	if callbackCalls != 1 {
		t.Fatalf("status callback calls = %d, want 1", callbackCalls)
	}
}

func TestConnectedDevicesConsumesUnifiedLogAfterLiveSources(t *testing.T) {
	var profilerCalls int
	var displayHistoryResolved bool
	var ioregCalled bool
	m := connectedDevicesModule{
		systemProfilerRunner: func(context.Context, string, time.Duration) ([]byte, []byte, error) {
			profilerCalls++
			return nil, nil, errors.New("fixture source unavailable")
		},
		displayHistoryPaths: func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
			displayHistoryResolved = true
			return nil, nil, nil, 0
		},
		ioregRunner: func(context.Context, time.Duration) ([]byte, []byte, error) {
			ioregCalled = true
			return nil, nil, errors.New("fixture source unavailable")
		},
	}
	handle := emptyUnifiedLogHandle()
	handle.beforeConsume = func() {
		if profilerCalls != 3 || !displayHistoryResolved || !ioregCalled {
			t.Fatalf("Unified Log consumed before live sources completed: profiler=%d display_history=%v ioreg=%v", profilerCalls, displayHistoryResolved, ioregCalled)
		}
	}
	if _, err := collectConnectedDevices(t, t.Context(), m, handle); err != nil {
		t.Fatalf("collect: %v", err)
	}
}

// TestConnectedDevicesDeviceLog: retained unified-log device events are emitted
// only when they match high-confidence connected-device lifecycle patterns.
func TestConnectedDevicesDeviceLog(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	ndjson := `{"timestamp":"2026-06-30 12:00:00.000000-0700","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}
{"timestamp":"2026-06-30 12:00:01.000000-0700","eventType":"logEvent","eventMessage":"DeviceConnected: CBDevice 111, Nm Magic Trackpad, CnS 0x20 < HID >","subsystem":"com.apple.bluetooth","category":"CBStackController"}
{"timestamp":"2026-06-30 12:00:02.000000-0700","eventType":"logEvent","eventMessage":"External display connected via HDMI with EDID 1234","subsystem":"com.apple.WindowServer","category":"display"}
{"timestamp":"2026-06-30 12:00:03.000000-0700","eventType":"logEvent","eventMessage":"Add BTDevice to UnifiedAudioDevice : 00:00:5E:00:53:0B","subsystem":"com.apple.bluetooth","category":"BTAudio"}
{"timestamp":"2026-06-30 12:00:04.000000-0700","eventType":"logEvent","eventMessage":"AppleHDA audio device connected","subsystem":"com.apple.driver.AppleHDA","category":"default"}
{"timestamp":"2026-06-30 12:00:05.000000-0700","eventType":"logEvent","eventMessage":"key=<private> value=1","subsystem":"com.apple.CoreBrightness.CBDisplayModuleSKL.1","category":"default"}
{"timestamp":"2026-06-30 12:00:06.000000-0700","eventType":"logEvent","eventMessage":"DesktopMode check on Battery 0","subsystem":"com.apple.powerd","category":"displayState"}
{"timestamp":"2026-06-30 12:00:07.000000-0700","eventType":"logEvent","eventMessage":"invalidateAssertionWithIdentifier","subsystem":"com.apple.runningboard","category":"message","processImagePath":"/usr/libexec/runningboardd"}
{"timestamp":"2026-06-30 12:00:08.000000-0700","eventType":"logEvent","eventMessage":"log run noninteractively, parent: kangal, args: '/usr/bin/log' 'show'","subsystem":"com.apple.log","processImagePath":"/usr/bin/log"}
{"finished":1,"count":9}
{trailer-not-json}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, ndjson, collection.UnifiedLogSummary{
		QueueCapacity:        16,
		BackpressureEvents:   2,
		BackpressureDuration: 1750 * time.Millisecond,
	}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	ev := cdRecordsByKind(recs, "device_log_event")
	if len(ev) != 3 {
		t.Fatalf("device_log_event = %d, want 3", len(ev))
	}
	if ev[0].Data["message"] != "USB device connected" {
		t.Errorf("message = %v", ev[0].Data["message"])
	}
	assertClassification(t, ev[0].Data, evidenceScopeRetainedLog, connectionScopeRetainedLog, false, false)
	for _, r := range ev {
		if r.Data["device_family"] == "" || r.Data["match_reason"] == "" {
			t.Fatalf("device_log_event missing family/reason: %v", r.Data)
		}
	}
	if ev[0].EventTimeDesc != "unified log entry timestamp" {
		t.Errorf("event_time_desc = %q, want the log entry timestamp", ev[0].EventTimeDesc)
	}
	trailer := cdRecordsByKind(recs, "device_log_stream_trailer")
	if len(trailer) != 1 {
		t.Fatalf("device_log_stream_trailer = %d, want 1", len(trailer))
	}
	assertClassification(t, trailer[0].Data, evidenceScopeRetainedLog, connectionScopeRetainedLog, false, false)
	if trailer[0].Data["reported_count"] != 9 {
		t.Fatalf("reported_count = %v, want 9", trailer[0].Data["reported_count"])
	}
	// The non-JSON trailer line is preserved as malformed, not dropped.
	if len(cdRecordsByKind(recs, "malformed_entry")) < 1 {
		t.Error("expected the non-JSON log line to be surfaced as malformed_entry")
	}
	status := cdStatus(t, recs)
	if status.Data["device_log_events_emitted"] != 3 {
		t.Fatalf("device_log_events_emitted = %v, want 3", status.Data["device_log_events_emitted"])
	}
	if status.Data["events_excluded"] != 6 {
		t.Fatalf("events_excluded = %v, want 6", status.Data["events_excluded"])
	}
	if status.Data["trailers_emitted"] != 1 {
		t.Fatalf("trailers_emitted = %v, want 1", status.Data["trailers_emitted"])
	}
	if status.Data["lines_read_count"] != 11 {
		t.Fatalf("lines_read_count = %v, want 11", status.Data["lines_read_count"])
	}
	if status.Data["events_returned_count"] != 9 {
		t.Fatalf("events_returned_count = %v, want 9", status.Data["events_returned_count"])
	}
	if status.Data["source_reported_count"] != int64(9) {
		t.Fatalf("source_reported_count = %v, want 9", status.Data["source_reported_count"])
	}
	if status.Data["device_log_filter_version"] != deviceLogFilterVersion {
		t.Fatalf("device_log_filter_version = %v, want %s", status.Data["device_log_filter_version"], deviceLogFilterVersion)
	}
	for key, want := range map[string]any{
		"queue_capacity":           16,
		"backpressure_events":      2,
		"backpressure_duration_ms": int64(1750),
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status %s = %v (%T), want %v (%T)", key, got, got, want, want)
		}
	}
	// The shared Unified Log key set is the same for every source scope.
	for _, key := range []string{"source_lines_read", "routed_lines"} {
		if _, present := status.Data[key]; !present {
			t.Errorf("focused status has no shared Unified Log key %s", key)
		}
	}
}

func TestConnectedDevicesAllLogScopeKeepsGlobalCountsExplicit(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	ndjson := `{"timestamp":"2026-06-30 12:00:00.000000-0700","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}
{"finished":1,"count":12345}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestAll, ndjson, collection.UnifiedLogSummary{
		UnroutableMalformed:  4,
		QueueCapacity:        64,
		BackpressureEvents:   3,
		BackpressureDuration: 1500 * time.Millisecond,
	}, nil)
	// A broad source reports its global trailer in Source*, but the provider does
	// not route that trailer to the focused connected_devices consumer.
	handle.items = handle.items[:1]
	handle.summary.RoutedLines = 1
	handle.summary.RoutedTrailers = 0
	handle.query.Invocation = "/usr/bin/log show --style ndjson --info --debug --end <collection_boundary>"

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	events := cdRecordsByKind(recs, "device_log_event")
	if got := len(events); got != 1 {
		t.Fatalf("device_log_event = %d, want 1", got)
	}
	if got, want := events[0].SourcePath, deviceLogSourceForQuery(handle.query); got != want || strings.Contains(got, "predicate") {
		t.Fatalf("broad device-log source = %q, want %q without predicate", got, want)
	}
	if got := len(cdRecordsByKind(recs, "device_log_stream_trailer")); got != 0 {
		t.Fatalf("device_log_stream_trailer = %d, want none for an all-log trailer", got)
	}
	status := cdStatus(t, recs)
	if _, present := status.Data["device_log_reported_count"]; present {
		t.Fatalf("focused device_log_reported_count must be absent for all-log scope: %v", status.Data)
	}
	for key, want := range map[string]any{
		"query_scope":              "all",
		"source_reported_count":    int64(12345),
		"source_lines_read":        2,
		"source_entries":           1,
		"source_trailers":          1,
		"routed_lines":             1,
		"routed_entries":           1,
		"routed_trailers":          0,
		"unroutable_malformed":     4,
		"queue_capacity":           64,
		"backpressure_events":      3,
		"backpressure_duration_ms": int64(1500),
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status %s = %v (%T), want %v (%T)", key, got, got, want, want)
		}
	}
}

func TestConnectedDevicesDeviceLogStderrIsDurableStatus(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, "", collection.UnifiedLogSummary{
		Stderr:          "Could not open local log store",
		StderrTruncated: true,
	}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	status := cdStatus(t, recs)
	if got := status.Data["stderr"]; got != handle.summary.Stderr {
		t.Errorf("device_log_stderr = %v, want %q", got, handle.summary.Stderr)
	}
	if got := status.Data["stderr_truncated"]; got != true {
		t.Errorf("device_log_stderr_truncated = %v, want true", got)
	}
	if got, ok := status.Data["note"].(string); !ok || !strings.Contains(got, "No Unified Log entries were collected") {
		t.Errorf("device_log_warning = %v, want no-entry access warning", status.Data["note"])
	}
}

func TestConnectedDevicesDeviceLogPromotesDisplayFields(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	ndjson := `{"timestamp":"2026-07-06 15:51:11.706803+0200","eventType":"logEvent","eventMessage":"Display 4 hot plug 1","subsystem":"com.apple.coreanimation","category":"WindowServer","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer","senderImagePath":"/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"}
{"timestamp":"2026-07-06 15:51:12.004070+0200","eventType":"logEvent","eventMessage":"[ Display:Hotplug    ] Inserting hotplug event for state \"in\", display id: 4","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"timestamp":"2026-07-06 15:51:12.007605+0200","eventType":"logEvent","eventMessage":"[ Display:Persist    ] v: 0x00001e6d m: 0x00007756 s: 0x00000001 y: 0x000007e5 w: 0x00000009 asn: <private> p: 0x00000010","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"timestamp":"2026-07-06 15:51:12.017996+0200","eventType":"logEvent","eventMessage":"[ Display:Mode       ] Generating modes for display 0x4 (external-2, LG HDR WQHD)","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"timestamp":"2026-07-06 15:51:12.029972+0200","eventType":"logEvent","eventMessage":"[ Display:Config     ]     added","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"timestamp":"2026-07-06 16:57:57.640132+0200","eventType":"logEvent","eventMessage":"[ Display:Config     ]   display 0x4 removed","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"timestamp":"2026-07-06 16:57:57.833803+0200","eventType":"logEvent","eventMessage":"[ Display:Persist    ] Saving configuration: session, permanent store.","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"finished":1,"count":7}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, ndjson, collection.UnifiedLogSummary{}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	ev := cdRecordsByKind(recs, "device_log_event")
	if len(ev) != 7 {
		t.Fatalf("device_log_event = %d, want 7", len(ev))
	}
	for _, r := range ev {
		assertClassification(t, r.Data, evidenceScopeRetainedLog, connectionScopeRetainedLog, false, false)
		if r.Data["event_fields"] == nil {
			t.Fatalf("device_log_event should retain raw event_fields: %v", r.Data)
		}
	}
	for _, want := range []struct {
		idx  int
		key  string
		want any
	}{
		{0, "display_id", 4},
		{0, "display_hotplug_state", "in"},
		{0, "display_hotplug_connected", true},
		{1, "display_id", 4},
		{1, "display_hotplug_state", "in"},
		{1, "display_hotplug_connected", true},
		{2, "vendor_id", "1e6d"},
		{2, "vendor_code", "GSM"},
		{2, "product_id", "7756"},
		{2, "serial_number", "00000001"},
		{2, "manufactured_year", 2021},
		{2, "manufactured_week", 9},
		{2, "display_persist_flags", "0010"},
		{3, "display_id", 4},
		{3, "display_slot", "external-2"},
		{3, "display_name", "LG HDR WQHD"},
		{3, "name", "LG HDR WQHD"},
		{4, "display_config_action", "added"},
		{5, "display_id", 4},
		{5, "display_config_action", "removed"},
		{6, "display_config_saved", true},
		{6, "display_config_save_scope", "session, permanent store"},
		{6, "display_config_permanent_store", true},
	} {
		if got := ev[want.idx].Data[want.key]; got != want.want {
			t.Fatalf("event[%d] %s = %v, want %v in %v", want.idx, want.key, got, want.want, ev[want.idx].Data)
		}
	}
	if got := ev[6].Data["match_reason"]; got != "display configuration save fields" {
		t.Fatalf("save match_reason = %v, want display configuration save fields", got)
	}
}

func TestConnectedDevicesDeviceLogOversizedEventIsBounded(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	hugeMessage := "USB device connected " + strings.Repeat("A", maxRecordEncodedBytes)
	line, err := json.Marshal(map[string]any{
		"timestamp":    "2026-06-30 12:00:00.000000-0700",
		"eventType":    "logEvent",
		"eventMessage": hugeMessage,
		"subsystem":    "com.apple.iokit",
	})
	if err != nil {
		t.Fatal(err)
	}
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, string(line), collection.UnifiedLogSummary{}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	ev := cdRecordsByKind(recs, "device_log_event")
	if len(ev) != 1 {
		t.Fatalf("device_log_event = %d, want 1", len(ev))
	}
	if ev[0].Data["event_fields"] != nil {
		t.Fatal("oversized device_log_event should not retain full event_fields")
	}
	if ev[0].Data["event_fields_truncated"] != true || ev[0].Data["event_fields_preview_b64"] == nil || ev[0].Data["evidence_partial"] != true {
		t.Fatalf("oversized device_log_event missing bounded event_fields preview: %v", ev[0].Data)
	}
	assertRawPreview(t, ev[0].Data, "event_fields", line)
	if ev[0].Data["message_truncated"] != true || ev[0].Data["message_preview_b64"] == nil {
		t.Fatalf("oversized message should be bounded: %v", ev[0].Data)
	}
	assertRawPreview(t, ev[0].Data, "message", []byte(hugeMessage))
	encoded, err := ev[0].JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("bounded device_log_event encoded to %d bytes, above %d", len(encoded), maxRecordEncodedBytes)
	}
}

func TestConnectedDevicesDeviceLogMalformedLineIsBounded(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	raw := strings.Repeat("not-json", maxRecordEncodedBytes/len("not-json")+1)
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, raw, collection.UnifiedLogSummary{}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	malformed := cdRecordsByKind(recs, "malformed_entry")
	if len(malformed) != 1 {
		t.Fatalf("malformed_entry = %d, want 1", len(malformed))
	}
	if malformed[0].Data["raw"] != nil || malformed[0].Data["raw_base64"] != nil {
		t.Fatal("oversized malformed log line should not keep raw bytes in the parent")
	}
	if got := reassembleMalformedRaw(t, recs, malformed[0].Data); string(got) != raw {
		t.Fatalf("chunks reassemble to %d bytes, want %d", len(got), len(raw))
	}
	encoded, err := malformed[0].JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	if len(encoded) > maxRecordEncodedBytes {
		t.Fatalf("bounded malformed_entry encoded to %d bytes, above %d", len(encoded), maxRecordEncodedBytes)
	}
}

func TestConnectedDevicesDeviceLogOverCapLineContinues(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	huge := strings.Repeat("x", testMaxUnifiedLogLineBytes+1024)
	valid := `{"timestamp":"2026-06-30 12:00:00.000000-0700","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, huge+"\n"+valid, collection.UnifiedLogSummary{}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	malformed := cdRecordsByKind(recs, "malformed_entry")
	if len(malformed) != 1 {
		t.Fatalf("malformed_entry = %d, want 1", len(malformed))
	}
	data := malformed[0].Data
	if data["raw_truncated"] != true || data["evidence_partial"] != true {
		t.Fatalf("over-cap malformed line missing truncation metadata: %v", data)
	}
	if data["raw_original_length"] != len(huge) || data["raw_sha1"] != sha1Hex([]byte(huge)) {
		t.Fatalf("over-cap malformed line missing full-line length/hash: %v", data)
	}
	retained := []byte(huge)[:testMaxUnifiedLogLineBytes]
	if data["raw_prefix_sha1"] != sha1Hex(retained) {
		t.Fatalf("raw_prefix_sha1 = %v, want hash of retained prefix", data["raw_prefix_sha1"])
	}
	for _, old := range []string{"raw_line_truncated", "raw_line_cap", "raw_original_sha1"} {
		if _, ok := data[old]; ok {
			t.Fatalf("obsolete key %s present", old)
		}
	}
	if got := reassembleMalformedRaw(t, recs, data); sha1Hex(got) != sha1Hex(retained) {
		t.Fatal("chunks do not reassemble to the retained prefix")
	}
	if _, ok := malformed[0].Data["device_log_source_combined"]; ok {
		t.Fatal("focused-query malformed line must not be marked as combined")
	}
	events := cdRecordsByKind(recs, "device_log_event")
	if len(events) != 1 {
		t.Fatalf("device_log_event = %d, want 1 after over-cap line", len(events))
	}

}

func TestConnectedDevicesDeviceLogPartialStreamError(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	ndjson := `{"timestamp":"2026-06-30 12:00:00.000000-0700","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, ndjson, collection.UnifiedLogSummary{WaitError: "exit status 1"}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(cdRecordsByKind(recs, "device_log_event")) != 1 {
		t.Fatal("expected streamed device log event to be preserved despite wait error")
	}
	for _, r := range cdRecordsByKind(recs, "collection_error") {
		if r.Data["source"] == deviceLogSource() {
			t.Fatal("partial log stream should record source_errors, not emit a duplicate collection_error")
		}
	}
	status := cdStatus(t, recs)
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if got := sourceErrors["unified_log"]; got != "wait: exit status 1" || status.Data["partial"] != true {
		t.Fatalf("source_errors[unified_log] = %q, partial = %v, want %q and true", got, status.Data["partial"], "wait: exit status 1")
	}
}

func TestConnectedDevicesDeviceLogReadErrorPreservesBufferedLine(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	ndjson := `{"timestamp":"2026-06-30 12:00:00.000000-0700","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, ndjson, collection.UnifiedLogSummary{ReadError: "stream read failed"}, nil)

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(cdRecordsByKind(recs, "device_log_event")) != 1 {
		t.Fatal("expected buffered final device log event to be preserved despite read error")
	}
	for _, rec := range cdRecordsByKind(recs, "collection_error") {
		if rec.Data["source"] == deviceLogSource() || rec.Data["source"] == "unified_log" {
			t.Errorf("provider read failure emitted collection_error %v, want status only", rec.Data)
		}
	}
	status := cdStatus(t, recs)
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if got := sourceErrors["unified_log"]; got != "read: stream read failed" || status.Data["partial"] != true {
		t.Fatalf("source_errors[unified_log] = %q, partial = %v, want %q and true", got, status.Data["partial"], "read: stream read failed")
	}
}

func TestConnectedDevicesDeviceLogMatchFiltersLiveRunNoise(t *testing.T) {
	tests := []struct {
		name               string
		in                 map[string]any
		want               bool
		wantFamily         string
		wantReasonContains string
	}{
		{
			name:               "usb lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "USB device disconnected", "subsystem": "com.apple.iokit"},
			want:               true,
			wantFamily:         "usb_thunderbolt",
			wantReasonContains: "USB device lifecycle",
		},
		{
			name:               "usb attached lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "USB device attached", "subsystem": "com.apple.iokit"},
			want:               true,
			wantFamily:         "usb_thunderbolt",
			wantReasonContains: "USB device lifecycle",
		},
		{
			name:               "iousb terminated lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "IOUSBHostDevice terminated", "subsystem": "com.apple.iokit.IOUSBHostFamily"},
			want:               true,
			wantFamily:         "usb_thunderbolt",
			wantReasonContains: "usb/thunderbolt",
		},
		{
			name:               "usb hid lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "Service added: IOHIDService name:AppleUserHIDEventDriver transport:USB locationID:1310720", "subsystem": "com.apple.iohid"},
			want:               true,
			wantFamily:         "usb_thunderbolt",
			wantReasonContains: "usb hid",
		},
		{
			name:               "usb lifecycle from subsystem field",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "Service added", "subsystem": "com.apple.iokit.IOUSBHostFamily"},
			want:               true,
			wantFamily:         "usb_thunderbolt",
			wantReasonContains: "usb/thunderbolt",
		},
		{
			name: "iohid event system connection churn",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "Connection added: IOHIDEventSystemConnection uuid:ABC pid:904 process:Dock type:Simple events:0", "subsystem": "com.apple.iohid"},
		},
		{
			name: "bluetooth hid service",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "Service added: IOHIDService name:AppleMultitouchDevice transport:Bluetooth locationID:0", "subsystem": "com.apple.iohid"},
		},
		{
			name: "bluetooth device found",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "Monitor Device Found: CBDevice 111, Nm Magic Trackpad", "subsystem": "com.apple.bluetooth", "category": "CBDaemonServer"},
		},
		{
			name: "bluetooth audio lifecycle",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "Add BTDevice to UnifiedAudioDevice : 00:00:5E:00:53:0B", "subsystem": "com.apple.bluetooth", "category": "BTAudio"},
		},
		{
			name:               "physical audio lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "AppleHDA audio device connected", "subsystem": "com.apple.driver.AppleHDA", "category": "default"},
			want:               true,
			wantFamily:         "audio",
			wantReasonContains: "audio",
		},
		{
			name:               "physical coreaudio display audio lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "DisplayPort audio device connected for external display", "subsystem": "com.apple.coreaudio", "category": "default"},
			want:               true,
			wantFamily:         "audio",
			wantReasonContains: "audio",
		},
		{
			name:               "audio lifecycle from process path",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "Device added", "processImagePath": "/System/Library/Extensions/IOAudioFamily.kext/Contents/MacOS/IOAudioFamily"},
			want:               true,
			wantFamily:         "audio",
			wantReasonContains: "audio",
		},
		{
			name: "generic coreaudio noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "audio device route changes updated", "subsystem": "com.apple.coreaudio", "category": "default"},
		},
		{
			name:               "external display lifecycle",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "External display connected via HDMI with EDID 1234", "subsystem": "com.apple.WindowServer", "category": "display"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "display",
		},
		{
			name:               "coreanimation display hot plug",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "Display 4 hot plug 1", "subsystem": "com.apple.coreanimation", "category": "WindowServer", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer", "senderImagePath": "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "hotplug",
		},
		{
			name:               "skylight display hotplug in",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": `[ Display:Hotplug    ] Inserting hotplug event for state "in", display id: 4`, "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "hotplug",
		},
		{
			name:               "skylight display config added",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "[ Display:Config     ]     added", "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "configuration",
		},
		{
			name:               "skylight display persist identity",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "[ Display:Persist    ] v: 0x00001e6d m: 0x00007756 s: 0x00000001 y: 0x000007e5 w: 0x00000009 asn: <private> p: 0x00000010", "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "identity",
		},
		{
			name:               "skylight display configuration save",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "[ Display:Persist    ] Saving configuration: session, permanent store.", "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "save",
		},
		{
			name:               "skylight external display mode identity",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "[ Display:Mode       ] Generating modes for display 0x4 (external-2, LG HDR WQHD)", "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "identity",
		},
		{
			name:               "display lifecycle from sender image",
			in:                 map[string]any{"eventType": "logEvent", "eventMessage": "Device connected", "senderImagePath": "/System/Library/Extensions/IODisplayWrangler.kext/Contents/MacOS/IODisplayWrangler"},
			want:               true,
			wantFamily:         "display",
			wantReasonContains: "display",
		},
		{
			name: "skylight display config non-lifecycle",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "[ Display:Config     ] Desired config set is valid.", "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
		},
		{
			name: "skylight built-in mode generation noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "[ Display:Mode       ] Generating modes for display 0x1 (built-in, Color LCD)", "subsystem": "com.apple.SkyLight", "category": "display", "processImagePath": "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
		},
		{
			name: "external display biome file access noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "-fileHandleForFileAtPath:flags:protection:reply: called with subpath: streams/restricted/Device.ExternalDisplay.DisplayConnected/local", "subsystem": "com.apple.Biome", "category": "BiomeAccessService", "processImagePath": "/System/Library/PrivateFrameworks/BiomeStreams.framework/Support/biomed"},
		},
		{
			name: "active display changed noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "0[outside of RPC]: active display changed to 11111111-1111-4111-8111-111111111111", "subsystem": "com.apple.SkyLight", "category": "packages", "processImagePath": "/System/Library/CoreServices/WindowManager.app/Contents/MacOS/WindowManager"},
		},
		{
			name: "coredisplay brightness noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "key=<private> value=1", "subsystem": "com.apple.CoreBrightness.CBDisplayModuleSKL.1", "category": "default"},
		},
		{
			name: "display services value noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "key=<private> value=0.9839765", "subsystem": "com.apple.DisplayServicesClient", "category": "default"},
		},
		{
			name: "powerd display state noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "DesktopMode check on Battery 0", "subsystem": "com.apple.powerd", "category": "displayState"},
		},
		{
			name: "runningboard identifier false positive",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "PERF: async_invalidateAssertionWithIdentifier:", "subsystem": "com.apple.runningboard", "category": "message", "processImagePath": "/usr/libexec/runningboardd"},
		},
		{
			name: "webkit hidden false positive",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "PageClientImpl isViewVisible(): view hidden 0", "subsystem": "com.apple.WebKit", "category": "ActivityState"},
		},
		{
			name: "coremedia display capability noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "fpSupport_GetVideoRangeForCoreDisplayWithPreference: displayID 1", "subsystem": "com.apple.coremedia"},
		},
		{
			name: "coreaudio stream noise",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "AudioConverterNew was not needed", "subsystem": "com.apple.coreaudio", "category": "aid"},
		},
		{
			name: "log self invocation",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "log run noninteractively, parent: kangal", "subsystem": "com.apple.log", "processImagePath": "/usr/bin/log"},
		},
		{
			name: "sentinelone command path scan",
			in:   map[string]any{"eventType": "logEvent", "eventMessage": "Can't lstat file: /tmp/example/rg -n USB", "subsystem": "com.sentinelone.agent", "category": "pathhelper"},
		},
		{
			name: "thunderbolt accessory updater xpc connection noise",
			in: map[string]any{
				"eventType":        "logEvent",
				"eventMessage":     "[0x101538ea0] activating connection: mach=false listener=true peer=false name=com.apple.MobileAccessoryUpdater.ThunderboltAccessoryUpdaterService",
				"subsystem":        "com.apple.xpc",
				"category":         "connection",
				"processImagePath": "/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/XPCServices/ThunderboltAccessoryUpdaterService.xpc/Contents/MacOS/ThunderboltAccessoryUpdaterService",
			},
		},
		{
			name: "non log event",
			in:   map[string]any{"eventType": "activityCreateEvent", "eventMessage": "USB device connected", "subsystem": "com.apple.iokit"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			family, reason, got := connectedDeviceLogMatch(tt.in)
			if got != tt.want {
				t.Fatalf("connectedDeviceLogMatch = %v, want %v", got, tt.want)
			}
			if !tt.want {
				if family != "" || reason != "" {
					t.Fatalf("negative match returned family/reason = %q/%q", family, reason)
				}
				return
			}
			if family != tt.wantFamily || !strings.Contains(strings.ToLower(reason), strings.ToLower(tt.wantReasonContains)) {
				t.Fatalf("family/reason = %q/%q, want %q containing %q", family, reason, tt.wantFamily, tt.wantReasonContains)
			}
		})
	}
}

func TestConnectedDevicesDeviceLogClassifiesUSBHIDAsUSB(t *testing.T) {
	entry := map[string]any{
		"eventType":    "logEvent",
		"eventMessage": "Service removed: IOHIDService name:AppleUserHIDEventDriver transport:USB locationID:1310720",
		"subsystem":    "com.apple.iohid",
	}
	family, reason, ok := connectedDeviceLogMatch(entry)
	if !ok {
		t.Fatal("USB HID lifecycle event should match")
	}
	if family != "usb_thunderbolt" {
		t.Fatalf("family = %q (%s), want usb_thunderbolt", family, reason)
	}
}

// TestConnectedDevicesCancellation: a canceled run still emits status but returns
// a non-nil (wrapped context) error.
func TestConnectedDevicesCancellation(t *testing.T) {
	m := stubConnectedDevices(t, cdFixtures, errors.New("skip"), []byte(cdUSBFixture), nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	recs, err := collectConnectedDevices(t, ctx, m)
	if err == nil {
		t.Fatal("expected a non-nil error for a canceled run")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want it to wrap context.Canceled", err)
	}
	if len(cdRecordsByKind(recs, "collection_status")) != 1 {
		t.Error("status record should still be emitted on cancellation")
	}
}

// TestConnectedDevicesCancelledCommandIsNotSourceFailure checks that a
// command that the cancellation stopped is not a source failure (R12): no
// system_profiler source_errors entry and no collection_error record.
func TestConnectedDevicesCancelledCommandIsNotSourceFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := stubConnectedDevices(t, nil, nil, nil, errors.New("skip"))
	m.systemProfilerRunner = func(context.Context, string, time.Duration) ([]byte, []byte, error) {
		cancel()
		return nil, nil, errors.Join(errors.New("system_profiler SPDisplaysDataType: signal: killed"), context.Canceled)
	}

	recs, err := collectConnectedDevices(t, ctx, m)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if got := cdRecordsByKind(recs, collection.ErrorRecordKind); len(got) != 0 {
		t.Errorf("collection_error records = %v, want none for a cancelled command", got)
	}
	status := cdStatus(t, recs)
	if errs, _ := status.Data["source_errors"].(map[string]string); errs["system_profiler"] != "" {
		t.Errorf("source_errors = %v, want no system_profiler entry", errs)
	}
	if status.Data["termination"] != collection.TerminationCancelled {
		t.Errorf("termination = %v, want cancelled", status.Data["termination"])
	}
}

// TestConnectedDevicesAudioGroupFields: child audio devices carry the parent
// group context so no group-level field is lost.
func TestConnectedDevicesAudioGroupFields(t *testing.T) {
	m := stubConnectedDevices(t, cdFixtures, errors.New("skip"), nil, errors.New("skip"))
	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	dev := cdRecordsByKind(recs, "audio_device")
	if len(dev) == 0 {
		t.Fatal("no audio_device records")
	}
	if _, ok := dev[0].Data["group_fields"]; !ok {
		t.Error("audio_device record should carry parent group_fields")
	}
}

// A combined focused source shares its command with another interest. The
// module labels the source path and the source-global counters as combined,
// and marks the malformed line it records from that source.
func TestConnectedDevicesCombinedFocusedSource(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, "not-json", collection.UnifiedLogSummary{}, nil)
	handle.query.Scope = 0
	handle.query.Scopes = []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices, collection.UnifiedLogInterestSudoCommands}

	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	malformed := cdRecordsByKind(recs, "malformed_entry")
	if len(malformed) != 1 || malformed[0].Data["device_log_source_combined"] != true {
		t.Fatalf("malformed_entry = %v, want one malformed_entry marked device_log_source_combined", malformed)
	}
	if got := malformed[0].SourcePath; !strings.Contains(got, "<combined focused interests>") {
		t.Errorf("malformed_entry source_path = %q, want the combined command form", got)
	}
	status := cdStatus(t, recs)
	if status.Data["device_log_source_combined"] != true || status.Data["source_lines_read"] != 1 || status.Data["source_malformed"] != 1 {
		t.Errorf("status combined/source lines/source malformed = %v/%v/%v, want true/1/1",
			status.Data["device_log_source_combined"], status.Data["source_lines_read"], status.Data["source_malformed"])
	}
	if got := status.Data["query_scope"]; got != "connected_devices,sudo_commands" {
		t.Errorf("query_scope = %v, want both interests of the combined source", got)
	}
}

// TestConnectedDevicesStatusTermination covers the OUT-4 exit-path fields on
// every status record the module emits.
func TestConnectedDevicesStatusTermination(t *testing.T) {
	cleanProfiler := func() connectedDevicesModule {
		return stubConnectedDevices(t, cdFixtures, errors.New("no fixture"), []byte(cdUSBFixture), nil)
	}
	t.Run("clean run", func(t *testing.T) {
		recs, err := collectConnectedDevices(t, t.Context(), cleanProfiler())
		if err != nil {
			t.Fatalf("collect: %v", err)
		}
		status := cdStatus(t, recs)
		if got := status.Data["termination"]; got != "completed" {
			t.Errorf("termination = %v, want completed", got)
		}
		if got, ok := status.Data["partial"]; !ok || got != false {
			t.Errorf("partial = %v (present %v) on a clean run, want false", got, ok)
		}
		if status.Data["records_emitted"] != len(recs)-1 {
			t.Errorf("records_emitted = %v, want %d", status.Data["records_emitted"], len(recs)-1)
		}
		if got := status.Data["evidence_partial_emitted"]; got != 0 {
			t.Errorf("partial_records_emitted = %v on a clean run, want 0", got)
		}
	})
	// When the log show stderr is more than its limit, the status does not show
	// all of the stderr. That alone makes the run partial (OUT-4).
	t.Run("truncated stderr marks partial", func(t *testing.T) {
		handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, "", collection.UnifiedLogSummary{
			Stderr:          "log show diagnostic",
			StderrTruncated: true,
		}, nil)
		recs, err := collectConnectedDevices(t, t.Context(), cleanProfiler(), handle)
		if err != nil {
			t.Fatalf("collect: %v", err)
		}
		status := cdStatus(t, recs)
		if status.Data["stderr_truncated"] != true || status.Data["termination"] != "completed" || status.Data["partial"] != true {
			t.Errorf("stderr_truncated/termination/partial = %v/%v/%v, want true/completed/true",
				status.Data["stderr_truncated"], status.Data["termination"], status.Data["partial"])
		}
	})
	// A plist branch with an unexpected shape keeps its complete raw value
	// in a malformed_entry record, so it is a neutral count and does not
	// make the run partial (R4).
	t.Run("malformed plist branch with the raw value is not partial", func(t *testing.T) {
		// Clean fixtures, with only the displays entry malformed: the malformed
		// branch is the sole partial cause.
		sp := make(map[string][]byte, len(cdFixtures))
		for k, v := range cdFixtures {
			sp[k] = v
		}
		sp["SPDisplaysDataType"] = []byte(`{"SPDisplaysDataType":["not-a-dict"]}`)
		m := stubConnectedDevices(t, sp, errors.New("no fixture"), []byte(cdUSBFixture), nil)
		recs, err := collectConnectedDevices(t, t.Context(), m)
		if err != nil {
			t.Fatalf("collect: %v", err)
		}
		status := cdStatus(t, recs)
		if status.Data["malformed_emitted"] != 1 {
			t.Errorf("malformed_emitted = %v, want 1", status.Data["malformed_emitted"])
		}
		if status.Data["termination"] != "completed" || status.Data["partial"] != false {
			t.Errorf("termination/partial = %v/%v, want completed/false", status.Data["termination"], status.Data["partial"])
		}
	})
	oversizedEvent, err := json.Marshal(map[string]any{
		"timestamp":    "2026-06-30 12:00:00.000000-0700",
		"eventType":    "logEvent",
		"eventMessage": "USB device connected " + strings.Repeat("A", maxRecordEncodedBytes),
		"subsystem":    "com.apple.iokit",
	})
	if err != nil {
		t.Fatalf("marshal oversized device-log event: %v", err)
	}
	// A cut line or event yields one record with evidence_partial: true and
	// nothing else fails, so that record alone must make the run partial. A
	// malformed line that keeps its complete raw bytes is not partial (R4).
	for _, tc := range []struct {
		name        string
		line        string
		wantRaw     string // a malformed line whose raw bytes must stay in its record
		wantPartial bool
	}{
		{name: "truncated log line", line: strings.Repeat("x", testMaxUnifiedLogLineBytes+1), wantPartial: true},
		{name: "undecodable log line below cap", line: `{"eventMessage":`, wantRaw: `{"eventMessage":`},
		{name: "oversized device-log event", line: string(oversizedEvent), wantPartial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, tc.line, collection.UnifiedLogSummary{}, nil)
			recs, err := collectConnectedDevices(t, t.Context(), cleanProfiler(), handle)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			if tc.wantRaw != "" {
				malformed := cdRecordsByKind(recs, "malformed_entry")
				if len(malformed) != 1 || malformed[0].Data["raw"] != tc.wantRaw || malformed[0].Data["evidence_partial"] != nil {
					t.Fatalf("malformed_entry = %v, want one record keeping the raw line without evidence_partial", malformed)
				}
			}
			status := cdStatus(t, recs)
			wantCount := 0
			if tc.wantPartial {
				wantCount = 1
			}
			if status.Data["termination"] != "completed" || status.Data["partial"] != tc.wantPartial || status.Data["evidence_partial_emitted"] != wantCount {
				t.Errorf("termination/partial/evidence_partial_emitted = %v/%v/%v, want completed/%v/%d",
					status.Data["termination"], status.Data["partial"], status.Data["evidence_partial_emitted"], tc.wantPartial, wantCount)
			}
			if err := statustest.Validate(recs); err != nil {
				t.Errorf("Validate: %v", err)
			}
		})
	}
	sourceFailures := map[string]connectedDevicesModule{
		"system_profiler": stubConnectedDevices(t, nil, errors.New("sp failed"), []byte(cdUSBFixture), nil),
		"ioreg":           stubConnectedDevices(t, cdFixtures, errors.New("no fixture"), nil, errors.New("ioreg failed")),
	}
	displayHistory := cleanProfiler()
	displayHistory.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		return nil, map[string]error{"/Library/Preferences/com.apple.windowserver.displays.plist": errors.New("history unreadable")}, nil, 0
	}
	sourceFailures["display_history"] = displayHistory
	for name, m := range sourceFailures {
		t.Run(name+" source error", func(t *testing.T) {
			recs, err := collectConnectedDevices(t, t.Context(), m)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			status := cdStatus(t, recs)
			if status.Data["partial"] != true || status.Data["termination"] != "completed" {
				t.Errorf("partial/termination = %v/%v, want true/completed (source_errors %v)", status.Data["partial"], status.Data["termination"], status.Data["source_errors"])
			}
			if status.Data["records_emitted"] != len(recs)-1 {
				t.Errorf("records_emitted = %v, want %d", status.Data["records_emitted"], len(recs)-1)
			}
		})
	}
	t.Run("shared log failure", func(t *testing.T) {
		handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, "", collection.UnifiedLogSummary{StartError: "log unavailable"}, nil)
		recs, err := collectConnectedDevices(t, t.Context(), cleanProfiler(), handle)
		if err != nil {
			t.Fatalf("collect: %v", err)
		}
		status := cdStatus(t, recs)
		if status.Data["partial"] != true || status.Data["termination"] != "completed" {
			t.Errorf("partial/termination = %v/%v, want true/completed", status.Data["partial"], status.Data["termination"])
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		recs, err := collectConnectedDevices(t, ctx, cleanProfiler())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		status := cdStatus(t, recs)
		if status.Data["termination"] != "cancelled" || status.Data["partial"] != true {
			t.Errorf("termination/partial = %v/%v, want cancelled/true", status.Data["termination"], status.Data["partial"])
		}
		if status.Data["records_emitted"] != len(recs)-1 {
			t.Errorf("records_emitted = %v, want %d", status.Data["records_emitted"], len(recs)-1)
		}
	})
}

// TestConnectedDevicesRecordsEmittedCountsEveryRecord compares the status
// count with an independent count of every record the sink received, across
// live records, retained-log events and a source error record.
func TestConnectedDevicesRecordsEmittedCountsEveryRecord(t *testing.T) {
	m := stubConnectedDevices(t, cdFixtures, errors.New("no fixture"), nil, errors.New("ioreg failed"))
	ndjson := `{"timestamp":"2026-07-06 15:51:11.706803+0200","eventType":"logEvent","eventMessage":"Display 4 hot plug 1","subsystem":"com.apple.coreanimation","category":"WindowServer","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"timestamp":"2026-07-06 15:51:12.004070+0200","eventType":"logEvent","eventMessage":"[ Display:Hotplug    ] Inserting hotplug event for state \"in\", display id: 4","subsystem":"com.apple.SkyLight","category":"display","processImagePath":"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"}
{"finished":1,"count":2}`
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, ndjson, collection.UnifiedLogSummary{}, nil)
	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(cdRecordsByKind(recs, "device_log_event")) != 2 || len(cdRecordsByKind(recs, "collection_error")) != 1 {
		t.Fatalf("fixture should emit 2 log events and 1 collection_error, got %d records", len(recs))
	}
	status := cdStatus(t, recs)
	if status.Data["records_emitted"] != len(recs)-1 {
		t.Errorf("records_emitted = %v, want %d", status.Data["records_emitted"], len(recs)-1)
	}
}

// malformedLineRecords streams one raw line through the module and returns
// every emitted record.
func malformedLineRecords(t *testing.T, raw []byte) []types.Record {
	t.Helper()
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	handle := unifiedLogFixture(t, collection.UnifiedLogInterestConnectedDevices, string(raw), collection.UnifiedLogSummary{}, nil)
	recs, err := collectConnectedDevices(t, t.Context(), m, handle)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	return recs
}

// reassembleMalformedRaw checks the chunk linkage of a chunked malformed_entry
// and returns the concatenated raw bytes.
func reassembleMalformedRaw(t *testing.T, recs []types.Record, parent map[string]any) []byte {
	t.Helper()
	if parent["evidence_chunked"] != true {
		t.Fatalf("parent is not chunked: %v", parent)
	}
	id := parent["evidence_id"]
	chunks := cdRecordsByKind(recs, "evidence_chunk")
	if len(chunks) != parent["raw_chunk_count"] {
		t.Fatalf("chunk records = %d, want raw_chunk_count %v", len(chunks), parent["raw_chunk_count"])
	}
	var out []byte
	for i, c := range chunks {
		if c.Data["evidence_id"] != id || c.Data["evidence_chunked"] != true || c.Data["raw_chunk_index"] != i || c.Data["raw_chunk_count"] != len(chunks) {
			t.Fatalf("chunk %d linkage wrong: evidence_id=%v index=%v count=%v", i, c.Data["evidence_id"], c.Data["raw_chunk_index"], c.Data["raw_chunk_count"])
		}
		b, err := base64.StdEncoding.DecodeString(c.Data["raw_base64"].(string))
		if err != nil {
			t.Fatalf("chunk %d base64: %v", i, err)
		}
		out = append(out, b...)
	}
	return out
}

func TestConnectedDevicesMalformedLineLargeIsChunked(t *testing.T) {
	raw := []byte(strings.Repeat("x", 2<<20))
	recs := malformedLineRecords(t, raw)
	malformed := cdRecordsByKind(recs, "malformed_entry")
	if len(malformed) != 1 {
		t.Fatalf("malformed_entry = %d, want 1", len(malformed))
	}
	for _, rec := range recs {
		encoded, err := rec.JSONLine()
		if err != nil {
			t.Fatalf("JSONLine: %v", err)
		}
		if len(encoded) > maxRecordEncodedBytes {
			t.Fatalf("%v record encodes to %d bytes, above %d", rec.Data["record_kind"], len(encoded), maxRecordEncodedBytes)
		}
	}
	data := malformed[0].Data
	// The chunks keep every raw byte, so the parent is not partial
	// evidence (R4).
	if data["evidence_partial"] != nil || data["evidence_chunked"] != true || data["evidence_id"] == nil {
		t.Fatalf("parent missing evidence keys: %v", data)
	}
	for _, key := range []string{"raw_base64", "raw", "raw_truncated"} {
		if _, ok := data[key]; ok {
			t.Fatalf("chunked parent must not carry %s", key)
		}
	}
	got := reassembleMalformedRaw(t, recs, data)
	if sha1Hex(got) != sha1Hex(raw) || data["raw_sha1"] != sha1Hex(raw) || data["raw_original_length"] != len(raw) {
		t.Fatalf("reassembled bytes do not match original: len=%d", len(got))
	}
	status := cdStatus(t, recs)
	if status.Data["records_emitted"] != len(recs)-1 {
		t.Fatalf("records_emitted = %v, want %d (chunks included)", status.Data["records_emitted"], len(recs)-1)
	}
}

func TestConnectedDevicesMalformedLineShortStaysInline(t *testing.T) {
	raw := []byte("not json at all")
	recs := malformedLineRecords(t, raw)
	malformed := cdRecordsByKind(recs, "malformed_entry")
	if len(malformed) != 1 || len(cdRecordsByKind(recs, "evidence_chunk")) != 0 {
		t.Fatalf("want one inline malformed_entry and no chunks, got %d / %d", len(malformed), len(cdRecordsByKind(recs, "evidence_chunk")))
	}
	data := malformed[0].Data
	if data["raw"] != string(raw) || data["raw_sha1"] != sha1Hex(raw) || data["raw_original_length"] != len(raw) || data["evidence_partial"] != nil {
		t.Fatalf("inline raw keys wrong: %v", data)
	}
	if b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(data["raw_base64"])); string(b) != string(raw) {
		t.Fatalf("raw_base64 = %v", data["raw_base64"])
	}
	for _, key := range []string{"evidence_chunked", "evidence_id", "raw_chunk_count", "raw_truncated", "raw_prefix_sha1"} {
		if _, ok := data[key]; ok {
			t.Fatalf("inline record must not carry %s", key)
		}
	}
}

// Home discovery reaches the status record per ACQ-6: a dscl failure is a
// failed source, the skipped candidates are counted, and only an issue that
// loses evidence sets partial.
func TestConnectedDevicesSurfacesHomeDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name             string
		issues           []dsclDiscoveryIssue
		wantPartial      bool
		wantSourceErrors map[string]string
		wantSourceIssues []map[string]any
		wantAccounts     int
		wantHomes        int
		homesSkipped     int
		wantErrors       []map[string]any
	}{
		{
			name:             "dscl failure",
			issues:           []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "exit status 1"}},
			wantPartial:      true,
			wantSourceErrors: map[string]string{"dscl": "exec: exit status 1"},
			wantErrors:       []map[string]any{{"source": "dscl", "error": "exec: exit status 1"}},
		},
		{
			name:             "users directory failure",
			issues:           []dsclDiscoveryIssue{{Home: "/Users", Reason: "users_dir_unreadable", ParseError: "permission denied"}},
			wantPartial:      true,
			wantSourceErrors: map[string]string{"/Users": "permission denied"},
			wantErrors:       []map[string]any{{"source": "/Users", "path": "/Users", "error": "permission denied"}},
		},
		{
			// Service-account homes outside the display-history allowlist
			// are a scope exclusion (OUT-4): a stock run is not partial.
			name:         "homes outside the allowlist",
			homesSkipped: 3,
		},
		{
			name: "issues that lose no evidence",
			issues: []dsclDiscoveryIssue{
				{UIDRaw: "1002", Reason: "missing_home"},
				{Home: "/Users/Shared", Reason: "users_shared"},
				{Home: "/Users/departed", UIDRaw: "502", Reason: "home_without_account"},
			},
			wantSourceIssues: []map[string]any{{"kind": "home_without_account", "path": "/Users/departed", "error": ""}},
			wantAccounts:     1,
			wantHomes:        1,
		},
		{
			name:             "symlinked users entry",
			issues:           []dsclDiscoveryIssue{{Home: "/Users/link", Reason: "unlisted_home_symlink"}},
			wantPartial:      true,
			wantSourceIssues: []map[string]any{{"kind": "unlisted_home_symlink", "path": "/Users/link", "error": ""}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := stubConnectedDevices(t, cdFixtures, errors.New("no fixture"), []byte(cdUSBFixture), nil)
			m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
				return nil, nil, tc.issues, tc.homesSkipped
			}
			recs, err := collectConnectedDevices(t, t.Context(), m)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			var discoveryErrors []map[string]any
			for _, rec := range cdRecordsByKind(recs, "collection_error") {
				if rec.Data["source"] == "dscl" || rec.Data["source"] == "/Users" {
					entry := map[string]any{}
					for _, key := range []string{"source", "kind", "path", "error"} {
						if v, ok := rec.Data[key]; ok {
							entry[key] = v
						}
					}
					discoveryErrors = append(discoveryErrors, entry)
				}
			}
			if !reflect.DeepEqual(discoveryErrors, tc.wantErrors) {
				t.Errorf("discovery collection_error records = %v, want %v", discoveryErrors, tc.wantErrors)
			}
			status := cdStatus(t, recs)
			if got := status.Data["display_history_homes_excluded"]; got != tc.homesSkipped {
				t.Errorf("display_history_homes_skipped = %v, want %d", got, tc.homesSkipped)
			}
			if got := status.Data["partial"]; got != tc.wantPartial {
				t.Errorf("partial = %v, want %v", got, tc.wantPartial)
			}
			if got, _ := status.Data["source_errors"].(map[string]string); !reflect.DeepEqual(got, tc.wantSourceErrors) && (len(got) != 0 || tc.wantSourceErrors != nil) {
				t.Errorf("source_errors = %v, want %v", got, tc.wantSourceErrors)
			}
			if got, _ := status.Data["source_issues"].([]map[string]any); !reflect.DeepEqual(got, tc.wantSourceIssues) {
				t.Errorf("source_issues = %v, want %v", got, tc.wantSourceIssues)
			}
			if status.Data["accounts_excluded"] != tc.wantAccounts || status.Data["homes_excluded"] != tc.wantHomes {
				t.Errorf("accounts_skipped/homes_skipped = %v/%v, want %d/%d", status.Data["accounts_excluded"], status.Data["homes_excluded"], tc.wantAccounts, tc.wantHomes)
			}
		})
	}
}

// A run cancelled during home discovery reports the cancellation, never a
// failed dscl source, and writes no discovery counter it did not measure.
func TestConnectedDevicesCancelledHomeDiscovery(t *testing.T) {
	m := stubConnectedDevices(t, cdFixtures, errors.New("no fixture"), []byte(cdUSBFixture), nil)
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("fixture cancellation cause")
	m.displayHistoryPaths = func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
		cancel(cause) // cancelled while dscl runs
		return nil, nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}}, 0
	}
	recs, err := collectConnectedDevices(t, ctx, m)
	if !errors.Is(err, cause) {
		t.Fatalf("collect error = %v, want the cancellation cause", err)
	}
	for _, rec := range cdRecordsByKind(recs, "collection_error") {
		if rec.Data["source"] == "dscl" {
			t.Errorf("dscl collection_error after cancellation: %+v", rec.Data)
		}
	}
	status := cdStatus(t, recs)
	for _, key := range []string{"accounts_excluded", "homes_excluded", "display_history_homes_excluded"} {
		if got, ok := status.Data[key]; ok {
			t.Errorf("%s = %v, want absent: discovery did not finish", key, got)
		}
	}
	if sourceErrors, _ := status.Data["source_errors"].(map[string]string); sourceErrors["dscl"] != "" {
		t.Errorf("source_errors = %v, want no dscl entry", sourceErrors)
	}
}

// cdHasSourceFailure reports whether recs hold a collection_error record for
// source.
func cdHasSourceFailure(recs []types.Record, source string) bool {
	for _, rec := range cdRecordsByKind(recs, collection.ErrorRecordKind) {
		if rec.Data["source"] == source {
			return true
		}
	}
	return false
}

// cdSourceEvidence returns the source_evidence record for source.
func cdSourceEvidence(recs []types.Record, source string) (types.Record, bool) {
	for _, rec := range cdRecordsByKind(recs, "source_evidence") {
		if rec.Data["source"] == source {
			return rec, true
		}
	}
	return types.Record{Data: map[string]any{}}, false
}

// TestConnectedDevicesCommandStderrIsKeptInFull checks R17: the stderr of
// system_profiler and ioreg is kept in full in the status, on success and on
// failure. The stderr of a run that succeeded also gives stderr issues.
func TestConnectedDevicesCommandStderrIsKeptInFull(t *testing.T) {
	m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
	m.systemProfilerRunner = func(_ context.Context, dataType string, _ time.Duration) ([]byte, []byte, error) {
		if out, ok := cdFixtures[dataType]; ok && dataType == spDisplaysType {
			return out, []byte("profiler note\n"), nil
		}
		return nil, nil, errors.New("skip")
	}
	bigStderr := strings.Repeat("e", maxInlineErrorRawBytes+100)
	m.ioregRunner = func(context.Context, time.Duration) ([]byte, []byte, error) {
		return nil, []byte(bigStderr), errors.New("ioreg: exit status 1")
	}
	recs, err := collectConnectedDevices(t, t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	status := cdStatus(t, recs)
	sp, _ := status.Data["system_profiler_stderr"].(map[string]string)
	if sp[spDisplaysType] != "profiler note\n" {
		t.Errorf("system_profiler_stderr = %#v, want the displays stderr", status.Data["system_profiler_stderr"])
	}
	if status.Data["ioreg_stderr"] != bigStderr {
		got, _ := status.Data["ioreg_stderr"].(string)
		t.Errorf("ioreg_stderr length = %d, want %d (no cut)", len(got), len(bigStderr))
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	found := false
	for _, issue := range issues {
		if issue["kind"] == "stderr" && issue["path"] == "system_profiler -json "+spDisplaysType && issue["error"] == "profiler note" {
			found = true
		}
	}
	if !found {
		t.Errorf("source_issues = %#v, want a stderr issue for system_profiler", issues)
	}
}

// TestConnectedDevicesDefaultRunnersKeepFullStderr checks that the default
// runners do not cut stderr.
func TestConnectedDevicesDefaultRunnersKeepFullStderr(t *testing.T) {
	size := maxInlineErrorRawBytes + 100
	script := filepath.Join(t.TempDir(), "fake")
	body := fmt.Sprintf("#!/bin/sh\nhead -c %d /dev/zero | tr '\\0' e >&2\nexit 1\n", size)
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	oldSP, oldIoreg := connectedDevicesSystemProfilerPath, connectedDevicesIoregPath
	connectedDevicesSystemProfilerPath, connectedDevicesIoregPath = script, script
	t.Cleanup(func() { connectedDevicesSystemProfilerPath, connectedDevicesIoregPath = oldSP, oldIoreg })

	_, spStderr, err := defaultSystemProfilerRunner(t.Context(), spDisplaysType, 10*time.Second)
	if err == nil || len(spStderr) != size {
		t.Errorf("system_profiler stderr length = %d, err = %v; want %d and an error", len(spStderr), err, size)
	}
	_, ioregStderr, err := defaultIoregRunner(t.Context(), 10*time.Second)
	if err == nil || len(ioregStderr) != size {
		t.Errorf("ioreg stderr length = %d, err = %v; want %d and an error", len(ioregStderr), err, size)
	}
}

// emptyConnectedDevices returns a module whose live sources report no
// device and whose display history has no file.
func emptyConnectedDevices(t *testing.T) connectedDevicesModule {
	t.Helper()
	spOut := map[string][]byte{
		spDisplaysType:    []byte(`{"SPDisplaysDataType":[]}`),
		spAudioType:       []byte(`{"SPAudioDataType":[]}`),
		spThunderboltType: []byte(`{"SPThunderboltDataType":[]}`),
	}
	ioregOut := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array/></plist>`)
	return stubConnectedDevices(t, spOut, nil, ioregOut, nil)
}

// connectedDevicesStatusRun returns a Run with an empty shared Unified Log
// handle for the module.
func connectedDevicesStatusRun(t *testing.T, m connectedDevicesModule) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{connectedDevicesModuleName: m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	streams, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{
		connectedDevicesModuleName: emptyUnifiedLogHandle(),
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles: %v", err)
	}
	return collection.NewRun(collection.NewSnapshot("test", time.Date(2026, 7, 3, 13, 8, 13, 0, time.UTC), "test-host"), plans, streams)
}

func TestConnectedDevicesStatusContract(t *testing.T) {
	m := emptyConnectedDevices(t)
	status := statustest.Completed(t, "connected_devices", m, connectedDevicesStatusRun(t, m))
	if status.Data["partial"] != false {
		t.Errorf("empty run partial = %v, want false (status %#v)", status.Data["partial"], status.Data)
	}
	statustest.SinkFailure(t, m, connectedDevicesStatusRun(t, m), 1)
}

// cdTestStats returns stats with a status that appends every record to
// recs. A test that calls a collect step directly needs the status for a
// failed source or an item error.
func cdTestStats(recs *[]types.Record) *connectedDevicesStats {
	return &connectedDevicesStats{
		audioFilteredByScope: map[string]int{},
		st: collection.NewStatus(collection.StatusEnvelope{
			Module:   connectedDevicesModuleName,
			Category: connectedDevicesCategory,
		}, func(r types.Record) error {
			*recs = append(*recs, r)
			return nil
		}),
	}
}
