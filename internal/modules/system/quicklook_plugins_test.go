// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"reflect"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"howett.net/plist"
)

func TestQuicklookBundleContract(t *testing.T) {
	root := documentPluginTestRoot(t)
	values := documentPluginFixtureValues()
	values["CFBundleDocumentTypes"] = []any{map[string]any{"CFBundleTypeRole": "QLGenerator", "LSItemContentTypes": []any{"public.example"}}}
	values["QLNeedsAccessToExternalResources"] = true
	values["QLPreviewWidth"] = float64(640)
	values["UnknownQuickLookSetting"] = map[string]any{"empty": []any{}, "zero": uint64(0)}
	writeDocumentPluginFixture(t, root, "Example.QLGENERATOR", plist.BinaryFormat, values)
	m := newQuicklookPluginsModule()
	m.fixtureRoots = []documentPluginRoot{{path: root, scope: "system"}}
	handles := newDocumentPluginTestHandles()
	handles.CodeSign.AppleResult = collection.AppleSignatureResult{Status: "apple", SignatureValid: boolPointerForTest(true), AppleAnchor: boolPointerForTest(true)}
	records, err := collectSystemTestModule(t.Context(), m, handles)
	if err != nil {
		t.Fatal(err)
	}
	bundles := documentPluginBundles(records)
	if len(bundles) != 1 {
		t.Fatalf("bundle records %d", len(bundles))
	}
	record := bundles[0]
	if record.Module != "quicklook_plugins" || record.Data["system_location_anomaly"] != false {
		t.Fatalf("record %#v", record)
	}
	if !reflect.DeepEqual(record.Data["info_plist"], values) {
		t.Fatal("Quick Look settings changed or dropped")
	}
	if !reflect.DeepEqual(record.Data["supported_utis"], []string{"public.example"}) {
		t.Fatalf("UTIs %#v", record.Data["supported_utis"])
	}
	want := collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign, collection.LazyServiceNotarization}}
	if !reflect.DeepEqual(m.Plan(), want) {
		t.Fatalf("plan %#v", m.Plan())
	}
}

func TestStatusContractQuicklookPlugins(t *testing.T) {
	m := emptyDocumentPluginModule(newQuicklookPluginsModule())
	statustest.Completed(t, "quicklook_plugins", m, newSystemTestRun(m, newDocumentPluginTestHandles()))
}

func TestStatusContractQuicklookPluginsSinkFailure(t *testing.T) {
	m := emptyDocumentPluginModule(newQuicklookPluginsModule())
	statustest.SinkFailure(t, m, newSystemTestRun(m, newDocumentPluginTestHandles()), 1)
}
