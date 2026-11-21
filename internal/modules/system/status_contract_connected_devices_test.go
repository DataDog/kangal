// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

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
