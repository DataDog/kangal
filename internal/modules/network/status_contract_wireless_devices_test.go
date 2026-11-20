// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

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
