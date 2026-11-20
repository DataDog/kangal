// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func TestChromeNotificationsStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := notificationsModule{}
	statustest.Completed(t, "chrome_notifications", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

// TestChromeNotificationsNoCallAfterSinkFailure checks that the module does
// not call the callback after it fails, also not for the status record.
func TestChromeNotificationsNoCallAfterSinkFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	writeFile(t, filepath.Join(profile, "Preferences"), "{broken")
	useChromeHomes(t, home)

	sinkErr := errors.New("sink failed")
	calls := 0
	m := notificationsModule{}
	err := m.Stream(t.Context(), newTestCollectionRun(t, m), func(types.Record) error {
		calls++
		return sinkErr
	})
	if !errors.Is(err, sinkErr) {
		t.Errorf("Stream = %v, want the sink error", err)
	}
	if calls != 1 {
		t.Errorf("callback calls = %d, want 1", calls)
	}
}

func TestChromeNotificationsStatusReadErrors(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	writeFile(t, filepath.Join(profile, "Preferences"), "{broken")
	useChromeHomes(t, home)

	status := collectStatus(t, notificationsModule{})
	if status["profiles_count"] != 1 || status["read_errors"] != 1 || status["partial"] != true {
		t.Errorf("status = %v, want profiles_count 1, read_errors 1 and partial", status)
	}
}
