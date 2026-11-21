// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// emptyProfilesOutput is a profiles plist with no scope.
func emptyProfilesOutput(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(map[string]any{}); err != nil {
		t.Fatalf("encode empty profiles plist: %v", err)
	}
	return buf.Bytes()
}

func TestStatusContract_ConfigurationProfiles(t *testing.T) {
	m := configProfilesModule{}
	t.Run("completed", func(t *testing.T) {
		stubProfilesRunner(t, emptyProfilesOutput(t), nil)
		st := statustest.Completed(t, "configuration_profiles", m, newTestCollectionRun(m))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		stubProfilesRunner(t, emptyProfilesOutput(t), nil)
		statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		stubProfilesRunner(t, emptyProfilesOutput(t), nil)
		statustest.Cancelled(t, m, newTestCollectionRun(m))
		statustest.RejectAfterCancel(t, m, newTestCollectionRun(m))
	})
}

// TestConfigProfilesCancelDuringCommand checks that a cancellation that stops
// the profiles command is not a failed source: no collection_error record,
// and Stream returns the cancel cause.
func TestConfigProfilesCancelDuringCommand(t *testing.T) {
	cause := errors.New("stop collection")
	ctx, cancel := context.WithCancelCause(t.Context())
	orig := profilesRunner
	profilesRunner = func(context.Context, time.Duration) ([]byte, []byte, error) {
		cancel(cause)
		return nil, nil, errors.New("signal: killed")
	}
	t.Cleanup(func() { profilesRunner = orig })

	m := configProfilesModule{}
	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, cause) {
		t.Fatalf("Stream = %v, want the cancel cause", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	requireRecordsOfKind(t, recs, collection.ErrorRecordKind, 0)
	st := recs[len(recs)-1]
	if st.Data["termination"] != collection.TerminationCancelled {
		t.Errorf("termination = %v, want cancelled", st.Data["termination"])
	}
	// R12: no source failure; Finish keeps the custom cause.
	if got := st.Data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"context": cause.Error()}) {
		t.Errorf("source_errors = %#v, want only the cancel cause", got)
	}
}
