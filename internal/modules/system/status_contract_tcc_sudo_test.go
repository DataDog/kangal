// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// emptyTCCSudoRun points the module at a system database that does not
// exist and at no user home, and gives it an empty sudo log stream.
func emptyTCCSudoRun(t *testing.T) *collection.Run {
	t.Helper()
	withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), nil)
	streams, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{
		tccSudoModuleName: emptyTCCLogHandle(),
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles: %v", err)
	}
	return newTCCSudoRun(t, streams)
}

func TestTCCSudoStatusContract(t *testing.T) {
	status := statustest.Completed(t, "tcc_sudo", tccSudoModule{}, emptyTCCSudoRun(t))
	if status.Data["partial"] != false {
		t.Errorf("empty run partial = %v, want false (status %#v)", status.Data["partial"], status.Data)
	}
	statustest.SinkFailure(t, tccSudoModule{}, emptyTCCSudoRun(t), 1)
}

// tccTestStatus builds the status record for stats as Finish writes it at
// the end of a run that completed.
func tccTestStatus(at time.Time, snapshot collection.Snapshot, stats *tccSudoStats) types.Record {
	var rec types.Record
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      tccSudoModuleName,
		Category:    tccSudoCategory,
		Hostname:    snapshot.Hostname(),
		CollectedAt: at,
		SourcePath:  systemTCCPath,
	}, func(r types.Record) error {
		rec = r
		return nil
	})
	addTCCStatus(st, stats)
	if err := st.Finish(context.Background(), nil); err != nil {
		panic(fmt.Sprintf("tccTestStatus: Finish: %v", err))
	}
	return rec
}

// newTCCTestStats returns stats with a status that sends every record to
// fn. collectScope needs the status for a failed source.
func newTCCTestStats(fn func(types.Record) error) *tccSudoStats {
	return &tccSudoStats{st: collection.NewStatus(collection.StatusEnvelope{
		Module:     tccSudoModuleName,
		Category:   tccSudoCategory,
		SourcePath: systemTCCPath,
	}, fn)}
}

// tccAppendTo returns a record callback that appends to records.
func tccAppendTo(records *[]types.Record) func(types.Record) error {
	return func(rec types.Record) error {
		*records = append(*records, rec)
		return nil
	}
}
