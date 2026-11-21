// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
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

// TestTCCSudoUserDatabaseFailureKeepsTheAccount checks R10 and R14: the
// collection_error record of a user database that failed keeps the account
// of the database as its username.
func TestTCCSudoUserDatabaseFailureKeepsTheAccount(t *testing.T) {
	dbPath := filepath.Join(tccTempDir(t), "TCC.db")
	if err := os.WriteFile(dbPath, []byte("this is not a sqlite database at all"), 0o644); err != nil {
		t.Fatalf("write user database: %v", err)
	}
	var records []types.Record
	scope := tccSudoScope{kind: "user", path: dbPath, uid: 501, uidKnown: true, username: "alice", usernameKind: "directory_services"}
	if err := (tccSudoModule{}).collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{}, scope, newSudoIndex(),
		newTCCTestStats(tccAppendTo(&records)), tccAppendTo(&records)); err != nil {
		t.Fatalf("collectScope: %v", err)
	}
	errs := tccRecords(records, collection.ErrorRecordKind)
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(errs))
	}
	if errs[0].Username != "alice" || errs[0].Data["source"] != dbPath {
		t.Errorf("collection_error username = %q, source = %v, want alice and %s", errs[0].Username, errs[0].Data["source"], dbPath)
	}
}

// TestTCCSudoKeepsTheCustomCancelCause checks R12: a run stopped with a
// custom cancel cause keeps the cause in source_errors["context"].
func TestTCCSudoKeepsTheCustomCancelCause(t *testing.T) {
	run := emptyTCCSudoRun(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("operator stop"))
	var records []types.Record
	_ = tccSudoModule{}.Stream(ctx, run, tccAppendTo(&records))
	if len(records) == 0 {
		t.Fatal("no records")
	}
	status := records[len(records)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if status.Data["termination"] != collection.TerminationCancelled || sourceErrors["context"] != "operator stop" {
		t.Errorf("termination = %v, source_errors = %#v, want cancelled and the cause", status.Data["termination"], sourceErrors)
	}
}
