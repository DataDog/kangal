// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic output contract.
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// createTCCRowsFixture writes a minimal access table and runs each insert
// statement against it, so a test can plant exactly the hostile values it
// needs.
func createTCCRowsFixture(t *testing.T, dir string, inserts ...string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "TCC.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open fixture db: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, flags INTEGER, last_modified INTEGER)`); err != nil {
		t.Fatalf("create access table: %v", err)
	}
	for _, insert := range inserts {
		if _, err := db.Exec(insert); err != nil {
			t.Fatalf("insert %q: %v", insert, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close fixture db: %v", err)
	}
	return dbPath
}

func emptySudoHandle(summary collection.UnifiedLogSummary) *fakeUnifiedLogHandle {
	return &fakeUnifiedLogHandle{
		query: collection.UnifiedLogQuery{
			Scope:  collection.UnifiedLogInterestSudoCommands,
			Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
			End:    time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC),
		},
		summary: summary,
	}
}

// tccStreamSystemScope collects only a system-scope fixture database.
func tccStreamSystemScope(t *testing.T, dbPath string, summary collection.UnifiedLogSummary) []types.Record {
	t.Helper()
	withTCCSeams(t, dbPath, nil)
	records, _, streamErr := streamTCCSudo(t, t.Context(), emptySudoHandle(summary), func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	return records
}

// A grant record must always encode, and its event time is never zero.
func TestTCCGrantTimeAlwaysEncodable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		insert  string
		wantRaw any
	}{
		{"millisecond epoch", `INSERT INTO access VALUES ('kTCCServiceAccessibility', '/tmp/implant', 1, 2, 0, 1700000000000)`, int64(1700000000000)},
		{"maximum int64", `INSERT INTO access VALUES ('kTCCServiceAccessibility', '/tmp/implant', 1, 2, 0, 9223372036854775807)`, int64(9223372036854775807)},
		{"null last_modified", `INSERT INTO access VALUES ('kTCCServiceAccessibility', '/tmp/implant', 1, 2, 0, NULL)`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), tc.insert), collection.UnifiedLogSummary{})
			grants := tccRecords(records, "tcc_grant")
			if len(grants) != 1 {
				t.Fatalf("tcc_grant records = %d, want 1", len(grants))
			}
			grant := grants[0]
			if _, err := grant.JSONLine(); err != nil {
				t.Errorf("JSONLine() error = %v, want an encodable grant record", err)
			}
			if grant.EventTime.IsZero() {
				t.Errorf("EventTime is zero, want collection time")
			}
			if !strings.HasPrefix(grant.EventTimeDesc, "collection_time (") {
				t.Errorf("EventTimeDesc = %q, want a collection_time (...) description", grant.EventTimeDesc)
			}
			// An unusable value keeps its raw form with the OUT-2 value error
			// and no formatted time; a NULL value has neither.
			wantErr := any("out of range")
			if tc.name == "null last_modified" {
				wantErr = nil
			}
			if grant.Data["last_modified_error"] != wantErr || grant.Data["last_modified_time"] != nil || grant.Data["last_modified_raw"] != tc.wantRaw {
				t.Errorf("last_modified_error/last_modified_time/last_modified_raw = %v/%v/%v, want %v, none and %v", grant.Data["last_modified_error"], grant.Data["last_modified_time"], grant.Data["last_modified_raw"], wantErr, tc.wantRaw)
			}
		})
	}
}

// Hostile cell values can neither break encoding nor push a grant record
// past the encoded-size guard.
func TestTCCGrantRecordBounded(t *testing.T) {
	bigClient := strings.Repeat("A", 2<<20)
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
		`INSERT INTO access VALUES ('kTCCServiceScreenCapture', '`+bigClient+`', 1, 2, 0, 1700000000)`,
		`INSERT INTO access VALUES ('kTCCServiceScreenCapture', '/tmp/inf', 1, 2, 9e999, 1700000000)`,
	), collection.UnifiedLogSummary{})
	grants := tccRecords(records, "tcc_grant")
	if len(grants) != 2 {
		t.Fatalf("tcc_grant records = %d, want 2", len(grants))
	}
	for i, grant := range grants {
		line, err := grant.JSONLine()
		if err != nil {
			t.Errorf("grant %d: JSONLine() error = %v, want encodable", i, err)
			continue
		}
		if len(line) > tccSudoMaxRecordEncodedBytes {
			t.Errorf("grant %d: encoded size = %d, want <= %d", i, len(line), tccSudoMaxRecordEncodedBytes)
		}
	}
}

// A cell that JSON cannot carry faithfully becomes an encodable string, with
// a columns_values entry keyed by the column's JSON Pointer (FIELD); an
// integer past 2^53 and a REAL past the encodable second range stay exact.
func TestTCCCellStandInsAndExactValues(t *testing.T) {
	// SQLite returns an integral REAL that fits int64 (1e18) as an integer,
	// so the stays-a-float case is 1e19.
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
		`CREATE TABLE cells (kind, "a/b", big, last_modified)`,
		`INSERT INTO cells VALUES ('real', 0, 0, 1e19)`,
		`INSERT INTO cells VALUES ('posinf', 9e999, 0, 9e999)`,
		`INSERT INTO cells VALUES ('neginf', 0, 0, -9e999)`,
		`INSERT INTO cells VALUES ('zero', 0, 0, 0)`,
		`INSERT INTO cells VALUES ('big', 0, 9007199254740993, 0)`,
	), collection.UnifiedLogSummary{})
	byKind := map[string]types.Record{}
	for _, rec := range tccRecords(records, "tcc_table_row") {
		if cols, _ := rec.Data["columns"].(map[string]any); rec.Data["table"] == "cells" {
			byKind[cols["kind"].(string)] = rec
		}
	}
	standIn := map[string]any{"value_type": "float", "error": "out of range"}
	for _, tc := range []struct {
		kind       string
		wantRaw    any
		wantValues map[string]any
		wantError  any
	}{
		{"real", float64(1e19), nil, "out of range"},
		{"posinf", "+Inf", map[string]any{"/a~1b": standIn, "/last_modified": standIn}, "out of range"},
		{"neginf", "-Inf", map[string]any{"/last_modified": standIn}, "out of range"},
		{"zero", int64(0), nil, nil},
		{"big", int64(0), nil, nil},
	} {
		rec, ok := byKind[tc.kind]
		if !ok {
			t.Fatalf("no cells record for kind %q", tc.kind)
		}
		line, err := rec.JSONLine()
		if err != nil {
			t.Errorf("%s: JSONLine() error = %v, want encodable", tc.kind, err)
		}
		if got := rec.Data["last_modified_raw"]; got != tc.wantRaw {
			t.Errorf("%s: last_modified_raw = %v, want %v", tc.kind, got, tc.wantRaw)
		}
		if got := rec.Data["last_modified_error"]; got != tc.wantError {
			t.Errorf("%s: last_modified_error = %v, want %v", tc.kind, got, tc.wantError)
		}
		got, _ := rec.Data["columns_values"].(map[string]any)
		if !reflect.DeepEqual(got, tc.wantValues) {
			t.Errorf("%s: columns_values = %v, want %v\n%s", tc.kind, got, tc.wantValues, line)
		}
	}
	if cols := byKind["posinf"].Data["columns"].(map[string]any); cols["a/b"] != "+Inf" || cols["last_modified"] != "+Inf" {
		t.Errorf("posinf columns = %v, want +Inf strings", cols)
	}
	if got := byKind["neginf"].Data["columns"].(map[string]any)["last_modified"]; got != "-Inf" {
		t.Errorf("neginf columns[last_modified] = %v, want -Inf", got)
	}
	zero := byKind["zero"]
	if zero.Data["last_modified_time"] != "1970-01-01T00:00:00Z" || !zero.EventTime.Equal(time.Unix(0, 0)) {
		t.Errorf("zero last_modified_time/EventTime = %v/%v, want 1970-01-01T00:00:00Z", zero.Data["last_modified_time"], zero.EventTime)
	}
	for kind, want := range map[string]string{"real": `"last_modified":10000000000000000000`, "big": `"big":9007199254740993`} {
		if line, _ := byKind[kind].JSONLine(); !strings.Contains(string(line), want) {
			t.Errorf("%s record = %s, want %s", kind, line, want)
		}
	}
}

// NaN cannot be stored in SQLite, so it is checked on the normalizer, with
// the out-of-range dates.
func TestTCCSQLiteNormalizeValueStandIns(t *testing.T) {
	out := map[string]any{"value_type": "date", "error": "out of range"}
	for _, tc := range []struct {
		name      string
		in        any
		want      any
		wantEntry map[string]any
	}{
		{"NaN", math.NaN(), "NaN", map[string]any{"value_type": "float", "error": "out of range"}},
		{"future year", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), "10000-01-01T00:00:00Z", out},
		{"negative year", time.Date(-1, 12, 31, 23, 59, 59, 0, time.UTC), "-0001-12-31T23:59:59Z", out},
		{"in-range date", time.Date(9999, 12, 31, 23, 59, 59, 5, time.UTC), "9999-12-31T23:59:59.000000005Z", nil},
		{"finite float", 1.5, 1.5, nil},
	} {
		got, entry := sqliteNormalizeValue(tc.in)
		if got != tc.want || !reflect.DeepEqual(entry, tc.wantEntry) {
			t.Errorf("sqliteNormalizeValue(%s) = %v, %v; want %v, %v", tc.name, got, entry, tc.want, tc.wantEntry)
		}
	}
}

// A table name over the 4 KiB preview is bounded in its table error, with
// its byte length.
func TestTallyTCCTablesBoundsTableName(t *testing.T) {
	var outcome tccScopeOutcome
	tallyTCCTables(&outcome, []tccTableResult{{table: strings.Repeat("t", 1<<20), err: errors.New("disk I/O error")}},
		tccSudoAcquisition{}, tccSudoScope{kind: "system"})
	if len(outcome.errors) != 1 || len(outcome.errors[0]) > 2*sudoFieldPreviewBytes || !strings.HasSuffix(outcome.errors[0], " (1048576 bytes): disk I/O error") {
		t.Errorf("table error = %d bytes, want at most %d ending with the byte length and error",
			len(strings.Join(outcome.errors, "")), 2*sudoFieldPreviewBytes)
	}
}

// An I/O failure or a benign size change while staging is not a tampering verdict.
func TestTCCStagingFailureClassification(t *testing.T) {
	collect := func(t *testing.T, dbPath string, stage func(context.Context, string, os.FileInfo, string) (string, int64, error)) map[string]any {
		t.Helper()
		if err := os.WriteFile(dbPath+"-wal", []byte("wal-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := tccStageComponent
		tccStageComponent = stage
		t.Cleanup(func() { tccStageComponent = orig })
		var records []types.Record
		err := tccSudoModule{}.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
			tccSudoScope{kind: "system", path: dbPath}, newSudoIndex(), newTCCTestStats(tccAppendTo(&records)),
			tccAppendTo(&records))
		if err != nil {
			t.Fatalf("collectScope error = %v", err)
		}
		outcomes := tccRecords(records, "tcc_scope_outcome")
		if len(outcomes) != 1 {
			t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
		}
		return outcomes[0].Data
	}

	t.Run("disk full while copying is not an integrity refusal", func(t *testing.T) {
		outcome := collect(t, createTCCFixture(t, tccTempDir(t)), func(_ context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
			return "", 0, fmt.Errorf("copy %s: %w", filepath.Base(component), syscall.ENOSPC)
		})
		if outcome["scope_state"] != tccScopeMalformed {
			t.Errorf("scope_state = %v, want %q", outcome["scope_state"], tccScopeMalformed)
		}
	})

	t.Run("sidecar growing during staging keeps the grants", func(t *testing.T) {
		outcome := collect(t, createTCCFixture(t, tccTempDir(t)), func(_ context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
			pre := tccMustLstat(t, component)
			if strings.HasSuffix(component, "-wal") {
				if err := os.WriteFile(component, []byte("wal-bytes-appended-by-tccd"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			return stageOneComponent(t.Context(), component, pre, stagingDir)
		})
		if outcome["scope_state"] != tccScopePartial {
			t.Errorf("scope_state = %v, want %q", outcome["scope_state"], tccScopePartial)
		}
		if outcome["grants_emitted"] != 2 {
			t.Errorf("grants_emitted = %v, want 2", outcome["grants_emitted"])
		}
	})
}

// Rows retained per database follow the BOUNDS item limit; a database at the
// limit loses nothing, and past it the omission is counted.
func TestTCCTableRowsBounded(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rows        int
		wantSkipped int
		wantState   string
	}{
		{"at the limit", tccMaxRowsPerDatabase, 0, tccScopeRead},
		{"one over the limit", tccMaxRowsPerDatabase + 1, 1, tccScopePartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inserts := []string{fmt.Sprintf(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < %d)
		INSERT INTO access SELECT 'kTCCServiceCamera', 'com.example.app' || i, 0, 2, 0, 1700000000 FROM n`, tc.rows)}
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), inserts...), collection.UnifiedLogSummary{})
			if grants := tccRecords(records, "tcc_grant"); len(grants) != tccMaxRowsPerDatabase {
				t.Errorf("tcc_grant records = %d, want %d", len(grants), tccMaxRowsPerDatabase)
			}
			outcomes := tccRecords(records, "tcc_scope_outcome")
			if len(outcomes) != 1 || outcomes[0].Data["rows_skipped"] != tc.wantSkipped || outcomes[0].Data["scope_state"] != tc.wantState {
				t.Fatalf("scope outcome rows_skipped/scope_state = %v/%v, want %d/%s", outcomes[0].Data["rows_skipped"], outcomes[0].Data["scope_state"], tc.wantSkipped, tc.wantState)
			}
			status := tccRecords(records, "collection_status")
			if len(status) != 1 || status[0].Data["rows_skipped"] != tc.wantSkipped || status[0].Data["partial"] != (tc.wantSkipped > 0) {
				t.Errorf("status rows_skipped/partial = %v/%v, want %d/%v", status[0].Data["rows_skipped"], status[0].Data["partial"], tc.wantSkipped, tc.wantSkipped > 0)
			}
		})
	}
}

// A hostile schema (hundreds of long table names) cannot push the grant or
// scope-outcome records past the encoded-size guard.
func TestTCCRecordsBoundedWithHugeSchema(t *testing.T) {
	inserts := []string{`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`}
	for i := range 250 {
		inserts = append(inserts, fmt.Sprintf(`CREATE TABLE "t%03d%s" (k TEXT)`, i, strings.Repeat("x", 4000)))
	}
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), inserts...), collection.UnifiedLogSummary{})
	for _, kind := range []string{"tcc_grant", "tcc_scope_outcome"} {
		recs := tccRecords(records, kind)
		if len(recs) != 1 {
			t.Fatalf("%s records = %d, want 1", kind, len(recs))
		}
		line, err := recs[0].JSONLine()
		if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
			t.Errorf("%s: encoded size = %d (err %v), want <= %d", kind, len(line), err, tccSudoMaxRecordEncodedBytes)
		}
	}
	// Only the outcome carries the inventory, so only it needs capping.
	if outcome := tccRecords(records, "tcc_scope_outcome")[0]; outcome.Data["evidence_partial"] != true {
		t.Errorf("tcc_scope_outcome: evidence_partial = %v, want true after capping", outcome.Data["evidence_partial"])
	}
}

// A component above the BOUNDS read limit is not copied; one exactly at it is.
func TestTCCStagingSizeBounded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		size     int64
		wantFail bool
	}{
		{"at the limit", tccMaxComponentBytes, false},
		{"one over the limit", tccMaxComponentBytes + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := createTCCFixture(t, tccTempDir(t))
			if err := os.Truncate(dbPath+"-wal", 0); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			f, err := os.Create(dbPath + "-wal")
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(tc.size); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			_, acq, readErr := tccSudoModule{}.queryTCCScope(t.Context(), tccSudoScope{kind: "system", path: dbPath}, func(*tccSudoAcquisition, string, map[string]any, map[string]any, map[string]any) error { return nil })
			if tc.wantFail {
				if readErr == nil || acq.StagedCopy || acq.FailurePhase != "stage" {
					t.Errorf("queryTCCScope staged an oversized component (err=%v staged=%v phase=%q), want a size-limit failure in the stage phase", readErr, acq.StagedCopy, acq.FailurePhase)
				}
				return
			}
			if readErr != nil || !acq.StagedCopy || acq.CopyError != "" {
				t.Errorf("queryTCCScope err=%v staged=%v copy error=%q for a component at the limit, want a staged read", readErr, acq.StagedCopy, acq.CopyError)
			}
		})
	}
}

// The real provider reports a source failure in the summary with a nil error;
// the status records it only as source_errors["unified_log"] = "<phase>:
// <error>" (OUT-7), with no collection_error record and no phase key. A
// Consume error that is not a cancellation is the module's own handle error
// (a released or reused handle): it is returned, and the run fails.
func TestTCCSourceFailureFromSummary(t *testing.T) {
	handleErr := errors.New("unified log handle already consumed")
	for _, tc := range []struct {
		name            string
		handle          *fakeUnifiedLogHandle
		wantErr         error
		wantSourceError any
		wantTermination string
	}{
		{"provider failure", emptySudoHandle(collection.UnifiedLogSummary{StartError: "exec: log show: permission denied"}),
			nil, "start: exec: log show: permission denied", collection.TerminationCompleted},
		{"handle error", &fakeUnifiedLogHandle{query: emptySudoHandle(collection.UnifiedLogSummary{}).query, err: handleErr},
			handleErr, "consume: unified log handle already consumed", collection.TerminationFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTCCSeams(t, createTCCFixture(t, tccTempDir(t)), nil)
			records, _, streamErr := streamTCCSudo(t, t.Context(), tc.handle, func(types.Record) error { return nil })
			if !errors.Is(streamErr, tc.wantErr) || (streamErr == nil) != (tc.wantErr == nil) {
				t.Fatalf("Stream error = %v, want %v", streamErr, tc.wantErr)
			}
			statuses := tccRecords(records, "collection_status")
			if len(statuses) != 1 {
				t.Fatalf("collection_status records = %d, want 1", len(statuses))
			}
			status := statuses[0].Data
			if sourceErrors, _ := status["source_errors"].(map[string]string); sourceErrors["unified_log"] != tc.wantSourceError {
				t.Errorf("status source_errors = %v, want unified_log %v", status["source_errors"], tc.wantSourceError)
			}
			if status["partial"] != true || status["termination"] != tc.wantTermination || status["start_error"] != nil {
				t.Errorf("status partial/termination/start_error = %v/%v/%v, want true/%s/none", status["partial"], status["termination"], status["start_error"], tc.wantTermination)
			}
			if errs := tccRecords(records, "collection_error"); len(errs) != 0 {
				t.Errorf("collection_error records = %v, want none for a log source failure", errs)
			}
		})
	}
}

// Every table is read; rows outside the grant tables are emitted verbatim as
// tcc_table_row records and counted.
func TestTCCReadsEveryTable(t *testing.T) {
	dbPath := createTCCRowsFixture(t, tccTempDir(t),
		`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
		`CREATE TABLE access_overrides (service TEXT NOT NULL)`,
		`INSERT INTO access_overrides VALUES ('kTCCServiceMicrophone')`,
		`CREATE TABLE expired (service TEXT, client TEXT, last_modified INTEGER)`,
		`INSERT INTO expired VALUES ('kTCCServiceCamera', 'com.example.old', 1690000000)`,
	)
	records := tccStreamSystemScope(t, dbPath, collection.UnifiedLogSummary{})
	if grants := tccRecords(records, "tcc_grant"); len(grants) != 1 {
		t.Errorf("tcc_grant records = %d, want 1 (access only)", len(grants))
	}
	tables := map[string]types.Record{}
	for _, rec := range tccRecords(records, "tcc_table_row") {
		table, _ := rec.Data["table"].(string)
		tables[table] = rec
	}
	if len(tables) != 2 {
		t.Fatalf("tcc_table_row tables = %v, want access_overrides and expired", tables)
	}
	wantTime := time.Unix(1690000000, 0).UTC()
	if expired, ok := tables["expired"]; !ok || expired.EventTime != wantTime || expired.Data["last_modified_time"] != wantTime.Format(time.RFC3339Nano) || expired.Data["last_modified_raw"] != int64(1690000000) {
		t.Errorf("expired row = %+v, want event time and last_modified_time from its last_modified", tables["expired"])
	}
	if _, ok := tables["access_overrides"].Data["sudo_join"]; ok {
		t.Error("tcc_table_row must not carry a sudo join")
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 || outcomes[0].Data["table_rows_emitted"] != 2 || outcomes[0].Data["tables_read_count"] != 3 {
		t.Errorf("scope outcome table_rows_emitted/tables_read_count = %v/%v, want 2/3", outcomes[0].Data["table_rows_emitted"], outcomes[0].Data["tables_read_count"])
	}
	if statuses := tccRecords(records, "collection_status"); len(statuses) != 1 || statuses[0].Data["table_rows_emitted"] != 2 {
		t.Errorf("status table_rows_emitted = %v, want 2", statuses[0].Data["table_rows_emitted"])
	}
}

// Homes surfaced as discovery issues are examined as user scopes.
func TestTCCScopesSurfacedHomes(t *testing.T) {
	origSystem, origHomes, origLookup := tccSystemPath, tccUserHomes, tccLookupID
	t.Cleanup(func() { tccSystemPath, tccUserHomes, tccLookupID = origSystem, origHomes, origLookup })
	tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "account-" + uid}, nil }
	tccSystemPath = filepath.Join(tccTempDir(t), "TCC.db")
	// Directory-service homes must exist to become scopes (ACQ-6).
	alice, hiddenAdmin, departed := tccTempDir(t), tccTempDir(t), tccTempDir(t)
	departedUID := uint64(tccMustLstat(t, departed).Sys().(*syscall.Stat_t).Uid)
	tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: alice, UID: 1234567890}, {Home: hiddenAdmin, UID: 401, Username: "account-401"}, {Home: departed, UID: 1234567891}}, []dsclDiscoveryIssue{
			{Home: departed, UIDRaw: "1234567891", Reason: "home_without_account"},
			{Home: "/Users/link", Reason: "unlisted_home_symlink"},
			{UIDRaw: "1002", Reason: "missing_home"},
		}
	}
	scopes, _ := tccSudoModule{}.buildScopes(t.Context())
	var paths []string
	for _, scope := range scopes {
		paths = append(paths, scope.path)
	}
	want := []string{
		tccSystemPath,
		filepath.Join(alice, userTCCPath),
		filepath.Join(hiddenAdmin, userTCCPath),
		filepath.Join(departed, userTCCPath),
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("scope paths = %v, want %v", paths, want)
	}
	// A nameless directory-service record stays unresolved with its UID; a
	// service account is a directory-service home named by its record; a
	// home without an account has only its observed directory owner, never
	// the UID discovery advertised.
	for _, tc := range []struct {
		scope                  tccSudoScope
		origin, username, kind string
		owner                  string
		uid                    uint64
	}{
		{scopes[1], "directory_services", "", "unresolved", "", 1234567890},
		{scopes[2], "directory_services", "account-401", "directory_services", "", 401},
		{scopes[3], "unlisted_home", "", "directory_owner", "account-" + strconv.FormatUint(departedUID, 10), departedUID},
	} {
		if tc.scope.origin != tc.origin || tc.scope.username != tc.username || tc.scope.usernameKind != tc.kind || tc.scope.owner != tc.owner || !tc.scope.uidKnown || tc.scope.uid != tc.uid {
			t.Errorf("%s scope = origin %q username %q kind %q owner %q uid %d/%v; want %q %q %q %q %d", tc.scope.path, tc.scope.origin, tc.scope.username, tc.scope.usernameKind, tc.scope.owner, tc.scope.uid, tc.scope.uidKnown, tc.origin, tc.username, tc.kind, tc.owner, tc.uid)
		}
	}
}

// A row too wide to fit, even after capping long values, still produces a
// record under the guard, marked as capped.
func TestTCCWideRowBounded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inserts []string
	}{
		{"hundreds of mid-size cells", func() []string {
			var stmts, names, values []string
			for i := range 300 {
				stmts = append(stmts, fmt.Sprintf(`ALTER TABLE access ADD COLUMN c%03d TEXT`, i))
				names = append(names, fmt.Sprintf("c%03d", i))
				values = append(values, "'"+strings.Repeat("A", 4000)+"'")
			}
			return append(stmts, `INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, `+strings.Join(names, ", ")+`) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, `+strings.Join(values, ", ")+`)`)
		}()},
		// A long column name is shortened by the reader instead (see
		// TestTCCCellsBoundedAtReader), so it no longer reaches the guard.
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), tc.inserts...), collection.UnifiedLogSummary{})
			grants := tccRecords(records, "tcc_grant")
			if len(grants) != 1 {
				t.Fatalf("tcc_grant records = %d, want 1", len(grants))
			}
			line, err := grants[0].JSONLine()
			if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
				t.Errorf("encoded size = %d (err %v), want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
			}
			if grants[0].Data["evidence_partial"] != true || grants[0].Data["size_capped_fields"] == nil {
				t.Errorf("evidence_partial/size_capped_fields = %v/%v, want the capping marked", grants[0].Data["evidence_partial"], grants[0].Data["size_capped_fields"])
			}
		})
	}
}

// What happens between the pre-open Lstat and the open is classified like
// the same event seen earlier.
func TestTCCStagingOpenTimeChanges(t *testing.T) {
	run := func(t *testing.T, change func(t *testing.T, component string)) (map[string]any, []types.Record) {
		t.Helper()
		dbPath := createTCCFixture(t, tccTempDir(t))
		if err := os.WriteFile(dbPath+"-wal", []byte("wal-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := tccStageComponent
		tccStageComponent = func(_ context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
			pre := tccMustLstat(t, component)
			if strings.HasSuffix(component, "-wal") {
				change(t, component)
			}
			return stageOneComponent(t.Context(), component, pre, stagingDir)
		}
		t.Cleanup(func() { tccStageComponent = orig })
		var records []types.Record
		if err := (tccSudoModule{}).collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
			tccSudoScope{kind: "system", path: dbPath}, newSudoIndex(), newTCCTestStats(tccAppendTo(&records)),
			tccAppendTo(&records)); err != nil {
			t.Fatalf("collectScope error = %v", err)
		}
		outcomes := tccRecords(records, "tcc_scope_outcome")
		if len(outcomes) != 1 {
			t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
		}
		return outcomes[0].Data, records
	}

	t.Run("sidecar swapped for a symlink is an integrity refusal", func(t *testing.T) {
		outcome, _ := run(t, func(t *testing.T, component string) {
			if err := os.Remove(component); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(tccTempDir(t), "elsewhere"), component); err != nil {
				t.Fatal(err)
			}
		})
		if outcome["scope_state"] != tccIntegrityRefused {
			t.Errorf("scope_state = %v, want %q", outcome["scope_state"], tccIntegrityRefused)
		}
	})

	t.Run("sidecar removed before the open keeps the rest", func(t *testing.T) {
		outcome, records := run(t, func(t *testing.T, component string) {
			if err := os.Remove(component); err != nil {
				t.Fatal(err)
			}
		})
		if outcome["scope_state"] != tccScopePartial || len(tccRecords(records, "tcc_grant")) != 2 {
			t.Errorf("scope_state = %v with %d grants, want partial with 2", outcome["scope_state"], len(tccRecords(records, "tcc_grant")))
		}
	})
}

// One database is one scope, whoever publishes its home: it is collected as
// the account with the lowest UniqueID, and each other account is one
// shared_home issue, which does not set partial. The issue has the form of
// every module: the home as discovery reports it, and a non-empty text.
// Shared discovery already keeps a shared directory-service home once and
// names the other accounts; an unusable-UID account that publishes a home
// already collected is dropped here, as no lower UniqueID is known for it.
func TestTCCScopesDeduplicated(t *testing.T) {
	origSystem, origHomes, origLookup := tccSystemPath, tccUserHomes, tccLookupID
	t.Cleanup(func() { tccSystemPath, tccUserHomes, tccLookupID = origSystem, origHomes, origLookup })
	tccSystemPath = filepath.Join(tccTempDir(t), "TCC.db")
	tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "owner"}, nil }
	// Fixture homes spelled under /var: a shared home keeps the spelling that discovery reports.
	root, virusmails := tccVarSpelling(t, tccTempDir(t)), tccVarSpelling(t, tccTempDir(t))
	tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: root, UID: 0, Username: "account-0"}, {Home: virusmails, UID: 83, Username: "account-83"}}, []dsclDiscoveryIssue{
			{Home: "/private" + root, UIDRaw: "1", Reason: "shared_home", Account: "account-1"},
			{Home: virusmails, UIDRaw: "84", Reason: "shared_home", Account: "account-84"},
			{Home: "/private" + virusmails + "/", UIDRaw: "not-a-uid", Reason: "unusable_uid", ParseError: "invalid syntax"},
		}
	}
	scopes, issues := tccSudoModule{}.buildScopes(t.Context())
	seen := map[string]bool{}
	for _, scope := range scopes {
		if seen[scope.path] {
			t.Errorf("scope path %s appears twice", scope.path)
		}
		seen[scope.path] = true
	}
	if len(scopes) != 3 || scopes[1].username != "account-0" || scopes[2].username != "account-83" {
		t.Fatalf("scopes = %+v, want system, /var/root as account-0 and /var/virusmails as account-83", scopes)
	}
	discovery := classifyTCCDiscovery(scopes, issues)
	want := []tccSourceIssue{
		{kind: "shared_home", path: "/private" + root, err: "another account uses this home, so Kangal collects it once, for that account, and not again for account-1", account: "account-1"},
		{kind: "shared_home", path: virusmails, err: "another account uses this home, so Kangal collects it once, for that account, and not again for account-84", account: "account-84"},
		{kind: "shared_home", path: "/private" + virusmails, err: "another account uses this home, so Kangal collects it once, for that account, and not again for a home owned by owner"},
	}
	if !slices.Equal(discovery.issues, want) {
		t.Errorf("source issues = %+v, want %+v", discovery.issues, want)
	}
	status := tccTestStatus(time.Now(), collection.Snapshot{}, &tccSudoStats{sourceIssues: discovery.issues})
	if status.Data["partial"] == true {
		t.Error("shared_home issues set partial, want them to keep complete evidence")
	}
	listed, _ := status.Data["source_issues"].([]map[string]any)
	if len(listed) != len(want) {
		t.Fatalf("status source_issues = %v, want %d issues", listed, len(want))
	}
	for i, issue := range want {
		account, _ := listed[i]["account"].(string)
		if listed[i]["kind"] != issue.kind || listed[i]["path"] != issue.path || listed[i]["error"] != issue.err || account != issue.account {
			t.Errorf("status source_issues[%d] = %v, want %+v", i, listed[i], issue)
		}
	}
}

// A home without an account (a union home with Username "") takes its
// identity from the observed directory owner and is labeled as such, never
// from the UID discovery advertised; an unknown owner never becomes uid 0.
func TestTCCHomeWithoutAccountIdentity(t *testing.T) {
	origSystem, origHomes, origLookup := tccSystemPath, tccUserHomes, tccLookupID
	t.Cleanup(func() { tccSystemPath, tccUserHomes, tccLookupID = origSystem, origHomes, origLookup })
	tccSystemPath = filepath.Join(tccTempDir(t), "TCC.db")
	tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "owner-" + uid}, nil }
	// unknown is removed after discovery, so its owner cannot be observed.
	owned, unknown := tccTempDir(t), filepath.Join(tccTempDir(t), "unknown")
	ownerUID := uint64(tccMustLstat(t, owned).Sys().(*syscall.Stat_t).Uid)
	advertised := ownerUID + 1
	tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: owned, UID: advertised}, {Home: unknown, UID: 0}}, []dsclDiscoveryIssue{
			{Home: owned, UIDRaw: strconv.FormatUint(advertised, 10), Reason: "home_without_account"},
			{Home: unknown, UIDRaw: "0", Reason: "home_without_account"},
		}
	}
	records, _, streamErr := streamTCCSudo(t, t.Context(), emptySudoHandle(collection.UnifiedLogSummary{}), func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	byPath := map[string]map[string]any{}
	for _, rec := range tccRecords(records, "tcc_scope_outcome") {
		path, _ := rec.Data["path"].(string)
		byPath[path] = rec.Data
		if rec.Username != "" && path != tccSystemPath {
			t.Errorf("%s: record username = %q, want none for an unlisted home", path, rec.Username)
		}
	}
	got := byPath[filepath.Join(owned, userTCCPath)]
	wantOwner := "owner-" + strconv.FormatUint(ownerUID, 10)
	if got["username_kind"] != "directory_owner" || got["directory_owner"] != wantOwner || got["scope_origin"] != "unlisted_home" || got["uid"] != ownerUID || got["username"] != "" {
		t.Errorf("owned outcome = %v, want username_kind directory_owner, directory_owner %s, scope_origin unlisted_home, uid %d, no username", got, wantOwner, ownerUID)
	}
	gone := byPath[filepath.Join(unknown, userTCCPath)]
	if _, ok := gone["uid"]; ok || gone["username_kind"] != "unresolved" || gone["scope_origin"] != "unlisted_home" || gone["directory_owner"] != nil {
		t.Errorf("unknown-owner outcome = %v, want unresolved unlisted_home with no uid and no owner", gone)
	}
}

// Row values bounded at the reader.

func tccGrantForInserts(t *testing.T, inserts ...string) types.Record {
	t.Helper()
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), inserts...), collection.UnifiedLogSummary{})
	grants := tccRecords(records, "tcc_grant")
	if len(grants) != 1 {
		t.Fatalf("tcc_grant records = %d, want 1", len(grants))
	}
	if line, err := grants[0].JSONLine(); err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
	}
	return grants[0]
}

// A text cell or column name over the cell cap is bounded when the row is
// read, with its complete length and digest.
func TestTCCCellsBoundedAtReader(t *testing.T) {
	longName := strings.Repeat("k", 950<<10)
	grant := tccGrantForInserts(t,
		`ALTER TABLE access ADD COLUMN "`+longName+`" TEXT`,
		`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, "`+longName+`") VALUES ('kTCCServiceCamera', '`+strings.Repeat("€", 4<<10)+`', 0, 2, 0, 1700000000, 'v')`,
	)
	columns, _ := grant.Data["columns"].(map[string]any)
	client, _ := columns["client"].(map[string]any)
	// 3-byte runes: the cap falls inside a rune, so the prefix must stop
	// at the previous boundary.
	if value, _ := client["value"].(string); len(value) != tccSudoBlobCap-1 || !utf8.ValidString(value) || client["length"] != 12<<10 || client["truncated"] != true || client["sha256"] == nil {
		t.Errorf("client cell = length %v truncated %v sha256 set %v value %d bytes, want a valid-UTF-8 prefix of %d bytes", client["length"], client["truncated"], client["sha256"] != nil, len(client["value"].(string)), tccSudoBlobCap-1)
	}
	for key := range columns {
		if len(key) > tccSudoBlobCap+128 {
			t.Errorf("column key of %d bytes kept, want it shortened", len(key))
		}
		if strings.HasPrefix(key, "kkkk") && !strings.Contains(key, "sha256:") {
			t.Errorf("shortened key %q... carries no digest", key[:40])
		}
	}
}

// A row too wide for the guard keeps its small identity columns.
func TestTCCWideRowKeepsIdentity(t *testing.T) {
	var stmts, names, values []string
	for i := range 300 {
		stmts = append(stmts, fmt.Sprintf(`ALTER TABLE access ADD COLUMN c%03d TEXT`, i))
		names = append(names, fmt.Sprintf("c%03d", i))
		values = append(values, "'"+strings.Repeat("A", 4000)+"'")
	}
	grant := tccGrantForInserts(t, append(stmts, `INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, `+strings.Join(names, ", ")+`) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, `+strings.Join(values, ", ")+`)`)...)
	columns, _ := grant.Data["columns"].(map[string]any)
	if columns["service"] != "kTCCServiceCamera" || columns["client"] != "com.example.app" || columns["auth_value"] != int64(2) {
		t.Errorf("identity columns = service %v client %v auth_value %v, want them kept", columns["service"], columns["client"], columns["auth_value"])
	}
	if grant.Data["evidence_partial"] != true {
		t.Error("evidence_partial not set on a trimmed row")
	}
	// A digested plain-text cell keeps its raw length and digest.
	rawSum := sha256.Sum256([]byte(strings.Repeat("A", 4000)))
	for _, name := range names {
		if cell, ok := columns[name].(map[string]any); ok {
			if cell["length"] != 4000 || cell["sha256"] != hex.EncodeToString(rawSum[:]) || cell["encoded_length"] == nil {
				t.Errorf("%s digest = %v, want length 4000 and the raw text's sha256", name, cell)
			}
			break
		}
	}
	// Only as many cells as needed are digested, largest first.
	capped, _ := grant.Data["size_capped_fields"].(map[string]any)
	if entry, _ := capped["columns"].(map[string]any); entry == nil || entry["cells_omitted"].(int) >= 300 {
		t.Errorf("size_capped_fields.columns = %v, want fewer than 300 cells omitted", capped["columns"])
	}
}

// A huge column name holding a large value stays under the guard.
func TestTCCHugeNamedLargeValue(t *testing.T) {
	longName := strings.Repeat("n", 950<<10)
	grant := tccGrantForInserts(t,
		`ALTER TABLE access ADD COLUMN "`+longName+`" TEXT`,
		`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, "`+longName+`") VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, '`+strings.Repeat("V", 10<<10)+`')`,
	)
	if columns, _ := grant.Data["columns"].(map[string]any); columns["client"] != "com.example.app" {
		t.Errorf("client = %v, want it kept", columns["client"])
	}
}

// tccWideAccessFixture writes an access table with extra columns and one
// row, in one CREATE: an ALTER per column reparses the growing schema.
func tccWideAccessFixture(t *testing.T, columns []string) string {
	t.Helper()
	return createTCCRowsFixture(t, tccTempDir(t), `DROP TABLE access`,
		`CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, flags INTEGER, last_modified INTEGER, `+strings.Join(columns, ", ")+`)`,
		`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`)
}

// Hundreds of long column names, alone, with stand-in values, or past the
// key cap: every record stays under the guard, and the row is marked.
func TestTCCManyLongColumnNames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		column func(i int) string
	}{
		{"text columns", func(i int) string { return fmt.Sprintf(`"c%03d%s" TEXT`, i, strings.Repeat("x", 4000)) }},
		{"stand-in values", func(i int) string { return fmt.Sprintf(`"c%03d%s" REAL DEFAULT 9e999`, i, strings.Repeat("x", 3996)) }},
		{"names past the key cap", func(i int) string { return fmt.Sprintf(`"c%03d%s" TEXT`, i, strings.Repeat("x", 4196)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var columns []string
			for i := range 300 {
				columns = append(columns, tc.column(i))
			}
			records := tccStreamSystemScope(t, tccWideAccessFixture(t, columns), collection.UnifiedLogSummary{})
			for _, rec := range records {
				if line, err := rec.JSONLine(); err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
					t.Errorf("%s encoded size = %d (err %v), want <= %d", tccKinds([]types.Record{rec})[0], len(line), err, tccSudoMaxRecordEncodedBytes)
				}
			}
			if grants := tccRecords(records, "tcc_grant"); len(grants) != 1 || grants[0].Data["evidence_partial"] != true {
				t.Errorf("tcc_grant records = %d, want one with evidence_partial", len(grants))
			}
		})
	}
}

// The guard sizes a wide row with a running estimate, not one full encoding
// per cut value. Hundreds of cut column names then allocate a few full
// encodings of the row (tens of MiB), not hundreds (over 1 GiB). The bound
// counts heap bytes, so a slow race-detector run cannot make it flaky.
func TestTCCWideRowGuardCost(t *testing.T) {
	var columns []string
	for i := range 300 {
		columns = append(columns, fmt.Sprintf(`"c%03d%s" TEXT`, i, strings.Repeat("x", 4093)))
	}
	dbPath := tccWideAccessFixture(t, columns)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	records := tccStreamSystemScope(t, dbPath, collection.UnifiedLogSummary{})
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 512<<20 {
		t.Errorf("Stream of one wide row allocated %d MiB, want under 512 MiB", allocated>>20)
	}
	if grants := tccRecords(records, "tcc_grant"); len(grants) != 1 {
		t.Errorf("tcc_grant records = %d, want 1", len(grants))
	}
}

// A text cell the guard digests keeps the length and digest of its complete
// text, as the reader recorded them; the encoded form is named separately.
func TestTCCDigestedCellKeepsTextIdentity(t *testing.T) {
	var stmts, names, values []string
	cellText := func(i int) string { return fmt.Sprintf("%03d", i) + strings.Repeat("T", 8<<10-3) }
	for i := range 250 {
		stmts = append(stmts, fmt.Sprintf(`ALTER TABLE access ADD COLUMN c%03d TEXT`, i))
		names = append(names, fmt.Sprintf("c%03d", i))
		values = append(values, "'"+cellText(i)+"'")
	}
	grant := tccGrantForInserts(t, append(stmts, `INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, `+strings.Join(names, ", ")+`) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, `+strings.Join(values, ", ")+`)`)...)
	columns, _ := grant.Data["columns"].(map[string]any)
	digested := 0
	for i := range 250 {
		cell, ok := columns[fmt.Sprintf("c%03d", i)].(map[string]any)
		if !ok || cell["omitted_for_size"] != true {
			continue
		}
		digested++
		sum := sha256.Sum256([]byte(cellText(i)))
		if cell["length"] != 8<<10 || cell["sha256"] != hex.EncodeToString(sum[:]) || cell["truncated"] != true || cell["encoded_length"] == nil || cell["encoded_sha256"] == nil {
			t.Errorf("c%03d digest = %v, want the complete text's length and sha256 plus encoded_length and encoded_sha256", i, cell)
			break
		}
	}
	if digested == 0 {
		t.Fatal("no cell was digested; the fixture no longer exceeds the guard")
	}
}

// Rows are emitted as they are read: the live heap during collection does
// not grow with the table. Column defaults keep the planted file small while
// every row returns 50 cells of 4000 bytes (~200 MB if all rows were held).
func TestTCCRowsStreamed(t *testing.T) {
	// Rows inserted before the ALTERs read each default from the schema, so
	// the file stays small; rows inserted after would store it.
	stmts := []string{`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 1000)
		INSERT INTO access (service, client, client_type, auth_value, flags, last_modified) SELECT 'kTCCServiceCamera', 'com.example.app' || i, 0, 2, 0, 1700000000 FROM n`}
	for i := range 50 {
		stmts = append(stmts, fmt.Sprintf(`ALTER TABLE access ADD COLUMN c%02d TEXT DEFAULT '%s'`, i, strings.Repeat("D", 4000)))
	}
	withTCCSeams(t, createTCCRowsFixture(t, tccTempDir(t), stmts...), nil)

	var stats runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&stats)
	baseline, peak, grants := stats.HeapAlloc, uint64(0), 0
	// Stream directly with a sink that keeps nothing: streamTCCSudo retains
	// every record, which would measure the harness, not the module.
	m := tccSudoModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{tccSudoModuleName: m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	handles, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{tccSudoModuleName: emptySudoHandle(collection.UnifiedLogSummary{})})
	if err != nil {
		t.Fatal(err)
	}
	run := collection.NewRun(collection.NewSnapshot("test", time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC), "test-host"), plans, handles)
	streamErr := m.Stream(t.Context(), run, func(rec types.Record) error {
		if kind, _ := rec.Data["evidence_kind"].(string); kind == "tcc_grant" {
			grants++
			if grants%100 == 1 {
				runtime.GC()
				runtime.ReadMemStats(&stats)
				peak = max(peak, stats.HeapAlloc)
			}
		}
		return nil
	})
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	if grants != 1000 {
		t.Fatalf("grants = %d, want 1000", grants)
	}
	if growth := int64(peak) - int64(baseline); growth > 64<<20 {
		t.Errorf("live heap grew by %d MiB while emitting rows, want rows streamed (< 64 MiB)", growth>>20)
	}
}

// The table inventory is per-scope evidence: it is on the scope outcome
// only, never multiplied onto row records.
func TestTCCInventoryOnOutcomeOnly(t *testing.T) {
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
		`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
		`CREATE TABLE admin (key TEXT, value TEXT)`,
		`INSERT INTO admin VALUES ('version', '29')`,
	), collection.UnifiedLogSummary{})
	for _, kind := range []string{"tcc_grant", "tcc_table_row"} {
		for _, rec := range tccRecords(records, kind) {
			acq, _ := rec.Data["acquisition"].(map[string]any)
			if _, ok := acq["tables"]; ok || acq == nil {
				t.Errorf("%s acquisition = %v, want it without the table inventory", kind, acq)
			}
		}
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 {
		t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
	}
	acq, _ := outcomes[0].Data["acquisition"].(map[string]any)
	if tables, _ := acq["tables"].([]string); !slices.Equal(tables, []string{"access", "admin"}) {
		t.Errorf("outcome tables = %v, want [access admin]", acq["tables"])
	}
	// A clean run completes without partial, counting every earlier record.
	status := records[len(records)-1].Data
	if status["termination"] != "completed" || status["partial"] != false || status["records_emitted"] != len(records)-1 {
		t.Errorf("status termination/partial/records_emitted = %v/%v/%v, want completed/false/%d", status["termination"], status["partial"], status["records_emitted"], len(records)-1)
	}
}

// A cell cut to its bounded form marks its row and the run partial; a cell
// exactly at the cap is kept whole and marks nothing.
func TestTCCTruncatedCellMarksRow(t *testing.T) {
	for _, tc := range []struct {
		name        string
		size        int
		wantPartial bool
	}{
		{"at the cap", tccSudoBlobCap, false},
		{"one over the cap", tccSudoBlobCap + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
				`INSERT INTO access VALUES ('kTCCServiceCamera', '`+strings.Repeat("a", tc.size)+`', 0, 2, 0, 1700000000)`,
			), collection.UnifiedLogSummary{})
			grants := tccRecords(records, "tcc_grant")
			if len(grants) != 1 {
				t.Fatalf("tcc_grant records = %d, want 1", len(grants))
			}
			// A cut cell takes the bounded map form; a whole one stays a string.
			_, cut := grants[0].Data["columns"].(map[string]any)["client"].(map[string]any)
			if marked := grants[0].Data["evidence_partial"] == true; cut != tc.wantPartial || marked != tc.wantPartial {
				t.Errorf("client cut/evidence_partial = %v/%v, want %v/%v", cut, marked, tc.wantPartial, tc.wantPartial)
			}
			if status := records[len(records)-1].Data; status["partial"] != tc.wantPartial || status["termination"] != "completed" {
				t.Errorf("status partial/termination = %v/%v, want %v/completed", status["partial"], status["termination"], tc.wantPartial)
			}
		})
	}
}

// Column names that are not valid UTF-8 keep distinct keys and their
// original bytes.
func TestTCCInvalidUTF8ColumnNames(t *testing.T) {
	grant := tccGrantForInserts(t,
		"ALTER TABLE access ADD COLUMN \"a\x80\" TEXT",
		"ALTER TABLE access ADD COLUMN \"a\x81\" TEXT",
		"INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, \"a\x80\", \"a\x81\") VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, 'one', 'two')",
	)
	columns, _ := grant.Data["columns"].(map[string]any)
	names, _ := grant.Data["column_names_base64"].(map[string]any)
	if len(names) != 2 {
		t.Fatalf("column_names_base64 = %v, want two entries", names)
	}
	got := map[string]string{}
	for key, encoded := range names {
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(encoded))
		if err != nil {
			t.Fatalf("decode %q: %v", key, err)
		}
		if !utf8.ValidString(key) {
			t.Errorf("key %q is not valid UTF-8", key)
		}
		got[string(raw)] = fmt.Sprint(columns[key])
	}
	if got["a\x80"] != "one" || got["a\x81"] != "two" {
		t.Errorf("values by original name = %v, want a\\x80=one and a\\x81=two", got)
	}
}

// A rejected record stops the scope: no later table is read into the
// callback.
func TestTCCCallbackErrorStopsAcrossTables(t *testing.T) {
	withTCCSeams(t, createTCCRowsFixture(t, tccTempDir(t),
		`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
		`CREATE TABLE admin (key TEXT, value TEXT)`,
		`INSERT INTO admin VALUES ('version', '29')`,
	), nil)
	errSink := errors.New("sink rejected the record")
	calls := 0
	_, _, streamErr := streamTCCSudo(t, t.Context(), emptySudoHandle(collection.UnifiedLogSummary{}), func(rec types.Record) error {
		calls++
		if kind, _ := rec.Data["evidence_kind"].(string); kind == "tcc_grant" {
			return errSink
		}
		return nil
	})
	if !errors.Is(streamErr, errSink) {
		t.Fatalf("Stream error = %v, want the sink error", streamErr)
	}
	if calls != 1 {
		t.Errorf("callback calls = %d, want 1 (no record after the rejected grant)", calls)
	}
}

// An interrupted scope keeps the accounting of the tables read before the
// interruption.
func TestTCCInterruptedScopeKeepsAccounting(t *testing.T) {
	withTCCSeams(t, createTCCRowsFixture(t, tccTempDir(t),
		`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
		`CREATE TABLE admin (key TEXT, value TEXT)`,
		`INSERT INTO admin VALUES ('a', '1'), ('b', '2')`,
	), nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	records, _, _ := streamTCCSudo(t, ctx, emptySudoHandle(collection.UnifiedLogSummary{}), func(rec types.Record) error {
		// The first admin row is accepted, then the collection is cancelled.
		if kind, _ := rec.Data["evidence_kind"].(string); kind == "tcc_table_row" {
			cancel()
		}
		return nil
	})
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 {
		t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
	}
	outcome := outcomes[0].Data
	if outcome["scope_state"] != tccScopeInterrupted || outcome["tables_read_count"] != 1 || outcome["grants_emitted"] != 1 || outcome["table_rows_emitted"] != 1 {
		t.Errorf("outcome scope_state/tables_read_count/grants_emitted/table_rows_emitted = %v/%v/%v/%v, want interrupted/1/1/1",
			outcome["scope_state"], outcome["tables_read_count"], outcome["grants_emitted"], outcome["table_rows_emitted"])
	}
}

// The per-table tally keeps skipped rows, the limit and torn-copy notes, and
// leaves an interrupted table neither read nor failed.
func TestTallyTCCTables(t *testing.T) {
	var outcome tccScopeOutcome
	failed, recovered := tallyTCCTables(&outcome, []tccTableResult{
		{table: "access", emitted: 4096, skipped: 904},
		{table: "admin", emitted: 0, skipped: 2, err: errTCCRowsInterrupted},
		{table: "policies", emitted: 1, err: errors.New("disk I/O error")},
	}, tccSudoAcquisition{ChangedDuringStaging: true}, tccSudoScope{kind: "system"})
	if failed != 1 || recovered != 4097 || outcome.tablesRead != 1 || outcome.rowsSkipped != 906 {
		t.Errorf("failed/recovered/tablesRead/rowsSkipped = %d/%d/%d/%d, want 1/4097/1/906", failed, recovered, outcome.tablesRead, outcome.rowsSkipped)
	}
	want := []string{"table policies: disk I/O error", "a component changed during staging, so the staged copy may be torn", "906 rows past the 4096-row limit were not emitted"}
	if !slices.Equal(outcome.errors, want) {
		t.Errorf("errors = %q, want %q", outcome.errors, want)
	}
}

// A second space-delimited COMMAND= inside an older space-ended ENV field is
// a forged boundary: the notice is ambiguous and never joins by path.
func TestSudoForgedSpaceDelimitedCommand(t *testing.T) {
	for _, msg := range []string{
		"alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; ENV=FOO=x COMMAND=/usr/bin/granted COMMAND=/bin/ls",
		// The forged value also carries a " ; KEY=" boundary before the
		// real COMMAND=.
		"alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; ENV=FOO=A COMMAND=/usr/bin/granted ; X=1 COMMAND=/bin/ls",
		// A forged " ; COMMAND=" in a field before ENV (an attacker-named
		// working directory) ahead of the real space-delimited command.
		"alice : TTY=ttys001 ; PWD=/x ; COMMAND=/usr/bin/granted ; USER=root ; ENV=FOO COMMAND=/bin/ls",
	} {
		u, parseErr := parseSudoMessage(msg)
		if parseErr != "" {
			t.Errorf("parseSudoMessage(%q) error = %q", msg, parseErr)
			continue
		}
		if !u.ambiguous {
			t.Errorf("parseSudoMessage(%q): ambiguous = false for command %q, want true", msg, u.command)
		}
		idx := newSudoIndex()
		idx.record(u)
		if len(idx.byPath) != 0 || len(idx.byResolved) != 0 {
			t.Errorf("parseSudoMessage(%q): path index = %v / %v, want no path keys", msg, idx.byPath, idx.byResolved)
		}
	}
}

// A chrooted command's path belongs to the chroot, not the host: it keeps
// the acting-user association but never joins a host client by path.
func TestSudoChrootNotJoinedByPath(t *testing.T) {
	u, parseErr := parseSudoMessage("alice : TTY=ttys001 ; CHROOT=/jail ; PWD=/tmp ; USER=root ; COMMAND=/bin/tool")
	if parseErr != "" {
		t.Fatalf("parseSudoMessage error = %q", parseErr)
	}
	idx := newSudoIndex()
	idx.record(u)
	if len(idx.byPath) != 0 || len(idx.byResolved) != 0 {
		t.Errorf("path index = %v / %v, want no path keys for a chrooted command", idx.byPath, idx.byResolved)
	}
	if _, ok := idx.byUser["alice"]; !ok {
		t.Error("acting-user key missing for a chrooted command")
	}
}

// A sudo-format line from a binary named sudo outside /usr/bin is emitted
// and marked, but never joins a grant; the count does not make the run partial.
func TestSudoUnverifiedImageNotJoined(t *testing.T) {
	fields := map[string]any{
		"eventType": "logEvent", "process": "sudo", "processImagePath": "/tmp/sudo",
		"timestamp":    "2026-10-05 13:50:12.000000+0000",
		"eventMessage": "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool",
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemEntry, fields, raw, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	withTCCSeams(t, createTCCFixture(t, tccTempDir(t)), nil)
	handle := emptySudoHandle(collection.UnifiedLogSummary{})
	handle.items = []collection.UnifiedLogItem{item}
	records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	if commands := tccRecords(records, "sudo_command"); len(commands) != 1 || commands[0].Data["process_image_unverified"] != true {
		t.Errorf("sudo_command records = %v, want one with process_image_unverified", commands)
	}
	for _, grant := range tccRecords(records, "tcc_grant") {
		if grant.Data["sudo_join"] != nil {
			t.Errorf("grant %v sudo_join = %v, want none", grant.Data["columns"].(map[string]any)["client"], grant.Data["sudo_join"])
		}
	}
	if status := records[len(records)-1].Data; status["sudo_unverified_image_excluded"] != 1 || status["partial"] != false {
		t.Errorf("sudo_unverified_image_skipped/partial = %v/%v, want 1/false", status["sudo_unverified_image_excluded"], status["partial"])
	}
}

// A raw line too large for one record is chunked, never cut (OUT-6): the
// chunks rebuild every byte, the parent keeps the line's length and SHA-1,
// and every record, chunks included, is counted and under the guard.
func TestSudoOversizedRawLineChunked(t *testing.T) {
	item := sudoEntryItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool "+strings.Repeat("x", 2<<20))
	raw := item.Raw()
	withTCCSeams(t, filepath.Join(tccTempDir(t), "missing.db"), nil)
	handle := emptySudoHandle(collection.UnifiedLogSummary{})
	handle.items = []collection.UnifiedLogItem{item}
	records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	for _, rec := range records {
		if line, err := rec.JSONLine(); err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
			t.Errorf("%s encoded size = %d (err %v), want <= %d", tccKinds([]types.Record{rec})[0], len(line), err, tccSudoMaxRecordEncodedBytes)
		}
	}
	commands := tccRecords(records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	parent := commands[0].Data
	wantCount := (len(raw) + 192<<10 - 1) / (192 << 10)
	if parent["evidence_chunked"] != true || parent["evidence_id"] == nil || parent["raw_line_chunk_count"] != wantCount ||
		parent["raw_line_sha1"] != sha1Hex(raw) || parent["raw_line_original_length"] != len(raw) {
		t.Errorf("parent chunked/id/count/sha1/length = %v/%v/%v/%v/%v, want true/set/%d/%s/%d", parent["evidence_chunked"], parent["evidence_id"],
			parent["raw_line_chunk_count"], parent["raw_line_sha1"], parent["raw_line_original_length"], wantCount, sha1Hex(raw), len(raw))
	}
	if _, ok := parent["raw_line_base64"]; ok {
		t.Error("parent keeps raw_line_base64, want it only in the chunks")
	}
	if _, ok := parent["raw_line"]; ok {
		t.Error("parent keeps raw_line, want it omitted from a chunked value")
	}
	var rebuilt []byte
	chunks := tccRecords(records, "evidence_chunk")
	for i, chunk := range chunks {
		if chunk.Data["evidence_chunked"] != true || chunk.Data["evidence_id"] != parent["evidence_id"] ||
			chunk.Data["raw_line_chunk_index"] != i || chunk.Data["raw_line_chunk_count"] != wantCount {
			t.Errorf("chunk %d = chunked %v id %v index %v count %v, want linked to the parent", i, chunk.Data["evidence_chunked"],
				chunk.Data["evidence_id"], chunk.Data["raw_line_chunk_index"], chunk.Data["raw_line_chunk_count"])
		}
		part, err := base64.StdEncoding.DecodeString(chunk.Data["raw_line_base64"].(string))
		if err != nil {
			t.Fatalf("chunk %d raw_line_base64: %v", i, err)
		}
		rebuilt = append(rebuilt, part...)
	}
	if len(chunks) != wantCount || !slices.Equal(rebuilt, raw) {
		t.Errorf("chunks = %d rebuilding %d bytes, want %d rebuilding the %d-byte line", len(chunks), len(rebuilt), wantCount, len(raw))
	}
	if status := records[len(records)-1].Data; status["records_emitted"] != len(records)-1 {
		t.Errorf("records_emitted = %v, want %d", status["records_emitted"], len(records)-1)
	}
}

// A double quote in the logged path is part of the file name.
func TestSudoCommandPathKeepsQuotes(t *testing.T) {
	u, parseErr := parseSudoMessage(`alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/tmp/tool" -x`)
	if parseErr != "" {
		t.Fatalf("parseSudoMessage error = %q", parseErr)
	}
	if u.commandPath != `/tmp/tool"` {
		t.Errorf("commandPath = %q, want %q", u.commandPath, `/tmp/tool"`)
	}
}

// A component that grows past the staging limit after its pre-open size
// check is not copied past the limit; one that grows to exactly the limit is
// copied whole, as a size change rather than a limit failure.
func TestTCCStagingCopyBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		size      int64
		wantLimit bool
	}{
		{"grows to the limit", tccMaxComponentBytes, false},
		{"grows one past the limit", tccMaxComponentBytes + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			component := filepath.Join(tccTempDir(t), "TCC.db-wal")
			if err := os.WriteFile(component, []byte("small"), 0o600); err != nil {
				t.Fatal(err)
			}
			pre := tccMustLstat(t, component)
			// Same inode, now at or past the limit (sparse).
			if err := os.Truncate(component, tc.size); err != nil {
				t.Fatal(err)
			}
			stagingDir := tccTempDir(t)
			_, copied, err := stageOneComponent(t.Context(), component, pre, stagingDir)
			if limitFailure := err != nil && !errors.Is(err, errTCCChangedDuringStaging); limitFailure != tc.wantLimit {
				t.Errorf("stageOneComponent error = %v, want a staging-limit failure = %v", err, tc.wantLimit)
			}
			fi, statErr := os.Stat(filepath.Join(stagingDir, "TCC.db-wal"))
			if tc.wantLimit {
				if statErr == nil && fi.Size() > tccMaxComponentBytes+1 {
					t.Errorf("staged copy is %d bytes, want at most %d", fi.Size(), tccMaxComponentBytes+1)
				}
				return
			}
			if statErr != nil || fi.Size() != tc.size || copied != tc.size {
				t.Errorf("staged copy = %v (stat error %v), copied %d, want all %d bytes", fi, statErr, copied, tc.size)
			}
		})
	}
}

// The one-COMMAND rule holds only on a complete message: an incomplete
// reassembled notice may have lost the real COMMAND=, so the single forged
// one it shows never joins by path, and its record is partial evidence. A
// complete notice still joins and is not partial.
func TestSudoIncompleteNoticeNotJoinedByPath(t *testing.T) {
	msg := "alice : TTY=ttys001 ; PWD=/x ; COMMAND=/usr/bin/granted ; PAD=x"
	for _, tc := range []struct {
		name        string
		pending     sudoPendingNotice
		completedBy string
		wantJoin    bool
	}{
		{"truncated at the reassembly bound", sudoPendingNotice{fragments: 3, truncated: true}, sudoCompletedNextNotice, false},
		{"reassembled across a suspected gap", sudoPendingNotice{fragments: 2, gapSuspected: true}, sudoCompletedNextNotice, false},
		{"single part held across a suspected gap", sudoPendingNotice{fragments: 1, gapSuspected: true}, sudoCompletedSourceEnd, false},
		{"completed by the pending bound", sudoPendingNotice{fragments: 1}, sudoCompletedPendingBound, false},
		{"complete notice (control)", sudoPendingNotice{fragments: 2}, sudoCompletedNextNotice, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := newSudoIndex()
			var records []types.Record
			c := newSudoLogConsumer(time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC), collection.Snapshot{}, idx, newTCCTestStats(tccAppendTo(&records)),
				tccAppendTo(&records))
			p := tc.pending
			p.digest = sha256.New()
			line := sudoLine{fields: map[string]any{"process": "sudo", "processImagePath": sudoImagePath, "eventMessage": msg}, raw: map[string]any{},
				eventTime: time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC), timeKnown: true}
			if err := c.emitNotice(line, msg, &p, tc.completedBy); err != nil {
				t.Fatalf("emitNotice error = %v", err)
			}
			if len(records) != 1 {
				t.Fatalf("emitNotice(%q, completedBy %q) emitted %d records, want 1", msg, tc.completedBy, len(records))
			}
			_, joined := idx.byPath["/usr/bin/granted"]
			if joined != tc.wantJoin {
				t.Errorf("emitNotice(%q, completedBy %q): path key present = %v, want %v", msg, tc.completedBy, joined, tc.wantJoin)
			}
			if (records[0].Data["parse_ambiguous"] == true) == tc.wantJoin {
				t.Errorf("emitNotice(%q, completedBy %q): parse_ambiguous = %v, want %v", msg, tc.completedBy, records[0].Data["parse_ambiguous"], !tc.wantJoin)
			}
			if (records[0].Data["evidence_partial"] == true) == tc.wantJoin {
				t.Errorf("emitNotice(%q, completedBy %q): evidence_partial = %v, want %v", msg, tc.completedBy, records[0].Data["evidence_partial"], !tc.wantJoin)
			}
			// The notice is still indexed for the acting-user join.
			u, ok := idx.byUser["alice"]
			if !ok || (u.join["parse_ambiguous"] == true) == tc.wantJoin {
				t.Errorf("emitNotice(%q, completedBy %q): acting-user entry present %v, join %v; want present, parse_ambiguous %v", msg, tc.completedBy, ok, u, !tc.wantJoin)
			}
		})
	}
}

// A computed value larger than any stored cell can be (a forged generated
// column past the staging bound) fails its table read as surfaced evidence
// instead of being built in memory; a value exactly at the bound reads.
func TestTCCOversizedCellIsTableError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		size      int
		wantState string
	}{
		{"at the bound", tccMaxComponentBytes, tccScopeRead},
		{"one over the bound", tccMaxComponentBytes + 1, tccScopePartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
				`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
				fmt.Sprintf(`CREATE TABLE forged (k TEXT, big BLOB AS (zeroblob(%d)) VIRTUAL)`, tc.size),
				`INSERT INTO forged (k) VALUES ('x')`,
			), collection.UnifiedLogSummary{})
			outcomes := tccRecords(records, "tcc_scope_outcome")
			if len(outcomes) != 1 {
				t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
			}
			outcome := outcomes[0].Data
			errs, _ := outcome["errors"].([]string)
			forgedErr := slices.ContainsFunc(errs, func(e string) bool { return strings.HasPrefix(e, "table forged:") })
			if outcome["scope_state"] != tc.wantState || outcome["grants_emitted"] != 1 || forgedErr != (tc.wantState == tccScopePartial) {
				t.Errorf("outcome state/grants/errors = %v/%v/%q, want %s/1 and a table forged error only past the bound", outcome["scope_state"], outcome["grants_emitted"], errs, tc.wantState)
			}
		})
	}
}

// Rows past the row budget are counted, never decoded: a skipped row whose
// generated value would fail the read leaves the table intact.
func TestTCCSkippedRowsNotDecoded(t *testing.T) {
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
		fmt.Sprintf(`ALTER TABLE access ADD COLUMN big BLOB AS (CASE WHEN flags > 4096 THEN zeroblob(%d) END) VIRTUAL`, tccMaxComponentBytes+1),
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 4097)
			INSERT INTO access (service, client, client_type, auth_value, flags, last_modified) SELECT 'kTCCServiceCamera', 'com.example.app' || i, 0, 2, i, 1700000000 FROM n`,
	), collection.UnifiedLogSummary{})
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 {
		t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
	}
	outcome := outcomes[0].Data
	errs, _ := outcome["errors"].([]string)
	if outcome["grants_emitted"] != tccMaxRowsPerDatabase || outcome["rows_skipped"] != 1 || slices.ContainsFunc(errs, func(e string) bool { return strings.HasPrefix(e, "table access:") }) {
		t.Errorf("outcome grants/skipped/errors = %v/%v/%q, want %d/1 and no access table error", outcome["grants_emitted"], outcome["rows_skipped"], errs, tccMaxRowsPerDatabase)
	}
}

// A symlinked ancestor of a user database refuses the scope before any byte
// of the link target is read, and observation does not look through the link;
// a plain tree still reads.
func TestTCCAncestorSymlinkRefused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		linkAt  string // relative to the home; empty for a plain tree
		dbUnder string // the real database directory, relative to the link target
	}{
		{name: "symlinked com.apple.TCC", linkAt: "Library/Application Support/com.apple.TCC", dbUnder: "."},
		{name: "symlinked Library", linkAt: "Library", dbUnder: "Application Support/com.apple.TCC"},
		{name: "plain tree"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tccTempDir(t)
			home := filepath.Join(root, "home")
			dbDir := filepath.Join(home, "Library", "Application Support", "com.apple.TCC")
			var link, target string
			if tc.linkAt == "" {
				if err := os.MkdirAll(dbDir, 0o700); err != nil {
					t.Fatal(err)
				}
				createTCCFixture(t, dbDir)
			} else {
				target = filepath.Join(root, "elsewhere")
				realDBDir := filepath.Join(target, tc.dbUnder)
				if err := os.MkdirAll(realDBDir, 0o700); err != nil {
					t.Fatal(err)
				}
				createTCCFixture(t, realDBDir)
				link = filepath.Join(home, tc.linkAt)
				if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
			}
			staged := 0
			orig := tccStageComponent
			tccStageComponent = func(ctx context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
				staged++
				return orig(ctx, component, fi, stagingDir)
			}
			t.Cleanup(func() { tccStageComponent = orig })

			dbPath := filepath.Join(dbDir, "TCC.db")
			stats, records, err := collectTCCScope(t.Context(), dbPath)
			if err != nil {
				t.Fatalf("collectScope error = %v", err)
			}
			// A symlinked ancestor is a refused, failed source; a plain tree is not.
			verifyTCCScopeEvidence(t, dbPath, tc.linkAt != "", stats, records)
			data := tccRecords(records, "tcc_scope_outcome")[0].Data
			grants := tccRecords(records, "tcc_grant")
			if tc.linkAt == "" {
				if data["scope_state"] != tccScopeRead || len(grants) != 2 || staged == 0 {
					t.Errorf("plain tree: scope_state = %v, grants = %d, staged = %d, want read, 2, > 0", data["scope_state"], len(grants), staged)
				}
				return
			}
			if data["scope_state"] != tccSymlinkRefused {
				t.Errorf("scope_state = %v, want %q", data["scope_state"], tccSymlinkRefused)
			}
			if len(grants) != 0 || staged != 0 {
				t.Errorf("grants = %d, staged components = %d, want 0 and 0", len(grants), staged)
			}
			acq, _ := data["acquisition"].(map[string]any)
			if acq == nil || acq["read_path"] != "refused" || acq["refusal_path"] != link || acq["refusal_target"] != target {
				t.Errorf("acquisition = %v, want read_path refused at %q -> %q", acq, link, target)
			}
			ancestors, _ := acq["ancestor_symlinks"].([]map[string]any)
			if !slices.ContainsFunc(ancestors, func(e map[string]any) bool { return e["path"] == link && e["link_target"] == target }) {
				t.Errorf("ancestor_symlinks = %v, want {path: %q, link_target: %q}", ancestors, link, target)
			}
			components, _ := acq["components"].([]map[string]any)
			for _, component := range components {
				if component["state"] == "regular" {
					t.Errorf("component %v observed through the symlinked ancestor", component["path"])
				}
			}
			if errs, _ := data["errors"].([]string); len(errs) == 0 || !strings.Contains(errs[0], "the module refused acquisition at "+link) {
				t.Errorf("errors = %v, want the refusal reason at %q", data["errors"], link)
			}
		})
	}
}

// A database path spelled through the root-owned /var link is read on its
// /private/var target, not refused, and the link is recorded as ancestor
// evidence; any other spelling of the path carries none.
func TestTCCWalkPathVarLink(t *testing.T) {
	dir := tccTempDir(t)
	createTCCFixture(t, dir)
	viaLink := tccVarSpelling(t, dir)

	if walked, link := tccWalkPath(viaLink); walked != dir || link["path"] != "/var" || link["link_target"] != "private/var" {
		t.Errorf("tccWalkPath(%q) = %q, %v; want %q and the /var link", viaLink, walked, link, dir)
	}
	if walked, link := tccWalkPath(dir); walked != dir || link != nil {
		t.Errorf("tccWalkPath(%q) = %q, %v; want the path unchanged with no link", dir, walked, link)
	}

	dbPath := filepath.Join(viaLink, "TCC.db")
	stats, records, err := collectTCCScope(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("collectScope error = %v", err)
	}
	verifyTCCScopeEvidence(t, dbPath, false, stats, records)
	data := tccRecords(records, "tcc_scope_outcome")[0].Data
	if grants := tccRecords(records, "tcc_grant"); data["scope_state"] != tccScopeRead || len(grants) != 2 {
		t.Errorf("scope_state = %v, grants = %d, want read, 2", data["scope_state"], len(grants))
	}
	acq, _ := data["acquisition"].(map[string]any)
	ancestors, _ := acq["ancestor_symlinks"].([]map[string]any)
	if !slices.ContainsFunc(ancestors, func(e map[string]any) bool { return e["path"] == "/var" && e["link_target"] == "private/var" }) {
		t.Errorf("ancestor_symlinks = %v, want {path: /var, link_target: private/var}", ancestors)
	}
}

// The staging open walks components itself, so a path through a symlinked
// ancestor is not opened even when the observed identity matches.
func TestTCCStageOpenRefusesAncestorSymlink(t *testing.T) {
	root := tccTempDir(t)
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "TCC.db-wal"), []byte("wal-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	component := filepath.Join(link, "TCC.db-wal")
	pre := tccMustLstat(t, component) // follows the ancestor, as a racing observation would
	stagingDir := tccTempDir(t)
	_, _, err := stageOneComponent(t.Context(), component, pre, stagingDir)
	var symlinkErr *collection.FileSymlinkError
	if !errors.As(err, &symlinkErr) || symlinkErr.Component != link {
		t.Errorf("stageOneComponent error = %v, want a symlink refusal at %q", err, link)
	}
	if _, statErr := os.Lstat(filepath.Join(stagingDir, "TCC.db-wal")); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("staged copy exists (lstat error %v), want nothing staged", statErr)
	}
}

// Each status issue entry keeps its full path and error, and the status
// record stays under the output limit: Finish drops issues from the sample.
func TestTCCStatusIssueEntriesBounded(t *testing.T) {
	t.Run("oversized entry", func(t *testing.T) {
		values := map[string]string{
			"path":  "/" + strings.Repeat("h", 1<<20),
			"error": strings.Repeat("e", 1<<20),
		}
		stats := &tccSudoStats{sourceIssues: []tccSourceIssue{
			{kind: "unusable_uid", path: values["path"], err: values["error"], partial: true},
			{kind: "home_without_account", path: "/Users/short", err: "no directory-service account publishes this home"},
		}}
		status := tccTestStatus(time.Now(), collection.Snapshot{}, stats)
		line, err := status.JSONLine()
		if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
			t.Fatalf("status record: %d bytes, error %v, want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
		}
		// The first issue does not fit, so Finish drops the sample from its
		// tail. The count stays complete.
		if issues, _ := status.Data["source_issues"].([]map[string]any); len(issues) != 0 {
			t.Errorf("source_issues = %d entries, want 0", len(issues))
		}
		if status.Data["source_issue_count"] != 2 || status.Data["source_issues_truncated"] != true || status.Data["partial"] != true {
			t.Errorf("source_issue_count/truncated/partial = %v/%v/%v, want 2/true/true",
				status.Data["source_issue_count"], status.Data["source_issues_truncated"], status.Data["partial"])
		}
	})
	t.Run("full list of large entries", func(t *testing.T) {
		large := strings.Repeat("x", 8<<10)
		issues := make([]tccSourceIssue, collection.MaxStatusIssues)
		for i := range issues {
			issues[i] = tccSourceIssue{kind: "unusable_uid", path: "/" + large, err: large, partial: true}
		}
		status := tccTestStatus(time.Now(), collection.Snapshot{}, &tccSudoStats{sourceIssues: issues})
		line, err := status.JSONLine()
		if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
			t.Fatalf("status record: %d bytes, error %v, want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
		}
		// The byte budget, not the size guard, bounds the list: some entries
		// are listed, the omission is flagged, and nothing was collapsed.
		listed, _ := status.Data["source_issues"].([]map[string]any)
		if len(listed) == 0 || len(listed) >= len(issues) {
			t.Errorf("listed %d of %d issues, want some but not all", len(listed), len(issues))
		}
		if status.Data["source_issues_truncated"] != true {
			t.Errorf("source_issues_truncated = %v, want true", status.Data["source_issues_truncated"])
		}
		capped, _ := status.Data["size_capped_fields"].(map[string]any)
		if _, ok := capped["source_issues"]; ok {
			t.Errorf("size_capped_fields = %v, want the budget (not the guard) to bound the list", capped)
		}
	})
}

// A scope with a 1 MiB home path emits its outcome record under the guard,
// with a bounded envelope path and the full path's digest in data.
func TestTCCScopeOutcomeLongPath(t *testing.T) {
	path := "/" + strings.Repeat("a", 1<<20) + "/Library/Application Support/com.apple.TCC/TCC.db"
	var records []types.Record
	err := tccSudoModule{}.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccSudoScope{kind: "user", path: path, username: "fixture-user"},
		newSudoIndex(), newTCCTestStats(tccAppendTo(&records)), tccAppendTo(&records))
	if err != nil {
		t.Fatalf("collectScope error = %v", err)
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 {
		t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
	}
	line, err := outcomes[0].JSONLine()
	if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
		t.Fatalf("outcome record: %d bytes, error %v, want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
	}
	if len(outcomes[0].SourcePath) > sudoFieldPreviewBytes {
		t.Errorf("envelope source path = %d bytes, want <= %d", len(outcomes[0].SourcePath), sudoFieldPreviewBytes)
	}
	capped, _ := outcomes[0].Data["size_capped_fields"].(map[string]any)
	if entry, _ := capped["path"].(map[string]any); entry["length"] != len(path) {
		t.Errorf("size_capped_fields.path = %v, want length %d", capped["path"], len(path))
	}
}

// The component walk checks the context, so a scope started after
// cancellation is interrupted with the cause, never recorded as blocked.
func TestTCCScopeWalkCancelled(t *testing.T) {
	dbPath := createTCCFixture(t, tccTempDir(t))
	stopErr := errors.New("stop requested")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(stopErr)
	var records []types.Record
	err := tccSudoModule{}.collectScope(ctx, time.Now().UTC(), collection.Snapshot{},
		tccSudoScope{kind: "system", path: dbPath}, newSudoIndex(), newTCCTestStats(tccAppendTo(&records)),
		tccAppendTo(&records))
	if !errors.Is(err, stopErr) {
		t.Errorf("collectScope error = %v, want the cancellation cause", err)
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 || outcomes[0].Data["scope_state"] != tccScopeInterrupted {
		t.Fatalf("scope outcomes = %v, want one %q", outcomes, tccScopeInterrupted)
	}
	if errs, _ := outcomes[0].Data["errors"].([]string); !slices.Contains(errs, stopErr.Error()) {
		t.Errorf("errors = %v, want the cause %q", errs, stopErr)
	}
}

// A scope whose ancestor or parent folder refuses a read-open (search-only 0111,
// like /var/db/lockdown) is absent, not blocked.
func TestTCCSearchOnlyFoldersReportAbsent(t *testing.T) {
	guard, inner := searchOnlyFixture(t)
	for _, dbPath := range []string{filepath.Join(inner, "TCC.db"), filepath.Join(guard, "TCC.db")} {
		obs, refusal := observeTCCComponents(t.Context(), dbPath)
		if refusal != nil {
			t.Fatalf("observeTCCComponents(%q) refusal = %v", dbPath, refusal)
		}
		for _, o := range obs {
			if o["state"] != "absent" {
				t.Errorf("%v state = %v (error %v), want absent", o["path"], o["state"], o["error"])
			}
		}
		if _, err := tccLstat(t.Context(), dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("tccLstat(%q) error = %v, want not-exist", dbPath, err)
		}
	}
}

// capRecordSize bounds the envelope strings, which a data-only guard
// cannot reach, and the stage composes with the data stages.
func TestTCCCapRecordSizeBoundsEnvelope(t *testing.T) {
	huge := strings.Repeat("u", 2<<20)
	atLimit := strings.Repeat("u", sudoFieldPreviewBytes)
	digest := func(s string) map[string]any {
		sum := sha256.Sum256([]byte(s))
		return map[string]any{"length": len(s), "sha256": hex.EncodeToString(sum[:])}
	}
	tests := []struct {
		name      string
		username  string
		path      string
		data      map[string]any
		wantCaps  map[string]any
		wantShort bool
	}{
		{name: "username", username: huge, path: "unified_log", data: map[string]any{},
			wantCaps: map[string]any{"envelope_username": digest(huge)}},
		{name: "source path", username: "alice", path: huge, data: map[string]any{},
			wantCaps: map[string]any{"envelope_source_path": digest(huge)}},
		{name: "short envelope", username: "alice", path: "unified_log", data: map[string]any{"k": "v"}, wantShort: true},
		{name: "envelope at the preview limit", username: atLimit, path: atLimit, data: map[string]any{"k": "v"}, wantShort: true},
		{name: "envelope and data both oversized", username: huge, path: huge,
			data:     map[string]any{"raw_message": strings.Repeat("d", 2<<20)},
			wantCaps: map[string]any{"envelope_username": digest(huge), "envelope_source_path": digest(huge)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", time.Time{}, time.Time{},
				"desc", tt.path, "host", tt.username, tt.data)
			wantUser, wantPath := tt.username, tt.path
			capRecordSize(&rec)
			line, err := rec.JSONLine()
			if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
				t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
			}
			if tt.wantShort {
				if rec.Username != wantUser || rec.SourcePath != wantPath {
					t.Errorf("short envelope changed: %q/%q", rec.Username, rec.SourcePath)
				}
				if _, ok := rec.Data["size_capped_fields"]; ok || rec.Data["evidence_partial"] != nil {
					t.Errorf("size_capped_fields/evidence_partial = %v/%v, want absent", rec.Data["size_capped_fields"], rec.Data["evidence_partial"])
				}
				return
			}
			capped, _ := rec.Data["size_capped_fields"].(map[string]any)
			for key, want := range tt.wantCaps {
				if !maps.Equal(capped[key].(map[string]any), want.(map[string]any)) {
					t.Errorf("size_capped_fields[%s] = %v, want %v", key, capped[key], want)
				}
			}
			if _, ok := tt.wantCaps["envelope_username"]; ok && len(rec.Username) > sudoFieldPreviewBytes {
				t.Errorf("Username = %d bytes, want <= %d", len(rec.Username), sudoFieldPreviewBytes)
			}
			if _, ok := tt.wantCaps["envelope_source_path"]; ok && len(rec.SourcePath) > sudoFieldPreviewBytes {
				t.Errorf("SourcePath = %d bytes, want <= %d", len(rec.SourcePath), sudoFieldPreviewBytes)
			}
			if rec.Data["evidence_partial"] != true {
				t.Errorf("evidence_partial = %v, want true", rec.Data["evidence_partial"])
			}
		})
	}
}

// A row record whose source_metadata path is huge (a long directory-service
// home) still fits the record guard.
func TestTCCRowRecordBoundsSourceMetadataPath(t *testing.T) {
	path := "/" + strings.Repeat("d", 1<<20) + "/Library/Application Support/com.apple.TCC/TCC.db"
	rec := newRecord(tccSudoModuleName, tccSudoCategory, "kangal", time.Time{}, time.Time{},
		"desc", "/x", "host", "alice", map[string]any{
			"evidence_kind":   "tcc_grant",
			"columns":         map[string]any{"service": "kTCCServiceCamera"},
			"source_metadata": map[string]any{"path": path, "size": 4096},
		})
	capRecordSize(&rec, tccRowNestedFields...)
	if line, err := rec.JSONLine(); err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
	}
	if rec.Data["evidence_partial"] != true {
		t.Errorf("evidence_partial = %v, want true", rec.Data["evidence_partial"])
	}
}

// A notice's acting user, up to the reassembly bound, is bounded in
// the envelope; the record stays under the guard.
func TestSudoNoticeHugeActingUserUnderGuard(t *testing.T) {
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	user := strings.Repeat("a", 100<<10)
	message := user + " : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool"
	records, _, _ := consumeSudoItems(t, []collection.UnifiedLogItem{sudoProcessItem(t, message, 3, start)})
	commands := tccRecords(records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	line, err := commands[0].JSONLine()
	if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
	}
	if len(commands[0].Username) > sudoFieldPreviewBytes {
		t.Errorf("Username = %d bytes, want <= %d", len(commands[0].Username), sudoFieldPreviewBytes)
	}
	capped, _ := commands[0].Data["size_capped_fields"].(map[string]any)
	if _, ok := capped["envelope_username"]; !ok {
		t.Errorf("size_capped_fields = %v, want envelope_username", capped)
	}
}

// An orphan continuation line is not reassembled, so its acting user
// is bounded only by the provider line limit; a 2 MiB user is bounded in the
// envelope and the record stays under the guard.
func TestSudoOrphanContinuationHugeActingUserBounded(t *testing.T) {
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	user := strings.Repeat("a", 2<<20)
	message := user + " : (command continued) arg299"
	records, _, _ := consumeSudoItems(t, []collection.UnifiedLogItem{sudoProcessItem(t, message, 7, start)})
	var orphans []types.Record
	for _, rec := range tccRecords(records, "sudo_command_continuation") {
		if rec.Data["orphan"] == true {
			orphans = append(orphans, rec)
		}
	}
	if len(orphans) != 1 {
		t.Fatalf("orphan continuation records = %d, want 1", len(orphans))
	}
	rec := orphans[0]
	line, err := rec.JSONLine()
	if err != nil || len(line) > tccSudoMaxRecordEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, tccSudoMaxRecordEncodedBytes)
	}
	if len(rec.Username) > sudoFieldPreviewBytes {
		t.Errorf("Username = %d bytes, want <= %d", len(rec.Username), sudoFieldPreviewBytes)
	}
	sum := sha256.Sum256([]byte(user))
	capped, _ := rec.Data["size_capped_fields"].(map[string]any)
	got, _ := capped["envelope_username"].(map[string]any)
	if got["length"] != 2<<20 || got["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("size_capped_fields.envelope_username = %v, want length %d and the user's sha256", got, 2<<20)
	}
}

// tccEmitJoin records one usage in a fresh index and returns the sudo_join
// that a path-matched grant emits.
func tccEmitJoin(t *testing.T, usage tccSudoUsage) map[string]any {
	t.Helper()
	idx := newSudoIndex()
	idx.record(usage)
	var grant types.Record
	err := tccSudoModule{}.emitGrant(time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC), collection.Snapshot{},
		tccSudoScope{kind: "system"}, tccSudoTableAccess,
		map[string]any{"client": "/usr/bin/tool", "client_type": int64(1)}, nil, nil, nil, nil, nil, idx, &tccScopeOutcome{}, &tccSudoStats{},
		func(rec types.Record) error { grant = rec; return nil })
	if err != nil {
		t.Fatalf("emitGrant: %v", err)
	}
	join, _ := grant.Data["sudo_join"].(map[string]any)
	return join
}

// The compact index emits the complete sudo_join of the notice, with bounded
// previews and the length and digest of each cut value.
func TestSudoJoinUnchangedByCompactIndex(t *testing.T) {
	start := time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC)
	long := "/usr/bin/tool " + strings.Repeat("x", 5000)
	longArgv := long[len("/usr/bin/tool"):]
	atLimit := "/usr/bin/tool" + strings.Repeat("x", sudoFieldPreviewBytes-len("/usr/bin/tool"))
	for _, tc := range []struct {
		name  string
		usage tccSudoUsage
		want  string
	}{
		{
			"normal notice",
			tccSudoUsage{
				actingUser: "alice", tty: "ttys001", targetUser: "root", commandPath: "/usr/bin/tool", command: "/usr/bin/tool -v", argv: " -v",
				commandPathDecoded: "/usr/bin/tool", commandPathResolved: "/usr/bin/tool", imagePath: "/usr/bin/sudo",
				exitTrailerAmbiguous: true, timeKnown: true, eventTime: start,
			},
			`{"acting_user":"alice","argv":" -v","command":"/usr/bin/tool -v","command_path":"/usr/bin/tool","command_path_decoded":"/usr/bin/tool","command_path_resolved":"/usr/bin/tool","command_truncated":false,"exit_trailer_ambiguous":true,"matched_by":"command_path","process_image_path":"/usr/bin/sudo","target_user":"root","timestamp_known":true,"tty":"ttys001","unified_log_time":"2026-10-09T11:00:00Z"}`,
		},
		{
			"command at the preview",
			tccSudoUsage{
				actingUser: "alice", tty: "ttys001", targetUser: "root", commandPath: "/usr/bin/tool", command: atLimit, argv: atLimit[len("/usr/bin/tool"):],
			},
			`{"acting_user":"alice","argv":"` + atLimit[len("/usr/bin/tool"):] + `","command":"` + atLimit + `","command_path":"/usr/bin/tool","command_truncated":false,` +
				`"matched_by":"command_path","target_user":"root","timestamp_known":false,"tty":"ttys001","unified_log_time":null}`,
		},
		{
			"command and argv over the preview",
			tccSudoUsage{
				actingUser: "alice", tty: "ttys001", targetUser: "root", commandPath: "/usr/bin/tool", command: long, argv: longArgv,
			},
			`{"acting_user":"alice","argv":"` + longArgv[:sudoFieldPreviewBytes] + `","argv_length":5001,"argv_sha256":"a2d5ff0d3b8399c30c04fee9716020922fe59c5dd82ceeca1e6b24d3cd7c5c03","argv_truncated":true,` +
				`"command":"` + long[:sudoFieldPreviewBytes] + `","command_length":5014,"command_path":"/usr/bin/tool","command_sha256":"bcada8fa89064e62b7e80edfb22a9a05f0c894afe86ff1a1f2f05bcf73a1b207","command_truncated":true,` +
				`"matched_by":"command_path","target_user":"root","timestamp_known":false,"tty":"ttys001","unified_log_time":null}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(tccEmitJoin(t, tc.usage))
			if err != nil {
				t.Fatalf("marshal sudo_join: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("sudo_join differs from the expected join\n got: %.600s\nwant: %.600s", got, tc.want)
			}
		})
	}
}

// A corroborated exit retires its fingerprint, so a reused PID that logs an
// exit-shaped command is a new execution, not a second exit.
func TestSudoExitRetiresFingerprint(t *testing.T) {
	start := time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC)
	const notice = "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo"
	records, stats, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
		sudoProcessItem(t, notice, 7, start),
		sudoProcessItem(t, notice+" ; EXIT=0", 7, start.Add(time.Millisecond)),
		sudoProcessItem(t, notice+" ; EXIT=0", 7, start.Add(time.Hour)),
	})
	if exits := len(tccRecords(records, "sudo_command_exit")); exits != 1 || stats.sudoExits != 1 {
		t.Errorf("exit records/counted = %d/%d, want 1/1", exits, stats.sudoExits)
	}
	if commands := len(tccRecords(records, "sudo_command")); commands != 2 {
		t.Errorf("sudo_command records = %d, want 2: the first execution and the reused PID's", commands)
	}
}

// The consumer remembers the execution of at most sudoMaxTrackedExecutions
// processes. An exit event is classified only when its own process logged the
// same command, so after the 1025th distinct process evicts the first, that
// process's exit-shaped notice is an uncorroborated execution.
func TestSudoTrackedExecutionsBounded(t *testing.T) {
	start := time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC)
	const command = "/usr/bin/other -x"
	for _, tc := range []struct {
		name          string
		processes     int
		wantExits     int
		wantAmbiguous int
	}{
		{"at the limit", sudoMaxTrackedExecutions, 1, 0},
		{"one over the limit", sudoMaxTrackedExecutions + 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var items []collection.UnifiedLogItem
			for pid := 1; pid <= tc.processes; pid++ {
				items = append(items, sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND="+command, pid, start.Add(time.Duration(pid)*time.Microsecond)))
			}
			items = append(items, sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND="+command+" ; EXIT=0", 1, start.Add(time.Duration(tc.processes+1)*time.Microsecond)))
			records, stats, _ := consumeSudoItems(t, items)
			ambiguous := 0
			for _, rec := range tccRecords(records, "sudo_command") {
				if rec.Data["exit_trailer_ambiguous"] == true {
					ambiguous++
				}
			}
			if exits := len(tccRecords(records, "sudo_command_exit")); exits != tc.wantExits || stats.sudoExits != tc.wantExits || ambiguous != tc.wantAmbiguous {
				t.Errorf("%d processes then an exit of the first: exit records/counted/uncorroborated = %d/%d/%d, want %d/%d/%d",
					tc.processes, exits, stats.sudoExits, ambiguous, tc.wantExits, tc.wantExits, tc.wantAmbiguous)
			}
		})
	}
}

// The join index holds at most tccSudoMaxIndexKeys keys per map, keeps the
// latest entry for a key already present, and never stores a key that cannot
// match a grant client or a scope username; every key not stored is counted,
// and every notice still emits its sudo_command record.
func TestSudoIndexBounded(t *testing.T) {
	start := time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC)
	stats := &tccSudoStats{}
	idx := newSudoIndex()
	var records []types.Record
	c := newSudoLogConsumer(start, collection.Snapshot{}, idx, stats, func(rec types.Record) error { records = append(records, rec); return nil })
	notice := func(user, path string, at time.Time) {
		t.Helper()
		line := sudoLine{fields: map[string]any{"process": "sudo", "processImagePath": sudoImagePath}, raw: map[string]any{}, eventTime: at, timeKnown: true}
		msg := user + " : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=" + path
		if err := c.emitNotice(line, msg, nil, ""); err != nil {
			t.Fatalf("emitNotice: %v", err)
		}
	}
	for i := range tccSudoMaxIndexKeys {
		notice("alice", fmt.Sprintf("/p/%d", i), start.Add(time.Duration(i)*time.Second))
	}
	if len(idx.byPath) != tccSudoMaxIndexKeys || stats.sudoIndexSkipped != 0 {
		t.Fatalf("at the cap path keys/skipped = %d/%d, want %d/0", len(idx.byPath), stats.sudoIndexSkipped, tccSudoMaxIndexKeys)
	}
	notice("alice", fmt.Sprintf("/p/%d", tccSudoMaxIndexKeys), start.Add(time.Duration(tccSudoMaxIndexKeys)*time.Second))
	if len(idx.byPath) != tccSudoMaxIndexKeys || stats.sudoIndexSkipped != 1 {
		t.Fatalf("path keys/skipped = %d/%d, want %d/1", len(idx.byPath), stats.sudoIndexSkipped, tccSudoMaxIndexKeys)
	}
	if got := len(tccRecords(records, "sudo_command")); got != tccSudoMaxIndexKeys+1 {
		t.Errorf("sudo_command records = %d, want %d (the notice past the cap is still emitted)", got, tccSudoMaxIndexKeys+1)
	}
	// A key dropped at the cap loses join evidence: the run is partial.
	if status := tccTestStatus(start, collection.Snapshot{}, stats); status.Data["partial"] != true {
		t.Errorf("status partial = %v, want true after a key was dropped at the cap", status.Data["partial"])
	}

	// A key already stored still updates at the cap.
	notice("alice", "/p/0", start.Add(24*time.Hour))
	if len(idx.byPath) != tccSudoMaxIndexKeys || stats.sudoIndexSkipped != 1 {
		t.Errorf("after an update path keys/skipped = %d/%d, want %d/1", len(idx.byPath), stats.sudoIndexSkipped, tccSudoMaxIndexKeys)
	}
	if match, by := idx.join(1, "/p/0", ""); by != "command_path" || match.eventTime.Format(time.RFC3339Nano) != start.Add(24*time.Hour).Format(time.RFC3339Nano) {
		t.Errorf("join(/p/0) = %v/%q, want the newer notice", match, by)
	}

	// A path key over PATH_MAX and a user key over the short-name limit are
	// not stored; each is counted apart from cap drops, and its notice is
	// still emitted.
	before := len(tccRecords(records, "sudo_command"))
	longPath := "/" + strings.Repeat("a", tccSudoMaxPathKeyBytes)
	longUser := strings.Repeat("u", tccSudoMaxUserKeyBytes+1)
	fresh := &tccSudoStats{}
	freshIdx := newSudoIndex()
	c = newSudoLogConsumer(start, collection.Snapshot{}, freshIdx, fresh, func(rec types.Record) error { records = append(records, rec); return nil })
	notice("alice", longPath, start)
	notice(longUser, "/usr/bin/ok", start)
	if len(freshIdx.byPath) != 1 || len(freshIdx.byUser) != 1 || fresh.sudoIndexSkipped != 0 || fresh.sudoIndexTooLong != 2 {
		t.Errorf("path/user keys/capped/too long = %d/%d/%d/%d, want 1/1/0/2", len(freshIdx.byPath), len(freshIdx.byUser), fresh.sudoIndexSkipped, fresh.sudoIndexTooLong)
	}
	if _, ok := freshIdx.byPath[longPath]; ok {
		t.Error("a 1025-byte path key was stored")
	}
	if _, ok := freshIdx.byUser[longUser]; ok {
		t.Error("a 256-byte user key was stored")
	}
	if got := len(tccRecords(records, "sudo_command")) - before; got != 2 {
		t.Errorf("sudo_command records for the two long-key notices = %d, want 2", got)
	}

	// Keys exactly at each limit are stored and counted as neither.
	atPath := "/" + strings.Repeat("a", tccSudoMaxPathKeyBytes-1)
	atUser := strings.Repeat("u", tccSudoMaxUserKeyBytes)
	edge := &tccSudoStats{}
	edgeIdx := newSudoIndex()
	c = newSudoLogConsumer(start, collection.Snapshot{}, edgeIdx, edge, func(rec types.Record) error { records = append(records, rec); return nil })
	notice(atUser, atPath, start)
	if _, ok := edgeIdx.byPath[atPath]; !ok {
		t.Error("a 1024-byte path key was not stored")
	}
	if _, ok := edgeIdx.byUser[atUser]; !ok {
		t.Error("a 255-byte user key was not stored")
	}
	if edge.sudoIndexSkipped != 0 || edge.sudoIndexTooLong != 0 {
		t.Errorf("capped/too long = %d/%d, want 0/0 for keys at the limits", edge.sudoIndexSkipped, edge.sudoIndexTooLong)
	}

	// A key too long to match any grant loses nothing: the run stays complete.
	status := tccTestStatus(start, collection.Snapshot{}, fresh)
	if status.Data["sudo_index_long_keys_excluded"] != 2 || status.Data["sudo_index_entries_skipped"] != 0 || status.Data["partial"] != false {
		t.Errorf("status long keys/entries skipped/partial = %v/%v/%v, want 2/0/false",
			status.Data["sudo_index_long_keys_excluded"], status.Data["sudo_index_entries_skipped"], status.Data["partial"])
	}
	clean := tccTestStatus(start, collection.Snapshot{}, &tccSudoStats{})
	for _, key := range []string{"sudo_index_entries_skipped", "sudo_index_long_keys_excluded"} {
		if v, ok := clean.Data[key]; !ok || v != 0 {
			t.Errorf("status %s = %v/%v, want present and 0 when nothing was skipped", key, v, ok)
		}
	}
}

// The index retains the bounded join map, not the notice: a notice with a
// huge command keeps at most the preview, and the path, resolved and user
// keys of one notice share one retained value.
func TestSudoIndexRetainsCompactValue(t *testing.T) {
	start := time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC)
	idx := newSudoIndex()
	huge := "/usr/bin/tool " + strings.Repeat("x", 1<<20)
	idx.record(tccSudoUsage{
		actingUser: "alice", commandPath: "/usr/bin/tool", commandPathResolved: "/usr/bin/tool", command: huge, argv: huge[len("/usr/bin/tool"):],
		fields: map[string]string{"ENV": strings.Repeat("e", 1<<20)}, timeKnown: true, eventTime: start,
	})
	byPath, byResolved, byUser := idx.byPath["/usr/bin/tool"], idx.byResolved["/usr/bin/tool"], idx.byUser["alice"]
	if byPath == nil || byPath != byResolved || byPath != byUser {
		t.Fatalf("retained values = %p/%p/%p, want one shared value", byPath, byResolved, byUser)
	}
	retained := 0
	for _, v := range byPath.join {
		if s, ok := v.(string); ok {
			retained += len(s)
		}
	}
	if retained > 4*sudoFieldPreviewBytes {
		t.Errorf("retained join strings = %d bytes, want at most the previews", retained)
	}
	if _, ok := byPath.join["matched_by"]; ok {
		t.Error("retained value carries matched_by; emission adds it")
	}

	// Keys and previews are copies: none points into a parsed message, on
	// the first insert or on a later update of the same keys, so the index
	// never pins a reassembled message.
	pinned := newSudoIndex()
	var messages []string
	for i := range 2 {
		msg := "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool " + strings.Repeat("y", 1<<20)
		usage, parseErr := parseSudoMessage(msg)
		if parseErr != "" {
			t.Fatalf("parseSudoMessage: %s", parseErr)
		}
		usage.timeKnown, usage.eventTime = true, start.Add(time.Duration(i)*time.Second)
		pinned.record(usage)
		messages = append(messages, msg)
	}
	inMessage := func(s string) bool {
		p := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		for _, msg := range messages {
			base := uintptr(unsafe.Pointer(unsafe.StringData(msg)))
			if len(s) > 0 && p >= base && p < base+uintptr(len(msg)) {
				return true
			}
		}
		return false
	}
	for name, m := range map[string]map[string]*tccSudoJoinValue{"path": pinned.byPath, "user": pinned.byUser} {
		if len(m) != 1 {
			t.Fatalf("%s keys = %d, want 1", name, len(m))
		}
		for key, value := range m {
			if inMessage(key) {
				t.Errorf("%s key %q points into the parsed message", name, key)
			}
			for field, v := range value.join {
				if s, ok := v.(string); ok && inMessage(s) {
					t.Errorf("%s join %s points into the parsed message", name, field)
				}
			}
		}
	}
}

// The status record keeps every failed source and its full text, and it is
// partial. Finish keeps the record under the output limit by dropping
// issues only; the output writer splits a record that is still too large.
func TestTCCStatusRecordKeepsFailedSources(t *testing.T) {
	missing := func(t *testing.T) string { return filepath.Join(tccTempDir(t), "missing.db") }
	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T) collection.UnifiedLogSummary
		wantState   string // the last scope outcome's state, when checked
		wantPartial bool
	}{
		{
			// A directory-service home that fails the walk is a source issue
			// (ACQ-6), so the long path is the database's own.
			name: "blocked scope under a 1 MiB path",
			setup: func(t *testing.T) collection.UnifiedLogSummary {
				withTCCSeams(t, "/"+strings.Repeat("h", 1<<20), nil)
				return collection.UnifiedLogSummary{}
			},
			wantState:   tccScopeBlocked,
			wantPartial: true,
		},
		{
			name: "every table fails, one under a long name",
			setup: func(t *testing.T) collection.UnifiedLogSummary {
				withTCCSeams(t, createTCCRowsFixture(t, tccTempDir(t),
					fmt.Sprintf(`ALTER TABLE access ADD COLUMN big BLOB AS (zeroblob(%d)) VIRTUAL`, tccMaxComponentBytes+1),
					`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
					`CREATE TABLE "`+strings.Repeat("t", 1<<20)+`" (k TEXT)`,
				), nil)
				return collection.UnifiedLogSummary{}
			},
			wantState:   tccScopeMalformed,
			wantPartial: true,
		},
		{
			// The status keeps all of the stderr, so no evidence is lost.
			name: "provider stderr over the record limit",
			setup: func(t *testing.T) collection.UnifiedLogSummary {
				withTCCSeams(t, missing(t), nil)
				return collection.UnifiedLogSummary{Stderr: strings.Repeat("e", 1<<20)}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summary := tc.setup(t)
			records, _, streamErr := streamTCCSudo(t, t.Context(), emptySudoHandle(summary), func(types.Record) error { return nil })
			if streamErr != nil {
				t.Fatalf("Stream error = %v", streamErr)
			}
			if outcomes := tccRecords(records, "tcc_scope_outcome"); tc.wantState != "" && outcomes[len(outcomes)-1].Data["scope_state"] != tc.wantState {
				t.Fatalf("scope_state = %v, want %q", outcomes[len(outcomes)-1].Data["scope_state"], tc.wantState)
			}
			status := records[len(records)-1]
			if stderr := summary.Stderr; stderr != "" && status.Data["stderr"] != stderr {
				t.Errorf("status stderr = %d bytes, want all %d", len(fmt.Sprint(status.Data["stderr"])), len(stderr))
			}
			if status.Data["partial"] != tc.wantPartial {
				t.Errorf("status partial = %v, want %v", status.Data["partial"], tc.wantPartial)
			}
		})
	}
	// source_errors maps each source to its full text. No entry is left out.
	long := strings.Repeat("e", 1<<20)
	for _, tc := range []struct {
		name      string
		databases int
		text      string
	}{
		{"failed sources at the issue limit", collection.MaxStatusIssues - 1, "read: failed"},
		{"more failed sources than the issue limit", collection.MaxStatusIssues, "read: failed"},
		{"error text over the preview", 0, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats := &tccSudoStats{sourceErrors: map[string]string{"unified_log": tc.text}}
			for i := range tc.databases {
				stats.sourceErrors[fmt.Sprintf("/db/%03d/TCC.db", i)] = "lstat: permission denied"
			}
			status := tccTestStatus(time.Now(), collection.Snapshot{}, stats)
			listed, _ := status.Data["source_errors"].(map[string]string)
			if len(listed) != tc.databases+1 || listed["unified_log"] != tc.text {
				t.Errorf("source_errors = %d entries (unified_log %d bytes), want %d with the full unified_log text",
					len(listed), len(listed["unified_log"]), tc.databases+1)
			}
			if capped, ok := status.Data["size_capped_fields"]; ok {
				t.Errorf("size_capped_fields = %v, want absent", capped)
			}
			if status.Data["partial"] != true {
				t.Errorf("status partial = %v, want true", status.Data["partial"])
			}
		})
	}
}

// A scope cancelled while it is staged is interrupted, never a failed
// source, even when the real staging returns the cancellation as its error.
func TestTCCCancelledStagingNotFailedSource(t *testing.T) {
	dbPath := createTCCFixture(t, tccTempDir(t))
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	orig := tccStageComponent
	tccStageComponent = func(ctx context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
		cancel()
		return stageOneComponent(ctx, component, fi, stagingDir)
	}
	t.Cleanup(func() { tccStageComponent = orig })
	stats := &tccSudoStats{}
	var records []types.Record
	err := tccSudoModule{}.collectScope(ctx, time.Now().UTC(), collection.Snapshot{},
		tccSudoScope{kind: "system", path: dbPath}, newSudoIndex(), stats,
		func(rec types.Record) error { records = append(records, rec); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("collectScope error = %v, want context.Canceled", err)
	}
	if outcomes := tccRecords(records, "tcc_scope_outcome"); len(outcomes) != 1 || outcomes[0].Data["scope_state"] != tccScopeInterrupted {
		t.Fatalf("scope outcomes = %v, want one interrupted", outcomes)
	}
	if errs := tccRecords(records, "collection_error"); len(errs) != 0 || len(stats.sourceErrors) != 0 {
		t.Errorf("collection_error records/source_errors = %v/%v, want none", errs, stats.sourceErrors)
	}
}

// tccCountdownCtx reports cancellation from its cancelAt-th Err call on, so a
// test can stop a run at each context check in turn.
type tccCountdownCtx struct {
	context.Context
	calls    atomic.Int64
	cancelAt int64
}

func (c *tccCountdownCtx) Err() error {
	if c.calls.Add(1) >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

// A cancellation at any context check, component observation and home
// discovery included, ends the run as cancelled: never a failed source or a
// discovery issue.
func TestTCCCancellationAtEveryCheck(t *testing.T) {
	systemDir, homes := tccFixtureHomes(t)
	withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
	accept := func(types.Record) error { return nil }
	full := &tccCountdownCtx{Context: t.Context(), cancelAt: math.MaxInt64}
	if _, _, err := streamTCCSudo(t, full, emptySudoHandle(collection.UnifiedLogSummary{}), accept); err != nil {
		t.Fatalf("uncancelled Stream error = %v", err)
	}
	var checked, skipped int64
	t.Cleanup(func() {
		// Only the variable database/sql checks at the end may be unreached.
		if total := full.calls.Load(); total < 100 || checked < total-10 {
			t.Errorf("cancellation points checked = %d of %d (skipped %d), want at least 100 points and all but 10 checked", checked, total, skipped)
		}
	})
	for k := int64(1); k <= full.calls.Load(); k++ {
		ctx := &tccCountdownCtx{Context: t.Context(), cancelAt: k}
		records, _, err := streamTCCSudo(t, ctx, emptySudoHandle(collection.UnifiedLogSummary{}), accept)
		if err == nil && ctx.calls.Load() < k {
			// database/sql checks the context from its own goroutine, so
			// the number of checks varies between runs; this run ended
			// before check k.
			skipped++
			continue
		}
		checked++
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel at check %d: Stream error = %v, want context.Canceled", k, err)
		}
		status := records[len(records)-1].Data
		if errs := tccRecords(records, "collection_error"); len(errs) != 0 || status["source_errors"] != nil || status["source_issues"] != nil {
			t.Errorf("cancel at check %d: collection_error/source_errors/source_issues = %v/%v/%v, want none",
				k, errs, status["source_errors"], status["source_issues"])
		}
	}
}

// Every record made from the staged copy carries, per staged file, the SHA-1
// and length of its copied bytes (ACQ-3).
func TestTCCStagedFileDigests(t *testing.T) {
	dbPath := createTCCRowsFixture(t, tccTempDir(t),
		`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
		`CREATE TABLE other (k TEXT)`,
		`INSERT INTO other VALUES ('v')`,
	)
	// A rollback-mode database ignores these sidecars; a journal whose first
	// byte is zero is not hot. They are still staged.
	for suffix, content := range map[string]string{"-wal": "wal-bytes", "-shm": "shm-bytes", "-journal": "\x00journal-bytes"} {
		if err := os.WriteFile(dbPath+suffix, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]any{}
	for i, suffix := range append([]string{""}, tccSidecarSuffixes...) {
		raw, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum(raw) // #nosec G401 -- SHA-1 is the required forensic output contract.
		want[tccStagedFileNames[i]+"_sha1"] = hex.EncodeToString(sum[:])
		want[tccStagedFileNames[i]+"_original_length"] = int64(len(raw))
	}
	records := tccStreamSystemScope(t, dbPath, collection.UnifiedLogSummary{})
	kinds := map[string]int{}
	for _, rec := range records {
		kind, _ := rec.Data["evidence_kind"].(string)
		if kind != "tcc_grant" && kind != "tcc_table_row" && kind != "tcc_scope_outcome" {
			continue
		}
		kinds[kind]++
		for key, value := range want {
			if rec.Data[key] != value {
				t.Errorf("%s %s = %v, want %v", kind, key, rec.Data[key], value)
			}
		}
	}
	if kinds["tcc_grant"] != 1 || kinds["tcc_table_row"] != 1 || kinds["tcc_scope_outcome"] != 1 {
		t.Errorf("records by kind = %v, want one grant, one table row and one scope outcome", kinds)
	}
}

// A column name the record key shortens keeps its original bytes, and the
// row and the run are partial (OUT-5); a name exactly at the cap is its own key.
func TestTCCLongColumnNameKept(t *testing.T) {
	for _, tc := range []struct {
		name        string
		size        int
		wantPartial bool
	}{
		{"at the cap", tccSudoBlobCap, false},
		{"one over the cap", tccSudoBlobCap + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.Repeat("c", tc.size)
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
				`ALTER TABLE access ADD COLUMN "`+name+`" TEXT`,
				`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, "`+name+`") VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, 'v')`,
			), collection.UnifiedLogSummary{})
			grants := tccRecords(records, "tcc_grant")
			if len(grants) != 1 {
				t.Fatalf("tcc_grant records = %d, want 1", len(grants))
			}
			columns, _ := grants[0].Data["columns"].(map[string]any)
			names, _ := grants[0].Data["column_names_base64"].(map[string]any)
			if tc.wantPartial {
				if names[tccColumnKey(name)] != base64.StdEncoding.EncodeToString([]byte(name)) {
					t.Errorf("column_names_base64 lacks the original name, want it under the shortened key")
				}
			} else if columns[name] != "v" || len(names) != 0 {
				t.Errorf("column %d bytes long = %v, column_names_base64 = %v, want the name kept as its own key", tc.size, columns[name], names)
			}
			if marked := grants[0].Data["evidence_partial"] == true; marked != tc.wantPartial {
				t.Errorf("evidence_partial = %v, want %v", marked, tc.wantPartial)
			}
			if status := records[len(records)-1].Data; status["partial"] != tc.wantPartial {
				t.Errorf("status partial = %v, want %v", status["partial"], tc.wantPartial)
			}
		})
	}
}

// tccSudoKeyLabel identifies a column key in a failure message by its length
// and its last bytes, so a key of about 4 KB does not flood the output.
func tccSudoKeyLabel(key string) string {
	return fmt.Sprintf("%d-byte key ending %q", len(key), key[max(len(key)-16, 0):])
}

// A column name whose key form is shortened or digested, beside valid
// columns named exactly that generated key and its numbered forms, must keep
// every cell: each real column keeps its exact name and the unusual one gets
// the lowest free numbered key, in either column order.
func TestTCCSudoDistinctColumnKeys(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unusual string
		// taken is the number of real columns named crafted, crafted [1],
		// and so on; the unusual column's key must be crafted [taken].
		taken int
	}{
		{name: "long name", unusual: strings.Repeat("l", tccSudoBlobCap+17), taken: 1},
		{name: "long name beside [1]", unusual: strings.Repeat("l", tccSudoBlobCap+17), taken: 2},
		{name: "invalid utf-8 name", unusual: "i\xff\xfe", taken: 1},
		{name: "invalid utf-8 name beside [1]", unusual: "i\xff\xfe", taken: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crafted := tccColumnKey(tc.unusual)
			numbered := func(n int) string { return fmt.Sprintf("%s [%d]", crafted, n) }
			realNames := []string{crafted}
			for n := 1; n < tc.taken; n++ {
				realNames = append(realNames, numbered(n))
			}
			for _, real := range realNames {
				if tccColumnKey(real) != real {
					t.Fatalf("tccColumnKey(%s) changes the name; the real column name must stay an unchanged key", tccSudoKeyLabel(real))
				}
			}
			wantKey := numbered(tc.taken)
			for _, ord := range []struct {
				name         string
				unusualFirst bool
			}{
				{name: "unusual first", unusualFirst: true},
				{name: "unusual last", unusualFirst: false},
			} {
				t.Run(ord.name, func(t *testing.T) {
					var defs, names, values []string
					add := func(name, value string) {
						defs = append(defs, "\""+name+"\" TEXT")
						names = append(names, "\""+name+"\"")
						values = append(values, "'"+value+"'")
					}
					if ord.unusualFirst {
						add(tc.unusual, "unusual-value")
					}
					for i, real := range realNames {
						add(real, fmt.Sprintf("real-value-%d", i))
					}
					if !ord.unusualFirst {
						add(tc.unusual, "unusual-value")
					}
					records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
						`DROP TABLE access`,
						"CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, flags INTEGER, last_modified INTEGER, "+strings.Join(defs, ", ")+")",
						"INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, "+strings.Join(names, ", ")+") VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, "+strings.Join(values, ", ")+")",
					), collection.UnifiedLogSummary{})
					grants := tccRecords(records, "tcc_grant")
					if len(grants) != 1 {
						t.Fatalf("tcc_grant records = %d, want 1", len(grants))
					}
					columns, _ := grants[0].Data["columns"].(map[string]any)
					for i, real := range realNames {
						if want := fmt.Sprintf("real-value-%d", i); columns[real] != want {
							t.Errorf("columns[%s] = %v, want %s (a real column keeps its value)", tccSudoKeyLabel(real), columns[real], want)
						}
					}
					if columns[wantKey] != "unusual-value" {
						t.Errorf("columns[%s] = %v, want unusual-value (the unusual name needs its own key)", tccSudoKeyLabel(wantKey), columns[wantKey])
					}
					columnNames, _ := grants[0].Data["column_names_base64"].(map[string]any)
					if got, want := columnNames[wantKey], base64.StdEncoding.EncodeToString([]byte(tc.unusual)); got != want {
						t.Errorf("column_names_base64[%s] = %v, want %v (the base64 of the original name)", tccSudoKeyLabel(wantKey), got, want)
					}
					if len(columnNames) != 1 {
						t.Errorf("len(column_names_base64) = %d, want 1 (only the unusual column's key)", len(columnNames))
					}
					if partial := grants[0].Data["evidence_partial"]; partial != true {
						t.Errorf("evidence_partial = %v, want true while a column name is replaced", partial)
					}
				})
			}
		})
	}
}

// The staged copy is built under the trusted /private/tmp parent, never
// under a hostile TMPDIR: with a user-owned parent, that user can swap the
// mode-0700 staging directory for a symlink while database_sha1 still
// describes the original copy. A TMPDIR that cannot hold the staging
// directory must not fail the read.
func TestTCCSudoStagingParentIgnoresTMPDIR(t *testing.T) {
	dir := tccTempDir(t)
	dbPath := createTCCRowsFixture(t, dir,
		`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
	)
	// A regular file as TMPDIR makes every MkdirTemp under it fail, for
	// any privilege, so a hostile environment cannot quietly host staging.
	hostile := filepath.Join(dir, "hostile-tmpdir")
	if err := os.WriteFile(hostile, nil, 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", hostile, err)
	}
	t.Setenv("TMPDIR", hostile)
	records := tccStreamSystemScope(t, dbPath, collection.UnifiedLogSummary{})
	grants := tccRecords(records, "tcc_grant")
	if len(grants) != 1 {
		t.Fatalf("tcc_grant records = %d, want 1 (staging must not depend on TMPDIR)", len(grants))
	}
	acq, _ := grants[0].Data["acquisition"].(map[string]any)
	if acq["read_path"] != "staged_copy" {
		t.Errorf("acquisition read_path = %v, want staged_copy (the grant must still read the staged copy)", acq["read_path"])
	}
	if acq["copy_error"] != "" {
		t.Errorf("acquisition copy_error = %q, want none", acq["copy_error"])
	}
}

// The staging parent predicate accepts only a root-owned directory, not a
// symlink, with the sticky bit or without group or world write. CI runs as a
// non-root user, so this table covers the sticky and write branches that the
// root-only row of TestTCCSudoStagingParentVerified cannot reach there.
func TestTCCSudoParentTrusted(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		uid  uint32
		want bool
	}{
		{name: "root sticky world-writable directory like /private/tmp", mode: os.ModeDir | os.ModeSticky | 0o777, uid: 0, want: true},
		{name: "root 0755 directory", mode: os.ModeDir | 0o755, uid: 0, want: true},
		{name: "root world-writable directory without the sticky bit", mode: os.ModeDir | 0o777, uid: 0, want: false},
		{name: "root group-writable directory without the sticky bit", mode: os.ModeDir | 0o775, uid: 0, want: false},
		{name: "non-root sticky directory", mode: os.ModeDir | os.ModeSticky | 0o777, uid: 501, want: false},
		{name: "symlink", mode: os.ModeSymlink | 0o755, uid: 0, want: false},
		{name: "regular file", mode: 0o755, uid: 0, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tccSudoParentTrusted(tc.mode, tc.uid); got != tc.want {
				t.Errorf("tccSudoParentTrusted(%v, %d) = %v, want %v", tc.mode, tc.uid, got, tc.want)
			}
		})
	}
}

// A staging parent that is a symlink, that root does not own, or that is
// group- or world-writable without the sticky bit lets a non-root user swap
// the staging directory, so the module refuses to stage under it: the scope
// outcome carries the copy error and no grant is read, through the staged
// copy or the live source.
func TestTCCSudoStagingParentVerified(t *testing.T) {
	for _, tc := range []struct {
		name     string
		needRoot bool
		parent   func(t *testing.T, dir string) string
	}{
		{
			name: "symlink to a directory",
			parent: func(t *testing.T, dir string) string {
				target := filepath.Join(dir, "target")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatalf("Mkdir(%q) error = %v", target, err)
				}
				link := filepath.Join(dir, "link")
				if err := os.Symlink(target, link); err != nil {
					t.Fatalf("Symlink(%q, %q) error = %v", target, link, err)
				}
				return link
			},
		},
		{
			name: "user-owned directory",
			parent: func(t *testing.T, dir string) string {
				owned := filepath.Join(dir, "user-owned")
				if err := os.Mkdir(owned, 0o700); err != nil {
					t.Fatalf("Mkdir(%q) error = %v", owned, err)
				}
				if os.Geteuid() == 0 {
					// Root owns every directory it creates, so give this one
					// to a non-root uid.
					if err := os.Chown(owned, 1, 1); err != nil {
						t.Fatalf("Chown(%q) error = %v", owned, err)
					}
				}
				return owned
			},
		},
		{
			name:     "root-owned world-writable directory without the sticky bit",
			needRoot: true,
			parent: func(t *testing.T, dir string) string {
				open := filepath.Join(dir, "world-writable")
				if err := os.Mkdir(open, 0o700); err != nil {
					t.Fatalf("Mkdir(%q) error = %v", open, err)
				}
				if err := os.Chmod(open, 0o777); err != nil {
					t.Fatalf("Chmod(%q) error = %v", open, err)
				}
				return open
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needRoot && os.Geteuid() != 0 {
				t.Skip("only root can create a root-owned directory")
			}
			dir := tccTempDir(t)
			dbPath := createTCCRowsFixture(t, dir,
				`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
			)
			orig := tccSudoStagingParent
			tccSudoStagingParent = tc.parent(t, dir)
			t.Cleanup(func() { tccSudoStagingParent = orig })
			records := tccStreamSystemScope(t, dbPath, collection.UnifiedLogSummary{})
			if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
				t.Errorf("tcc_grant records = %d, want 0 (an unverified parent must not host staging)", len(grants))
			}
			outcomes := tccRecords(records, "tcc_scope_outcome")
			if len(outcomes) != 1 {
				t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
			}
			acq, _ := outcomes[0].Data["acquisition"].(map[string]any)
			copyError, _ := acq["copy_error"].(string)
			parentInfo := tccMustLstat(t, tccSudoStagingParent)
			stat, ok := parentInfo.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatalf("Lstat(%q).Sys() = %T, want *syscall.Stat_t", tccSudoStagingParent, parentInfo.Sys())
			}
			want := fmt.Sprintf("the module cannot use the staging parent %s (mode %s, owner uid %d): the parent must be a directory, not a symlink, with owner uid 0, and with the sticky bit or with no write permission for group and others",
				tccSudoStagingParent, parentInfo.Mode(), stat.Uid)
			if copyError != want {
				t.Errorf("acquisition copy_error = %q, want %q", copyError, want)
			}
			if acq["failure_phase"] != "stage" {
				t.Errorf("acquisition failure_phase = %v, want stage", acq["failure_phase"])
			}
			if acq["staged_copy"] != false {
				t.Errorf("acquisition staged_copy = %v, want false", acq["staged_copy"])
			}
			entries, err := os.ReadDir(tccSudoStagingParent)
			if err != nil {
				t.Fatalf("ReadDir(%q) error = %v", tccSudoStagingParent, err)
			}
			if len(entries) != 0 {
				t.Errorf("staging parent holds %d entries, want 0 (no staging directory left behind)", len(entries))
			}
		})
	}
}

// An SQLite identifier is quoted with double quotes, and a double quote in
// the name is doubled. Go %q escaping is not SQLite quoting.
func TestQuoteSQLiteIdentifier(t *testing.T) {
	for name, want := range map[string]string{"access": `"access"`, `a"b`: `"a""b"`, `a\b`: `"a\b"`} {
		if got := quoteSQLiteIdentifier(name); got != want {
			t.Errorf("quoteSQLiteIdentifier(%q) = %s, want %s", name, got, want)
		}
	}
}
