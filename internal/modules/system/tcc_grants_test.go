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
	"os/exec"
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

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/recordcap"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

func createTCCFixture(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "TCC.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open fixture db: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close fixture database %q: %v", dbPath, err)
		}
	})
	// Include an unexpected extra column to prove dynamic capture keeps
	// every column the live schema exposes.
	_, err = db.Exec(`CREATE TABLE access (
		service TEXT NOT NULL,
		client TEXT NOT NULL,
		client_type INTEGER NOT NULL,
		auth_value INTEGER,
		auth_reason INTEGER,
		auth_version INTEGER,
		csreq BLOB,
		policy_id INTEGER,
		indirect_object_identifier_type INTEGER,
		indirect_object_identifier TEXT,
		indirect_object_code_identity BLOB,
		flags INTEGER,
		last_modified INTEGER,
		unexpected_future_column TEXT
	)`)
	if err != nil {
		t.Fatalf("create access table: %v", err)
	}
	_, err = db.Exec(`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, indirect_object_code_identity, flags, last_modified, unexpected_future_column)
		VALUES ('kTCCServiceSystemPolicyAllFiles', '/usr/bin/tool', 1, 2, 2, 1, x'deaec000' , NULL, 0, NULL, NULL, 0, 1700000000, 'future-value'),
		('kTCCServicePhotos', 'com.example.app', 0, 3, 6, 1, NULL, 'policy-1', 0, NULL, NULL, 0, 1690000000, NULL)`)
	if err != nil {
		t.Fatalf("insert access rows: %v", err)
	}
	_, err = db.Exec(`CREATE TABLE unrelated_table (k TEXT)`)
	if err != nil {
		t.Fatalf("create unrelated table: %v", err)
	}
	// Close the writer before the collector stages its copy.
	if err := db.Close(); err != nil {
		t.Fatalf("close completed fixture database %q: %v", dbPath, err)
	}
	return dbPath
}

// withTCCSeams points the module's system database path and user-home
// discovery at fixture roots for one test, restoring both on cleanup.
func withTCCSeams(t *testing.T, systemPath string, homes []userHome) {
	t.Helper()
	origSystem, origHomes := tccSystemPath, tccUserHomes
	tccSystemPath = systemPath
	tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return homes, nil }
	t.Cleanup(func() {
		tccSystemPath = origSystem
		tccUserHomes = origHomes
	})
}

// tccTempDir resolves t.TempDir(): /var is a symlink, and ACQ-2 refuses
// symlinked ancestors (TEST-1).
func tccTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks(t.TempDir()) error = %v", err)
	}
	return dir
}

// tccVarSpelling returns dir spelled through the root-owned /var link, for
// tests that exercise the /var to /private/var allowance. dir comes from
// tccTempDir, so it is the /private/var form.
func tccVarSpelling(t *testing.T, dir string) string {
	t.Helper()
	if !strings.HasPrefix(dir, "/private/var/") {
		t.Fatalf("fixture directory %q is not under /private/var, so it has no /var spelling", dir)
	}
	return strings.TrimPrefix(dir, "/private")
}

// verifyTCCRecord checks the OUT-1 and OUT-2 envelope of one record against
// the run snapshot. sourcePath and eventTimeDesc are the values expected for
// its kind.
func verifyTCCRecord(t *testing.T, kind string, rec types.Record, sourcePath, eventTimeDesc string) {
	t.Helper()
	for _, f := range []struct{ field, got, want string }{
		{"Module", rec.Module, tccGrantsModuleName},
		{"Category", rec.Category, tccGrantsCategory},
		{"Hostname", rec.Hostname, "test-host"},
		{"Tool", rec.Tool, "kangal"},
		{"ToolVersion", rec.ToolVersion, types.Version},
		{"SourcePath", rec.SourcePath, sourcePath},
		{"EventTimeDesc", rec.EventTimeDesc, eventTimeDesc},
		{"kind", tccKinds([]types.Record{rec})[0], kind},
	} {
		if f.got != f.want {
			t.Errorf("Stream(%s) record %s = %q, want %q", kind, f.field, f.got, f.want)
		}
	}
	if !rec.Collected.Equal(tccStartedAt) {
		t.Errorf("Stream(%s) record Collected = %v, want the snapshot start %v", kind, rec.Collected, tccStartedAt)
	}
	if rec.EventTime.IsZero() {
		t.Errorf("Stream(%s) record EventTime is zero, want a time", kind)
	}
}

func TestTCCLabels(t *testing.T) {
	if got := tccAuthLabel(int64(0)); got != "denied" {
		t.Errorf("auth_value 0 = %q", got)
	}
	if got := tccAuthLabel(int64(1)); got != "unknown" {
		t.Errorf("auth_value 1 = %q", got)
	}
	if got := tccAuthLabel(int64(2)); got != "allowed" {
		t.Errorf("auth_value 2 = %q", got)
	}
	if !strings.Contains(tccAuthLabel(int64(3)), "limited") {
		t.Errorf("auth_value 3 = %q, want limited", tccAuthLabel(int64(3)))
	}
	if got := tccAuthLabel(int64(7)); !strings.Contains(got, "unmapped") {
		t.Errorf("auth_value 7 = %q, want unmapped", got)
	}
	if got := tccAuthLabel(nil); !strings.Contains(got, "unmapped") {
		t.Errorf("auth_value nil = %q, want unmapped", got)
	}

	if got := tccAllowedLabel(int64(0)); got != "not_allowed" {
		t.Errorf("allowed 0 = %q", got)
	}
	if got := tccAllowedLabel(int64(1)); got != "allowed" {
		t.Errorf("allowed 1 = %q", got)
	}
	if got := tccAllowedLabel(int64(2)); !strings.Contains(got, "unmapped") {
		t.Errorf("allowed 2 = %q, want unmapped", got)
	}
	if got := tccAllowedLabel(nil); !strings.Contains(got, "unavailable") {
		t.Errorf("allowed nil = %q, want unavailable", got)
	}

	wantReasons := map[int64]string{
		0: "none", 1: "error", 2: "user_consent", 3: "user_set", 4: "system_set",
		5: "service_policy", 6: "mdm_policy", 7: "service_override_policy",
		8: "missing_usage_string", 9: "prompt_timeout", 10: "preflight_unknown",
		11: "entitled", 12: "app_type_policy", 13: "prompt_cancel",
	}
	for v, want := range wantReasons {
		if got := tccReasonLabel(v); got != want {
			t.Errorf("auth_reason %d = %q, want %q", v, got, want)
		}
	}
	if got := tccReasonLabel(int64(14)); !strings.Contains(got, "unmapped") {
		t.Errorf("auth_reason 14 = %q, want unmapped", got)
	}
	if got := tccReasonLabel(nil); !strings.Contains(got, "unavailable") {
		t.Errorf("auth_reason nil = %q, want unavailable", got)
	}

	// The label decodes the row's cell; it never asserts a value the source
	// did not supply.
	for _, tc := range []struct {
		name    string
		columns map[string]any
		want    string
	}{
		{"absent column", map[string]any{}, "unavailable (no client_type value)"},
		{"NULL", map[string]any{"client_type": nil}, "unavailable (no client_type value)"},
		{"text", map[string]any{"client_type": "1"}, "unmapped (non-integer client_type)"},
		{"bundle ID", map[string]any{"client_type": int64(0)}, "bundle_id"},
		{"absolute path", map[string]any{"client_type": int64(1)}, "absolute_path"},
		{"other integer", map[string]any{"client_type": int64(7)}, "unmapped (client_type 7)"},
	} {
		if got := tccClientLabel(tc.columns["client_type"]); got != tc.want {
			t.Errorf("client_type %s = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestTCCTimestamp(t *testing.T) {
	collectedAt := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name           string
		columns        map[string]any
		want           time.Time
		wantDesc       string
		wantOutOfRange bool
	}{
		{"epoch seconds", map[string]any{"last_modified": int64(1700000000)}, time.Unix(1700000000, 0).UTC(), "not grant creation", false},
		{"last encodable second", map[string]any{"last_modified": int64(maxEncodableUnixSeconds)}, time.Unix(maxEncodableUnixSeconds, 0).UTC(), "not grant creation", false},
		{"missing column", map[string]any{}, collectedAt, "collection_time (no last_modified", false},
		{"null value", map[string]any{"last_modified": nil}, collectedAt, "collection_time (no last_modified", false},
		{"zero", map[string]any{"last_modified": int64(0)}, time.Unix(0, 0).UTC(), "not grant creation", false},
		{"first encodable second", map[string]any{"last_modified": int64(minEncodableUnixSeconds)}, time.Unix(minEncodableUnixSeconds, 0).UTC(), "not grant creation", false},
		{"before year 0", map[string]any{"last_modified": int64(minEncodableUnixSeconds - 1)}, collectedAt, "collection_time (last_modified is not integer Unix seconds", true},
		{"real 1e18", map[string]any{"last_modified": float64(1e18)}, collectedAt, "collection_time (last_modified is not integer Unix seconds", true},
		{"non-finite stand-in", map[string]any{"last_modified": "+Inf"}, collectedAt, "collection_time (last_modified is not integer Unix seconds", true},
		{"millisecond epoch", map[string]any{"last_modified": int64(1700000000000)}, collectedAt, "collection_time (last_modified is not integer Unix seconds", true},
		{"text value", map[string]any{"last_modified": "1700000000"}, collectedAt, "collection_time (last_modified is not integer Unix seconds", true},
		{"real value", map[string]any{"last_modified": 1700000000.5}, collectedAt, "collection_time (last_modified is not integer Unix seconds", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, desc, outOfRange := tccGrantTime(tc.columns, collectedAt, "access")
			if !got.Equal(tc.want) || !strings.Contains(desc, tc.wantDesc) || outOfRange != tc.wantOutOfRange {
				t.Errorf("tccGrantTime(%v) = %v, %q, %v; want %v, %q, %v", tc.columns, got, desc, outOfRange, tc.want, tc.wantDesc, tc.wantOutOfRange)
			}
		})
	}
}

// Every database absent and an empty log is a complete run: no error, no
// failed source, and the absent scopes counted in artifacts_skipped.
func TestTCCGrantsStreamMissingArtifactsComplete(t *testing.T) {
	homeDir := tccTempDir(t) // exists, with no Library directory
	withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), []userHome{{Home: homeDir, UID: 1234567890}})
	records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream(every database absent) error = %v", streamErr)
	}
	// The system database and the one user home: no collection_error record.
	want := []string{"tcc_scope_outcome", "tcc_scope_outcome", "collection_status"}
	if got := tccKinds(records); !slices.Equal(got, want) {
		t.Fatalf("Stream(every database absent) record kinds = %v, want %v", got, want)
	}
	for _, rec := range records[:2] {
		if got := rec.Data["scope_state"]; got != tccScopeAbsent {
			t.Errorf("Stream(every database absent) scope %v scope_state = %v, want %s", rec.Data["scope"], got, tccScopeAbsent)
		}
	}
	for key, want := range map[string]any{
		"termination":        "completed",
		"partial":            false,
		"artifacts_excluded": 2,
		"scope_count":        2,
		"records_emitted":    2,
	} {
		if got := records[2].Data[key]; got != want {
			t.Errorf("Stream(every database absent) status %s = %v, want %v", key, got, want)
		}
	}
	if _, ok := records[2].Data["source_errors"]; ok {
		t.Errorf("Stream(every database absent) status source_errors = %v, want absent", records[2].Data["source_errors"])
	}
}

// TestTCCPartialTableRead forces grant-table failures after table discovery: a
// generated column overflows on poisoned rows, so iteration fails mid-table.
func TestTCCPartialTableRead(t *testing.T) {
	for _, tc := range []struct {
		name        string
		poison      []int // poison flag per access row, in rowid order
		mdmRows     int   // healthy mdm_overrides rows (0: no table)
		wantState   string
		wantGrants  int
		wantTables  int
		wantErrors  int
		wantPartial int
	}{
		{name: "recovered row, no other table", poison: []int{0, 1}, wantState: tccScopePartial, wantGrants: 1, wantErrors: 1, wantPartial: 1},
		{name: "recovered row and a healthy table", poison: []int{0, 1}, mdmRows: 1, wantState: tccScopePartial, wantGrants: 2, wantTables: 1, wantErrors: 1, wantPartial: 1},
		{name: "nothing recoverable", poison: []int{1, 0}, wantState: tccScopeMalformed, wantErrors: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(tccTempDir(t), "TCC.db")
			db, err := sql.Open("sqlite", "file:"+dbPath)
			if err != nil {
				t.Fatalf("open fixture db: %v", err)
			}
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := db.Exec(query, args...); err != nil {
					t.Fatalf("fixture %q: %v", query, err)
				}
			}
			exec(`CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, poison INTEGER)`)
			for i, poison := range tc.poison {
				exec(`INSERT INTO access (service, client, client_type, poison) VALUES ('kTCCServiceSystemPolicyAllFiles', ?, 1, ?)`,
					fmt.Sprintf("/usr/bin/tool%d", i), poison)
			}
			// Added after the rows so only reads evaluate it.
			exec(`ALTER TABLE access ADD COLUMN boom INTEGER
				GENERATED ALWAYS AS (CASE WHEN poison = 1 THEN abs(-9223372036854775807 - 1) ELSE 0 END) VIRTUAL`)
			if tc.mdmRows > 0 {
				exec(`CREATE TABLE mdm_overrides (service TEXT, client TEXT)`)
				for i := range tc.mdmRows {
					exec(`INSERT INTO mdm_overrides (service, client) VALUES ('kTCCServiceScreenCapture', ?)`, fmt.Sprintf("com.example.mdm%d", i))
				}
			}
			if err := db.Close(); err != nil {
				t.Fatalf("close fixture db: %v", err)
			}

			stats, records, err := collectTCCScope(t.Context(), dbPath)
			if err != nil {
				t.Fatalf("collectScope: %v", err)
			}
			// Recovered rows keep the scope a partial read; only a scope with
			// nothing recoverable is a failed source.
			verifyTCCScopeEvidence(t, dbPath, tc.wantState == tccScopeMalformed, stats, records)
			if grants := tccRecords(records, "tcc_grant"); len(grants) != tc.wantGrants {
				t.Errorf("grant records = %d, want %d", len(grants), tc.wantGrants)
			}
			outcome := tccRecords(records, "tcc_scope_outcome")[0].Data
			if outcome["scope_state"] != tc.wantState {
				t.Errorf("scope_state = %v, want %s (never a complete read)", outcome["scope_state"], tc.wantState)
			}
			if outcome["tables_read_count"] != tc.wantTables || outcome["grants_emitted"] != tc.wantGrants {
				t.Errorf("tables_read_count/grants_emitted = %v/%v, want %d/%d", outcome["tables_read_count"], outcome["grants_emitted"], tc.wantTables, tc.wantGrants)
			}
			if errs, _ := outcome["errors"].([]string); len(errs) != tc.wantErrors || !strings.HasPrefix(errs[0], "table access: ") {
				t.Errorf("errors = %v, want %d access table error(s)", outcome["errors"], tc.wantErrors)
			}
			if stats.scopeStateCount(tccScopeRead) != 0 || stats.scopeStateCount(tccScopePartial) != tc.wantPartial {
				t.Errorf("read/partial counts = %d/%d, want 0/%d", stats.scopeStateCount(tccScopeRead), stats.scopeStateCount(tccScopePartial), tc.wantPartial)
			}
			// A run that completes with a failed scope is partial.
			if status := tccTestStatus(time.Now(), collection.Snapshot{}, stats); status.Data["partial"] != true || status.Data["termination"] != "completed" {
				t.Errorf("status termination/partial = %v/%v, want completed/true", status.Data["termination"], status.Data["partial"])
			}
		})
	}
}

func TestTCCSQLiteIdentifiers(t *testing.T) {
	for _, ok := range []string{"access", "mdm_overrides", "last_modified", "a1", "_x", strings.Repeat("a", maxTCCGrantsIdentifierBytes)} {
		if !isSafeSQLiteIdentifier(ok) {
			t.Errorf("isSafeSQLiteIdentifier(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "1abc", "col name", "col;DROP", "col--x", strings.Repeat("a", maxTCCGrantsIdentifierBytes+1)} {
		if isSafeSQLiteIdentifier(bad) {
			t.Errorf("isSafeSQLiteIdentifier(%q) = true, want false", bad)
		}
	}
	// A rejected name is untrusted and unbounded: its error quotes a preview
	// and the full length.
	if _, _, err := sqliteDynamicRows(t.Context(), nil, strings.Repeat("t", 1<<20), 1, nil); err == nil ||
		len(err.Error()) > 2*recordcap.PreviewBytes || !strings.Contains(err.Error(), "(1048576 bytes)") {
		t.Errorf("unsafe table error = %d bytes, want a bounded error with the name's length", len(fmt.Sprint(err)))
	}
}

func TestTCCBlobBounds(t *testing.T) {
	for _, tc := range []struct {
		name          string
		size          int
		wantTruncated bool
	}{
		{"small blob", 2, false},
		{"at the cap", tccGrantsBlobCap, false},
		{"one over the cap", tccGrantsBlobCap + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, tc.size)
			for i := range data {
				data[i] = byte(i)
			}
			meta := tccBlobMeta(data)
			retained := min(tc.size, tccGrantsBlobCap)
			if meta["length"] != tc.size || meta["truncated"] != tc.wantTruncated {
				t.Errorf("tccBlobMeta(%d bytes) length/truncated = %v/%v, want %d/%v", tc.size, meta["length"], meta["truncated"], tc.size, tc.wantTruncated)
			}
			if value, _ := meta["value"].(string); len(value) != retained {
				t.Errorf("retained value length = %d, want %d", len(value), retained)
			}
			if hex, _ := meta["hex"].(string); len(hex) != 2*retained {
				t.Errorf("retained hex length = %d, want %d", len(hex), 2*retained)
			}
			sum := sha256.Sum256(data)
			if got, ok := meta["sha256"].(string); !ok || got != hex.EncodeToString(sum[:]) {
				t.Errorf("tccBlobMeta() sha256 = %q, want the digest of the complete bytes", got)
			}
		})
	}
}

func TestTCCDynamicColumns(t *testing.T) {
	dir := tccTempDir(t)
	dbPath := createTCCFixture(t, dir)

	m := tccGrantsModule{}
	stats := &tccGrantsStats{}
	var records []types.Record
	err := m.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccGrantsScope{kind: "user", path: dbPath, username: "fixture-user"},
		stats, func(rec types.Record) error {
			records = append(records, rec)
			return nil
		})
	if err != nil {
		t.Fatalf("collectScope: %v", err)
	}
	grants := tccRecords(records, "tcc_grant")
	if len(grants) != 2 {
		t.Fatalf("grant records = %d, want 2 (records: %d)", len(grants), len(records))
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 || outcomes[0].Data["scope_state"] != tccScopeRead {
		t.Fatalf("scope outcome records = %+v, want one read outcome", outcomes)
	}
	if outcomes[0].Data["grants_emitted"] != 2 {
		t.Errorf("outcome grants_emitted = %v, want 2", outcomes[0].Data["grants_emitted"])
	}

	var pathGrant, bundleGrant map[string]any
	for _, r := range grants {
		client, _ := r.Data["columns"].(map[string]any)["client"].(string)
		if client == "/usr/bin/tool" {
			pathGrant = r.Data
		}
		if client == "com.example.app" {
			bundleGrant = r.Data
		}
	}
	if pathGrant == nil || bundleGrant == nil {
		t.Fatalf("missing grant records")
	}

	// Dynamic column capture: the unexpected future column must survive,
	// and acquisition metadata rides out of band so no reserved key can
	// collide with a real column.
	cols := pathGrant["columns"].(map[string]any)
	if cols["unexpected_future_column"] != "future-value" {
		t.Errorf("unexpected_future_column = %v, want future-value", cols["unexpected_future_column"])
	}
	csreqMeta, ok := cols["csreq"].(map[string]any)
	if !ok || csreqMeta["sha256"] == nil {
		t.Errorf("csreq blob metadata missing or without sha256: %v", cols["csreq"])
	}
	if _, hasReserved := cols["__table"]; hasReserved {
		t.Error("reserved __table key must not appear in source columns")
	}
	if pathGrant["auth_value_label"] != "allowed" {
		t.Errorf("auth_value_label = %v, want allowed", pathGrant["auth_value_label"])
	}
	if pathGrant["client_type_label"] != "absolute_path" {
		t.Errorf("client_type_label = %v, want absolute_path", pathGrant["client_type_label"])
	}
	acq, ok := pathGrant["acquisition"].(map[string]any)
	if !ok || acq["read_path"] != "staged_copy" {
		t.Errorf("acquisition read_path = %v, want staged_copy", pathGrant["acquisition"])
	}
	// The table inventory is on the scope outcome, not on row records.
	if _, onGrant := acq["tables"]; onGrant {
		t.Errorf("grant acquisition carries the table inventory: %v", acq["tables"])
	}
	for _, outcome := range tccRecords(records, "tcc_scope_outcome") {
		outcomeAcq, _ := outcome.Data["acquisition"].(map[string]any)
		tables, _ := outcomeAcq["tables"].([]string)
		if !slices.Contains(tables, tccGrantsTableAccess) || !slices.Contains(tables, "unrelated_table") {
			t.Errorf("outcome acquisition tables = %v, want access and unrelated_table listed", tables)
		}
	}
	if pathGrant["source_metadata"] == nil {
		t.Error("source_metadata missing from grant record")
	}

	if bundleGrant["client_type_label"] != "bundle_id" {
		t.Errorf("bundle grant client_type_label = %v", bundleGrant["client_type_label"])
	}
	if bundleGrant["auth_reason_label"] != "mdm_policy" {
		t.Errorf("bundle grant auth_reason_label = %v, want mdm_policy", bundleGrant["auth_reason_label"])
	}
}

// collectTCCScope runs collectScope over one user database path and returns
// the counters, the emitted records and the error.
func collectTCCScope(ctx context.Context, path string) (*tccGrantsStats, []types.Record, error) {
	var records []types.Record
	fn := func(rec types.Record) error {
		records = append(records, rec)
		return nil
	}
	stats := newTCCTestStats(fn)
	err := tccGrantsModule{}.collectScope(ctx, tccStartedAt, collection.NewSnapshot("test", tccStartedAt, "test-host"),
		tccGrantsScope{kind: "user", path: path, username: "fixture-user"}, stats, fn)
	return stats, records, err
}

// verifyTCCScopeEvidence checks the durable evidence of one collectScope run
// (OUT-7): one scope outcome record and, for a failed source (wantFailed),
// exactly one collection_error record with the database path as its source
// and path, and an error text. st.SourceFailure writes the same text to
// source_errors. A database that is not a failed source has neither.
func verifyTCCScopeEvidence(t *testing.T, path string, wantFailed bool, _ *tccGrantsStats, records []types.Record) {
	t.Helper()
	if outcomes := tccRecords(records, "tcc_scope_outcome"); len(outcomes) != 1 {
		t.Fatalf("collectScope(%q) scope outcome records = %d, want 1", path, len(outcomes))
	}
	errRecords := tccRecords(records, "collection_error")
	if !wantFailed {
		if len(errRecords) != 0 {
			t.Errorf("collectScope(%q) collection_error records = %d, want none", path, len(errRecords))
		}
		return
	}
	if len(errRecords) != 1 {
		t.Fatalf("collectScope(%q) collection_error records = %d, want 1", path, len(errRecords))
	}
	if data := errRecords[0].Data; data["source"] != path || data["path"] != path || data["error"] == "" || len(data) != 4 {
		t.Errorf("collectScope(%q) collection_error = %v, want the path as source and path, and an error text", path, data)
	}
}

func TestTCCScopeAdmission(t *testing.T) {
	collect := func(t *testing.T, path string, wantFailed bool) (tccScopeOutcome, []types.Record) {
		t.Helper()
		stats, records, err := collectTCCScope(t.Context(), path)
		if err != nil {
			t.Fatalf("collectScope(%q): %v", path, err)
		}
		verifyTCCScopeEvidence(t, path, wantFailed, stats, records)
		if got := tccRecords(records, "tcc_scope_outcome")[0].Data["scope_state"]; got != stats.outcomes[0].state {
			t.Errorf("emitted scope_state = %v, want %q", got, stats.outcomes[0].state)
		}
		return stats.outcomes[0], records
	}

	t.Run("absent", func(t *testing.T) {
		// An absent database has nothing to collect: it is not a failed source.
		outcome, _ := collect(t, filepath.Join(tccTempDir(t), "does-not-exist", "TCC.db"), false)
		if outcome.state != tccScopeAbsent {
			t.Errorf("state = %q, want absent", outcome.state)
		}
	})

	t.Run("symlink refused without reading target", func(t *testing.T) {
		dir := tccTempDir(t)
		target := filepath.Join(dir, "real.db")
		if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "TCC.db")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		outcome, records := collect(t, link, true)
		if outcome.state != tccSymlinkRefused {
			t.Errorf("state = %q, want symlink_refused", outcome.state)
		}
		if outcome.linkTarget != target {
			t.Errorf("linkTarget = %q, want %q", outcome.linkTarget, target)
		}
		if got := tccRecords(records, "tcc_scope_outcome")[0].Data["symlink_target"]; got != target {
			t.Errorf("scope outcome symlink_target = %v, want %q", got, target)
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
			t.Errorf("grant records = %d, want 0 for refused scope", len(grants))
		}
	})

	t.Run("sidecar symlink refuses acquisition with complete anomaly evidence", func(t *testing.T) {
		dir := tccTempDir(t)
		dbPath := createTCCFixture(t, dir)
		evilTarget := filepath.Join(dir, "evil-wal")
		if err := os.Symlink(evilTarget, dbPath+"-wal"); err != nil {
			t.Fatal(err)
		}
		outcome, records := collect(t, dbPath, true)
		if outcome.state != tccSymlinkRefused {
			t.Errorf("state = %q, want symlink_refused", outcome.state)
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
			t.Errorf("grant records = %d, want 0 for refused scope", len(grants))
		}
		acq := outcome.acquisition
		if acq == nil {
			t.Fatal("acquisition metadata missing")
		}
		if acq.RefusalTarget != evilTarget {
			t.Errorf("refusal target = %q, want %q (sidecar targets must be retained)", acq.RefusalTarget, evilTarget)
		}
		if !acq.WALPresent {
			t.Error("a present-but-refused WAL must still report wal_present true")
		}
		// Every sidecar suffix the reader touches is observed.
		var journalObserved bool
		for _, component := range acq.Components {
			if path, _ := component["path"].(string); strings.HasSuffix(path, "-journal") {
				journalObserved = true
			}
		}
		if !journalObserved {
			t.Error("the -journal sidecar must be part of the component observation")
		}
	})

	t.Run("journal symlink refuses acquisition", func(t *testing.T) {
		dir := tccTempDir(t)
		dbPath := createTCCFixture(t, dir)
		if err := os.Symlink(filepath.Join(dir, "evil-journal"), dbPath+"-journal"); err != nil {
			t.Fatal(err)
		}
		outcome, records := collect(t, dbPath, true)
		if outcome.state != tccSymlinkRefused {
			t.Errorf("state = %q, want symlink_refused", outcome.state)
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
			t.Errorf("grant records = %d, want 0 for refused scope", len(grants))
		}
	})

	t.Run("read permission denial is blocked, not malformed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("permission bits do not constrain root")
		}
		dir := tccTempDir(t)
		dbPath := createTCCFixture(t, dir)
		if err := os.Chmod(dbPath, 0o0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dbPath, 0o644) })
		outcome, records := collect(t, dbPath, true)
		if outcome.state != tccScopeBlocked {
			t.Errorf("state = %q, want blocked for permission denial (errors: %v)", outcome.state, outcome.errors)
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
			t.Errorf("grant records = %d, want 0 for blocked scope", len(grants))
		}
		// A blocked database is a failed source (OUT-7): its collection_error
		// follows the scope outcome and carries the outcome's one error.
		errs := tccRecords(records, "collection_error")
		if len(outcome.errors) != 1 || len(errs) != 1 || errs[0].Data["error"] != outcome.errors[0] || records[len(records)-1].Data["record_kind"] != "collection_error" {
			t.Errorf("collection_error records = %v (outcome errors %v), want one carrying the outcome error, last", errs, outcome.errors)
		}
	})

	t.Run("directory permission denial is blocked", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("permission bits do not constrain root")
		}
		dir := tccTempDir(t)
		if err := os.Chmod(dir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		outcome, _ := collect(t, filepath.Join(dir, "TCC.db"), true)
		if outcome.state != tccScopeBlocked {
			t.Errorf("state = %q, want blocked (errors: %v)", outcome.state, outcome.errors)
		}
	})

	t.Run("non-regular refused", func(t *testing.T) {
		outcome, _ := collect(t, tccTempDir(t), true)
		if outcome.state != tccNonregularRefused {
			t.Errorf("state = %q, want non_regular_refused", outcome.state)
		}
	})
}

func TestTCCMalformedScope(t *testing.T) {
	garbage := filepath.Join(tccTempDir(t), "TCC.db")
	if err := os.WriteFile(garbage, []byte("this is not a sqlite database at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	stats, records, err := collectTCCScope(t.Context(), garbage)
	if err != nil {
		t.Fatalf("collectScope: %v", err)
	}
	if len(stats.outcomes) != 1 || stats.outcomes[0].state != tccScopeMalformed {
		t.Fatalf("outcome = %+v, want malformed", stats.outcomes)
	}
	if len(stats.outcomes[0].errors) == 0 {
		t.Error("malformed scope must retain its read error")
	}
	if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
		t.Errorf("grant records = %d, want 0 for malformed scope", len(grants))
	}
	verifyTCCScopeEvidence(t, garbage, true, stats, records)
}

func tccFixtureHomes(t *testing.T) (systemDir string, homes []userHome) {
	t.Helper()
	systemDir = tccTempDir(t)
	if createTCCFixture(t, systemDir) == "" {
		t.Fatal("system fixture not created")
	}
	userDir := tccTempDir(t)
	userTCCDir := filepath.Join(userDir, "Library", "Application Support", "com.apple.TCC")
	if err := os.MkdirAll(userTCCDir, 0o755); err != nil {
		t.Fatalf("create user TCC directory: %v", err)
	}
	createTCCFixture(t, userTCCDir)
	// A uid that does not resolve through directory services keeps the
	// test independent of the host's account list; the unresolved path
	// retains the UID instead of fabricating a username.
	return systemDir, []userHome{{Home: userDir, UID: 1234567890}}
}

// A directory-service scope is named by its record's first RecordName value
// (ACQ-6), never by a UID lookup, which names one of the records sharing a
// UID, nor by the home basename; a record with no name stays unresolved.
func TestTCCUsernameResolution(t *testing.T) {
	// Directory-service homes must exist to become scopes (ACQ-6).
	carolHome, xHome := filepath.Join(tccTempDir(t), "carol-data"), filepath.Join(tccTempDir(t), "x")
	for _, dir := range []string{carolHome, xHome} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sharedUID := []byte(strings.Replace(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array>
<dict>
<key>dsAttrTypeStandard:NFSHomeDirectory</key><array><string>/var/root</string></array>
<key>dsAttrTypeStandard:RecordName</key><array><string>root</string></array>
<key>dsAttrTypeStandard:UniqueID</key><array><string>0</string></array>
</dict>
<dict>
<key>dsAttrTypeStandard:NFSHomeDirectory</key><array><string>/Users/x</string></array>
<key>dsAttrTypeStandard:RecordName</key><array><string>backdoor</string><string>alias</string></array>
<key>dsAttrTypeStandard:UniqueID</key><array><string>0</string></array>
</dict>
</array></plist>`, "/Users/x", xHome, 1))
	origSystem, origHomes, origLookup := tccSystemPath, tccUserHomes, tccLookupID
	tccSystemPath = filepath.Join(tccTempDir(t), "TCC.db")
	// A UID lookup names every UID 0 record root.
	tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "root"}, nil }
	t.Cleanup(func() {
		tccSystemPath = origSystem
		tccUserHomes = origHomes
		tccLookupID = origLookup
	})

	tests := []struct {
		name       string
		homes      func() ([]userHome, []dsclDiscoveryIssue)
		home       string
		wantUID    uint64
		wantName   string
		wantKind   string
		wantErrSet bool
	}{
		{
			name: "record name, not home basename",
			homes: func() ([]userHome, []dsclDiscoveryIssue) {
				return []userHome{{Home: carolHome, UID: 1042, Username: "carol"}}, nil
			},
			home:     carolHome,
			wantUID:  1042,
			wantName: "carol",
			wantKind: "directory_services",
		},
		{
			name: "record without a name keeps UID and error",
			homes: func() ([]userHome, []dsclDiscoveryIssue) {
				return []userHome{{Home: carolHome, UID: 1042}}, nil
			},
			home:       carolHome,
			wantUID:    1042,
			wantName:   "",
			wantKind:   "unresolved",
			wantErrSet: true,
		},
		{
			name:     "records sharing a UID keep their own names",
			homes:    func() ([]userHome, []dsclDiscoveryIssue) { return parseDsclUsers(sharedUID) },
			home:     xHome,
			wantUID:  0,
			wantName: "backdoor",
			wantKind: "directory_services",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return tc.homes() }
			scopes, _ := tccGrantsModule{}.buildScopes(t.Context())
			i := slices.IndexFunc(scopes, func(s tccGrantsScope) bool { return s.path == filepath.Join(tc.home, userTCCPath) })
			if i < 0 {
				t.Fatalf("scopes = %+v, want one for %s", scopes, tc.home)
			}
			got := scopes[i]
			if got.uid != tc.wantUID {
				t.Errorf("uid = %d, want %d", got.uid, tc.wantUID)
			}
			if got.username != tc.wantName {
				t.Errorf("username = %q, want %q", got.username, tc.wantName)
			}
			if got.usernameKind != tc.wantKind {
				t.Errorf("usernameKind = %q, want %q", got.usernameKind, tc.wantKind)
			}
			if tc.wantErrSet != (got.usernameError != "") {
				t.Errorf("usernameError = %q, want set = %v", got.usernameError, tc.wantErrSet)
			}
			if got.username == "carol-data" {
				t.Error("username must never be fabricated from the home basename")
			}
		})
	}
}

func TestTCCPartialRecovery(t *testing.T) {
	dir := tccTempDir(t)
	dbPath := filepath.Join(dir, "TCC.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open fixture db: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close fixture database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE access (client TEXT, client_type INTEGER)`); err != nil {
		t.Fatalf("create access: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO access (client, client_type) VALUES ('/usr/bin/tool', 1)`); err != nil {
		t.Fatalf("insert access: %v", err)
	}
	// A legal-but-unusual column name (space, punctuation) must survive
	// verbatim as a record key: column names never enter SQL, so the table
	// stays fully readable.
	if _, err := db.Exec(`CREATE TABLE mdm_overrides ("bad col" TEXT, "weird;name" TEXT)`); err != nil {
		t.Fatalf("create mdm_overrides: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO mdm_overrides ("bad col", "weird;name") VALUES ('v1', 'v2')`); err != nil {
		t.Fatalf("insert mdm_overrides: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	m := tccGrantsModule{}
	stats := &tccGrantsStats{}
	var records []types.Record
	err = m.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccGrantsScope{kind: "user", path: dbPath, username: "fixture-user"},
		stats, func(rec types.Record) error {
			records = append(records, rec)
			return nil
		})
	if err != nil {
		t.Fatalf("collectScope: %v", err)
	}
	// Both tables stay readable; unusual column names survive verbatim.
	grants := tccRecords(records, "tcc_grant")
	if len(grants) != 2 {
		t.Fatalf("grant records = %d, want 2 (access row + mdm_overrides row)", len(grants))
	}
	var sawUnusual bool
	for _, rec := range grants {
		if rec.Data["table"] == "mdm_overrides" {
			cols := rec.Data["columns"].(map[string]any)
			if cols["bad col"] != "v1" || cols["weird;name"] != "v2" {
				t.Errorf("unusual columns = %v, want verbatim keys and values", cols)
			}
			sawUnusual = true
		}
	}
	if !sawUnusual {
		t.Error("mdm_overrides row with unusual columns must survive")
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 {
		t.Fatalf("scope outcomes = %d, want 1", len(outcomes))
	}
	if errs, _ := outcomes[0].Data["errors"].([]string); len(errs) != 0 {
		t.Errorf("outcome errors = %v, want none (unusual column names are not failures)", errs)
	}
}

func TestTCCGeneratedColumns(t *testing.T) {
	dir := tccTempDir(t)
	dbPath := filepath.Join(dir, "TCC.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open fixture db: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close fixture database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE access (client TEXT, client_type INTEGER, upper_client TEXT GENERATED ALWAYS AS (upper(client)) STORED)`); err != nil {
		t.Fatalf("create access with generated column: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO access (client, client_type) VALUES ('/usr/bin/tool', 1)`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	readDB, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=ro", dbPath))
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	t.Cleanup(func() { _ = readDB.Close() })
	var rows []map[string]any
	_, _, err = sqliteDynamicRows(t.Context(), readDB, "access", tccMaxRowsPerDatabase, func(row, _, _ map[string]any) error {
		rows = append(rows, row)
		return nil
	})
	if err != nil {
		t.Fatalf("sqliteDynamicRows: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	// PRAGMA table_info hides generated columns; SELECT * must capture them.
	if rows[0]["upper_client"] != "/USR/BIN/TOOL" {
		t.Errorf("generated column upper_client = %v, want /USR/BIN/TOOL (generated columns must be captured)", rows[0]["upper_client"])
	}
}

func TestTCCIntegrityRefusal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wantState string
		wantSHM   bool
		force     func(t *testing.T, component string, stagingDir string) (string, int64, error)
	}{
		{
			// A size change keeps the same file: a writer committed during
			// staging. The copy is kept and the scope is partial, never a
			// tampering refusal.
			name:      "sidecar size changes between observation and staging",
			wantState: tccScopePartial,
			force: func(t *testing.T, component string, stagingDir string) (string, int64, error) {
				pre := tccMustLstat(t, component)
				if strings.HasSuffix(component, "-wal") {
					if err := os.WriteFile(component, []byte("changed-wal-content-longer-than-before"), 0o600); err != nil {
						t.Fatalf("change observed WAL size: %v", err)
					}
				}
				return stageOneComponent(t.Context(), component, pre, stagingDir)
			},
		},
		{
			// A racing inode replacement is a different file: substitution.
			name:      "sidecar replaced between observation and staging",
			wantState: tccIntegrityRefused,
			force: func(t *testing.T, component string, stagingDir string) (string, int64, error) {
				pre := tccMustLstat(t, component)
				if strings.HasSuffix(component, "-wal") {
					if err := os.Remove(component); err != nil {
						t.Fatalf("remove observed WAL: %v", err)
					}
					if err := os.WriteFile(component, []byte("replacement-wal"), 0o600); err != nil {
						t.Fatalf("replace WAL: %v", err)
					}
				}
				return stageOneComponent(t.Context(), component, pre, stagingDir)
			},
		},
		{
			// A checkpoint can remove the WAL: the rest is staged and the
			// scope is partial.
			name:      "observed-present sidecar vanishes before staging",
			wantState: tccScopePartial,
			force: func(t *testing.T, component string, stagingDir string) (string, int64, error) {
				if strings.HasSuffix(component, "-wal") {
					return stageOneComponent(t.Context(), component, tccMustLstat(t, component), stagingDir)
				}
				// Remove the -wal after the earlier observation so
				// staging sees a present-then-vanished component.
				if strings.HasSuffix(component, ".db") {
					wal := component + "-wal"
					if err := os.Remove(wal); err != nil {
						t.Fatalf("remove wal: %v", err)
					}
				}
				return stageOneComponent(t.Context(), component, tccMustLstat(t, component), stagingDir)
			},
		},
		{
			// SQLite can create a sidecar after observation: the new bytes
			// may change the grants, so the scope is partial.
			name:      "observed-absent sidecar appears before staging",
			wantState: tccScopePartial,
			wantSHM:   true,
			force: func(t *testing.T, component string, stagingDir string) (string, int64, error) {
				if strings.HasSuffix(component, ".db") {
					if err := os.WriteFile(component+"-shm", []byte("shm-bytes"), 0o600); err != nil {
						t.Fatalf("create shm: %v", err)
					}
				}
				return stageOneComponent(t.Context(), component, tccMustLstat(t, component), stagingDir)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tccTempDir(t)
			dbPath := createTCCFixture(t, dir)
			// A real -wal sidecar exists so the observation sees it present.
			if err := os.WriteFile(dbPath+"-wal", []byte("wal-bytes"), 0o644); err != nil {
				t.Fatal(err)
			}

			origStage := tccStageComponent
			tccStageComponent = func(_ context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
				return tc.force(t, component, stagingDir)
			}
			t.Cleanup(func() { tccStageComponent = origStage })

			stats, records, err := collectTCCScope(t.Context(), dbPath)
			if err != nil {
				t.Fatalf("collectScope: %v", err)
			}
			// A refusal is a failed source; a torn copy that is kept is not.
			verifyTCCScopeEvidence(t, dbPath, tc.wantState == tccIntegrityRefused, stats, records)
			outcomes := tccRecords(records, "tcc_scope_outcome")
			if outcomes[0].Data["scope_state"] != tc.wantState {
				t.Fatalf("scope_state = %v, want %s", outcomes[0].Data["scope_state"], tc.wantState)
			}
			acq, _ := outcomes[0].Data["acquisition"].(map[string]any)
			grants := tccRecords(records, "tcc_grant")
			if tc.wantState == tccIntegrityRefused {
				if acq == nil || acq["staged_copy"] == true || acq["read_path"] != "refused" {
					t.Errorf("acquisition = %v, want refused without staged_copy", acq)
				}
				if len(grants) != 0 {
					t.Errorf("grant records = %d, want 0 for integrity-refused scope", len(grants))
				}
				return
			}
			if acq == nil || acq["changed_during_staging"] != true || acq["staged_copy"] != true {
				t.Errorf("acquisition = %v, want a staged copy marked changed_during_staging", acq)
			}
			if len(grants) != 2 {
				t.Errorf("grant records = %d, want 2 from the kept copy", len(grants))
			}
			if tc.wantSHM && acq["shm_present"] != true {
				t.Errorf("shm_present = %v, want true for an appeared -shm", acq["shm_present"])
			}
		})
	}
}

func tccMustLstat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	return fi
}

func TestTCCUnsupportedSchema(t *testing.T) {
	path := filepath.Join(tccTempDir(t), "TCC.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("open schema fixture: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close schema fixture: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE unrelated_table (k TEXT)`); err != nil {
		t.Fatalf("create unrelated table: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close schema fixture writer: %v", err)
	}

	rows, acq, err := (tccGrantsModule{}).queryTCCScope(
		t.Context(), tccGrantsScope{kind: "system", path: path},
		func(*tccGrantsAcquisition, string, map[string]any, map[string]any, map[string]any) error { return nil },
	)
	if err == nil || acq.FailurePhase != "schema" || len(rows) != 0 {
		t.Errorf("queryTCCScope(%q): rows=%d phase=%q err=%v, want 0/schema/non-nil",
			path, len(rows), acq.FailurePhase, err)
	}
}

// Home discovery becomes status evidence (ACQ-6): a home with no account is a
// home_without_account issue and accounts that are not homes are counted,
// neither setting partial; a failed directory service is a failed source with
// a collection_error record, and the run is partial but completes.
func TestTCCStreamRecordsDiscoveryIssues(t *testing.T) {
	unlisted := tccTempDir(t)
	for _, tc := range []struct {
		name         string
		homes        []userHome
		issues       []dsclDiscoveryIssue
		wantIssues   []map[string]any
		wantSkipped  int
		wantFailures []map[string]any // collection_error data, in order
	}{
		{
			name:  "home without account and skipped accounts",
			homes: []userHome{{Home: "relative-home", UID: 600}, {Home: unlisted, UID: 501}},
			issues: []dsclDiscoveryIssue{
				{Home: unlisted, UIDRaw: "501", Reason: "home_without_account"},
				{UIDRaw: "1002", Reason: "missing_home"},
				{Home: "/var/empty", UIDRaw: "-2", Reason: "var_empty_home"},
				{Home: "/Users/gone", UIDRaw: "505", Reason: "home_absent"},
				{Home: "var/relative-service", UIDRaw: "300", Reason: "relative_home"},
			},
			wantIssues: []map[string]any{{"kind": "home_without_account", "path": unlisted, "error": "no directory-service account publishes this home, directory owner uid 501"}},
			// missing_home, var_empty_home, home_absent, and both relative homes.
			wantSkipped: 5,
		},
		{
			name: "directory service failure",
			issues: []dsclDiscoveryIssue{
				{Reason: "dscl_exec_failed", ParseError: "exit status 23"},
			},
			wantFailures: []map[string]any{{"record_kind": "collection_error", "source": "dscl", "error": "exit status 23", "path": "/usr/bin/dscl"}},
		},
		{
			name:         "unreadable users directory",
			issues:       []dsclDiscoveryIssue{{Home: "/Users", Reason: "users_dir_unreadable", ParseError: "open /Users: permission denied"}},
			wantFailures: []map[string]any{{"record_kind": "collection_error", "source": "/Users", "error": "open /Users: permission denied", "path": "/Users"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), nil)
			origHomes, origLookup := tccUserHomes, tccLookupID
			t.Cleanup(func() { tccUserHomes, tccLookupID = origHomes, origLookup })
			tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return tc.homes, slices.Clone(tc.issues) }
			tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "owner-" + uid}, nil }

			records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
			if streamErr != nil {
				t.Fatalf("Stream error = %v", streamErr)
			}
			if err := statustest.Validate(records); err != nil {
				t.Errorf("Validate: %v", err)
			}
			statuses := tccRecords(records, "collection_status")
			if len(statuses) != 1 {
				t.Fatalf("status records = %d, want 1", len(statuses))
			}
			status := statuses[0].Data
			issues, _ := status["source_issues"].([]map[string]any)
			if len(issues) != len(tc.wantIssues) {
				t.Fatalf("source_issues = %v, want %v", issues, tc.wantIssues)
			}
			for i, want := range tc.wantIssues {
				if !maps.Equal(issues[i], want) {
					t.Errorf("source_issues[%d] = %v, want %v", i, issues[i], want)
				}
			}
			failures := tccRecords(records, "collection_error")
			sourceErrors, _ := status["source_errors"].(map[string]string)
			if len(failures) != len(tc.wantFailures) || len(sourceErrors) != len(tc.wantFailures) {
				t.Fatalf("collection_error records/source_errors = %v/%v, want %v", failures, sourceErrors, tc.wantFailures)
			}
			for i, want := range tc.wantFailures {
				if !maps.Equal(failures[i].Data, want) || sourceErrors[want["source"].(string)] != want["error"] {
					t.Errorf("collection_error[%d]/source_errors = %v/%v, want %v", i, failures[i].Data, sourceErrors, want)
				}
			}
			wantPartial := len(tc.wantFailures) > 0
			if status["accounts_excluded"] != tc.wantSkipped || status["partial"] != wantPartial || status["termination"] != "completed" {
				t.Errorf("accounts_skipped/partial/termination = %v/%v/%v, want %d/%v/completed", status["accounts_excluded"], status["partial"], status["termination"], tc.wantSkipped, wantPartial)
			}
			// A relative home never becomes a scope.
			for _, outcome := range tccRecords(records, "tcc_scope_outcome") {
				if path, _ := outcome.Data["path"].(string); !filepath.IsAbs(path) {
					t.Errorf("scope outcome for relative path %q, want none", path)
				}
			}
		})
	}
}

// Home discovery follows ACQ-6 from the dscl output and the users directory
// to the status record: user scopes with their account names, source issues,
// accounts_skipped, homes_skipped and partial. A path starts with U (the users
// directory, in its /private form), V (the same directory spelled under /var)
// or O (a directory outside it). An entry ending in "/" is a directory, one
// ending in "@" a symlink to a directory, any other a regular file. The
// account database's current user is the first record's account and first
// home unless a case names another.
func TestTCCHomeDiscovery(t *testing.T) {
	type dsclRecord struct {
		name, uid string
		homes     []string
	}
	for _, tc := range []struct {
		name             string
		entries          []string
		records          []dsclRecord
		dsclExit         string   // a non-zero exit fails the directory service
		currentUser      string   // "<home> <name> <uid>" from the account database, "-" for a failed lookup
		wantScopes       []string // "<home> <username>"
		wantIssues       []string // "<kind> <path>"
		wantAccounts     int
		wantHomesSkipped int
		wantPartial      bool
		wantDsclError    string
	}{
		{
			name:       "merged sources and first record name",
			entries:    []string{"U/alice/", "U/departed/", "O/bob/"},
			records:    []dsclRecord{{"alice", "501", []string{"U/alice"}}, {"bob", "502", []string{"O/bob"}}},
			wantScopes: []string{"U/alice alice", "O/bob bob", "U/departed "},
			// Collected without an account: an issue, not partial.
			wantIssues: []string{"home_without_account U/departed"},
		},
		{
			name:       "every home value, one per /private form",
			entries:    []string{"U/carol/", "O/carol2/"},
			records:    []dsclRecord{{"carol", "503", []string{"V/carol", "U/carol", "O/carol2"}}},
			wantScopes: []string{"V/carol carol", "O/carol2 carol"},
		},
		{
			name:    "accounts that are not homes",
			entries: []string{"U/alice/"},
			records: []dsclRecord{
				{"alice", "501", []string{"U/alice"}},
				{"nobody", "-2", []string{"/var/empty"}},
				{"_empty", "248", []string{"/private/var/empty"}},
				{"nohome", "1002", nil},
				{"_nohome", "250", nil},
				{"baduid", "not-a-uid", nil},
				{"devnull", "1003", []string{"/dev/null"}},
				{"ghost", "504", []string{"U/ghost"}},
				{"_ghost", "251", []string{"O/ghost"}},
			},
			wantScopes: []string{"U/alice alice"},
			// /var/empty in either spelling, no NFSHomeDirectory value, and a
			// home that does not exist are accounts_skipped. /dev/null is not
			// plausibly local, so discovery keeps it unchecked (D3) and the
			// no-follow walk refuses it before any database beneath it opens.
			wantIssues:   []string{"home_not_directory /dev/null"},
			wantAccounts: 7,
			wantPartial:  true,
		},
		{
			name:        "symlink and non-directory homes",
			entries:     []string{"U/alice/", "U/link@", "U/file"},
			records:     []dsclRecord{{"alice", "501", []string{"U/alice"}}, {"linked", "505", []string{"U/link"}}, {"filed", "506", []string{"U/file"}}, {"beneath", "509", []string{"U/link/home"}}},
			wantScopes:  []string{"U/alice alice"},
			wantIssues:  []string{"home_symlink U/link", "home_not_directory U/file", "home_unreadable U/link/home"},
			wantPartial: true,
		},
		{
			name:       "shared home kept as the lowest UniqueID",
			entries:    []string{"U/shared/"},
			records:    []dsclRecord{{"dave", "508", []string{"U/shared"}}, {"erin", "507", []string{"V/shared"}}},
			wantScopes: []string{"V/shared erin"},
			wantIssues: []string{"shared_home U/shared"},
		},
		{
			name:        "symlinked users entry",
			entries:     []string{"U/alice/", "U/other@"},
			records:     []dsclRecord{{"alice", "501", []string{"U/alice"}}},
			wantScopes:  []string{"U/alice alice"},
			wantIssues:  []string{"unlisted_home_symlink U/other"},
			wantPartial: true,
		},
		{
			// A signed UniqueID below the interactive range is a home named
			// by its record, not an unusable UID.
			name:       "service account is a home",
			entries:    []string{"U/alice/", "O/svc/"},
			records:    []dsclRecord{{"alice", "501", []string{"U/alice"}}, {"_svc", "+401", []string{"O/svc"}}},
			wantScopes: []string{"U/alice alice", "O/svc _svc"},
		},
		{
			name:             "users entries that are not homes",
			entries:          []string{"U/alice/", "U/Shared/", "U/.localized"},
			records:          []dsclRecord{{"alice", "501", []string{"U/alice"}}},
			wantScopes:       []string{"U/alice alice"},
			wantHomesSkipped: 2,
		},
		{
			// An empty directory service answered: every /Users home lacks an
			// account, dot-prefixed directories included.
			name:             "empty directory service keeps dot-prefixed directories",
			entries:          []string{"U/.hidden/", "U/Shared/", "U/.localized", "O/self/"},
			currentUser:      "O/self self 501",
			wantScopes:       []string{"U/.hidden ", "O/self self"},
			wantIssues:       []string{"home_without_account U/.hidden"},
			wantHomesSkipped: 2,
		},
		{
			// A failed directory service is a failed source: /Users homes
			// keep Username "" with no home_without_account issue, and only
			// the current user's home has a name, from the account database.
			name:          "directory service failure",
			entries:       []string{"U/alice/", "O/self/"},
			records:       []dsclRecord{{"alice", "501", []string{"U/alice"}}},
			dsclExit:      "23",
			currentUser:   "O/self self 502",
			wantScopes:    []string{"U/alice ", "O/self self"},
			wantPartial:   true,
			wantDsclError: "exit status 23",
		},
		{
			name:        "current user unavailable",
			entries:     []string{"U/alice/"},
			records:     []dsclRecord{{"alice", "501", []string{"U/alice"}}},
			currentUser: "-",
			wantScopes:  []string{"U/alice alice"},
			wantIssues:  []string{"current_user_unavailable "},
			wantPartial: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := tccTempDir(t)
			outside := tccTempDir(t)
			roots := map[string]string{"U": users, "V": tccVarSpelling(t, users), "O": outside}
			expand := func(path string) string {
				if prefix, rest, ok := strings.Cut(path, "/"); ok && roots[prefix] != "" {
					return roots[prefix] + "/" + rest
				}
				return path
			}
			for _, entry := range tc.entries {
				path := expand(strings.TrimRight(entry, "/@"))
				var err error
				switch {
				case strings.HasSuffix(entry, "/"):
					err = os.Mkdir(path, 0o700)
				case strings.HasSuffix(entry, "@"):
					err = os.Symlink(tccTempDir(t), path)
				default:
					err = os.WriteFile(path, nil, 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			records := []map[string]any{}
			for _, r := range tc.records {
				record := map[string]any{"dsAttrTypeStandard:RecordName": []string{r.name, r.name + "-alias"}, "dsAttrTypeStandard:UniqueID": []string{r.uid}}
				if r.homes != nil {
					var homes []string
					for _, home := range r.homes {
						homes = append(homes, expand(home))
					}
					record["dsAttrTypeStandard:NFSHomeDirectory"] = homes
				}
				records = append(records, record)
			}
			out, err := plist.Marshal(records, plist.XMLFormat)
			if err != nil {
				t.Fatal(err)
			}
			exit := tc.dsclExit
			if exit == "" {
				exit = "0"
			}

			withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), nil)
			oldCommand, oldDscl, oldFallback, oldUsersDir, oldLookup := homeDiscoveryCommand, homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir, tccLookupID
			t.Cleanup(func() {
				homeDiscoveryCommand, homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir, tccLookupID = oldCommand, oldDscl, oldFallback, oldUsersDir, oldLookup
			})
			homeDiscoveryCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1"; exit "$2"`, "dscl-fixture", string(out), exit)
			}
			homeDiscoveryDscl, homeDiscoveryUsersDir, tccUserHomes = dsclUsersDetailed, users, userHomes
			current := func() (*user.User, error) { return nil, errors.New("no current user") }
			if tc.currentUser != "-" {
				var home, name, uid string
				if tc.currentUser == "" {
					home, name, uid = tc.records[0].homes[0], tc.records[0].name, tc.records[0].uid
				} else if fields := strings.Fields(tc.currentUser); len(fields) == 3 {
					home, name, uid = fields[0], fields[1], fields[2]
				} else {
					t.Fatalf("currentUser = %q, want \"<home> <name> <uid>\"", tc.currentUser)
				}
				current = func() (*user.User, error) {
					return &user.User{Uid: uid, Username: name, HomeDir: expand(home)}, nil
				}
			}
			homeDiscoveryFallback = func() ([]userHome, []dsclDiscoveryIssue) {
				return filesystemHomesFallbackFrom(current, filepath.Join(outside, "absent-root"))
			}
			tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "owner-" + uid}, nil }

			recs, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
			if streamErr != nil {
				t.Fatalf("Stream error = %v", streamErr)
			}
			var scopes, wantScopes, issues, wantIssues []string
			for _, rec := range tccRecords(recs, "tcc_scope_outcome") {
				path, _ := rec.Data["path"].(string)
				if home, ok := strings.CutSuffix(path, "/"+userTCCPath); ok {
					username, _ := rec.Data["username"].(string)
					scopes = append(scopes, home+" "+username)
				}
			}
			for _, want := range tc.wantScopes {
				home, username, _ := strings.Cut(want, " ")
				wantScopes = append(wantScopes, expand(home)+" "+username)
			}
			statuses := tccRecords(recs, "collection_status")
			if len(statuses) != 1 {
				t.Fatalf("status records = %d, want 1", len(statuses))
			}
			status := statuses[0].Data
			listed, _ := status["source_issues"].([]map[string]any)
			for _, issue := range listed {
				kind, _ := issue["kind"].(string)
				path, _ := issue["path"].(string)
				issues = append(issues, kind+" "+path)
			}
			for _, want := range tc.wantIssues {
				kind, path, _ := strings.Cut(want, " ")
				wantIssues = append(wantIssues, kind+" "+expand(path))
			}
			slices.Sort(scopes)
			slices.Sort(wantScopes)
			slices.Sort(issues)
			slices.Sort(wantIssues)
			if !slices.Equal(scopes, wantScopes) {
				t.Errorf("user scopes = %q, want %q", scopes, wantScopes)
			}
			if !slices.Equal(issues, wantIssues) {
				t.Errorf("source_issues = %q, want %q", issues, wantIssues)
			}
			sourceErrors, _ := status["source_errors"].(map[string]string)
			dsclErr := sourceErrors["dscl"]
			if status["accounts_excluded"] != tc.wantAccounts || status["homes_excluded"] != tc.wantHomesSkipped || status["partial"] != tc.wantPartial || dsclErr != tc.wantDsclError {
				t.Errorf("accounts_skipped/homes_skipped/partial/source_errors[dscl] = %v/%v/%v/%q, want %d/%d/%v/%q",
					status["accounts_excluded"], status["homes_excluded"], status["partial"], dsclErr, tc.wantAccounts, tc.wantHomesSkipped, tc.wantPartial, tc.wantDsclError)
			}
		})
	}
}

func TestTCCScopeAccountProvenance(t *testing.T) {
	oldHomes, oldLookup := tccUserHomes, tccLookupID
	t.Cleanup(func() { tccUserHomes, tccLookupID = oldHomes, oldLookup })
	// A union home with Username "" is a filesystem-only home when discovery
	// reported it as home_without_account, or when the directory service
	// failed (no home_without_account issue is then emitted). Its UID is only
	// the observed directory owner, whatever UID discovery advertised. A
	// nameless home with neither is a directory-service record with no
	// RecordName value.
	for _, tc := range []struct {
		name, discovery, origin, username, kind, owner string
		uid                                            uint64
	}{
		{name: "filesystem home advertised root", discovery: "home_without_account", origin: "unlisted_home", kind: "directory_owner", owner: "owner", uid: 0},
		{name: "filesystem home advertised process", discovery: "home_without_account", origin: "unlisted_home", kind: "directory_owner", owner: "owner", uid: uint64(os.Getuid())},
		{name: "filesystem home advertised other", discovery: "home_without_account", origin: "unlisted_home", kind: "directory_owner", owner: "owner", uid: 1042},
		{name: "filesystem home mismatched advertised UID", discovery: "home_without_account", origin: "unlisted_home", kind: "directory_owner", owner: "owner", uid: uint64(os.Getuid()) + 1},
		{name: "filesystem home after a directory service failure", discovery: "dscl_exec_failed", origin: "unlisted_home", kind: "directory_owner", owner: "owner", uid: uint64(os.Getuid()) + 1},
		{name: "directory service", origin: "directory_services", username: "account", kind: "directory_services", uid: 501},
		// An account below the interactive UID range is a directory-service
		// home named by its own record, like any other.
		{name: "service account", origin: "directory_services", username: "account", kind: "directory_services", uid: 401},
		// The control: the record's UID stays, and no owner is looked up.
		{name: "nameless directory-service record", origin: "directory_services", kind: "unresolved", uid: 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := tccTempDir(t)
			wantUID := tc.uid
			if tc.discovery != "" {
				fi, err := os.Lstat(home)
				if err != nil {
					t.Fatal(err)
				}
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok {
					t.Fatalf("fixture ownership unavailable: %T", fi.Sys())
				}
				wantUID = uint64(st.Uid)
				if strings.Contains(tc.name, "mismatched") && wantUID == tc.uid {
					t.Fatal("fixture must advertise a different UID from its directory owner")
				}
			}
			tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
				homes := []userHome{{Home: home, UID: tc.uid, Username: tc.username}}
				switch tc.discovery {
				case "home_without_account":
					return homes, []dsclDiscoveryIssue{{Home: home, UIDRaw: strconv.FormatUint(tc.uid, 10), Reason: tc.discovery}}
				case "dscl_exec_failed":
					return homes, []dsclDiscoveryIssue{{Reason: tc.discovery, ParseError: "exit status 1"}}
				}
				return homes, nil
			}
			tccLookupID = func(uid string) (*user.User, error) {
				if tc.owner == "" && tc.username == "" {
					t.Errorf("lookup uid = %q, want no owner lookup for a directory-service record", uid)
				}
				if uid != strconv.FormatUint(wantUID, 10) {
					t.Fatalf("lookup uid = %q, want observed owner/account UID %d", uid, wantUID)
				}
				name := tc.username
				if name == "" {
					name = tc.owner
				}
				return &user.User{Uid: uid, Username: name}, nil
			}
			scopes, _ := (tccGrantsModule{}).buildScopes(t.Context())
			if len(scopes) != 2 {
				t.Fatalf("scopes = %+v, want system and fixture", scopes)
			}
			scope := scopes[1]
			var rec types.Record
			err := (tccGrantsModule{}).finishScope(time.Now(), collection.Snapshot{}, tccScopeOutcome{scope: scope, state: tccScopeAbsent}, &tccGrantsStats{}, func(r types.Record) error { rec = r; return nil })
			if err != nil {
				t.Fatal(err)
			}
			if rec.Username != tc.username || rec.Data["username"] != tc.username || rec.Data["scope_origin"] != tc.origin || rec.Data["username_kind"] != tc.kind {
				t.Errorf("identity = %q/%v, want username %q origin %q kind %q", rec.Username, rec.Data, tc.username, tc.origin, tc.kind)
			}
			if rec.Data["uid"] != wantUID {
				t.Errorf("uid = %v, want observed owner/account UID %d", rec.Data["uid"], wantUID)
			}
			if tc.owner != "" && rec.Data["directory_owner"] != tc.owner {
				t.Errorf("directory_owner = %v, want %q", rec.Data["directory_owner"], tc.owner)
			}
			if tc.owner == "" && rec.Data["directory_owner"] != nil {
				t.Errorf("account has unexpected owner: %v", rec.Data)
			}
			wantErr := ""
			if tc.kind == "unresolved" {
				wantErr = "the directory-service record has no RecordName value"
			}
			if got, _ := rec.Data["username_resolution_error"].(string); got != wantErr {
				t.Errorf("username_resolution_error = %q, want %q", got, wantErr)
			}
		})
	}
}

// A filesystem-only home whose owner cannot be observed keeps its scope,
// with the Lstat cause and no UID: an unknown owner never becomes uid 0.
func TestTCCFilesystemHomeOwnershipUnavailable(t *testing.T) {
	home := filepath.Join(tccTempDir(t), "missing-home")
	_, statErr := os.Lstat(home)
	if !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("fixture Lstat error = %v, want missing directory", statErr)
	}
	oldHomes, oldLookup := tccUserHomes, tccLookupID
	t.Cleanup(func() { tccUserHomes, tccLookupID = oldHomes, oldLookup })
	// After a dscl failure the union emits no home_without_account issue:
	// every nameless home is a filesystem home.
	tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: home, UID: 0}}, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "exit status 1"}}
	}
	tccLookupID = func(uid string) (*user.User, error) {
		t.Errorf("unavailable owner must not trigger UID lookup: %q", uid)
		return &user.User{Uid: uid, Username: "root"}, nil
	}
	scopes, issues := (tccGrantsModule{}).buildScopes(t.Context())
	if len(scopes) != 2 || scopes[1].path != filepath.Join(home, userTCCPath) {
		t.Fatalf("scopes = %+v, want unavailable-owner candidate path retained", scopes)
	}
	if len(issues) != 1 || issues[0].Reason != "dscl_exec_failed" {
		t.Fatalf("issues = %+v, want only the dscl failure, the Lstat cause stays on the scope", issues)
	}
	scope := scopes[1]
	var rec types.Record
	if err := (tccGrantsModule{}).finishScope(time.Now(), collection.Snapshot{}, tccScopeOutcome{scope: scope, state: tccScopeAbsent}, &tccGrantsStats{}, func(r types.Record) error { rec = r; return nil }); err != nil {
		t.Fatal(err)
	}
	if rec.SourcePath != scope.path || rec.Username != "" || rec.Data["username"] != "" || rec.Data["username_kind"] != "unresolved" || rec.Data["scope_origin"] != "unlisted_home" || rec.Data["uid"] != nil || rec.Data["directory_owner"] != nil || !strings.Contains(scope.usernameError, statErr.Error()) {
		t.Errorf("unavailable-owner scope = %+v, record = %+v", scope, rec)
	}
	// After the dscl failure the home is no issue (its Lstat cause stays on
	// the scope); the directory service is the failed source.
	discovery := classifyTCCDiscovery(scopes, issues)
	if len(discovery.issues) != 0 || len(discovery.failures) != 1 || discovery.failures[0].key != "dscl" || discovery.failures[0].err != "exit status 1" {
		t.Errorf("discovery = %+v, want no issue and one dscl failure", discovery)
	}
}

func TestTCCFallbackSymlinkHomeNotAcquired(t *testing.T) {
	usersDir, target := tccTempDir(t), tccTempDir(t)
	link := filepath.Join(usersDir, "departed")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dbDir := filepath.Join(target, filepath.Dir(userTCCPath))
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	createTCCFixture(t, dbDir)
	oldDscl, oldFallback, oldUsersDir := homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir
	oldHomes, oldSystem, oldStage, oldLookup := tccUserHomes, tccSystemPath, tccStageComponent, tccLookupID
	t.Cleanup(func() {
		homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir = oldDscl, oldFallback, oldUsersDir
		tccUserHomes, tccSystemPath, tccStageComponent, tccLookupID = oldHomes, oldSystem, oldStage, oldLookup
	})
	// Discovery lists only the fixture users directory, never the host /Users.
	homeDiscoveryUsersDir = usersDir
	homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return nil, nil }
	homeDiscoveryFallback = func() ([]userHome, []dsclDiscoveryIssue) { return []userHome{{Home: link, UID: 0}}, nil }
	tccUserHomes = userHomes
	tccSystemPath = filepath.Join(tccTempDir(t), "missing-system.db")
	tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "root"}, nil }
	tccStageComponent = func(context.Context, string, os.FileInfo, string) (string, int64, error) {
		t.Error("symlink-home target reached database staging")
		return "", 0, errors.New("unexpected target acquisition")
	}
	records, _, err := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
		t.Errorf("target grants acquired: %v", grants)
	}
	statuses := tccRecords(records, "collection_status")
	if len(statuses) != 1 {
		t.Fatalf("status records = %d, want 1", len(statuses))
	}
	issues, ok := statuses[0].Data["source_issues"].([]map[string]any)
	if !ok {
		t.Fatalf("durable discovery issues = %T, want issue list", statuses[0].Data["source_issues"])
	}
	// The home was not collected, so the run is partial.
	if statuses[0].Data["partial"] != true {
		t.Errorf("partial = %v, want true", statuses[0].Data["partial"])
	}
	for _, issue := range issues {
		if issue["path"] == link && issue["kind"] == "unlisted_home_symlink" {
			return
		}
	}
	t.Fatalf("no durable home-link refusal issue for fixture: %+v", issues)
}

// Every discovery issue that carries a home is examined as a user scope,
// an unusable UniqueID included; issue UIDs use the directory-service parser;
// a symlinked, unreadable or nonexistent home and /Users/Shared never
// become scopes.
func TestTCCIssueHomeScopes(t *testing.T) {
	oldHomes, oldLookup, oldUsersDir := tccUserHomes, tccLookupID, homeDiscoveryUsersDir
	t.Cleanup(func() { tccUserHomes, tccLookupID, homeDiscoveryUsersDir = oldHomes, oldLookup, oldUsersDir })
	tccLookupID = func(uid string) (*user.User, error) { return &user.User{Uid: uid, Username: "account-" + uid}, nil }
	usersDir := tccTempDir(t)
	homeDiscoveryUsersDir = usersDir
	home, shared, link := filepath.Join(usersDir, "bad"), filepath.Join(usersDir, "Shared"), filepath.Join(usersDir, "link")
	for _, dir := range []string{home, shared} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A home beneath a regular file fails the walk with ENOTDIR, not ENOENT.
	notDir := filepath.Join(usersDir, "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linkTarget := tccTempDir(t)
	if err := os.Symlink(linkTarget, link); err != nil {
		t.Fatal(err)
	}
	// The owner lookup never follows a symlinked ancestor.
	if err := os.Mkdir(filepath.Join(linkTarget, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(home)
	if err != nil {
		t.Fatal(err)
	}
	owner := "account-" + strconv.FormatUint(uint64(fi.Sys().(*syscall.Stat_t).Uid), 10)
	unusable := func(home string) dsclDiscoveryIssue {
		return dsclDiscoveryIssue{Home: home, UIDRaw: "not-a-uid", Reason: "unusable_uid", ParseError: "invalid syntax"}
	}
	noUserErr := errors.New("user lookup failed")
	for _, tc := range []struct {
		name            string
		homes           []userHome
		issues          []dsclDiscoveryIssue
		lookupErr       error
		want            []tccGrantsScope
		wantRefused     string // "<reason> <home>"
		wantErrorSubstr string
	}{
		{
			name:   "unusable uid home",
			issues: []dsclDiscoveryIssue{unusable(home)},
			want: []tccGrantsScope{{kind: "user", path: filepath.Join(home, userTCCPath), origin: "unusable_uid",
				usernameKind: "unresolved", usernameError: `the account is unknown: invalid syntax (UniqueID "not-a-uid")`, owner: owner}},
		},
		{name: "unusable uid symlinked home", issues: []dsclDiscoveryIssue{unusable(link)}, wantRefused: "home_symlink " + link},
		{name: "unusable uid nonexistent home", issues: []dsclDiscoveryIssue{unusable(filepath.Join(usersDir, "nonexistent"))}, wantRefused: "nonexistent_home " + filepath.Join(usersDir, "nonexistent")},
		{
			name:  "service account home",
			homes: []userHome{{Home: home, UID: 401, Username: "account-401"}},
			want: []tccGrantsScope{{kind: "user", path: filepath.Join(home, userTCCPath), origin: "directory_services",
				uid: 401, uidKnown: true, username: "account-401", usernameKind: "directory_services"}},
		},
		// Only an unusable-UID issue is examined as a scope: the
		// users_shared issue carries a home that is never a scope.
		{name: "users shared directory", issues: []dsclDiscoveryIssue{{Home: shared, Reason: "users_shared"}}},
		{
			name:            "unusable uid with owner lookup failure",
			issues:          []dsclDiscoveryIssue{unusable(home)},
			lookupErr:       noUserErr,
			want:            []tccGrantsScope{{kind: "user", path: filepath.Join(home, userTCCPath), origin: "unusable_uid", usernameKind: "unresolved"}},
			wantErrorSubstr: "directory owner uid",
		},
		{name: "unusable uid home beneath a symlink", issues: []dsclDiscoveryIssue{unusable(filepath.Join(link, "home"))}, wantRefused: "home_unreadable " + filepath.Join(link, "home")},
		{
			// A filesystem-only home gets the no-follow walk for its owner.
			name:            "home without account beneath a symlink",
			homes:           []userHome{{Home: filepath.Join(link, "home"), UID: 0}},
			issues:          []dsclDiscoveryIssue{{Home: filepath.Join(link, "home"), UIDRaw: "0", Reason: "home_without_account"}},
			want:            []tccGrantsScope{{kind: "user", path: filepath.Join(link, "home", userTCCPath), origin: "unlisted_home", usernameKind: "unresolved"}},
			wantErrorSubstr: "refuse implicit symlink traversal",
		},
		{name: "unusable uid with lstat failure", issues: []dsclDiscoveryIssue{unusable(filepath.Join(notDir, "home"))}, wantRefused: "home_unreadable " + filepath.Join(notDir, "home")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookupFn := tccLookupID
			if tc.lookupErr != nil {
				lookupFn = func(uid string) (*user.User, error) { return nil, tc.lookupErr }
			}
			tccLookupID = lookupFn
			tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return tc.homes, slices.Clone(tc.issues) }
			scopes, issues := (tccGrantsModule{}).buildScopes(t.Context())
			got := scopes[1:]

			// Check error substring if expected
			if tc.wantErrorSubstr != "" {
				if len(got) == 0 {
					t.Fatalf("user scopes is empty, want at least one scope with error substring %q", tc.wantErrorSubstr)
				}
				if !strings.Contains(got[0].usernameError, tc.wantErrorSubstr) {
					t.Errorf("usernameError = %q, want to contain %q", got[0].usernameError, tc.wantErrorSubstr)
				}
				// Every other field matches the wanted scope.
				if len(tc.want) > 0 {
					gotScope := got[0]
					gotScope.usernameError = ""
					if len(got) != len(tc.want) || gotScope != tc.want[0] {
						t.Errorf("user scopes = %+v, want %+v (usernameError aside)", got, tc.want)
					}
				}
			} else if !slices.Equal(got, tc.want) {
				t.Errorf("user scopes = %+v, want %+v", got, tc.want)
			}

			refused := slices.ContainsFunc(issues, func(issue dsclDiscoveryIssue) bool {
				return issue.Reason+" "+issue.Home == tc.wantRefused
			})
			if tc.wantRefused != "" && (!refused || len(got) != 0) {
				t.Errorf("scopes = %+v, issues = %+v, want no scope and the refusal %q", got, issues, tc.wantRefused)
			}
		})
	}
}

// The status record lists at most collection.MaxStatusIssues source issues
// and flags the omission.
// A full list alone does not set partial (OUT-4); an omitted issue that lost
// evidence still does.
func TestTCCStatusDiscoveryIssuesBounded(t *testing.T) {
	for _, tc := range []struct {
		issues, listed int
		truncated      bool
		lastLossy      bool
	}{
		{issues: collection.MaxStatusIssues, listed: collection.MaxStatusIssues},
		{issues: collection.MaxStatusIssues + 1, listed: collection.MaxStatusIssues, truncated: true},
		{issues: collection.MaxStatusIssues + 1, listed: collection.MaxStatusIssues, truncated: true, lastLossy: true},
	} {
		discovered := make([]tccSourceIssue, tc.issues)
		for i := range discovered {
			discovered[i] = tccSourceIssue{kind: "home_without_account", path: fmt.Sprintf("/Users/u%d", i), err: "no directory-service account publishes this home"}
		}
		if tc.lastLossy {
			// A symlinked home loses its database, so the issue sets partial.
			discovered[len(discovered)-1].kind = "home_symlink"
			discovered[len(discovered)-1].partial = true
		}
		status := tccTestStatus(time.Now(), collection.Snapshot{}, &tccGrantsStats{sourceIssues: discovered})
		listed, _ := status.Data["source_issues"].([]map[string]any)
		flag, flagged := status.Data["source_issues_truncated"]
		if len(listed) != tc.listed || flagged != tc.truncated || (flagged && flag != true) {
			t.Errorf("%d issues: listed %d, truncated %v (present %v); want %d, %v", tc.issues, len(listed), flag, flagged, tc.listed, tc.truncated)
		}
		if status.Data["partial"] != tc.lastLossy {
			t.Errorf("%d issues (last lossy %v): partial = %v, want %v", tc.issues, tc.lastLossy, status.Data["partial"], tc.lastLossy)
		}
	}
}

// A TEXT cell that is not valid UTF-8 keeps its exact bytes in the blob
// representation (hex, base64, length, digest) at any length instead of
// being replaced with U+FFFD at JSON encoding; valid text is unchanged.
func TestTCCInvalidUTF8TextKeepsBytes(t *testing.T) {
	long := append([]byte{0xFF}, []byte(strings.Repeat("a", tccGrantsBlobCap+904))...)
	grant := tccGrantForInserts(t,
		`ALTER TABLE access ADD COLUMN bad TEXT`,
		`ALTER TABLE access ADD COLUMN bad_long TEXT`,
		`ALTER TABLE access ADD COLUMN good TEXT`,
		`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, bad, bad_long, good) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, CAST(x'FF41FE' AS TEXT), CAST(x'`+hex.EncodeToString(long)+`' AS TEXT), 'ok €')`,
	)
	line, err := grant.JSONLine()
	if err != nil {
		t.Fatalf("JSONLine() error = %v", err)
	}
	var decoded struct {
		Data struct {
			Columns map[string]any `json:"columns"`
		} `json:"data"`
	}
	if err := json.Unmarshal(line, &decoded); err != nil {
		t.Fatalf("decode encoded grant: %v", err)
	}
	columns := decoded.Data.Columns
	if columns["good"] != "ok €" {
		t.Errorf("valid text cell = %#v, want it unchanged", columns["good"])
	}
	for _, tc := range []struct {
		column    string
		source    []byte
		truncated bool
	}{
		{"bad", []byte{0xFF, 0x41, 0xFE}, false},
		{"bad_long", long, true},
	} {
		cell, ok := columns[tc.column].(map[string]any)
		if !ok {
			t.Errorf("%s cell = %#v, want the byte-preserving representation", tc.column, columns[tc.column])
			continue
		}
		retained := tc.source[:min(len(tc.source), tccGrantsBlobCap)]
		gotBytes, hexErr := hex.DecodeString(fmt.Sprint(cell["hex"]))
		b64Bytes, b64Err := base64.StdEncoding.DecodeString(fmt.Sprint(cell["base64"]))
		if hexErr != nil || b64Err != nil || string(gotBytes) != string(retained) || string(b64Bytes) != string(retained) {
			t.Errorf("%s retained bytes hex/base64 = %x/%x (errors %v/%v), want %x", tc.column, gotBytes, b64Bytes, hexErr, b64Err, retained)
		}
		sum := sha256.Sum256(tc.source)
		if cell["length"] != float64(len(tc.source)) || cell["truncated"] != tc.truncated || cell["sha256"] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s length/truncated/sha256 = %v/%v/%v, want %d/%v/%s", tc.column, cell["length"], cell["truncated"], cell["sha256"], len(tc.source), tc.truncated, hex.EncodeToString(sum[:]))
		}
	}
}

// tccTestStatus builds the status record for stats as Finish writes it at
// the end of a run that completed.
func tccTestStatus(at time.Time, snapshot collection.Snapshot, stats *tccGrantsStats) types.Record {
	var rec types.Record
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      tccGrantsModuleName,
		Category:    tccGrantsCategory,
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
func newTCCTestStats(fn func(types.Record) error) *tccGrantsStats {
	return &tccGrantsStats{st: collection.NewStatus(collection.StatusEnvelope{
		Module:     tccGrantsModuleName,
		Category:   tccGrantsCategory,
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

// TestTCCGrantsUserDatabaseFailureKeepsTheAccount checks R10 and R14: the
// collection_error record of a user database that failed keeps the account
// of the database as its username.
func TestTCCGrantsUserDatabaseFailureKeepsTheAccount(t *testing.T) {
	dbPath := filepath.Join(tccTempDir(t), "TCC.db")
	if err := os.WriteFile(dbPath, []byte("this is not a sqlite database at all"), 0o644); err != nil {
		t.Fatalf("write user database: %v", err)
	}
	var records []types.Record
	scope := tccGrantsScope{kind: "user", path: dbPath, uid: 501, uidKnown: true, username: "alice", usernameKind: "directory_services"}
	if err := (tccGrantsModule{}).collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{}, scope,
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

// tccStreamSystemScope collects only a system-scope fixture database.
func tccStreamSystemScope(t *testing.T, dbPath string) []types.Record {
	t.Helper()
	withTCCSeams(t, dbPath, nil)
	records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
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
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), tc.insert))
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
	))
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
		if len(line) > recordcap.MaxEncodedBytes {
			t.Errorf("grant %d: encoded size = %d, want <= %d", i, len(line), recordcap.MaxEncodedBytes)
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
	))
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
		tccGrantsAcquisition{}, tccGrantsScope{kind: "system"})
	if len(outcome.errors) != 1 || len(outcome.errors[0]) > 2*recordcap.PreviewBytes || !strings.HasSuffix(outcome.errors[0], " (1048576 bytes): disk I/O error") {
		t.Errorf("table error = %d bytes, want at most %d ending with the byte length and error",
			len(strings.Join(outcome.errors, "")), 2*recordcap.PreviewBytes)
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
		err := tccGrantsModule{}.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
			tccGrantsScope{kind: "system", path: dbPath}, newTCCTestStats(tccAppendTo(&records)),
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
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), inserts...))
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
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), inserts...))
	for _, kind := range []string{"tcc_grant", "tcc_scope_outcome"} {
		recs := tccRecords(records, kind)
		if len(recs) != 1 {
			t.Fatalf("%s records = %d, want 1", kind, len(recs))
		}
		line, err := recs[0].JSONLine()
		if err != nil || len(line) > recordcap.MaxEncodedBytes {
			t.Errorf("%s: encoded size = %d (err %v), want <= %d", kind, len(line), err, recordcap.MaxEncodedBytes)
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
			_, acq, readErr := tccGrantsModule{}.queryTCCScope(t.Context(), tccGrantsScope{kind: "system", path: dbPath}, func(*tccGrantsAcquisition, string, map[string]any, map[string]any, map[string]any) error { return nil })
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
	records := tccStreamSystemScope(t, dbPath)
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
	scopes, _ := tccGrantsModule{}.buildScopes(t.Context())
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
		scope                  tccGrantsScope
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
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), tc.inserts...))
			grants := tccRecords(records, "tcc_grant")
			if len(grants) != 1 {
				t.Fatalf("tcc_grant records = %d, want 1", len(grants))
			}
			line, err := grants[0].JSONLine()
			if err != nil || len(line) > recordcap.MaxEncodedBytes {
				t.Errorf("encoded size = %d (err %v), want <= %d", len(line), err, recordcap.MaxEncodedBytes)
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
		if err := (tccGrantsModule{}).collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
			tccGrantsScope{kind: "system", path: dbPath}, newTCCTestStats(tccAppendTo(&records)),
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
	scopes, issues := tccGrantsModule{}.buildScopes(t.Context())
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
	status := tccTestStatus(time.Now(), collection.Snapshot{}, &tccGrantsStats{sourceIssues: discovery.issues})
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
	records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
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

func tccGrantForInserts(t *testing.T, inserts ...string) types.Record {
	t.Helper()
	records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t), inserts...))
	grants := tccRecords(records, "tcc_grant")
	if len(grants) != 1 {
		t.Fatalf("tcc_grant records = %d, want 1", len(grants))
	}
	if line, err := grants[0].JSONLine(); err != nil || len(line) > recordcap.MaxEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, recordcap.MaxEncodedBytes)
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
	if value, _ := client["value"].(string); len(value) != tccGrantsBlobCap-1 || !utf8.ValidString(value) || client["length"] != 12<<10 || client["truncated"] != true || client["sha256"] == nil {
		t.Errorf("client cell = length %v truncated %v sha256 set %v value %d bytes, want a valid-UTF-8 prefix of %d bytes", client["length"], client["truncated"], client["sha256"] != nil, len(client["value"].(string)), tccGrantsBlobCap-1)
	}
	for key := range columns {
		if len(key) > tccGrantsBlobCap+128 {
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
			records := tccStreamSystemScope(t, tccWideAccessFixture(t, columns))
			for _, rec := range records {
				if line, err := rec.JSONLine(); err != nil || len(line) > recordcap.MaxEncodedBytes {
					t.Errorf("%s encoded size = %d (err %v), want <= %d", tccKinds([]types.Record{rec})[0], len(line), err, recordcap.MaxEncodedBytes)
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
	records := tccStreamSystemScope(t, dbPath)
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
	// Stream directly with a sink that keeps nothing: streamTCCGrants retains
	// every record, which would measure the harness, not the module.
	m := tccGrantsModule{}
	run := newTCCGrantsRun(t)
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
	))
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
		{"at the cap", tccGrantsBlobCap, false},
		{"one over the cap", tccGrantsBlobCap + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
				`INSERT INTO access VALUES ('kTCCServiceCamera', '`+strings.Repeat("a", tc.size)+`', 0, 2, 0, 1700000000)`,
			))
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
	_, _, streamErr := streamTCCGrants(t, t.Context(), func(rec types.Record) error {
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
	records, _, _ := streamTCCGrants(t, ctx, func(rec types.Record) error {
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
	}, tccGrantsAcquisition{ChangedDuringStaging: true}, tccGrantsScope{kind: "system"})
	if failed != 1 || recovered != 4097 || outcome.tablesRead != 1 || outcome.rowsSkipped != 906 {
		t.Errorf("failed/recovered/tablesRead/rowsSkipped = %d/%d/%d/%d, want 1/4097/1/906", failed, recovered, outcome.tablesRead, outcome.rowsSkipped)
	}
	want := []string{"table policies: disk I/O error", "a component changed during staging, so the staged copy may be torn", "906 rows past the 4096-row limit were not emitted"}
	if !slices.Equal(outcome.errors, want) {
		t.Errorf("errors = %q, want %q", outcome.errors, want)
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
			))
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
	))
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
		stats := &tccGrantsStats{sourceIssues: []tccSourceIssue{
			{kind: "unusable_uid", path: values["path"], err: values["error"], partial: true},
			{kind: "home_without_account", path: "/Users/short", err: "no directory-service account publishes this home"},
		}}
		status := tccTestStatus(time.Now(), collection.Snapshot{}, stats)
		line, err := status.JSONLine()
		if err != nil || len(line) > recordcap.MaxEncodedBytes {
			t.Fatalf("status record: %d bytes, error %v, want <= %d", len(line), err, recordcap.MaxEncodedBytes)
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
		status := tccTestStatus(time.Now(), collection.Snapshot{}, &tccGrantsStats{sourceIssues: issues})
		line, err := status.JSONLine()
		if err != nil || len(line) > recordcap.MaxEncodedBytes {
			t.Fatalf("status record: %d bytes, error %v, want <= %d", len(line), err, recordcap.MaxEncodedBytes)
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
	err := tccGrantsModule{}.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccGrantsScope{kind: "user", path: path, username: "fixture-user"},
		newTCCTestStats(tccAppendTo(&records)), tccAppendTo(&records))
	if err != nil {
		t.Fatalf("collectScope error = %v", err)
	}
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if len(outcomes) != 1 {
		t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
	}
	line, err := outcomes[0].JSONLine()
	if err != nil || len(line) > recordcap.MaxEncodedBytes {
		t.Fatalf("outcome record: %d bytes, error %v, want <= %d", len(line), err, recordcap.MaxEncodedBytes)
	}
	if len(outcomes[0].SourcePath) > recordcap.PreviewBytes {
		t.Errorf("envelope source path = %d bytes, want <= %d", len(outcomes[0].SourcePath), recordcap.PreviewBytes)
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
	err := tccGrantsModule{}.collectScope(ctx, time.Now().UTC(), collection.Snapshot{},
		tccGrantsScope{kind: "system", path: dbPath}, newTCCTestStats(tccAppendTo(&records)),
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

// A row record whose source_metadata path is huge (a long directory-service
// home) still fits the record guard.
func TestTCCRowRecordBoundsSourceMetadataPath(t *testing.T) {
	path := "/" + strings.Repeat("d", 1<<20) + "/Library/Application Support/com.apple.TCC/TCC.db"
	rec := newRecord(tccGrantsModuleName, tccGrantsCategory, "kangal", time.Time{}, time.Time{},
		"desc", "/x", "host", "alice", map[string]any{
			"evidence_kind":   "tcc_grant",
			"columns":         map[string]any{"service": "kTCCServiceCamera"},
			"source_metadata": map[string]any{"path": path, "size": 4096},
		})
	recordcap.Cap(&rec, tccRowNestedFields...)
	if line, err := rec.JSONLine(); err != nil || len(line) > recordcap.MaxEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, recordcap.MaxEncodedBytes)
	}
	if rec.Data["evidence_partial"] != true {
		t.Errorf("evidence_partial = %v, want true", rec.Data["evidence_partial"])
	}
}

// The status record keeps every failed source and its full text, and it is
// partial. Finish keeps the record under the output limit by dropping
// issues only; the output writer splits a record that is still too large.
func TestTCCStatusRecordKeepsFailedSources(t *testing.T) {
	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T)
		wantState   string // the last scope outcome's state, when checked
		wantPartial bool
		wantKeyLen  int // length of the single source_errors key, when checked
	}{
		{
			// A directory-service home that fails the walk is a source issue
			// (ACQ-6), so the long path is the database's own.
			name: "blocked scope under a 1 MiB path",
			setup: func(t *testing.T) {
				withTCCSeams(t, "/"+strings.Repeat("h", 1<<20), nil)
			},
			wantState:   tccScopeBlocked,
			wantPartial: true,
			wantKeyLen:  1 + 1<<20,
		},
		{
			name: "every table fails, one under a long name",
			setup: func(t *testing.T) {
				withTCCSeams(t, createTCCRowsFixture(t, tccTempDir(t),
					fmt.Sprintf(`ALTER TABLE access ADD COLUMN big BLOB AS (zeroblob(%d)) VIRTUAL`, tccMaxComponentBytes+1),
					`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified) VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
					`CREATE TABLE "`+strings.Repeat("t", 1<<20)+`" (k TEXT)`,
				), nil)
			},
			wantState:   tccScopeMalformed,
			wantPartial: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
			if streamErr != nil {
				t.Fatalf("Stream error = %v", streamErr)
			}
			if outcomes := tccRecords(records, "tcc_scope_outcome"); tc.wantState != "" && outcomes[len(outcomes)-1].Data["scope_state"] != tc.wantState {
				t.Fatalf("scope_state = %v, want %q", outcomes[len(outcomes)-1].Data["scope_state"], tc.wantState)
			}
			status := records[len(records)-1]
			if status.Data["partial"] != tc.wantPartial {
				t.Errorf("status partial = %v, want %v", status.Data["partial"], tc.wantPartial)
			}
			if _, capped := status.Data["size_capped_fields"]; capped {
				t.Errorf("status size_capped_fields = %v, want absent (never drop data)", status.Data["size_capped_fields"])
			}
			if tc.wantKeyLen > 0 {
				errs, _ := status.Data["source_errors"].(map[string]string)
				if len(errs) != 1 {
					t.Fatalf("source_errors entries = %d, want 1", len(errs))
				}
				for key, text := range errs {
					if len(key) != tc.wantKeyLen || text == "" {
						t.Errorf("source_errors key length/text empty = %d/%v, want %d/false", len(key), text == "", tc.wantKeyLen)
					}
				}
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
	stats := &tccGrantsStats{}
	var records []types.Record
	err := tccGrantsModule{}.collectScope(ctx, time.Now().UTC(), collection.Snapshot{},
		tccGrantsScope{kind: "system", path: dbPath}, stats,
		func(rec types.Record) error { records = append(records, rec); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("collectScope error = %v, want context.Canceled", err)
	}
	if outcomes := tccRecords(records, "tcc_scope_outcome"); len(outcomes) != 1 || outcomes[0].Data["scope_state"] != tccScopeInterrupted {
		t.Fatalf("scope outcomes = %v, want one interrupted", outcomes)
	}
	if errs := tccRecords(records, "collection_error"); len(errs) != 0 {
		t.Errorf("collection_error records = %v, want none", errs)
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
	if _, _, err := streamTCCGrants(t, full, accept); err != nil {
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
		records, _, err := streamTCCGrants(t, ctx, accept)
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
	records := tccStreamSystemScope(t, dbPath)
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
		{"at the cap", tccGrantsBlobCap, false},
		{"one over the cap", tccGrantsBlobCap + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.Repeat("c", tc.size)
			records := tccStreamSystemScope(t, createTCCRowsFixture(t, tccTempDir(t),
				`ALTER TABLE access ADD COLUMN "`+name+`" TEXT`,
				`INSERT INTO access (service, client, client_type, auth_value, flags, last_modified, "`+name+`") VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000, 'v')`,
			))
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

// tccGrantsKeyLabel identifies a column key in a failure message by its length
// and its last bytes, so a key of about 4 KB does not flood the output.
func tccGrantsKeyLabel(key string) string {
	return fmt.Sprintf("%d-byte key ending %q", len(key), key[max(len(key)-16, 0):])
}

// A column name whose key form is shortened or digested, beside valid
// columns named exactly that generated key and its numbered forms, must keep
// every cell: each real column keeps its exact name and the unusual one gets
// the lowest free numbered key, in either column order.
func TestTCCGrantsDistinctColumnKeys(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unusual string
		// taken is the number of real columns named crafted, crafted [1],
		// and so on; the unusual column's key must be crafted [taken].
		taken int
	}{
		{name: "long name", unusual: strings.Repeat("l", tccGrantsBlobCap+17), taken: 1},
		{name: "long name beside [1]", unusual: strings.Repeat("l", tccGrantsBlobCap+17), taken: 2},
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
					t.Fatalf("tccColumnKey(%s) changes the name; the real column name must stay an unchanged key", tccGrantsKeyLabel(real))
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
					))
					grants := tccRecords(records, "tcc_grant")
					if len(grants) != 1 {
						t.Fatalf("tcc_grant records = %d, want 1", len(grants))
					}
					columns, _ := grants[0].Data["columns"].(map[string]any)
					for i, real := range realNames {
						if want := fmt.Sprintf("real-value-%d", i); columns[real] != want {
							t.Errorf("columns[%s] = %v, want %s (a real column keeps its value)", tccGrantsKeyLabel(real), columns[real], want)
						}
					}
					if columns[wantKey] != "unusual-value" {
						t.Errorf("columns[%s] = %v, want unusual-value (the unusual name needs its own key)", tccGrantsKeyLabel(wantKey), columns[wantKey])
					}
					columnNames, _ := grants[0].Data["column_names_base64"].(map[string]any)
					if got, want := columnNames[wantKey], base64.StdEncoding.EncodeToString([]byte(tc.unusual)); got != want {
						t.Errorf("column_names_base64[%s] = %v, want %v (the base64 of the original name)", tccGrantsKeyLabel(wantKey), got, want)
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
func TestTCCGrantsStagingParentIgnoresTMPDIR(t *testing.T) {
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
	records := tccStreamSystemScope(t, dbPath)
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
// root-only row of TestTCCGrantsStagingParentVerified cannot reach there.
func TestTCCGrantsParentTrusted(t *testing.T) {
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
			if got := tccGrantsParentTrusted(tc.mode, tc.uid); got != tc.want {
				t.Errorf("tccGrantsParentTrusted(%v, %d) = %v, want %v", tc.mode, tc.uid, got, tc.want)
			}
		})
	}
}

// A staging parent that is a symlink, that root does not own, or that is
// group- or world-writable without the sticky bit lets a non-root user swap
// the staging directory, so the module refuses to stage under it: the scope
// outcome carries the copy error and no grant is read, through the staged
// copy or the live source.
func TestTCCGrantsStagingParentVerified(t *testing.T) {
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
			orig := tccGrantsStagingParent
			tccGrantsStagingParent = tc.parent(t, dir)
			t.Cleanup(func() { tccGrantsStagingParent = orig })
			records := tccStreamSystemScope(t, dbPath)
			if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
				t.Errorf("tcc_grant records = %d, want 0 (an unverified parent must not host staging)", len(grants))
			}
			outcomes := tccRecords(records, "tcc_scope_outcome")
			if len(outcomes) != 1 {
				t.Fatalf("tcc_scope_outcome records = %d, want 1", len(outcomes))
			}
			acq, _ := outcomes[0].Data["acquisition"].(map[string]any)
			copyError, _ := acq["copy_error"].(string)
			parentInfo := tccMustLstat(t, tccGrantsStagingParent)
			stat, ok := parentInfo.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatalf("Lstat(%q).Sys() = %T, want *syscall.Stat_t", tccGrantsStagingParent, parentInfo.Sys())
			}
			want := fmt.Sprintf("the module cannot use the staging parent %s (mode %s, owner uid %d): the parent must be a directory, not a symlink, with owner uid 0, and with the sticky bit or with no write permission for group and others",
				tccGrantsStagingParent, parentInfo.Mode(), stat.Uid)
			if copyError != want {
				t.Errorf("acquisition copy_error = %q, want %q", copyError, want)
			}
			if acq["failure_phase"] != "stage" {
				t.Errorf("acquisition failure_phase = %v, want stage", acq["failure_phase"])
			}
			if acq["staged_copy"] != false {
				t.Errorf("acquisition staged_copy = %v, want false", acq["staged_copy"])
			}
			entries, err := os.ReadDir(tccGrantsStagingParent)
			if err != nil {
				t.Fatalf("ReadDir(%q) error = %v", tccGrantsStagingParent, err)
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

// tccStartedAt is the run snapshot time: every record's Collected equals it (OUT-1).
var tccStartedAt = time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC)

// newTCCGrantsRun builds the run from the module's exact Plan() (TEST-2). The
// module declares no Unified Log interest, so the run has no handle.
func newTCCGrantsRun(t *testing.T) *collection.Run {
	t.Helper()
	m := tccGrantsModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans(%q) error = %v", m.Name(), err)
	}
	snapshot := collection.NewSnapshot("test", tccStartedAt, "test-host")
	return collection.NewRun(snapshot, plans)
}

// streamTCCGrants runs one Stream over a captured callback (the TEST-2 sink),
// returning the captured records, how many callback invocations were
// accepted, and the stream error.
func streamTCCGrants(t *testing.T, ctx context.Context, fn func(rec types.Record) error) ([]types.Record, int, error) {
	t.Helper()
	run := newTCCGrantsRun(t)

	var records []types.Record
	accepted := 0
	streamErr := tccGrantsModule{}.Stream(ctx, run, func(rec types.Record) error {
		records = append(records, rec)
		if err := fn(rec); err != nil {
			return err
		}
		accepted++
		return nil
	})
	return records, accepted, streamErr
}

func tccRecords(records []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, rec := range records {
		if k, _ := rec.Data["evidence_kind"].(string); k == kind {
			out = append(out, rec)
		} else if rk, _ := rec.Data["record_kind"].(string); rk == kind {
			out = append(out, rec)
		}
	}
	return out
}

// tccKinds lists each record's kind: its evidence_kind or record_kind.
func tccKinds(records []types.Record) []string {
	kinds := make([]string, 0, len(records))
	for _, rec := range records {
		kind, _ := rec.Data["evidence_kind"].(string)
		if kind == "" {
			kind, _ = rec.Data["record_kind"].(string)
		}
		kinds = append(kinds, kind)
	}
	return kinds
}

// TestTCCGrantsStopsAfterCallbackRejection checks that a rejected record stops
// the stream with exact callback counts, for grants and scope outcomes.
func TestTCCGrantsStopsAfterCallbackRejection(t *testing.T) {
	for _, site := range []string{"scope grant", "scope outcome"} {
		for _, mode := range []string{"ordinary", "cancelled", "custom cause with ctx error", "custom cause rejection", "ordinary with cancellation"} {
			t.Run(site+"/"+mode, func(t *testing.T) {
				systemDir, homes := tccFixtureHomes(t)
				systemPath := filepath.Join(systemDir, "TCC.db")
				if site == "scope outcome" {
					systemPath = filepath.Join(tccTempDir(t), "absent.db")
				}
				withTCCSeams(t, systemPath, homes)
				ctx, cancel := context.WithCancelCause(t.Context())
				t.Cleanup(func() { cancel(nil) })
				sinkErr := errors.New("sink closed")
				var cause error
				switch mode {
				case "cancelled":
					cause = context.Canceled
					sinkErr = context.Canceled
				case "custom cause with ctx error":
					cause = errors.New("operator stop")
					sinkErr = context.Canceled
				case "custom cause rejection":
					cause = errors.New("operator stop")
					sinkErr = cause
				case "ordinary with cancellation":
					cause = errors.New("operator stop")
				}
				wantKind := "tcc_grant"
				if site == "scope outcome" {
					wantKind = "tcc_scope_outcome"
				}
				calls, afterRejection := 0, 0
				rejected := false
				records, accepted, streamErr := streamTCCGrants(t, ctx, func(rec types.Record) error {
					calls++
					if rejected {
						afterRejection++
					}
					if calls == 1 && rec.Data["evidence_kind"] != wantKind {
						t.Errorf("first callback kind = %v, want %s", rec.Data["evidence_kind"], wantKind)
					}
					if cause != nil {
						cancel(cause)
					}
					rejected = true
					return sinkErr
				})
				if calls != 1 || afterRejection != 0 || accepted != 0 {
					t.Errorf("calls/after rejection/accepted = %d/%d/%d, want 1/0/0", calls, afterRejection, accepted)
				}
				// Live: an error that wraps the callback error, with no
				// internal wrapper. Cancelled: the cause.
				if cause == nil && !errors.Is(streamErr, sinkErr) {
					t.Errorf("Stream error = %v, want callback error %v", streamErr, sinkErr)
				}
				if cause != nil && streamErr != cause {
					t.Errorf("Stream error = %v, want exactly cancellation cause %v", streamErr, cause)
				}
				if statuses := tccRecords(records, "collection_status"); len(statuses) != 0 {
					t.Errorf("status attempts after rejection = %d, want 0", len(statuses))
				}
			})
		}
	}
}

// A pre-cancelled run starts no source work and ends in one cancelled status.
func TestTCCGrantsPreCancelledStatusAttempt(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprintf("reject=%t", reject), func(t *testing.T) {
			systemDir, homes := tccFixtureHomes(t)
			withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
			tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
				t.Error("home discovery ran after cancellation")
				return homes, nil
			}
			origStage := tccStageComponent
			tccStageComponent = func(ctx context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
				t.Error("database staging ran after cancellation")
				return origStage(ctx, component, fi, stagingDir)
			}
			t.Cleanup(func() { tccStageComponent = origStage })
			ctx, cancel := context.WithCancelCause(t.Context())
			cause := errors.New("stopped before stream")
			cancel(cause)
			calls, afterRejection := 0, 0
			rejected := false
			records, accepted, streamErr := streamTCCGrants(t, ctx, func(types.Record) error {
				calls++
				if rejected {
					afterRejection++
				}
				if reject {
					rejected = true
					return ctx.Err()
				}
				return nil
			})
			wantAccepted := 1
			if reject {
				wantAccepted = 0
			}
			if streamErr != cause {
				t.Errorf("Stream error = %v, want exactly the custom cancellation cause", streamErr)
			}
			statuses := tccRecords(records, "collection_status")
			if calls != 1 || afterRejection != 0 || accepted != wantAccepted || len(statuses) != 1 {
				t.Fatalf("calls/after rejection/accepted/records = %d/%d/%d/%v, want one status attempt", calls, afterRejection, accepted, records)
			}
			if statuses[0].Data["termination"] != "cancelled" {
				t.Errorf("termination = %v, want cancelled", statuses[0].Data["termination"])
			}
		})
	}
}

func TestTCCGrantsPlan(t *testing.T) {
	got := tccGrantsModule{}.Plan()
	// The module reads no Unified Log: the plan declares no interest.
	if !reflect.DeepEqual(got, collection.ModulePlan{}) || len(got.UnifiedLog) != 0 {
		t.Errorf("Plan() = %+v, want an empty plan", got)
	}
}

// emptyTCCGrantsRun points the module at a system database that does not
// exist and at no user home.
func emptyTCCGrantsRun(t *testing.T) *collection.Run {
	t.Helper()
	withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), nil)
	return newTCCGrantsRun(t)
}

func TestTCCGrantsStatusContract(t *testing.T) {
	status := statustest.Completed(t, "tcc_grants", tccGrantsModule{}, emptyTCCGrantsRun(t))
	if status.Data["partial"] != false {
		t.Errorf("empty run partial = %v, want false (status %#v)", status.Data["partial"], status.Data)
	}
	statustest.SinkFailure(t, tccGrantsModule{}, emptyTCCGrantsRun(t), 1)
}

// TestTCCGrantsKeepsTheCustomCancelCause checks R12: a run stopped with a
// custom cancel cause keeps the cause in source_errors["context"].
func TestTCCGrantsKeepsTheCustomCancelCause(t *testing.T) {
	run := emptyTCCGrantsRun(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("operator stop"))
	var records []types.Record
	_ = tccGrantsModule{}.Stream(ctx, run, tccAppendTo(&records))
	if len(records) == 0 {
		t.Fatal("no records")
	}
	status := records[len(records)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if status.Data["termination"] != collection.TerminationCancelled || sourceErrors["context"] != "operator stop" {
		t.Errorf("termination = %v, source_errors = %#v, want cancelled and the cause", status.Data["termination"], sourceErrors)
	}
}

func TestTCCGrantsLifecycle(t *testing.T) {
	t.Run("happy path emits grants and one status", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		// Each scope's grants and its outcome, then one status.
		wantKinds := []string{
			"tcc_grant", "tcc_grant", "tcc_scope_outcome", // system
			"tcc_grant", "tcc_grant", "tcc_scope_outcome", // user
			"collection_status",
		}
		if got := tccKinds(records); !slices.Equal(got, wantKinds) {
			t.Fatalf("Stream(happy path) record kinds = %v, want %v", got, wantKinds)
		}
		statuses := tccRecords(records, "collection_status")
		outcomes := tccRecords(records, "tcc_scope_outcome")
		if len(outcomes) != 2 {
			t.Errorf("scope outcomes = %d, want 2 (system + user)", len(outcomes))
		}
		status := statuses[0].Data
		if status["scopes_read_count"] != 2 || status["grants_emitted"] != 4 {
			t.Errorf("status counters = read %v grants %v, want 2/4", status["scopes_read_count"], status["grants_emitted"])
		}
		// The module does not read the Unified Log and does not join sudo
		// evidence: the status has no Unified Log, sudo or join keys.
		for key := range status {
			if strings.HasPrefix(key, "sudo_") || strings.HasPrefix(key, "joins_by_") || key == "query_scope" || key == "invocation" || key == "source_lines_read" {
				t.Errorf("status has %s, want it absent from tcc_grants", key)
			}
		}
		for _, grant := range tccRecords(records, "tcc_grant") {
			if _, ok := grant.Data["sudo_join"]; ok {
				t.Errorf("grant has sudo_join = %v, want the field absent", grant.Data["sudo_join"])
			}
		}
	})

	t.Run("every record kind carries the run envelope", func(t *testing.T) {
		// The system database also holds a non-grant table and the user
		// database is not a database, so the run emits every record kind.
		systemPath := createTCCRowsFixture(t, tccTempDir(t),
			`INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 0, 2, 0, 1700000000)`,
			`CREATE TABLE expired (service TEXT, client TEXT, last_modified INTEGER)`,
			`INSERT INTO expired VALUES ('kTCCServiceCamera', 'com.example.old', 1690000000)`,
		)
		homeDir := tccTempDir(t)
		userPath := filepath.Join(homeDir, "Library", "Application Support", "com.apple.TCC", "TCC.db")
		if err := os.MkdirAll(filepath.Dir(userPath), 0o755); err != nil {
			t.Fatalf("create user TCC directory: %v", err)
		}
		if err := os.WriteFile(userPath, []byte("this is not a sqlite database at all"), 0o644); err != nil {
			t.Fatalf("write user database: %v", err)
		}
		withTCCSeams(t, systemPath, []userHome{{Home: homeDir, UID: 1234567890}})
		records, _, streamErr := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		wantKinds := []string{
			"tcc_grant", "tcc_table_row", "tcc_scope_outcome", // system
			"tcc_scope_outcome", "collection_error", // user: not a database, a failed source
			"collection_status",
		}
		if got := tccKinds(records); !slices.Equal(got, wantKinds) {
			t.Fatalf("Stream(every kind) record kinds = %v, want %v", got, wantKinds)
		}
		for _, tc := range []struct{ kind, sourcePath, eventTimeDesc string }{
			{"tcc_grant", systemPath, "TCC access row last_modified (last row change, not grant creation)"},
			{"tcc_table_row", systemPath, "TCC expired row last_modified (last row change, not grant creation)"},
			{"tcc_scope_outcome", systemPath, "collection_time (scope outcome)"},
			{"collection_error", userPath, collection.ErrorEventTimeDesc},
			{"collection_status", systemTCCPath, "collection_time (status record)"},
		} {
			verifyTCCRecord(t, tc.kind, tccRecords(records, tc.kind)[0], tc.sourcePath, tc.eventTimeDesc)
		}
	})

	t.Run("grant callback failure stops stream without status", func(t *testing.T) {
		// The sink error terminates the stream with no further callbacks.
		// Stream returns it as is while the context is live, and the
		// cancellation cause when the callback also cancelled.
		for _, tc := range []struct {
			name   string
			cancel bool
		}{
			{name: "sink error only"},
			{name: "sink error with concurrent cancellation", cancel: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				systemDir, homes := tccFixtureHomes(t)
				withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
				sinkErr, stopErr := errors.New("sink closed"), errors.New("operator stop")
				ctx, cancel := context.WithCancelCause(t.Context())
				t.Cleanup(func() { cancel(nil) })
				invocations := 0
				records, _, streamErr := streamTCCGrants(t, ctx, func(rec types.Record) error {
					invocations++
					if kind, _ := rec.Data["evidence_kind"].(string); kind == "tcc_grant" {
						if tc.cancel {
							cancel(stopErr)
						}
						return sinkErr
					}
					return nil
				})
				want := sinkErr
				if tc.cancel {
					want = stopErr
				}
				if !errors.Is(streamErr, want) || (tc.cancel && streamErr != want) {
					t.Fatalf("Stream error = %v, want %v", streamErr, want)
				}
				// Exactly one rejected emission: the first grant. No status retry.
				if invocations != 1 {
					t.Errorf("callback invocations = %d, want 1", invocations)
				}
				if statuses := tccRecords(records, "collection_status"); len(statuses) != 0 {
					t.Errorf("collection_status records = %d, want 0 after callback failure", len(statuses))
				}
			})
		}
	})

	t.Run("pre-canceled context preserves cause with one status", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		records, _, streamErr := streamTCCGrants(t, ctx, func(types.Record) error { return nil })
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		statuses := tccRecords(records, "collection_status")
		if len(statuses) != 1 {
			t.Fatalf("best-effort status records = %d, want 1", len(statuses))
		}
		if errs, _ := statuses[0].Data["source_errors"].(map[string]string); len(errs) != 0 {
			t.Errorf("cancellation recorded source_errors = %v, want none", errs)
		}
	})

	t.Run("cancellation between scopes preserves cause", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		records, _, streamErr := streamTCCGrants(t, ctx, func(rec types.Record) error {
			// Cancel at the true boundary: after the system scope's
			// outcome record, before the user scope starts.
			if kind, _ := rec.Data["evidence_kind"].(string); kind == "tcc_scope_outcome" {
				if scope, _ := rec.Data["scope"].(string); scope == "system" {
					cancel()
				}
			}
			return nil
		})
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		// The completed system scope is retained; the user scope never runs.
		var systemOutcome bool
		for _, rec := range tccRecords(records, "tcc_scope_outcome") {
			if rec.Data["scope"] == "system" {
				systemOutcome = true
			}
		}
		if !systemOutcome {
			t.Error("system scope outcome must be retained before cancellation")
		}
		for _, rec := range tccRecords(records, "tcc_grant") {
			if rec.Data["scope"] == "user" {
				t.Error("user scope must not run after cancellation at the scope boundary")
			}
		}
		if statuses := tccRecords(records, "collection_status"); len(statuses) != 1 {
			t.Errorf("best-effort status records = %d, want 1", len(statuses))
		}
	})

	t.Run("cancellation after the final scope still returns cause", func(t *testing.T) {
		for _, boundary := range []string{"final scope", "terminal status"} {
			t.Run("at "+boundary, func(t *testing.T) {
				systemDir, homes := tccFixtureHomes(t)
				withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)

				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				records, _, streamErr := streamTCCGrants(t, ctx, func(rec types.Record) error {
					finalScope := rec.Data["evidence_kind"] == "tcc_scope_outcome" && rec.Data["scope"] == "user"
					terminalStatus := rec.Data["record_kind"] == "collection_status"
					if (boundary == "final scope" && finalScope) || (boundary == "terminal status" && terminalStatus) {
						cancel()
					}
					return nil
				})
				if !errors.Is(streamErr, context.Canceled) {
					t.Fatalf("Stream error at %s = %v, want context.Canceled (cancellation must never report success)", boundary, streamErr)
				}
				if statuses := tccRecords(records, "collection_status"); len(statuses) != 1 {
					t.Errorf("status records at %s = %d, want exactly 1", boundary, len(statuses))
				}
				// At the terminal-status boundary the cancel races the
				// status record that is already being emitted: the
				// record predates the cancellation and exactly one
				// status is allowed, so only the returned cause can
				// (and must) carry it. Mid-collection cancellations
				// assert the cancelled fields separately.
			})
		}
	})

	t.Run("cancellation mid-scope preserves partial accounting", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		records, _, streamErr := streamTCCGrants(t, ctx, func(rec types.Record) error {
			// Cancel after the first accepted grant: the in-flight
			// scope's outcome must record the interruption and the
			// already-emitted row.
			if rec.Data["evidence_kind"] == "tcc_grant" {
				cancel()
			}
			return nil
		})
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		statuses := tccRecords(records, "collection_status")
		if len(statuses) != 1 {
			t.Fatalf("status records = %d, want 1", len(statuses))
		}
		if statuses[0].Data["scopes_interrupted_skipped"] != 1 {
			t.Errorf("scopes_interrupted_skipped = %v, want 1 (the in-flight scope must be accounted)", statuses[0].Data["scopes_interrupted_skipped"])
		}
		if statuses[0].Data["grants_emitted"] != 1 {
			t.Errorf("grants_emitted = %v, want 1 (the emitted row must survive in accounting)", statuses[0].Data["grants_emitted"])
		}
		// The interrupted scope also reaches a durable outcome record with
		// its emitted rows, acquisition metadata, and cancellation cause.
		var interrupted []types.Record
		for _, rec := range tccRecords(records, "tcc_scope_outcome") {
			if rec.Data["scope_state"] == tccScopeInterrupted {
				interrupted = append(interrupted, rec)
			}
		}
		if len(interrupted) != 1 {
			t.Fatalf("interrupted outcome records = %d, want 1", len(interrupted))
		}
		outcome := interrupted[0].Data
		if outcome["grants_emitted"] != 1 || outcome["acquisition"] == nil {
			t.Errorf("interrupted outcome grants_emitted/acquisition = %v/%v", outcome["grants_emitted"], outcome["acquisition"])
		}
		errs, _ := outcome["errors"].([]string)
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, context.Canceled.Error()) }) {
			t.Errorf("interrupted outcome errors = %v, want the cancellation cause", errs)
		}
		if slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, errTCCRowsInterrupted.Error()) }) {
			t.Errorf("interrupted outcome errors = %v, want the stop signal kept out of the table errors", errs)
		}
		if statuses[0].Data["termination"] != "cancelled" {
			t.Error("status must record the cancellation")
		}
	})

}
func TestTCCInterruptedQuery(t *testing.T) {
	dir := tccTempDir(t)
	dbPath := createTCCFixture(t, dir)
	// A real sidecar so the staging seam actually runs for it.
	if err := os.WriteFile(dbPath+"-shm", []byte("shm-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Cancel during staging (inside queryTCCScope) while an independent
	// staging error is also in flight: the interrupted outcome must keep
	// both the query error and the cancellation cause.
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	origStage := tccStageComponent
	tccStageComponent = func(_ context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
		if strings.HasSuffix(component, "-shm") {
			cancel()
			return "", 0, fmt.Errorf("open TCC.db-shm: %w", os.ErrPermission)
		}
		return stageOneComponent(t.Context(), component, tccMustLstat(t, component), stagingDir)
	}
	t.Cleanup(func() { tccStageComponent = origStage })

	stats, records, err := collectTCCScope(ctx, dbPath)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("collectScope error = %v, want context.Canceled", err)
	}
	// The read error observed before the interruption is a failed source.
	verifyTCCScopeEvidence(t, dbPath, true, stats, records)
	outcomes := tccRecords(records, "tcc_scope_outcome")
	if outcomes[0].Data["scope_state"] != tccScopeInterrupted {
		t.Errorf("scope_state = %v, want interrupted", outcomes[0].Data["scope_state"])
	}
	errs, _ := outcomes[0].Data["errors"].([]string)
	var hasCause, hasReadErr bool
	for _, e := range errs {
		if strings.Contains(e, "context canceled") {
			hasCause = true
		}
		if strings.Contains(e, "permission") {
			hasReadErr = true
		}
	}
	if !hasCause {
		t.Errorf("outcome errors = %v, want the cancellation cause retained", errs)
	}
	if !hasReadErr {
		t.Errorf("outcome errors = %v, want the independent read error retained", errs)
	}
}
