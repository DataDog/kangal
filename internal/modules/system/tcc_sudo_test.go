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
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

// --- helpers ------------------------------------------------------------------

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

func sudoEntryItem(t *testing.T, message string) collection.UnifiedLogItem {
	t.Helper()
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemEntry, map[string]any{
		"eventType":        "logEvent",
		"process":          "sudo",
		"timestamp":        "2026-10-05 13:50:12.000000+0000",
		"eventMessage":     message,
		"processImagePath": "/usr/bin/sudo",
	}, []byte(`{"timestamp":"2026-10-05 13:50:12.000000+0000","eventType":"logEvent","process":"sudo","eventMessage":"`+message+`"}`), "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem: %v", err)
	}
	return item
}

func sudoMalformedItem(t *testing.T) collection.UnifiedLogItem {
	t.Helper()
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, []byte("not-json"), "invalid character 'o' looking for beginning of value", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem malformed: %v", err)
	}
	return item
}

// tccStartedAt is the run snapshot time: every record's Collected equals it (OUT-1).
var tccStartedAt = time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC)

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

// newTCCSudoRun builds the run from the module's exact Plan() (TEST-2). Pass
// one option per declared handle; the missing-handle test passes none.
func newTCCSudoRun(t *testing.T, opts ...collection.RunOption) *collection.Run {
	t.Helper()
	m := tccSudoModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans(%q) error = %v", m.Name(), err)
	}
	snapshot := collection.NewSnapshot("test", tccStartedAt, "test-host")
	return collection.NewRun(snapshot, append([]collection.RunOption{plans}, opts...)...)
}

// streamTCCSudo runs one Stream over a fake unified-log handle and captured
// callback (the TEST-2 sink), returning the captured records, how many
// callback invocations were accepted, and the stream error.
func streamTCCSudo(t *testing.T, ctx context.Context, handle collection.UnifiedLogHandle, fn func(rec types.Record) error) ([]types.Record, int, error) {
	t.Helper()
	streams, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{
		tccSudoModuleName: handle,
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles: %v", err)
	}
	run := newTCCSudoRun(t, streams)

	var records []types.Record
	accepted := 0
	streamErr := tccSudoModule{}.Stream(ctx, run, func(rec types.Record) error {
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

// verifyTCCRecord checks the OUT-1 and OUT-2 envelope of one record against
// the run snapshot. sourcePath and eventTimeDesc are the values expected for
// its kind.
func verifyTCCRecord(t *testing.T, kind string, rec types.Record, sourcePath, eventTimeDesc string) {
	t.Helper()
	for _, f := range []struct{ field, got, want string }{
		{"Module", rec.Module, tccSudoModuleName},
		{"Category", rec.Category, tccSudoCategory},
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

// --- parsing and label unit tests ----------------------------------------------

func TestSudoParsing(t *testing.T) {
	tests := []struct {
		name    string
		msg     string
		wantErr bool
		check   func(t *testing.T, u tccSudoUsage)
	}{
		{
			name: "full command line",
			msg:  "alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/osascript -e 'tell app \"x\"'",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.actingUser != "alice" {
					t.Errorf("actingUser = %q, want alice", u.actingUser)
				}
				if u.tty != "ttys001" {
					t.Errorf("tty = %q, want ttys001", u.tty)
				}
				if u.cwd != "/Users/alice" {
					t.Errorf("cwd = %q, want /Users/alice", u.cwd)
				}
				if u.targetUser != "root" {
					t.Errorf("targetUser = %q, want root", u.targetUser)
				}
				if u.commandPath != "/usr/bin/osascript" {
					t.Errorf("commandPath = %q, want /usr/bin/osascript", u.commandPath)
				}
				if !strings.HasPrefix(u.argv, " -e ") {
					t.Errorf("argv = %q, want leading \" -e \"", u.argv)
				}
			},
		},
		{
			name: "command only, no argv",
			msg:  "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/sbin/reboot",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.commandPath != "/sbin/reboot" {
					t.Errorf("commandPath = %q, want /sbin/reboot", u.commandPath)
				}
				if u.argv != "" {
					t.Errorf("argv = %q, want empty", u.argv)
				}
			},
		},
		{
			name:    "empty command path",
			msg:     "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=",
			wantErr: true,
		},
		{name: "missing user separator", msg: "alice COMMAND=/bin/ls", wantErr: true},
		{name: "missing COMMAND", msg: "alice : TTY=ttys001 ; PWD=/tmp ; USER=root", wantErr: true},
		{name: "reason without fields", msg: "alice : user NOT in sudoers", wantErr: true},
		{
			// sudo omits fields that do not apply (no run-as user or cwd).
			name: "omitted PWD and USER",
			msg:  "alice : TTY=ttys001 ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.cwd != "" || u.targetUser != "" || u.commandPath != "/bin/ls" {
					t.Errorf("cwd/targetUser/commandPath = %q/%q/%q, want \"\"/\"\"//bin/ls", u.cwd, u.targetUser, u.commandPath)
				}
			},
		},
		{
			name: "optional GROUP and TSID stay out of target_user",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; GROUP=staff ; TSID=00000A ; COMMAND=/bin/ls -l",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.targetUser != "root" {
					t.Errorf("targetUser = %q, want root", u.targetUser)
				}
				if u.fields["GROUP"] != "staff" || u.fields["TSID"] != "00000A" {
					t.Errorf("fields = %v, want GROUP=staff TSID=00000A", u.fields)
				}
				if u.commandPath != "/bin/ls" || u.argv != " -l" {
					t.Errorf("commandPath/argv = %q/%q", u.commandPath, u.argv)
				}
			},
		},
		{
			name: "ENV ended by semicolon (sudo 1.9.17)",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; ENV=FOO=bar BAZ=1 ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.fields["ENV"] != "FOO=bar BAZ=1" || u.targetUser != "root" || u.command != "/bin/ls" {
					t.Errorf("ENV/targetUser/command = %q/%q/%q", u.fields["ENV"], u.targetUser, u.command)
				}
			},
		},
		{
			name: "ENV ended by space (older sudo)",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; ENV=FOO=bar COMMAND=/bin/sh -c 'a ; B=1'",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.fields["ENV"] != "FOO=bar" || u.command != "/bin/sh -c 'a ; B=1'" {
					t.Errorf("ENV/command = %q/%q", u.fields["ENV"], u.command)
				}
			},
		},
		{
			name: "HOST and CHROOT",
			msg:  "alice : HOST=mac ; TTY=ttys001 ; CHROOT=/jail ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.tty != "ttys001" || u.fields["HOST"] != "mac" || u.fields["CHROOT"] != "/jail" {
					t.Errorf("tty/fields = %q/%v", u.tty, u.fields)
				}
			},
		},
		{
			name: "working directory containing a semicolon",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp/a ; b ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.cwd != "/tmp/a ; b" || u.targetUser != "root" {
					t.Errorf("cwd/targetUser = %q/%q", u.cwd, u.targetUser)
				}
			},
		},
		{
			name: "padded short user name",
			msg:  "     bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.actingUser != "bob" {
					t.Errorf("actingUser = %q, want bob", u.actingUser)
				}
			},
		},
		{
			name: "rejection notice",
			msg:  "alice : user NOT in sudoers ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.reason != "user NOT in sudoers" || u.actingUser != "alice" || u.commandPath != "/bin/ls" {
					t.Errorf("reason/actingUser/commandPath = %q/%q/%q", u.reason, u.actingUser, u.commandPath)
				}
			},
		},
		{
			name: "rejection notice with error string",
			msg:  "alice : unable to resolve host : nodename nor servname provided ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.reason != "unable to resolve host : nodename nor servname provided" || u.actingUser != "alice" {
					t.Errorf("reason/actingUser = %q/%q", u.reason, u.actingUser)
				}
			},
		},
		{
			// The trailer is recorded but left in the command: only the
			// consumer can corroborate an exit event.
			name: "exit-shaped trailer",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sleep 5 ; SIGNAL=TERM ; EXIT=143",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.trailer == nil || u.trailer.command != "/bin/sleep 5" || u.trailer.fields["SIGNAL"] != "TERM" || u.trailer.fields["EXIT"] != "143" {
					t.Fatalf("trailer = %+v", u.trailer)
				}
				if u.exitEvent || u.command != "/bin/sleep 5 ; SIGNAL=TERM ; EXIT=143" || u.fields["EXIT"] != "" {
					t.Errorf("exitEvent/command/EXIT = %v/%q/%q, want an unapplied trailer", u.exitEvent, u.command, u.fields["EXIT"])
				}
				u.applyExitTrailer()
				if !u.exitEvent || u.command != "/bin/sleep 5" || u.argv != " 5" || u.fields["EXIT"] != "143" {
					t.Errorf("applied: exitEvent/command/argv/EXIT = %v/%q/%q/%q", u.exitEvent, u.command, u.argv, u.fields["EXIT"])
				}
			},
		},
		{
			name: "duplicate key is ambiguous",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp/y ; USER=nobody ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u tccSudoUsage) {
				if !u.ambiguous || !slices.Equal(u.duplicates, []string{"USER"}) || u.targetUser != "nobody" {
					t.Errorf("ambiguous/duplicates/targetUser = %v/%v/%q", u.ambiguous, u.duplicates, u.targetUser)
				}
			},
		},
		{
			name: "escaped space in command path",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/Applications/My#040Tool.app/Contents/MacOS/tool --x",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.commandPath != "/Applications/My#040Tool.app/Contents/MacOS/tool" {
					t.Errorf("commandPath = %q, want the raw escaped path", u.commandPath)
				}
				if u.commandPathDecoded != "/Applications/My Tool.app/Contents/MacOS/tool" {
					t.Errorf("commandPathDecoded = %q", u.commandPathDecoded)
				}
				if u.argv != " --x" {
					t.Errorf("argv = %q", u.argv)
				}
			},
		},
		{
			name: "relative command path resolves against PWD",
			msg:  "alice : TTY=ttys001 ; PWD=/Users/alice/src ; USER=root ; COMMAND=./install.sh -y",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.commandPath != "./install.sh" || u.commandPathResolved != "/Users/alice/src/install.sh" {
					t.Errorf("commandPath/resolved = %q/%q", u.commandPath, u.commandPathResolved)
				}
			},
		},
		{
			name: "relative command path resolves against escaped PWD",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp/a#011b ; USER=root ; COMMAND=./tool",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.cwd != "/tmp/a#011b" || u.commandPathResolved != "/tmp/a\tb/tool" {
					t.Errorf("cwd/resolved = %q/%q, want the logged cwd and /tmp/a<tab>b/tool", u.cwd, u.commandPathResolved)
				}
			},
		},
		{
			name: "sudo -v and -l operation names never resolve against PWD",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=validate",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.commandPathResolved != "" {
					t.Errorf("resolved = %q, want none for the validate operation", u.commandPathResolved)
				}
				if l, _ := parseSudoMessage("alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=list"); l.commandPathResolved != "" {
					t.Errorf("resolved = %q, want none for the list operation", l.commandPathResolved)
				}
			},
		},
		{
			name: "a field after PWD other than USER leaves a relative command unresolved",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp/x ; TSID=forged ; USER=root ; COMMAND=./tool",
			check: func(t *testing.T, u tccSudoUsage) {
				if u.commandPathResolved != "" || !u.cwdBoundaryUncertain {
					t.Errorf("resolved/uncertain = %q/%v, want none and true for a possibly forged PWD boundary", u.commandPathResolved, u.cwdBoundaryUncertain)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, parseErr := parseSudoMessage(tc.msg)
			if tc.wantErr && parseErr == "" {
				t.Fatalf("parseSudoMessage(%q) succeeded, want error", tc.msg)
			}
			if !tc.wantErr && parseErr != "" {
				t.Fatalf("parseSudoMessage(%q) error = %q", tc.msg, parseErr)
			}
			if tc.check != nil {
				tc.check(t, u)
			}
		})
	}
}

func TestDecodeSudoEscapes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/usr/bin/tool", "/usr/bin/tool"},
		{"/Applications/My#040Tool.app", "/Applications/My Tool.app"},
		{"a#011b", "a\tb"},
		{"a#0177b", "a\x7fb"},
		{"a#01x", "a\x01x"},
		{"a#09", "a#09"}, // not octal
		{"a#0", "a#0"},   // no digits
		// sudo never writes #050 (it escapes only control and blank
		// characters); the longest valid reading is \x05 then "0b".
		{"a#050b", "a\x050b"},
		{"#040#040", "  "}, // adjacent escapes
	} {
		if got := decodeSudoEscapes(tc.in); got != tc.want {
			t.Errorf("decodeSudoEscapes(%q) = %q, want %q", tc.in, got, tc.want)
		}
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

// --- index join ----------------------------------------------------------------

func TestSudoIndex(t *testing.T) {
	base := time.Now().UTC()
	older := tccSudoUsage{
		actingUser: "alice", commandPath: "/usr/bin/tool", command: "/usr/bin/tool",
		eventTime: base.Add(-2 * time.Hour), timeKnown: true,
	}
	newer := tccSudoUsage{
		actingUser: "bob", commandPath: "/usr/bin/tool", command: "/usr/bin/tool -flag",
		eventTime: base.Add(-1 * time.Hour), timeKnown: true,
	}
	// "Latest wins" must hold for both insertion orders, proving the
	// selection is timestamp-based rather than last-write-wins.
	for _, tc := range []struct {
		name   string
		usages []tccSudoUsage
	}{
		{"chronological", []tccSudoUsage{older, newer}},
		{"reverse chronological", []tccSudoUsage{newer, older}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := newSudoIndex()
			for _, usage := range tc.usages {
				idx.record(usage)
			}
			match, matchedBy := idx.join(1, "/usr/bin/tool", "")
			if matchedBy != "command_path" {
				t.Fatalf("matchedBy = %q, want command_path", matchedBy)
			}
			if match.join["acting_user"] != "bob" {
				t.Errorf("latest path match acting_user = %v, want bob (latest wins)", match.join["acting_user"])
			}
		})
	}

	idx := newSudoIndex()
	idx.record(newer)
	// Both sides of the join are normalized: uncleaned paths join, and a
	// relative identity never produces a strong match.
	if _, matchedBy := idx.join(1, "/usr/bin/./tool", ""); matchedBy != "command_path" {
		t.Errorf("cleaned grant path matchedBy = %q, want command_path", matchedBy)
	}
	if _, matchedBy := idx.join(1, "usr/bin/tool", ""); matchedBy != "" {
		t.Errorf("relative grant path matchedBy = %q, want no strong match", matchedBy)
	}
	relIdx := newSudoIndex()
	relIdx.record(tccSudoUsage{actingUser: "x", commandPath: "relative/tool", eventTime: base, timeKnown: true})
	if _, matchedBy := relIdx.join(1, "relative/tool", ""); matchedBy != "" {
		t.Errorf("relative command path matchedBy = %q, want no strong match", matchedBy)
	}
	// Weak bundle-ID join by acting user; unmatched stays unmatched.
	if _, matchedBy := idx.join(0, "com.example.app", "bob"); matchedBy != "acting_user" {
		t.Errorf("bundle-ID client matchedBy = %q, want acting_user", matchedBy)
	}
	if _, matchedBy := idx.join(1, "/nonexistent", "nobody"); matchedBy != "" {
		t.Errorf("unmatched grant matchedBy = %q, want empty", matchedBy)
	}

	// Every parsed execution updates the acting-user key, including one
	// whose command path is relative.
	userIdx := newSudoIndex()
	userIdx.record(tccSudoUsage{actingUser: "dave", commandPath: "/usr/bin/old", eventTime: base.Add(-time.Hour), timeKnown: true})
	userIdx.record(tccSudoUsage{actingUser: "dave", commandPath: "./tool", eventTime: base, timeKnown: true})
	if u, matchedBy := userIdx.join(0, "com.example.app", "dave"); matchedBy != "acting_user" || u.join["command_path"] != "./tool" {
		t.Errorf("acting-user join = %q/%v, want the latest (relative) execution", matchedBy, u.join["command_path"])
	}

	// sudo-escaped paths join on their decoded form.
	escaped, parseErr := parseSudoMessage("alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/Applications/My#040Tool.app/Contents/MacOS/tool --x")
	if parseErr != "" {
		t.Fatalf("parse escaped command: %s", parseErr)
	}
	escIdx := newSudoIndex()
	escIdx.record(escaped)
	if _, matchedBy := escIdx.join(1, "/Applications/My Tool.app/Contents/MacOS/tool", ""); matchedBy != "command_path" {
		t.Errorf("decoded path matchedBy = %q, want command_path", matchedBy)
	}

	// Relative commands join through the logged working directory under
	// their own, distinguishable match strength.
	relative, parseErr := parseSudoMessage("alice : TTY=ttys001 ; PWD=/Users/alice/src ; USER=root ; COMMAND=./bin/tool -v")
	if parseErr != "" {
		t.Fatalf("parse relative command: %s", parseErr)
	}
	resIdx := newSudoIndex()
	resIdx.record(relative)
	if _, matchedBy := resIdx.join(1, "/Users/alice/src/bin/tool", ""); matchedBy != "resolved_command_path" {
		t.Errorf("resolved path matchedBy = %q, want resolved_command_path", matchedBy)
	}

	// A ".." component never yields a path key: with link -> /opt/child,
	// link/../tool ran /opt/tool, not the lexically cleaned path. The
	// acting-user join stays; "." and "//" stay harmless.
	for _, tc := range []struct{ command, want string }{
		{"/Users/alice/link/../tool", "acting_user"},
		{"link/../tool", "acting_user"},
		{"/Users/alice/.//tool", "command_path"},
	} {
		u, parseErr := parseSudoMessage("alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=" + tc.command)
		if parseErr != "" {
			t.Fatalf("parse %q: %s", tc.command, parseErr)
		}
		dotIdx := newSudoIndex()
		dotIdx.record(u)
		if _, matchedBy := dotIdx.join(1, "/Users/alice/tool", "alice"); matchedBy != tc.want {
			t.Errorf("command %q matchedBy = %q, want %s", tc.command, matchedBy, tc.want)
		}
	}
	if _, matchedBy := idx.join(1, "/usr/bin/x/../tool", ""); matchedBy != "" {
		t.Errorf("grant path with .. matchedBy = %q, want no path match", matchedBy)
	}
}

// --- split notice reassembly ---------------------------------------------------

// sudoSplitForTest reproduces sudo's syslog split (do_syslog_sudo in
// lib/eventlog/eventlog.c, v1.9.17p2) under the default syslog_maxlen of
// 960: each part breaks at the last space within its budget, dropping the
// spaces at the break, or exactly at the budget when no space fits.
func sudoSplitForTest(actingUser, logline string) []string {
	const syslogMaxLen = 960
	var parts []string
	format, maxlen := "%8s : %s", syslogMaxLen-(len(" : ")+len(actingUser))
	for p := logline; p != ""; {
		chunk := p
		if len(p) > maxlen {
			cut := strings.LastIndexByte(p[:maxlen], ' ')
			if cut < 0 {
				cut = maxlen
			}
			chunk, p = p[:cut], strings.TrimLeft(p[cut:], " ")
		} else {
			p = ""
		}
		parts = append(parts, fmt.Sprintf(format, actingUser, chunk))
		format, maxlen = "%8s : (command continued) %s", syslogMaxLen-(len(" : (command continued) ")+len(actingUser))
	}
	return parts
}

// sudoProcessItem builds one routed sudo entry with process identity, as
// `log show --style ndjson` decodes it (numbers as json.Number).
func sudoProcessItem(t *testing.T, message string, pid int, at time.Time) collection.UnifiedLogItem {
	t.Helper()
	fields := map[string]any{
		"eventType":        "logEvent",
		"process":          "sudo",
		"processImagePath": "/usr/bin/sudo",
		"timestamp":        at.Format("2006-01-02 15:04:05.000000-0700"),
		"eventMessage":     message,
		"processID":        json.Number(strconv.Itoa(pid)),
		"bootUUID":         "8A9B0C1D-0000-4000-8000-000000000001",
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal fixture entry: %v", err)
	}
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemEntry, fields, raw, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem: %v", err)
	}
	return item
}

// sudoSplitItems turns one logical notice into its routed part entries, one
// microsecond apart.
func sudoSplitItems(t *testing.T, actingUser, logline string, pid int, start time.Time) []collection.UnifiedLogItem {
	t.Helper()
	var items []collection.UnifiedLogItem
	for i, part := range sudoSplitForTest(actingUser, logline) {
		items = append(items, sudoProcessItem(t, part, pid, start.Add(time.Duration(i)*time.Microsecond)))
	}
	return items
}

// feedSudoItems runs the module's log consumer over items without the final
// flush and returns the consumer and the records emitted so far, so tests
// can observe which completion trigger fired.
func feedSudoItems(t *testing.T, items []collection.UnifiedLogItem) (*sudoLogConsumer, *[]types.Record) {
	t.Helper()
	records := &[]types.Record{}
	consumer := newSudoLogConsumer(time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC), collection.Snapshot{},
		newSudoIndex(), &tccSudoStats{}, func(rec types.Record) error {
			*records = append(*records, rec)
			return nil
		})
	for _, item := range items {
		if err := consumer.handle(item); err != nil {
			t.Fatalf("handle: %v", err)
		}
	}
	return consumer, records
}

// consumeSudoItems feeds items and completes every held notice, returning
// the emitted records with the consumer's counters and join index.
func consumeSudoItems(t *testing.T, items []collection.UnifiedLogItem) ([]types.Record, *tccSudoStats, *tccSudoIndex) {
	t.Helper()
	consumer, records := feedSudoItems(t, items)
	if err := consumer.flushAll(sudoCompletedSourceEnd); err != nil {
		t.Fatalf("flushAll: %v", err)
	}
	return *records, consumer.stats, consumer.idx
}

// tccStringField returns one string value of a record, failing the test when it
// is absent or not a string.
func tccStringField(t *testing.T, data map[string]any, key string) string {
	t.Helper()
	value, ok := data[key].(string)
	if !ok {
		t.Fatalf("data[%q] = %#v, want a string", key, data[key])
	}
	return value
}

func TestSudoReassembly(t *testing.T) {
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	const prefix = "TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND="
	var args []string
	for i := range 300 {
		args = append(args, fmt.Sprintf("arg%03d", i))
	}
	spacedCommand := "/usr/bin/tool " + strings.Join(args, " ")
	blobCommand := "/bin/sh -c " + strings.Repeat("QUFB", 600)

	t.Run("join marks past the bound are counted, not kept", func(t *testing.T) {
		var many []string
		for i := range 140 * sudoMaxFragmentJoins {
			many = append(many, fmt.Sprintf("a%05d", i))
		}
		message := prefix + "/usr/bin/tool " + strings.Join(many, " ")
		parts := sudoSplitForTest("alice", message)
		if len(parts) <= sudoMaxFragmentJoins+1 {
			t.Fatalf("fixture split into %d parts, want more than %d", len(parts), sudoMaxFragmentJoins+1)
		}
		records, _, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", message, 4242, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(commands))
		}
		data := commands[0].Data
		joins, _ := data["command_fragment_joins"].([]string)
		if len(joins) != sudoMaxFragmentJoins || data["command_fragment_joins_omitted"] != len(parts)-1-sudoMaxFragmentJoins {
			t.Errorf("joins kept %d, omitted %v; want %d kept and %d omitted", len(joins), data["command_fragment_joins_omitted"], sudoMaxFragmentJoins, len(parts)-1-sudoMaxFragmentJoins)
		}
		if data["command_fragments"] != len(parts) || data["reassembled_message_truncated"] != true {
			t.Errorf("fragments %v / truncated %v, want %d / true", data["command_fragments"], data["reassembled_message_truncated"], len(parts))
		}
	})

	t.Run("space breaks rebuild the exact command", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+spacedCommand)
		if len(parts) < 3 {
			t.Fatalf("fixture split into %d parts, want at least 3", len(parts))
		}
		records, stats, idx := consumeSudoItems(t, sudoSplitItems(t, "alice", prefix+spacedCommand, 4242, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(commands))
		}
		data := commands[0].Data
		if got := tccStringField(t, data, "command"); got != spacedCommand {
			t.Errorf("reassembled command differs from the logged command (len %d vs %d)", len(got), len(spacedCommand))
		}
		if data["command_reassembled"] != true || data["command_fragments"] != len(parts) {
			t.Errorf("reassembly markers = %v/%v, want true/%d", data["command_reassembled"], data["command_fragments"], len(parts))
		}
		wantJoins := slices.Repeat([]string{"space"}, len(parts)-1)
		if joins, _ := data["command_fragment_joins"].([]string); !slices.Equal(joins, wantJoins) {
			t.Errorf("fragment joins = %v, want %v", joins, wantJoins)
		}
		if data["raw_message"] != parts[0] {
			t.Error("raw_message must stay the exact first logged part")
		}
		if data["reassembly_completed_by"] != sudoCompletedSourceEnd || data["evidence_partial"] != nil {
			t.Errorf("completed_by/evidence_partial = %v/%v, want source_end/absent", data["reassembly_completed_by"], data["evidence_partial"])
		}
		continuations := tccRecords(records, "sudo_command_continuation")
		if len(continuations) != len(parts)-1 {
			t.Fatalf("continuation records = %d, want %d (every source line kept)", len(continuations), len(parts)-1)
		}
		for i, rec := range continuations {
			continues, _ := rec.Data["continues"].(map[string]any)
			if rec.Data["orphan"] != false || rec.Data["fragment_index"] != i+2 || continues["process_id"] != json.Number("4242") ||
				continues["first_fragment_time"] != start.Format(time.RFC3339Nano) {
				t.Errorf("continuation %d link = orphan %v index %v continues %v", i, rec.Data["orphan"], rec.Data["fragment_index"], continues)
			}
		}
		if stats.sudoReassembled != 1 || stats.sudoContinuations != len(parts)-1 || stats.sudoEmitted != 1 {
			t.Errorf("counters reassembled/continuations/emitted = %d/%d/%d", stats.sudoReassembled, stats.sudoContinuations, stats.sudoEmitted)
		}
		if _, matchedBy := idx.join(1, "/usr/bin/tool", ""); matchedBy != "command_path" {
			t.Errorf("reassembled execution join = %q, want command_path", matchedBy)
		}
	})

	t.Run("mid-word breaks rebuild without inserted spaces", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+blobCommand)
		records, _, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", prefix+blobCommand, 4243, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(commands))
		}
		if tccStringField(t, commands[0].Data, "command") != blobCommand {
			t.Error("reassembled blob command differs from the logged command")
		}
		// The first break falls on the space before the blob; every later
		// part fills its budget inside the blob, so its join is unknown.
		wantJoins := append([]string{"space"}, slices.Repeat([]string{"unknown"}, len(parts)-2)...)
		if joins, _ := commands[0].Data["command_fragment_joins"].([]string); !slices.Equal(joins, wantJoins) {
			t.Errorf("fragment joins = %v, want %v", joins, wantJoins)
		}
		if commands[0].Data["parse_ambiguous"] != true {
			t.Errorf("parse_ambiguous = %v, want true for an unknown join", commands[0].Data["parse_ambiguous"])
		}
	})

	t.Run("unknown join in PWD makes a relative command ambiguous", func(t *testing.T) {
		longPWD := "/Users/alice/" + strings.Repeat("d", 940)
		logline := "TTY=ttys001 ; PWD=" + longPWD + " ; USER=root ; COMMAND=./tool -v"
		records, _, idx := consumeSudoItems(t, sudoSplitItems(t, "alice", logline, 4246, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["parse_ambiguous"] != true {
			t.Fatalf("commands = %v, want one parse_ambiguous command", commands)
		}
		if _, matchedBy := idx.join(1, longPWD+"/tool", ""); matchedBy == "resolved_command_path" {
			t.Error("a relative command resolved against an uncertain PWD still joined")
		}
	})

	t.Run("word ending at the budget is ambiguous and never joins by path", func(t *testing.T) {
		// Part 2 is exactly COMMAND=<path> at the continuation budget; sudo
		// drops the space before " -v", so the rebuilt path is wrong.
		head := "TTY=ttys001 ; PWD=/ ; USER=root ;"
		budget := sudoFragmentBudget("alice", true)
		path := "/usr/bin/" + strings.Repeat("t", budget-len("COMMAND=/usr/bin/"))
		logline := head + " COMMAND=" + path + " -v"
		parts := sudoSplitForTest("alice", logline)
		if len(parts) != 3 || !strings.HasSuffix(parts[1], "COMMAND="+path) {
			t.Fatalf("fixture parts = %d, want COMMAND=<path> filling part 2 exactly", len(parts))
		}
		records, _, idx := consumeSudoItems(t, sudoSplitItems(t, "alice", logline, 4245, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["parse_ambiguous"] != true {
			t.Fatalf("commands = %v, want one parse_ambiguous command", commands)
		}
		if _, matchedBy := idx.join(1, path, ""); matchedBy == "command_path" {
			t.Error("an unknown join still joined by command_path")
		}
	})

	t.Run("long working directory pushes COMMAND into a continuation", func(t *testing.T) {
		longPWD := "/Users/alice/" + strings.Repeat("d", 940)
		logline := "TTY=ttys001 ; PWD=" + longPWD + " ; USER=root ; COMMAND=/usr/bin/tool -v"
		parts := sudoSplitForTest("alice", logline)
		if strings.Contains(parts[0], "COMMAND=") {
			t.Fatalf("fixture first part still carries COMMAND=: %q", parts[0])
		}
		records, _, idx := consumeSudoItems(t, sudoSplitItems(t, "alice", logline, 4244, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["cwd"] != longPWD || commands[0].Data["command_path"] != "/usr/bin/tool" {
			t.Fatalf("commands = %v, want one command with the full working directory", commands)
		}
		if _, matchedBy := idx.join(1, "/usr/bin/tool", ""); matchedBy != "command_path" {
			t.Errorf("join = %q, want command_path", matchedBy)
		}
	})

	t.Run("interleaved processes reassemble independently", func(t *testing.T) {
		a := sudoSplitItems(t, "alice", prefix+spacedCommand, 100, start)
		b := sudoSplitItems(t, "bob", prefix+blobCommand, 200, start)
		var items []collection.UnifiedLogItem
		for i := range max(len(a), len(b)) {
			if i < len(a) {
				items = append(items, a[i])
			}
			if i < len(b) {
				items = append(items, b[i])
			}
		}
		records, stats, _ := consumeSudoItems(t, items)
		got := map[string]string{}
		for _, rec := range tccRecords(records, "sudo_command") {
			got[tccStringField(t, rec.Data, "acting_user")] = tccStringField(t, rec.Data, "command")
		}
		if got["alice"] != spacedCommand || got["bob"] != blobCommand {
			t.Errorf("interleaved reassembly mixed parts (alice ok %v, bob ok %v)", got["alice"] == spacedCommand, got["bob"] == blobCommand)
		}
		if stats.sudoOrphans != 0 {
			t.Errorf("orphans = %d, want 0", stats.sudoOrphans)
		}
	})

	t.Run("orphan reasons", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			items  []collection.UnifiedLogItem
			reason string
		}{
			{
				name:   "no held notice",
				items:  []collection.UnifiedLogItem{sudoProcessItem(t, "   alice : (command continued) arg299", 7, start)},
				reason: "the module holds no sudo notice from the same process within the continuation window",
			},
			{
				name: "no process identity",
				items: []collection.UnifiedLogItem{
					sudoEntryItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo a"),
					sudoEntryItem(t, "alice : (command continued) b"),
				},
				reason: "the log entry has no process identity",
			},
			{
				name: "different user on the same process",
				items: []collection.UnifiedLogItem{
					sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo a", 5, start),
					sudoProcessItem(t, "     bob : (command continued) x", 5, start.Add(time.Microsecond)),
				},
				reason: "the continuation user differs from the user of the held notice of the same process",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				records, stats, _ := consumeSudoItems(t, tc.items)
				orphans := tccRecords(records, "sudo_command_continuation")
				if len(orphans) != 1 || orphans[0].Data["orphan"] != true || orphans[0].Data["evidence_partial"] != true {
					t.Fatalf("orphan records = %v", orphans)
				}
				if orphans[0].Data["orphan_reason"] != tc.reason {
					t.Errorf("orphan_reason = %v, want %q", orphans[0].Data["orphan_reason"], tc.reason)
				}
				if stats.sudoOrphans != 1 || stats.sudoContinuations != 0 {
					t.Errorf("orphans/attached = %d/%d, want 1/0", stats.sudoOrphans, stats.sudoContinuations)
				}
				for _, rec := range tccRecords(records, "sudo_command") {
					if rec.Data["command_reassembled"] != nil {
						t.Errorf("command must not absorb an orphan part: %v", rec.Data["command"])
					}
				}
			})
		}
	})

	t.Run("a new notice from the same process completes the held one first", func(t *testing.T) {
		consumer, records := feedSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : 1 incorrect password attempt ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 9, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 9, start.Add(time.Millisecond)),
		})
		notices := tccRecords(*records, "sudo_notice")
		if len(notices) != 1 || notices[0].Data["notice_reason"] != "1 incorrect password attempt" ||
			notices[0].Data["reassembly_completed_by"] != sudoCompletedNextNotice {
			t.Fatalf("notices emitted before the final flush = %v, want the rejection completed by next_notice", notices)
		}
		if len(consumer.pending) != 1 || len(tccRecords(*records, "sudo_command")) != 0 {
			t.Fatalf("pending/commands = %d/%d, want the execution still held", len(consumer.pending), len(tccRecords(*records, "sudo_command")))
		}
		if err := consumer.flushAll(sudoCompletedSourceEnd); err != nil {
			t.Fatalf("flushAll: %v", err)
		}
		if u, matchedBy := consumer.idx.join(1, "/usr/bin/tool", ""); matchedBy != "command_path" || u == nil || u.join["command"] != "/usr/bin/tool" {
			t.Errorf("join = %q (%v), want the execution, never the notice", matchedBy, u)
		}
	})

	t.Run("continuation window boundary", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+spacedCommand)
		// A part exactly at the window still attaches.
		records, stats, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 55, start),
			sudoProcessItem(t, parts[1], 55, start.Add(sudoContinuationWindow)),
		})
		if stats.sudoOrphans != 0 || stats.sudoContinuations != 1 || len(tccRecords(records, "sudo_command")) != 1 {
			t.Errorf("at the window: orphans/attached/commands = %d/%d/%d, want 0/1/1", stats.sudoOrphans, stats.sudoContinuations, len(tccRecords(records, "sudo_command")))
		}
		// Past the window, any later item completes the held notice first.
		consumer, emitted := feedSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 55, start),
			sudoProcessItem(t, "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 56, start.Add(sudoContinuationWindow+time.Microsecond)),
		})
		commands := tccRecords(*emitted, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_completed_by"] != sudoCompletedWindowGap {
			t.Fatalf("records before the final flush = %v, want alice's notice completed by window_gap", commands)
		}
		if len(consumer.pending) != 1 || consumer.pending[0].actingUser != "bob" {
			t.Errorf("pending = %d, want only bob's notice held", len(consumer.pending))
		}
	})

	t.Run("pending bound completes the oldest notice and labels its late part", func(t *testing.T) {
		var items []collection.UnifiedLogItem
		for pid := range sudoMaxPendingNotices {
			items = append(items, sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 1000+pid, start))
		}
		consumer, records := feedSudoItems(t, items)
		if len(*records) != 0 || len(consumer.pending) != sudoMaxPendingNotices {
			t.Fatalf("at the bound: emitted/pending = %d/%d, want 0/%d", len(*records), len(consumer.pending), sudoMaxPendingNotices)
		}
		for _, item := range []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 2000, start),
			sudoProcessItem(t, "   alice : (command continued) late", 1000, start.Add(time.Microsecond)),
		} {
			if err := consumer.handle(item); err != nil {
				t.Fatalf("handle: %v", err)
			}
		}
		commands := tccRecords(*records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_completed_by"] != sudoCompletedPendingBound {
			t.Fatalf("commands = %v, want only the oldest notice completed by pending_bound", commands)
		}
		if consumer.stats.sudoPendingBound != 1 || len(consumer.pending) != sudoMaxPendingNotices {
			t.Errorf("bound flushes/pending = %d/%d, want 1/%d", consumer.stats.sudoPendingBound, len(consumer.pending), sudoMaxPendingNotices)
		}
		orphans := tccRecords(*records, "sudo_command_continuation")
		if len(orphans) != 1 || orphans[0].Data["orphan_reason"] != "the held notice of the same process was completed early at the pending bound" {
			t.Errorf("late part = %v, want an orphan labeled with the pending-bound completion", orphans)
		}
	})

	t.Run("malformed line between held parts is marked", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+spacedCommand)
		records, _, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 60, start),
			sudoMalformedItem(t),
			sudoProcessItem(t, parts[1], 60, start.Add(time.Microsecond)),
		})
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_gap_suspected"] != true || commands[0].Data["evidence_partial"] != true {
			t.Errorf("commands = %v, want the gap marked partial", commands)
		}
	})

	t.Run("malformed line next to a single-part notice is no reassembly gap but partial", func(t *testing.T) {
		records, _, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 61, start),
			sudoMalformedItem(t),
		})
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_gap_suspected"] != nil || commands[0].Data["evidence_partial"] != true {
			t.Errorf("commands = %v, want a single-part notice marked partial without reassembly_gap_suspected", commands)
		}
	})

	t.Run("rejection whose fields did not parse stays a notice", func(t *testing.T) {
		records, stats, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : a password is required ; TTY=ttys001 ; PWD=/tmp ; USER=root ;", 62, start),
		})
		notices := tccRecords(records, "sudo_notice")
		// The notice keeps its raw message, so the parse error alone does
		// not make the evidence partial (R4).
		if len(notices) != 1 || notices[0].Data["evidence_partial"] != nil || notices[0].Data["parse_error"] == nil ||
			notices[0].Data["notice_reason"] != "a password is required" {
			t.Fatalf("notices = %v, want one rejection notice with its parse error and no evidence_partial", notices)
		}
		if stats.sudoEmitted != 0 || stats.sudoUnparseable != 0 || stats.sudoNotices != 1 {
			t.Errorf("emitted/unparseable/notices = %d/%d/%d, want 0/0/1", stats.sudoEmitted, stats.sudoUnparseable, stats.sudoNotices)
		}
	})

	t.Run("rejections never join", func(t *testing.T) {
		records, stats, idx := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : user NOT in sudoers ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 10, start),
		})
		notices := tccRecords(records, "sudo_notice")
		if len(notices) != 1 || stats.sudoNotices != 1 || stats.sudoEmitted != 0 {
			t.Fatalf("notices/emitted = %d/%d, want 1/0", len(notices), stats.sudoEmitted)
		}
		if strings.Contains(notices[0].EventTimeDesc, "(sudo command execution)") {
			t.Errorf("rejection described as an execution: %q", notices[0].EventTimeDesc)
		}
		if _, matchedBy := idx.join(1, "/usr/bin/tool", "alice"); matchedBy != "" {
			t.Errorf("rejection join = %q, want none", matchedBy)
		}
	})

	t.Run("exit event is classified only when an accept corroborates it", func(t *testing.T) {
		records, stats, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/other -x", 11, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/other -x ; EXIT=0", 11, start.Add(time.Second)),
		})
		exits := tccRecords(records, "sudo_command_exit")
		if len(exits) != 1 || stats.sudoExits != 1 || stats.sudoEmitted != 1 {
			t.Fatalf("exits/emitted = %d/%d, want 1/1", len(exits), stats.sudoEmitted)
		}
		fields, _ := exits[0].Data["sudo_fields"].(map[string]any)
		if exits[0].Data["command"] != "/usr/bin/other -x" || exits[0].Data["argv"] != " -x" || fields["EXIT"] != "0" {
			t.Errorf("exit command/argv/EXIT = %v/%v/%v", exits[0].Data["command"], exits[0].Data["argv"], fields["EXIT"])
		}
	})

	t.Run("uncorroborated exit-shaped suffix stays an execution", func(t *testing.T) {
		// sudo logs `sudo /usr/bin/other ';' EXIT=0` as "COMMAND=/usr/bin/other ; EXIT=0".
		records, stats, idx := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/other ; EXIT=0", 12, start),
		})
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["exit_trailer_ambiguous"] != true || commands[0].Data["command"] != "/usr/bin/other ; EXIT=0" {
			t.Fatalf("commands = %v, want one ambiguous execution with the untrimmed command", commands)
		}
		if stats.sudoExits != 0 || stats.sudoEmitted != 1 {
			t.Errorf("exits/emitted = %d/%d, want 0/1", stats.sudoExits, stats.sudoEmitted)
		}
		if _, matchedBy := idx.join(1, "/usr/bin/other", ""); matchedBy != "command_path" {
			t.Errorf("join = %q, want command_path (execution evidence kept)", matchedBy)
		}
	})

	t.Run("forged field boundaries never join by path", func(t *testing.T) {
		records, _, idx := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp/x ; COMMAND=/usr/bin/granted ; USER=root ; COMMAND=/bin/ls", 13, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp/y ; USER=nobody ; USER=root ; COMMAND=/usr/bin/other", 14, start),
		})
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 2 {
			t.Fatalf("commands = %d, want 2", len(commands))
		}
		for _, rec := range commands {
			if rec.Data["parse_ambiguous"] != true {
				t.Errorf("command %v not marked parse_ambiguous", rec.Data["command"])
			}
		}
		if dups, _ := commands[1].Data["sudo_fields_duplicates"].([]string); !slices.Equal(dups, []string{"USER"}) {
			t.Errorf("duplicates = %v, want [USER]", dups)
		}
		for _, client := range []string{"/usr/bin/granted", "/usr/bin/other"} {
			if _, matchedBy := idx.join(1, client, ""); matchedBy != "" {
				t.Errorf("join for %s = %q, want none", client, matchedBy)
			}
		}
		if _, matchedBy := idx.join(0, "com.example.app", "alice"); matchedBy != "acting_user" {
			t.Errorf("acting-user join = %q, want acting_user", matchedBy)
		}
	})

	t.Run("oversized reassembly is bounded with full-length identity", func(t *testing.T) {
		var big []string
		for i := range 30000 {
			big = append(big, fmt.Sprintf("a%05d", i))
		}
		command := "/usr/bin/tool " + strings.Join(big, " ")
		parts := sudoSplitForTest("alice", prefix+command)
		records, _, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", prefix+command, 77, start))
		commands := tccRecords(records, "sudo_command")
		if len(commands) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(commands))
		}
		data := commands[0].Data
		full := fmt.Sprintf("%8s : %s", "alice", prefix+command)
		sum := sha256.Sum256([]byte(full))
		if data["reassembled_message_truncated"] != true || data["reassembled_message_length"] != len(full) || data["evidence_partial"] != true {
			t.Errorf("truncated/length/partial = %v/%v/%v, want true/%d/true", data["reassembled_message_truncated"], data["reassembled_message_length"], data["evidence_partial"], len(full))
		}
		if data["reassembled_message_sha256"] != hex.EncodeToString(sum[:]) {
			t.Error("reassembled_message_sha256 must cover the complete reassembled message")
		}
		if got := tccStringField(t, data, "command"); len(got) > sudoMaxReassembledBytes || !strings.HasPrefix(command, got) {
			t.Errorf("retained command (len %d) must be a bounded prefix of the logged command", len(got))
		}
		if len(tccRecords(records, "sudo_command_continuation")) != len(parts)-1 {
			t.Error("every continuation line must still be emitted past the retention bound")
		}
	})
}

func TestSudoAppendTextKeepsPrefix(t *testing.T) {
	for _, fill := range []int{sudoMaxReassembledBytes - 3, sudoMaxReassembledBytes - 2, sudoMaxReassembledBytes - 1, sudoMaxReassembledBytes} {
		for _, r := range []string{"é", "€", "😀"} {
			t.Run(fmt.Sprintf("fill %d then %q", fill, r), func(t *testing.T) {
				p := &sudoPendingNotice{digest: sha256.New()}
				pieces := []string{strings.Repeat("a", fill), r, " ", "x", "yz"}
				for _, piece := range pieces {
					p.appendText(piece)
				}
				full := strings.Join(pieces, "")
				retained := p.message.String()
				if !strings.HasPrefix(full, retained) || !utf8.ValidString(retained) || len(retained) > sudoMaxReassembledBytes {
					t.Errorf("retained text (len %d) must be a valid prefix of at most %d bytes", len(retained), sudoMaxReassembledBytes)
				}
				sum := sha256.Sum256([]byte(full))
				if p.length != len(full) || !p.truncated || hex.EncodeToString(p.digest.Sum(nil)) != hex.EncodeToString(sum[:]) {
					t.Errorf("length/truncated/digest = %d/%v, want %d/true and the full-message digest", p.length, p.truncated, len(full))
				}
			})
		}
	}
	exact := &sudoPendingNotice{digest: sha256.New()}
	exact.appendText(strings.Repeat("a", sudoMaxReassembledBytes))
	if exact.truncated {
		t.Error("text exactly at the bound must not be marked truncated")
	}
}

func TestSudoConsumerCallbackFailure(t *testing.T) {
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	errSink := errors.New("sink full")
	parts := sudoSplitForTest("alice", "TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool "+strings.Repeat("arg ", 400))
	for _, tc := range []struct {
		name  string
		items []collection.UnifiedLogItem
		flush bool // the failure happens in the final flush
	}{
		{name: "final flush", items: []collection.UnifiedLogItem{sudoProcessItem(t, parts[0], 1, start)}, flush: true},
		{name: "continuation record", items: []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 1, start), sudoProcessItem(t, parts[1], 1, start.Add(time.Microsecond)),
		}},
		{name: "same-process flush", items: []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 1, start), sudoProcessItem(t, parts[0], 1, start.Add(time.Microsecond)),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			consumer := newSudoLogConsumer(start, collection.Snapshot{}, newSudoIndex(), &tccSudoStats{}, func(types.Record) error {
				calls++
				return errSink
			})
			var err error
			for _, item := range tc.items {
				if err = consumer.handle(item); err != nil {
					break
				}
			}
			if tc.flush {
				if err != nil {
					t.Fatalf("handle: %v", err)
				}
				err = consumer.flushAll(sudoCompletedSourceEnd)
			}
			if !errors.Is(err, errSink) || calls != 1 {
				t.Errorf("err/calls = %v/%d, want the sink error after exactly one call", err, calls)
			}
		})
	}
}

func TestSudoRecordSizeGuard(t *testing.T) {
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	// An escape-heavy single line from a process named sudo: quotes and
	// backslashes double under JSON encoding.
	heavy := strings.Repeat(`"\`, 150<<10)
	message := "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool " + heavy
	records, _, _ := consumeSudoItems(t, []collection.UnifiedLogItem{sudoProcessItem(t, message, 3, start)})
	commands := tccRecords(records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	encoded, err := commands[0].JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	if len(encoded) > tccSudoMaxRecordEncodedBytes {
		t.Errorf("encoded record = %d bytes, want at most %d", len(encoded), tccSudoMaxRecordEncodedBytes)
	}
	capped, _ := commands[0].Data["size_capped_fields"].(map[string]any)
	if len(capped) == 0 || commands[0].Data["evidence_partial"] != true {
		t.Fatalf("size_capped_fields = %v, want capped values marked partial", capped)
	}
	rawMessage, _ := capped["raw_message"].(map[string]any)
	sum := sha256.Sum256([]byte(message))
	if rawMessage["length"] != len(message) || rawMessage["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("capped raw_message identity = %v, want the complete length and digest", rawMessage)
	}

	// Joined grants carry a bounded command preview with its identity.
	m := tccSudoModule{}
	idx := newSudoIndex()
	longCommand := "/usr/bin/tool " + strings.Repeat("x", 3*sudoFieldPreviewBytes)
	idx.record(tccSudoUsage{actingUser: "alice", commandPath: "/usr/bin/tool", command: longCommand, argv: longCommand[len("/usr/bin/tool"):], timeKnown: true, eventTime: start})
	var grant types.Record
	outcome := &tccScopeOutcome{}
	err = m.emitGrant(start, collection.Snapshot{}, tccSudoScope{kind: "system"}, tccSudoTableAccess,
		map[string]any{"client": "/usr/bin/tool", "client_type": int64(1)}, nil, nil, nil, nil, nil, idx, outcome, &tccSudoStats{},
		func(rec types.Record) error { grant = rec; return nil })
	if err != nil {
		t.Fatalf("emitGrant: %v", err)
	}
	join, _ := grant.Data["sudo_join"].(map[string]any)
	commandSum := sha256.Sum256([]byte(longCommand))
	if preview, _ := join["command"].(string); len(preview) > sudoFieldPreviewBytes || join["command_truncated"] != true ||
		join["command_length"] != len(longCommand) || join["command_sha256"] != hex.EncodeToString(commandSum[:]) {
		t.Errorf("join command preview/truncated/length = %d/%v/%v", len(preview), join["command_truncated"], join["command_length"])
	}

	// A forged entry can carry an oversized path token and other fields;
	// every logged value in the join is bounded, and the ambiguity markers
	// travel with it.
	forgedPath := "/" + strings.Repeat("p", 200<<10)
	forgedIdx := newSudoIndex()
	forgedIdx.record(tccSudoUsage{
		actingUser: "alice", commandPath: forgedPath, command: forgedPath, tty: strings.Repeat("t", 50<<10),
		commandPathDecoded: forgedPath + " ", ambiguous: false, exitTrailerAmbiguous: true, timeKnown: true, eventTime: start,
	})
	err = m.emitGrant(start, collection.Snapshot{}, tccSudoScope{kind: "user", username: "alice"}, tccSudoTableAccess,
		map[string]any{"client": "com.example.app", "client_type": int64(0)}, nil, nil, nil, nil, nil, forgedIdx, &tccScopeOutcome{}, &tccSudoStats{},
		func(rec types.Record) error { grant = rec; return nil })
	if err != nil {
		t.Fatalf("emitGrant: %v", err)
	}
	encoded, err = grant.JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	if len(encoded) > 64<<10 {
		t.Errorf("grant with a forged join = %d bytes, want every join value bounded", len(encoded))
	}
	join, _ = grant.Data["sudo_join"].(map[string]any)
	for _, key := range []string{"command_path", "command_path_decoded", "tty", "command"} {
		if join[key+"_truncated"] != true || join[key+"_length"] == nil || join[key+"_sha256"] == nil {
			t.Errorf("join %s markers = %v/%v/%v, want truncated with identity", key, join[key+"_truncated"], join[key+"_length"], join[key+"_sha256"])
		}
	}
	if join["exit_trailer_ambiguous"] != true || join["parse_ambiguous"] != nil {
		t.Errorf("join ambiguity markers = %v/%v, want exit_trailer_ambiguous only", join["exit_trailer_ambiguous"], join["parse_ambiguous"])
	}
}

// TestSudoHeldNoticeOutlivesProviderBuffer pins the Raw() lifetime: a
// provider may reuse a line buffer once its callback returns, so a held
// notice must not read it at flush time.
func TestSudoHeldNoticeOutlivesProviderBuffer(t *testing.T) {
	message := "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool"
	fields := map[string]any{
		"eventType": "logEvent", "process": "sudo", "eventMessage": message,
		"timestamp": "2026-10-05 13:50:12.000000+0000", "processID": json.Number("7"), "bootUUID": "B",
	}
	original, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	buffer := slices.Clone(original)
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemEntry, fields, buffer, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem: %v", err)
	}
	consumer, records := feedSudoItems(t, []collection.UnifiedLogItem{item})
	for i := range buffer {
		buffer[i] = 'X'
	}
	if err := consumer.flushAll(sudoCompletedSourceEnd); err != nil {
		t.Fatalf("flushAll: %v", err)
	}
	commands := tccRecords(*records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	if commands[0].Data["raw_line_base64"] != base64.StdEncoding.EncodeToString(original) {
		t.Error("held notice raw_line_base64 must be captured before the provider buffer is reused")
	}
}

// BenchmarkParseSudoMessageRepeatedEnv guards the linear field scan on
// hostile input: a message of repeated ENV fields at the reassembly bound.
func BenchmarkParseSudoMessageRepeatedEnv(b *testing.B) {
	msg := "alice : TTY=ttys001 ; " + strings.Repeat("ENV=x ; ", (sudoMaxReassembledBytes-64)/len("ENV=x ; ")) + "COMMAND=/bin/ls"
	for b.Loop() {
		if _, parseErr := parseSudoMessage(msg); parseErr != "" {
			b.Fatalf("parse: %s", parseErr)
		}
	}
}

func TestSudoCancellationWithProductionSink(t *testing.T) {
	systemDir, homes := tccFixtureHomes(t)
	withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	errStop := errors.New("operator stop")

	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	handle := &tccSequenceLogHandle{
		query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands},
		items: []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 1, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 2, start),
		},
		onItem: func(int) { cancel(errStop) },
	}
	// Mirrors the CLI emitter: once the context is done, every record is
	// rejected with ctx.Err().
	records, accepted, streamErr := streamTCCSudo(t, ctx, handle, func(types.Record) error { return ctx.Err() })
	if len(records) != 1 || accepted != 0 {
		t.Errorf("callback calls/accepted = %d/%d, want one rejected held notice and no status retry", len(records), accepted)
	}
	if streamErr != errStop {
		t.Errorf("Stream error = %v, want exactly the cancellation cause %v", streamErr, errStop)
	}
}

// TestTCCSudoStopsAfterCallbackRejection checks that a rejected record stops
// the stream with exact callback counts, for immediate emissions, held-notice
// flushes at the end of the source, grants and scope outcomes.
func TestTCCSudoStopsAfterCallbackRejection(t *testing.T) {
	for _, site := range []string{"held notice", "immediate log", "scope grant", "scope outcome"} {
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
				handle := &tccSequenceLogHandle{}
				wantKind := "tcc_grant"
				switch site {
				case "held notice":
					handle.items = []collection.UnifiedLogItem{sudoProcessItem(t,
						"alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 1, time.Now().UTC())}
					// Cancellation precedes the held-notice flush, as it does
					// when the CLI is interrupted during the log read.
					handle.onItem = func(int) {
						if cause != nil {
							cancel(cause)
						}
					}
					wantKind = "sudo_command"
				case "immediate log":
					handle.items = []collection.UnifiedLogItem{sudoEntryItem(t,
						"alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool")}
					wantKind = "sudo_command"
				case "scope outcome":
					wantKind = "tcc_scope_outcome"
				}
				calls, afterRejection := 0, 0
				rejected := false
				records, accepted, streamErr := streamTCCSudo(t, ctx, handle, func(rec types.Record) error {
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
				if cause == nil && (!errors.Is(streamErr, sinkErr) || errors.As(streamErr, new(*sudoConsumeError))) {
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

// A pre-cancelled run starts no source work, emits no record for an item the
// provider still delivers, and ends in one cancelled status.
func TestTCCSudoPreCancelledStatusAttempt(t *testing.T) {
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
			handle := tccLateLogHandle{items: []collection.UnifiedLogItem{
				sudoEntryItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool")}}
			records, accepted, streamErr := streamTCCSudo(t, ctx, handle, func(types.Record) error {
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

// tccLateLogHandle delivers its items without checking the context, as
// the real provider's select may when a queued item and cancellation are
// both ready.
type tccLateLogHandle struct{ items []collection.UnifiedLogItem }

func (tccLateLogHandle) Query() collection.UnifiedLogQuery {
	return collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands}
}

func (h tccLateLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	for _, item := range h.items {
		if err := fn(item); err != nil {
			return collection.UnifiedLogSummary{}, err
		}
	}
	if ctx.Err() != nil {
		return collection.UnifiedLogSummary{}, context.Cause(ctx)
	}
	return collection.UnifiedLogSummary{}, nil
}

// tccSequenceLogHandle delivers items in order and runs onItem after each
// accepted item, so tests can cancel between items.
type tccSequenceLogHandle struct {
	query  collection.UnifiedLogQuery
	items  []collection.UnifiedLogItem
	onItem func(i int)
}

func (h *tccSequenceLogHandle) Query() collection.UnifiedLogQuery { return h.query }

func (h *tccSequenceLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	for i, item := range h.items {
		if ctx.Err() != nil {
			return collection.UnifiedLogSummary{}, context.Cause(ctx)
		}
		if err := fn(item); err != nil {
			return collection.UnifiedLogSummary{}, err
		}
		if h.onItem != nil {
			h.onItem(i)
		}
	}
	if ctx.Err() != nil {
		return collection.UnifiedLogSummary{}, context.Cause(ctx)
	}
	return collection.UnifiedLogSummary{}, nil
}

func TestSudoHeldNoticeSurvivesCancellation(t *testing.T) {
	systemDir, homes := tccFixtureHomes(t)
	withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	handle := &tccSequenceLogHandle{
		query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands},
		items: []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 1, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 2, start),
		},
		// Cancel after the first (held) notice was accepted.
		onItem: func(int) { cancel() },
	}
	records, accepted, streamErr := streamTCCSudo(t, ctx, handle, func(types.Record) error { return nil })
	if len(records) != 2 || accepted != 2 {
		t.Errorf("callback calls/accepted = %d/%d, want held notice plus one status", len(records), accepted)
	}
	if !errors.Is(streamErr, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
	}
	if commands := tccRecords(records, "sudo_command"); len(commands) != 1 || commands[0].Data["command"] != "/usr/bin/tool" {
		t.Errorf("sudo_command records = %v, want the held notice flushed before the status", commands)
	}
	statuses := tccRecords(records, "collection_status")
	if len(statuses) != 1 || statuses[0].Data["sudo_commands_emitted"] != 1 {
		t.Errorf("status = %v, want one status counting the flushed command", statuses)
	}
	if len(statuses) == 1 {
		data := statuses[0].Data
		if _, ok := data["source_lines_read"]; ok {
			t.Errorf("source_lines_read = %v, want no summary keys after a cancelled Consume", data["source_lines_read"])
		}
		if data["query_scope"] != "sudo_commands" {
			t.Errorf("query_scope = %v, want it kept", data["query_scope"])
		}
		if data["termination"] != "cancelled" || data["partial"] != true || data["records_emitted"] != 1 {
			t.Errorf("termination/partial/records_emitted = %v/%v/%v, want cancelled/true/1", data["termination"], data["partial"], data["records_emitted"])
		}
	}
}

func TestTCCSudoPlan(t *testing.T) {
	got := tccSudoModule{}.Plan()
	want := collection.ModulePlan{UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Plan() = %+v, want %+v", got, want)
	}
}

// A run planned for the module whose Unified Log handle is unavailable (the
// production path when the shared stream could not be set up) fails the run
// but still ends in one status record.
func TestTCCSudoStreamFailsWithoutUnifiedLogHandle(t *testing.T) {
	var records []types.Record
	err := tccSudoModule{}.Stream(t.Context(), newTCCSudoRun(t), func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	if err == nil {
		t.Error("Stream(no Unified Log handle) error = nil, want the acquisition error")
	}
	if got, want := tccKinds(records), []string{"collection_status"}; !slices.Equal(got, want) {
		t.Fatalf("Stream(no Unified Log handle) record kinds = %v, want %v", got, want)
	}
	data := records[0].Data
	for key, want := range map[string]any{"termination": "failed", "partial": true, "records_emitted": 0} {
		if got := data[key]; got != want {
			t.Errorf("Stream(no Unified Log handle) status %s = %v, want %v", key, got, want)
		}
	}
	if sourceErrors, _ := data["source_errors"].(map[string]string); !strings.HasPrefix(sourceErrors["unified_log"], "acquire: ") {
		t.Errorf("Stream(no Unified Log handle) source_errors = %v, want the handle acquisition failure under unified_log", data["source_errors"])
	}
}

// Every database absent and an empty log is a complete run: no error, no
// failed source, and the absent scopes counted in artifacts_skipped.
func TestTCCSudoStreamMissingArtifactsComplete(t *testing.T) {
	homeDir := tccTempDir(t) // exists, with no Library directory
	withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), []userHome{{Home: homeDir, UID: 1234567890}})
	records, _, streamErr := streamTCCSudo(t, t.Context(), emptyTCCLogHandle(), func(types.Record) error { return nil })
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

// --- sqlite helpers -------------------------------------------------------------

func TestTCCSQLiteIdentifiers(t *testing.T) {
	for _, ok := range []string{"access", "mdm_overrides", "last_modified", "a1", "_x", strings.Repeat("a", maxTCCSudoIdentifierBytes)} {
		if !isSafeSQLiteIdentifier(ok) {
			t.Errorf("isSafeSQLiteIdentifier(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "1abc", "col name", "col;DROP", "col--x", strings.Repeat("a", maxTCCSudoIdentifierBytes+1)} {
		if isSafeSQLiteIdentifier(bad) {
			t.Errorf("isSafeSQLiteIdentifier(%q) = true, want false", bad)
		}
	}
	// A rejected name is untrusted and unbounded: its error quotes a preview
	// and the full length.
	if _, _, err := sqliteDynamicRows(t.Context(), nil, strings.Repeat("t", 1<<20), 1, nil); err == nil ||
		len(err.Error()) > 2*sudoFieldPreviewBytes || !strings.Contains(err.Error(), "(1048576 bytes)") {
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
		{"at the cap", tccSudoBlobCap, false},
		{"one over the cap", tccSudoBlobCap + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, tc.size)
			for i := range data {
				data[i] = byte(i)
			}
			meta := tccBlobMeta(data)
			retained := min(tc.size, tccSudoBlobCap)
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

// --- scope collection ----------------------------------------------------------

func TestTCCDynamicColumns(t *testing.T) {
	dir := tccTempDir(t)
	dbPath := createTCCFixture(t, dir)

	m := tccSudoModule{}
	idx := newSudoIndex()
	knownTime := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	idx.record(tccSudoUsage{
		actingUser: "alice", commandPath: "/usr/bin/tool", command: "/usr/bin/tool -flag",
		argv: " -flag", eventTime: knownTime, timeKnown: true,
	})

	stats := &tccSudoStats{}
	var records []types.Record
	err := m.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccSudoScope{kind: "user", path: dbPath, username: "fixture-user"},
		idx, stats, func(rec types.Record) error {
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
		if !slices.Contains(tables, tccSudoTableAccess) || !slices.Contains(tables, "unrelated_table") {
			t.Errorf("outcome acquisition tables = %v, want access and unrelated_table listed", tables)
		}
	}
	if pathGrant["source_metadata"] == nil {
		t.Error("source_metadata missing from grant record")
	}

	// Path join enrichment with honest timestamp semantics.
	join, ok := pathGrant["sudo_join"].(map[string]any)
	if !ok {
		t.Fatalf("path grant missing sudo_join: %v", pathGrant["sudo_join"])
	}
	if join["matched_by"] != "command_path" {
		t.Errorf("join matched_by = %v, want command_path", join["matched_by"])
	}
	if join["acting_user"] != "alice" {
		t.Errorf("join acting_user = %v, want alice", join["acting_user"])
	}
	if join["timestamp_known"] != true || join["unified_log_time"] != knownTime.Format(time.RFC3339Nano) {
		t.Errorf("join timestamp fields = %v / %v, want the known entry timestamp", join["timestamp_known"], join["unified_log_time"])
	}

	// Unknown log timestamps never masquerade as execution times: the
	// fallback collection time stays out of the join metadata.
	unknownIdx := newSudoIndex()
	unknownIdx.record(tccSudoUsage{
		actingUser: "carol", commandPath: "/usr/bin/tool", command: "/usr/bin/tool",
		eventTime: time.Date(2026, 10, 5, 14, 0, 0, 0, time.UTC), timeKnown: false,
	})
	unknownStats := &tccSudoStats{}
	var unknownRecords []types.Record
	err = m.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccSudoScope{kind: "user", path: dbPath, username: "carol"},
		unknownIdx, unknownStats, func(rec types.Record) error {
			unknownRecords = append(unknownRecords, rec)
			return nil
		})
	if err != nil {
		t.Fatalf("collectScope with unknown-time index: %v", err)
	}
	unknownGrants := tccRecords(unknownRecords, "tcc_grant")
	if len(unknownGrants) != 2 {
		t.Fatalf("unknown-timestamp grants = %d, want 2 (the loop below must not pass vacuously)", len(unknownGrants))
	}
	matched := 0
	for _, rec := range unknownGrants {
		if client, _ := rec.Data["columns"].(map[string]any)["client"].(string); client != "/usr/bin/tool" {
			continue
		}
		matched++
		join, ok := rec.Data["sudo_join"].(map[string]any)
		if !ok {
			t.Fatal("unknown-time join missing for /usr/bin/tool")
		}
		if join["timestamp_known"] != false || join["unified_log_time"] != nil {
			t.Errorf("unknown-time join = %v / %v, want false timestamp_known and nil unified_log_time", join["timestamp_known"], join["unified_log_time"])
		}
	}
	if matched != 1 {
		t.Errorf("unknown-timestamp matching grants = %d, want exactly the /usr/bin/tool grant", matched)
	}
	if stats.joinsByPath != 1 {
		t.Errorf("joinsByPath = %d, want 1", stats.joinsByPath)
	}

	if bundleGrant["client_type_label"] != "bundle_id" {
		t.Errorf("bundle grant client_type_label = %v", bundleGrant["client_type_label"])
	}
	if bundleGrant["auth_reason_label"] != "mdm_policy" {
		t.Errorf("bundle grant auth_reason_label = %v, want mdm_policy", bundleGrant["auth_reason_label"])
	}
}

// collectTCCScope runs collectScope over one user database path with a fresh
// join index and returns the counters, the emitted records and the error.
func collectTCCScope(ctx context.Context, path string) (*tccSudoStats, []types.Record, error) {
	var records []types.Record
	fn := func(rec types.Record) error {
		records = append(records, rec)
		return nil
	}
	stats := newTCCTestStats(fn)
	err := tccSudoModule{}.collectScope(ctx, tccStartedAt, collection.NewSnapshot("test", tccStartedAt, "test-host"),
		tccSudoScope{kind: "user", path: path, username: "fixture-user"}, newSudoIndex(), stats, fn)
	return stats, records, err
}

// verifyTCCScopeEvidence checks the durable evidence of one collectScope run
// (OUT-7): one scope outcome record and, for a failed source (wantFailed),
// exactly one collection_error record with the database path as its source
// and path, and an error text. st.SourceFailure writes the same text to
// source_errors. A database that is not a failed source has neither.
func verifyTCCScopeEvidence(t *testing.T, path string, wantFailed bool, _ *tccSudoStats, records []types.Record) {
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

// --- Stream lifecycle ----------------------------------------------------------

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

func TestTCCLifecycle(t *testing.T) {
	sudoMessage := "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool -flag"

	newHandle := func(items []collection.UnifiedLogItem) *fakeUnifiedLogHandle {
		return &fakeUnifiedLogHandle{
			query: collection.UnifiedLogQuery{
				Scope:  collection.UnifiedLogInterestSudoCommands,
				Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
				End:    time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC),
			},
			items: items,
		}
	}

	t.Run("happy path emits grants join sudo and one status", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		// The sudo command, then each scope's grants and its outcome, then one status.
		wantKinds := []string{
			"sudo_command",
			"tcc_grant", "tcc_grant", "tcc_scope_outcome", // system
			"tcc_grant", "tcc_grant", "tcc_scope_outcome", // user
			"collection_status",
		}
		if got := tccKinds(records); !slices.Equal(got, wantKinds) {
			t.Fatalf("Stream(happy path) record kinds = %v, want %v", got, wantKinds)
		}
		statuses := tccRecords(records, "collection_status")
		grants := tccRecords(records, "tcc_grant")
		var joined bool
		for _, rec := range grants {
			if client, _ := rec.Data["columns"].(map[string]any)["client"].(string); client == "/usr/bin/tool" {
				join, ok := rec.Data["sudo_join"].(map[string]any)
				if !ok || join["matched_by"] != "command_path" {
					t.Errorf("sudo join on /usr/bin/tool = %v", rec.Data["sudo_join"])
				} else {
					joined = true
				}
			}
		}
		if !joined {
			t.Error("no path join observed for the granted /usr/bin/tool client")
		}
		sudo := tccRecords(records, "sudo_command")
		if len(sudo) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(sudo))
		}
		if sudo[0].Data["log_fields"] == nil || sudo[0].Data["raw_line_base64"] == nil {
			t.Error("sudo record must retain complete decoded fields and raw evidence")
		}
		outcomes := tccRecords(records, "tcc_scope_outcome")
		if len(outcomes) != 2 {
			t.Errorf("scope outcomes = %d, want 2 (system + user)", len(outcomes))
		}
		status := statuses[0].Data
		if status["scopes_read_count"] != 2 || status["grants_emitted"] != 4 {
			t.Errorf("status counters = read %v grants %v, want 2/4", status["scopes_read_count"], status["grants_emitted"])
		}
		// The join index spans scopes: every grant of the same client
		// binary is enriched with its observed sudo usage, so both the
		// system and the user grant of /usr/bin/tool join the same entry.
		if status["joins_by_path_count"] != 2 {
			t.Errorf("joins_by_path_count = %v, want 2", status["joins_by_path_count"])
		}
		if status["query_scope"] != "sudo_commands" || status["query_end"] != "2026-10-05T13:50:00Z" || status["source_lines_read"] == nil {
			t.Errorf("query_scope/query_end/source_lines_read = %v/%v/%v, want the query and terminal summary keys", status["query_scope"], status["query_end"], status["source_lines_read"])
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
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		wantKinds := []string{
			"sudo_command",
			"tcc_grant", "tcc_table_row", "tcc_scope_outcome", // system
			"tcc_scope_outcome", "collection_error", // user: not a database, a failed source
			"collection_status",
		}
		if got := tccKinds(records); !slices.Equal(got, wantKinds) {
			t.Fatalf("Stream(every kind) record kinds = %v, want %v", got, wantKinds)
		}
		for _, tc := range []struct{ kind, sourcePath, eventTimeDesc string }{
			{"sudo_command", "unified_log", "unified log entry timestamp (sudo command execution)"},
			{"tcc_grant", systemPath, "TCC access row last_modified (last row change, not grant creation)"},
			{"tcc_table_row", systemPath, "TCC expired row last_modified (last row change, not grant creation)"},
			{"tcc_scope_outcome", systemPath, "collection_time (scope outcome)"},
			{"collection_error", userPath, collection.ErrorEventTimeDesc},
			{"collection_status", systemTCCPath, "collection_time (status record)"},
		} {
			verifyTCCRecord(t, tc.kind, tccRecords(records, tc.kind)[0], tc.sourcePath, tc.eventTimeDesc)
		}
	})

	t.Run("log callback failure stops stream without further callbacks", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		invocations := 0
		records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(rec types.Record) error {
			invocations++
			if kind, _ := rec.Data["evidence_kind"].(string); kind == "sudo_command" {
				return errors.New("sink closed")
			}
			return nil
		})
		if streamErr == nil {
			t.Fatal("Stream must fail after a callback error")
		}
		if invocations != 1 {
			t.Errorf("callback invocations after failure = %d, want exactly 1 (no status re-attempt)", invocations)
		}
		if statuses := tccRecords(records, "collection_status"); len(statuses) != 0 {
			t.Errorf("collection_status records = %d, want 0 after callback failure", len(statuses))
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
				handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

				sinkErr, stopErr := errors.New("sink closed"), errors.New("operator stop")
				ctx, cancel := context.WithCancelCause(t.Context())
				t.Cleanup(func() { cancel(nil) })
				invocations := 0
				records, _, streamErr := streamTCCSudo(t, ctx, handle, func(rec types.Record) error {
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
				if errors.As(streamErr, new(*sudoConsumeError)) {
					t.Errorf("Stream error = %v, want no internal wrapper", streamErr)
				}
				// Exactly two accepted-or-rejected emissions: the sudo
				// record and the first rejected grant. No status retry.
				if invocations != 2 {
					t.Errorf("callback invocations = %d, want 2", invocations)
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
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		records, _, streamErr := streamTCCSudo(t, ctx, handle, func(types.Record) error { return nil })
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		statuses := tccRecords(records, "collection_status")
		if len(statuses) != 1 {
			t.Fatalf("best-effort status records = %d, want 1", len(statuses))
		}
		if errs, _ := statuses[0].Data["source_errors"].(map[string]string); errs != nil {
			if _, recorded := errs["unified_log"]; recorded {
				t.Error("cancellation must not be recorded as a unified_log source error")
			}
		}
	})

	t.Run("cancellation during log consume preserves cause with one status", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		// Two queued items: the first is accepted, the callback then
		// cancels, and the provider aborts the second.
		handle := newHandle([]collection.UnifiedLogItem{
			sudoEntryItem(t, sudoMessage),
			sudoEntryItem(t, sudoMessage),
		})

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		records, _, streamErr := streamTCCSudo(t, ctx, handle, func(rec types.Record) error {
			if kind, _ := rec.Data["evidence_kind"].(string); kind == "sudo_command" {
				cancel()
			}
			return nil
		})
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		if sudo := tccRecords(records, "sudo_command"); len(sudo) != 1 {
			t.Errorf("sudo_command records = %d, want 1 (second item aborted by cancellation)", len(sudo))
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 0 {
			t.Errorf("grant records = %d, want 0 after consume cancellation", len(grants))
		}
		if statuses := tccRecords(records, "collection_status"); len(statuses) != 1 {
			t.Errorf("best-effort status records = %d, want 1", len(statuses))
		}
	})

	t.Run("cancellation between scopes preserves cause", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		handle := newHandle(nil)

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		records, _, streamErr := streamTCCSudo(t, ctx, handle, func(rec types.Record) error {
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
				records, _, streamErr := streamTCCSudo(t, ctx, newHandle(nil), func(rec types.Record) error {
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
				_ = boundary
			})
		}
	})

	t.Run("cancellation mid-scope preserves partial accounting", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		records, _, streamErr := streamTCCSudo(t, ctx, newHandle(nil), func(rec types.Record) error {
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

	t.Run("source terminal failure with empty stderr still surfaces phases and grants", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		// The real provider reports a source failure in the summary with a
		// nil error.
		sourceErr := errors.New("log show exited with error")
		handle := newHandle(nil)
		handle.summary = collection.UnifiedLogSummary{StartError: sourceErr.Error()}

		records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v, want nil (source failure is status evidence)", streamErr)
		}
		statuses := tccRecords(records, "collection_status")
		if len(statuses) != 1 {
			t.Fatalf("collection_status records = %d, want 1", len(statuses))
		}
		if _, ok := statuses[0].Data["start_error"]; ok || statuses[0].Data["source_lines_read"] == nil {
			t.Errorf("status = %v, want the summary keys without a phase key", statuses[0].Data)
		}
		sourceErrors, ok := statuses[0].Data["source_errors"].(map[string]string)
		if !ok || sourceErrors["unified_log"] != "start: "+sourceErr.Error() {
			t.Errorf("status source errors = %v, want the unified_log terminal failure recorded", statuses[0].Data["source_errors"])
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 4 {
			t.Errorf("grant records = %d, want 4 (grants are independent of the log source)", len(grants))
		}
	})

	t.Run("malformed sudo line becomes partial evidence", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		handle := newHandle([]collection.UnifiedLogItem{sudoMalformedItem(t)})

		records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		partial := tccRecords(records, "sudo_log_line")
		if len(partial) != 1 {
			t.Fatalf("sudo_log_line partial records = %d, want 1", len(partial))
		}
		if partial[0].Data["parse_error"] == "" || partial[0].Data["raw_line_base64"] == nil {
			t.Errorf("partial record = %v, want parse error and raw bytes retained", partial[0].Data)
		}
		sum := sha1.Sum([]byte("not-json"))
		for key, want := range map[string]any{
			"raw_line":                 "not-json",
			"raw_line_base64":          "bm90LWpzb24=",
			"raw_line_sha1":            hex.EncodeToString(sum[:]),
			"raw_line_original_length": 8,
		} {
			if got := partial[0].Data[key]; got != want {
				t.Errorf("partial record %s = %v, want %v", key, got, want)
			}
		}
		if _, ok := partial[0].Data["raw_line_truncated"]; ok {
			t.Error("partial record raw_line_truncated present for a complete line, want absent")
		}
		// The record keeps the complete raw line, so it is not partial
		// evidence (R4).
		if _, ok := partial[0].Data["evidence_partial"]; ok {
			t.Error("malformed record with the complete raw line has evidence_partial, want absent")
		}
		statuses := tccRecords(records, "collection_status")
		if len(statuses) != 1 || statuses[0].Data["sudo_malformed_emitted"] != 1 ||
			statuses[0].Data["sudo_malformed_truncated_skipped"] != 0 || statuses[0].Data["partial"] != false {
			t.Errorf("status malformed counter = %v", statuses)
		}
	})

	t.Run("empty log window still collects grants", func(t *testing.T) {
		systemDir, homes := tccFixtureHomes(t)
		withTCCSeams(t, filepath.Join(systemDir, "TCC.db"), homes)
		handle := newHandle(nil)

		records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		if grants := tccRecords(records, "tcc_grant"); len(grants) != 4 {
			t.Errorf("grant records = %d, want 4", len(grants))
		}
		statuses := tccRecords(records, "collection_status")
		if len(statuses) != 1 || statuses[0].Data["sudo_commands_emitted"] != 0 {
			t.Errorf("status = %v, want zero sudo commands and one status", statuses)
		}
	})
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
			scopes, _ := tccSudoModule{}.buildScopes(t.Context())
			i := slices.IndexFunc(scopes, func(s tccSudoScope) bool { return s.path == filepath.Join(tc.home, userTCCPath) })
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

	m := tccSudoModule{}
	stats := &tccSudoStats{}
	var records []types.Record
	err = m.collectScope(t.Context(), time.Now().UTC(), collection.Snapshot{},
		tccSudoScope{kind: "user", path: dbPath, username: "fixture-user"},
		newSudoIndex(), stats, func(rec types.Record) error {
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

// The status record carries the OUT-4 Unified Log keys flat: the query keys,
// and the summary keys with source_reported_count only when the source
// reported a count; truncated provider stderr makes the run partial.
func TestTCCSourceCount(t *testing.T) {
	for _, tc := range []struct {
		name        string
		query       collection.UnifiedLogQuery
		summary     collection.UnifiedLogSummary
		wantScope   string
		wantCount   any
		wantPartial bool
	}{
		{name: "unrepresentable count", query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands, Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands}},
			summary: collection.UnifiedLogSummary{SourceCountRaw: "bad-count"}, wantScope: "sudo_commands"},
		{name: "reported count, combined query", query: collection.UnifiedLogQuery{Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices, collection.UnifiedLogInterestSudoCommands}},
			summary: collection.UnifiedLogSummary{SourceCountSet: true, SourceReportedCount: 7}, wantScope: "connected_devices,sudo_commands", wantCount: int64(7)},
		{name: "truncated stderr", query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands, Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands}},
			summary: collection.UnifiedLogSummary{Stderr: "log: warning", StderrTruncated: true}, wantScope: "sudo_commands", wantPartial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Distinct values: a status key fed from another counter fails.
			summary := tc.summary
			summary.SourceLines, summary.SourceEntries, summary.SourceMalformed, summary.SourceTrailers = 11, 12, 13, 14
			summary.RoutedLines, summary.RoutedEntries, summary.RoutedMalformed, summary.RoutedTrailers = 21, 22, 23, 24
			summary.UnroutableMalformed, summary.QueueCapacity, summary.BackpressureEvents = 31, 41, 51
			summary.BackpressureDuration = 61 * time.Millisecond
			stats := &tccSudoStats{logQuerySet: true, logSummarySet: true, logQuery: tc.query, logSummary: summary}
			stats.logQuery.End = tccStartedAt
			data := tccTestStatus(time.Now().UTC(), collection.Snapshot{}, stats).Data
			for key, want := range map[string]any{
				"source_lines_read": 11, "source_entries": 12, "source_malformed": 13, "source_trailers": 14,
				"routed_lines": 21, "routed_entries": 22, "routed_malformed": 23, "routed_trailers": 24,
				"unroutable_malformed": 31, "queue_capacity": 41, "backpressure_events": 51, "backpressure_duration_ms": int64(61),
			} {
				if got := data[key]; got != want {
					t.Errorf("status %s = %v, want %v", key, got, want)
				}
			}
			for _, key := range []string{"query_end", "invocation"} {
				if _, ok := data[key]; !ok {
					t.Errorf("status lacks %s", key)
				}
			}
			if data["query_scope"] != tc.wantScope || data["source_reported_count"] != tc.wantCount {
				t.Errorf("query_scope/source_reported_count = %v/%v, want %q/%v", data["query_scope"], data["source_reported_count"], tc.wantScope, tc.wantCount)
			}
			if _, ok := data["source_count_raw"]; ok {
				t.Errorf("source_count_raw = %v, want it dropped", data["source_count_raw"])
			}
			if data["partial"] != tc.wantPartial || (data["stderr_truncated"] == true) != tc.wantPartial {
				t.Errorf("partial/stderr_truncated = %v/%v, want %v", data["partial"], data["stderr_truncated"], tc.wantPartial)
			}
		})
	}
}

// A trailer is the log show summary object. It is a routed source line, so
// sudo_routed_count counts it as the provider's routed_lines does (a gap
// control is the only routed item left out), but it carries no sudo evidence:
// no record, no malformed or gap count, and the run stays complete.
func TestSudoTrailerEmitsNoRecord(t *testing.T) {
	trailer, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemTrailer,
		map[string]any{"count": json.Number("1"), "finished": json.Number("1")},
		[]byte(`{"count":1,"finished":1}`), "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem(trailer) error = %v", err)
	}
	withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), nil) // absent: nothing else to emit
	handle := emptyTCCLogHandle()
	handle.items = []collection.UnifiedLogItem{trailer}
	handle.summary = collection.UnifiedLogSummary{SourceLines: 1, SourceTrailers: 1, RoutedLines: 1, RoutedTrailers: 1}
	records, _, streamErr := streamTCCSudo(t, t.Context(), handle, func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream(trailer) error = %v", streamErr)
	}
	if got, want := tccKinds(records), []string{"tcc_scope_outcome", "collection_status"}; !slices.Equal(got, want) {
		t.Fatalf("Stream(trailer) record kinds = %v, want %v", got, want)
	}
	for key, want := range map[string]any{
		"sudo_routed_count":      1,
		"sudo_commands_emitted":  0,
		"sudo_malformed_emitted": 0,
		"sudo_unparsed_count":    0,
		"sudo_gap_errors":        0,
		"routed_trailers":        1,
		"partial":                false,
	} {
		if got := records[1].Data[key]; got != want {
			t.Errorf("Stream(trailer) status %s = %v, want %v", key, got, want)
		}
	}
}

func TestSudoRawEvidence(t *testing.T) {
	wantSHA1 := func(b []byte) string { sum := sha1.Sum(b); return hex.EncodeToString(sum[:]) }
	invalid := []byte{'o', 'k', 0xff, 0xfe}
	prefix := []byte("{\"eventMessage\":\"cut")
	tests := []struct {
		name string
		kind collection.UnifiedLogItemKind
		raw  []byte
		info collection.UnifiedLogRawEvidence
		want map[string]any
		// absent keys: the old names and the keys the case must not carry.
		absent []string
	}{
		{name: "complete line", kind: collection.UnifiedLogItemMalformed, raw: []byte("not-json"),
			want: map[string]any{"raw_line": "not-json", "raw_line_base64": "bm90LWpzb24=",
				"raw_line_sha1": wantSHA1([]byte("not-json")), "raw_line_original_length": 8},
			absent: []string{"raw_line_truncated", "raw_line_retained_length", "raw_line_original_sha1"}},
		{name: "truncated provider line", kind: collection.UnifiedLogItemMalformed, raw: prefix,
			info: collection.UnifiedLogRawEvidence{Truncated: true, OriginalLength: 9 << 20, OriginalSHA1: "0123456789abcdef0123456789abcdef01234567"},
			want: map[string]any{"raw_line": string(prefix), "raw_line_base64": base64.StdEncoding.EncodeToString(prefix),
				"raw_line_truncated": true, "raw_line_original_length": 9 << 20,
				"raw_line_sha1": "0123456789abcdef0123456789abcdef01234567"},
			absent: []string{"raw_line_retained_length", "raw_line_original_sha1"}},
		{name: "invalid UTF-8", kind: collection.UnifiedLogItemMalformed, raw: invalid,
			want: map[string]any{"raw_line_base64": base64.StdEncoding.EncodeToString(invalid),
				"raw_line_sha1": wantSHA1(invalid), "raw_line_original_length": len(invalid)},
			absent: []string{"raw_line", "raw_line_truncated"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item, err := collection.NewUnifiedLogItem(tt.kind, nil, tt.raw, "bad line", tt.info)
			if err != nil {
				t.Fatalf("NewUnifiedLogItem(%q) error = %v", tt.raw, err)
			}
			got := sudoRawEvidence(item)
			for key, want := range tt.want {
				if got[key] != want {
					t.Errorf("sudoRawEvidence(%q) %s = %v, want %v", tt.raw, key, got[key], want)
				}
			}
			for _, key := range tt.absent {
				if _, ok := got[key]; ok {
					t.Errorf("sudoRawEvidence(%q) %s present, want absent", tt.raw, key)
				}
			}
		})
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

	rows, acq, err := (tccSudoModule{}).queryTCCScope(
		t.Context(), tccSudoScope{kind: "system", path: path},
		func(*tccSudoAcquisition, string, map[string]any, map[string]any, map[string]any) error { return nil },
	)
	if err == nil || acq.FailurePhase != "schema" || len(rows) != 0 {
		t.Errorf("queryTCCScope(%q): rows=%d phase=%q err=%v, want 0/schema/non-nil",
			path, len(rows), acq.FailurePhase, err)
	}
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

			records, _, streamErr := streamTCCSudo(t, t.Context(), emptyTCCLogHandle(), func(types.Record) error { return nil })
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

func emptyTCCLogHandle() *fakeUnifiedLogHandle {
	return &fakeUnifiedLogHandle{
		query: collection.UnifiedLogQuery{
			Scope:  collection.UnifiedLogInterestSudoCommands,
			Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
		},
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

			recs, _, streamErr := streamTCCSudo(t, t.Context(), emptyTCCLogHandle(), func(types.Record) error { return nil })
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
			scopes, _ := (tccSudoModule{}).buildScopes(t.Context())
			if len(scopes) != 2 {
				t.Fatalf("scopes = %+v, want system and fixture", scopes)
			}
			scope := scopes[1]
			var rec types.Record
			err := (tccSudoModule{}).finishScope(time.Now(), collection.Snapshot{}, tccScopeOutcome{scope: scope, state: tccScopeAbsent}, &tccSudoStats{}, func(r types.Record) error { rec = r; return nil })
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
			idx := newSudoIndex()
			idx.record(tccSudoUsage{actingUser: tc.username + tc.owner, commandPath: "/bin/true"})
			_, matchedBy := idx.join(0, "com.example.Departed", scope.username)
			wantJoin := ""
			if tc.username != "" {
				wantJoin = "acting_user"
			}
			if matchedBy != wantJoin {
				t.Errorf("bundle-ID grant match = %q, want %q", matchedBy, wantJoin)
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
	scopes, issues := (tccSudoModule{}).buildScopes(t.Context())
	if len(scopes) != 2 || scopes[1].path != filepath.Join(home, userTCCPath) {
		t.Fatalf("scopes = %+v, want unavailable-owner candidate path retained", scopes)
	}
	if len(issues) != 1 || issues[0].Reason != "dscl_exec_failed" {
		t.Fatalf("issues = %+v, want only the dscl failure, the Lstat cause stays on the scope", issues)
	}
	scope := scopes[1]
	var rec types.Record
	if err := (tccSudoModule{}).finishScope(time.Now(), collection.Snapshot{}, tccScopeOutcome{scope: scope, state: tccScopeAbsent}, &tccSudoStats{}, func(r types.Record) error { rec = r; return nil }); err != nil {
		t.Fatal(err)
	}
	if rec.SourcePath != scope.path || rec.Username != "" || rec.Data["username"] != "" || rec.Data["username_kind"] != "unresolved" || rec.Data["scope_origin"] != "unlisted_home" || rec.Data["uid"] != nil || rec.Data["directory_owner"] != nil || !strings.Contains(scope.usernameError, statErr.Error()) {
		t.Errorf("unavailable-owner scope = %+v, record = %+v", scope, rec)
	}
	idx := newSudoIndex()
	idx.record(tccSudoUsage{actingUser: "root", commandPath: "/bin/true"})
	if _, matchedBy := idx.join(0, "com.example.Departed", scope.username); matchedBy != "" {
		t.Errorf("unavailable owner joined by %q", matchedBy)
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
	records, _, err := streamTCCSudo(t, t.Context(), &tccSequenceLogHandle{}, func(types.Record) error { return nil })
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
		want            []tccSudoScope
		wantRefused     string // "<reason> <home>"
		wantErrorSubstr string
	}{
		{
			name:   "unusable uid home",
			issues: []dsclDiscoveryIssue{unusable(home)},
			want: []tccSudoScope{{kind: "user", path: filepath.Join(home, userTCCPath), origin: "unusable_uid",
				usernameKind: "unresolved", usernameError: `the account is unknown: invalid syntax (UniqueID "not-a-uid")`, owner: owner}},
		},
		{name: "unusable uid symlinked home", issues: []dsclDiscoveryIssue{unusable(link)}, wantRefused: "home_symlink " + link},
		{name: "unusable uid nonexistent home", issues: []dsclDiscoveryIssue{unusable(filepath.Join(usersDir, "nonexistent"))}, wantRefused: "nonexistent_home " + filepath.Join(usersDir, "nonexistent")},
		{
			name:  "service account home",
			homes: []userHome{{Home: home, UID: 401, Username: "account-401"}},
			want: []tccSudoScope{{kind: "user", path: filepath.Join(home, userTCCPath), origin: "directory_services",
				uid: 401, uidKnown: true, username: "account-401", usernameKind: "directory_services"}},
		},
		// Only an unusable-UID issue is examined as a scope: the
		// users_shared issue carries a home that is never a scope.
		{name: "users shared directory", issues: []dsclDiscoveryIssue{{Home: shared, Reason: "users_shared"}}},
		{
			name:            "unusable uid with owner lookup failure",
			issues:          []dsclDiscoveryIssue{unusable(home)},
			lookupErr:       noUserErr,
			want:            []tccSudoScope{{kind: "user", path: filepath.Join(home, userTCCPath), origin: "unusable_uid", usernameKind: "unresolved"}},
			wantErrorSubstr: "directory owner uid",
		},
		{name: "unusable uid home beneath a symlink", issues: []dsclDiscoveryIssue{unusable(filepath.Join(link, "home"))}, wantRefused: "home_unreadable " + filepath.Join(link, "home")},
		{
			// A filesystem-only home gets the no-follow walk for its owner.
			name:            "home without account beneath a symlink",
			homes:           []userHome{{Home: filepath.Join(link, "home"), UID: 0}},
			issues:          []dsclDiscoveryIssue{{Home: filepath.Join(link, "home"), UIDRaw: "0", Reason: "home_without_account"}},
			want:            []tccSudoScope{{kind: "user", path: filepath.Join(link, "home", userTCCPath), origin: "unlisted_home", usernameKind: "unresolved"}},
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
			scopes, issues := (tccSudoModule{}).buildScopes(t.Context())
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
		status := tccTestStatus(time.Now(), collection.Snapshot{}, &tccSudoStats{sourceIssues: discovered})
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

// Ordered gap controls.

func sudoGapItem(t *testing.T) collection.UnifiedLogItem {
	t.Helper()
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemGap, nil, nil, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem gap: %v", err)
	}
	return item
}

// orderedSudoLogHandle delivers items in order and records whether Consume
// has returned, so a test can tell a flush before source end from one at it.
type orderedSudoLogHandle struct {
	query collection.UnifiedLogQuery
	items []collection.UnifiedLogItem
	ended bool
}

func (h *orderedSudoLogHandle) Query() collection.UnifiedLogQuery { return h.query }

func (h *orderedSudoLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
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
	h.ended = true
	return collection.UnifiedLogSummary{}, nil
}

type sudoGapRun struct {
	records         []types.Record
	emittedAfterEnd map[string]bool // command_path -> emitted after Consume returned
	stats           *tccSudoStats
	idx             *tccSudoIndex
	status          map[string]any
}

// consumeSudoGapItems runs the production consumeSudoLog over one ordered
// delivery, including its source-end flush.
func consumeSudoGapItems(t *testing.T, query collection.UnifiedLogQuery, items []collection.UnifiedLogItem) sudoGapRun {
	t.Helper()
	handle := &orderedSudoLogHandle{query: query, items: items}
	now := time.Date(2026, 8, 27, 17, 0, 0, 0, time.UTC)
	snapshot := collection.NewSnapshot("fixture", now, "fixture")
	run := sudoGapRun{emittedAfterEnd: map[string]bool{}, stats: &tccSudoStats{}, idx: newSudoIndex()}
	consumeErr := (tccSudoModule{}).consumeSudoLog(t.Context(), handle, now, snapshot, run.idx, run.stats, func(rec types.Record) error {
		run.records = append(run.records, rec)
		if rec.Data["evidence_kind"] == "sudo_command" {
			if path, _ := rec.Data["command_path"].(string); path != "" {
				run.emittedAfterEnd[path] = handle.ended
			}
		}
		return nil
	})
	if consumeErr != nil {
		t.Fatalf("consumeSudoLog() error = %v", consumeErr)
	}
	run.status = tccTestStatus(now, snapshot, run.stats).Data
	return run
}

func sudoCommandFor(t *testing.T, records []types.Record, path string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, rec := range tccRecords(records, "sudo_command") {
		if rec.Data["command_path"] == path {
			found = append(found, rec.Data)
		}
	}
	if len(found) != 1 {
		t.Fatalf("sudo_command records for %s = %d, want 1", path, len(found))
	}
	return found[0]
}

var (
	sudoGapExactQuery = collection.UnifiedLogQuery{
		Scope:  collection.UnifiedLogInterestSudoCommands,
		Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
	}
	sudoGapCombinedQuery = collection.UnifiedLogQuery{Scopes: []collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
		collection.UnifiedLogInterestSudoCommands,
	}}
	sudoGapBroadQuery = collection.UnifiedLogQuery{
		Scope:  collection.UnifiedLogInterestAll,
		Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
	}
)

// An identity-bearing split notice held across a source line its consumer
// could not see is incomplete in every cohort: the scope-exact source
// delivers the malformed line itself, a combined focused or broad source
// delivers the ordered gap control in its place (the deliveries the
// provider test TestUnifiedLogSourceGapControlRecipients requires). Either
// way the notice is marked, never joins by command path, and keeps its
// acting-user association and raw evidence, whether a later notice flushes
// it before the source ends or the source end does.
func TestSudoGapControlMarksHeldNotice(t *testing.T) {
	start := time.Date(2026, 8, 27, 10, 0, 0, 0, time.UTC)
	const initial = "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a"
	for _, cohort := range []struct {
		name  string
		query collection.UnifiedLogQuery
		exact bool
	}{
		{"exact sudo source", sudoGapExactQuery, true},
		{"combined focused source", sudoGapCombinedQuery, false},
		{"broad source", sudoGapBroadQuery, false},
	} {
		for _, nextNotice := range []bool{false, true} {
			completedBy := sudoCompletedSourceEnd
			if nextNotice {
				completedBy = sudoCompletedNextNotice
			}
			t.Run(cohort.name+"/"+completedBy, func(t *testing.T) {
				uncertainty := sudoGapItem(t)
				if cohort.exact {
					uncertainty = sudoMalformedItem(t)
				}
				items := []collection.UnifiedLogItem{
					sudoProcessItem(t, initial, 4242, start),
					uncertainty,
					sudoProcessItem(t, "alice : (command continued) /etc/b", 4242, start.Add(100*time.Microsecond)),
				}
				if nextNotice {
					items = append(items, sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 4242, start.Add(500*time.Millisecond)))
				}
				got := consumeSudoGapItems(t, cohort.query, items)

				d := sudoCommandFor(t, got.records, "/usr/bin/vim")
				if d["reassembly_gap_suspected"] != true || d["parse_ambiguous"] != true || d["evidence_partial"] != true {
					t.Errorf("gap/ambiguous/partial = %v/%v/%v, want true/true/true", d["reassembly_gap_suspected"], d["parse_ambiguous"], d["evidence_partial"])
				}
				if d["command_fragments"] != 2 || d["reassembly_completed_by"] != completedBy {
					t.Errorf("fragments/completed_by = %v/%v, want 2/%s", d["command_fragments"], d["reassembly_completed_by"], completedBy)
				}
				if afterEnd := got.emittedAfterEnd["/usr/bin/vim"]; afterEnd == nextNotice {
					t.Errorf("held notice emitted after source end = %v, want %v", afterEnd, !nextNotice)
				}
				// Already-held raw evidence is retained.
				if d["raw_message"] != initial || d["acting_user"] != "alice" {
					t.Errorf("raw_message/acting_user = %v/%v, want the held initial line and alice", d["raw_message"], d["acting_user"])
				}
				if _, ok := d["log_fields"].(map[string]any); !ok {
					t.Errorf("log_fields = %#v, want the held decoded line", d["log_fields"])
				}
				if n := len(tccRecords(got.records, "sudo_command_continuation")); n != 1 {
					t.Errorf("continuation records = %d, want 1", n)
				}
				// No path join; the permitted weak correlation remains.
				if _, joined := got.idx.byPath["/usr/bin/vim"]; joined {
					t.Error("incomplete notice entered the command-path index")
				}
				if _, basis := got.idx.join(1, "/usr/bin/vim", "alice"); basis != "acting_user" {
					t.Errorf("join basis = %q, want acting_user", basis)
				}
				// The control is not a routed line and not attributed
				// malformed evidence; a delivered malformed line is both.
				wantMalformed, wantRouted := 0, len(items)-1
				if cohort.exact {
					wantMalformed, wantRouted = 1, len(items)
				}
				if n := len(tccRecords(got.records, "sudo_log_line")); n != wantMalformed {
					t.Errorf("sudo_log_line records = %d, want %d", n, wantMalformed)
				}
				if got.status["sudo_routed_count"] != wantRouted || got.status["sudo_malformed_emitted"] != wantMalformed || got.status["sudo_gap_errors"] != 1-wantMalformed {
					t.Errorf("sudo_routed_count/sudo_malformed_emitted/sudo_gap_errors = %v/%v/%v, want %d/%d/%d", got.status["sudo_routed_count"], got.status["sudo_malformed_emitted"], got.status["sudo_gap_errors"], wantRouted, wantMalformed, 1-wantMalformed)
				}
				if nextNotice {
					// The notice that followed the control is complete.
					later := sudoCommandFor(t, got.records, "/bin/ls")
					if later["parse_ambiguous"] != nil || later["reassembly_gap_suspected"] != nil {
						t.Errorf("later notice ambiguous/gap = %v/%v, want unmarked", later["parse_ambiguous"], later["reassembly_gap_suspected"])
					}
				}
			})
		}
	}
}

// Clean controls from a combined source: with no withheld line, a
// two-fragment notice and a single-entry notice still join by path.
func TestSudoGapControlCleanNoticesStillJoin(t *testing.T) {
	start := time.Date(2026, 8, 27, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		items     func(t *testing.T) []collection.UnifiedLogItem
		fragments any
	}{
		{"two fragments", func(t *testing.T) []collection.UnifiedLogItem {
			return []collection.UnifiedLogItem{
				sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a", 4242, start),
				sudoProcessItem(t, "alice : (command continued) /etc/b", 4242, start.Add(100*time.Microsecond)),
			}
		}, 2},
		{"single entry", func(t *testing.T) []collection.UnifiedLogItem {
			return []collection.UnifiedLogItem{
				sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a", 4242, start),
			}
		}, nil},
	} {
		for _, query := range []collection.UnifiedLogQuery{sudoGapCombinedQuery, sudoGapBroadQuery} {
			t.Run(tc.name+"/"+fmt.Sprint(query.Scopes), func(t *testing.T) {
				got := consumeSudoGapItems(t, query, tc.items(t))
				d := sudoCommandFor(t, got.records, "/usr/bin/vim")
				if d["parse_ambiguous"] != nil || d["reassembly_gap_suspected"] != nil || d["evidence_partial"] != nil {
					t.Errorf("ambiguous/gap/partial = %v/%v/%v, want unmarked", d["parse_ambiguous"], d["reassembly_gap_suspected"], d["evidence_partial"])
				}
				if d["command_fragments"] != tc.fragments {
					t.Errorf("command_fragments = %v, want %v", d["command_fragments"], tc.fragments)
				}
				if _, basis := got.idx.join(1, "/usr/bin/vim", "alice"); basis != "command_path" {
					t.Errorf("join basis = %q, want command_path", basis)
				}
			})
		}
	}
}

// A control marks only notices held when it arrives: with none held it
// changes nothing and emits nothing; with several held it marks all of
// them, and a notice that starts after it stays complete.
func TestSudoGapControlPendingState(t *testing.T) {
	start := time.Date(2026, 8, 27, 10, 0, 0, 0, time.UTC)
	t.Run("no held notice", func(t *testing.T) {
		got := consumeSudoGapItems(t, sudoGapCombinedQuery, []collection.UnifiedLogItem{sudoGapItem(t)})
		if len(got.records) != 0 {
			t.Fatalf("records = %d, want none for a lone control", len(got.records))
		}
		if got.status["sudo_routed_count"] != 0 || got.status["sudo_malformed_emitted"] != 0 || got.status["sudo_gap_errors"] != 1 {
			t.Errorf("sudo_routed_count/sudo_malformed_emitted/sudo_gap_errors = %v/%v/%v, want 0/0/1", got.status["sudo_routed_count"], got.status["sudo_malformed_emitted"], got.status["sudo_gap_errors"])
		}
		// Through Stream, the lone control still makes a completed run partial.
		withTCCSeams(t, filepath.Join(tccTempDir(t), "TCC.db"), nil)
		records, _, streamErr := streamTCCSudo(t, t.Context(), &orderedSudoLogHandle{query: sudoGapCombinedQuery, items: []collection.UnifiedLogItem{sudoGapItem(t)}},
			func(types.Record) error { return nil })
		if statuses := tccRecords(records, "collection_status"); streamErr != nil || len(statuses) != 1 || statuses[0].Data["partial"] != true || statuses[0].Data["termination"] != "completed" {
			t.Errorf("Stream error = %v, statuses = %v, want one completed partial status", streamErr, statuses)
		}

		got = consumeSudoGapItems(t, sudoGapCombinedQuery, []collection.UnifiedLogItem{
			sudoGapItem(t),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a", 4242, start),
		})
		d := sudoCommandFor(t, got.records, "/usr/bin/vim")
		if d["parse_ambiguous"] != nil {
			t.Errorf("notice after the control parse_ambiguous = %v, want unmarked", d["parse_ambiguous"])
		}
		if _, basis := got.idx.join(1, "/usr/bin/vim", "alice"); basis != "command_path" {
			t.Errorf("join basis = %q, want command_path", basis)
		}
	})
	t.Run("several held notices", func(t *testing.T) {
		got := consumeSudoGapItems(t, sudoGapCombinedQuery, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a", 1, start),
			sudoProcessItem(t, "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/nano /etc/c", 2, start.Add(time.Microsecond)),
			sudoGapItem(t),
			sudoProcessItem(t, "carol : TTY=ttys003 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/less /etc/e", 3, start.Add(2*time.Microsecond)),
			sudoProcessItem(t, "alice : (command continued) /etc/b", 1, start.Add(3*time.Microsecond)),
		})
		for _, tc := range []struct{ path, user, basis string }{
			{"/usr/bin/vim", "alice", "acting_user"},
			{"/usr/bin/nano", "bob", "acting_user"},
			{"/usr/bin/less", "carol", "command_path"},
		} {
			d := sudoCommandFor(t, got.records, tc.path)
			marked := tc.basis == "acting_user"
			if (d["parse_ambiguous"] == true) != marked {
				t.Errorf("%s parse_ambiguous = %v, want marked %v", tc.path, d["parse_ambiguous"], marked)
			}
			// A held notice, single-part (nano) or reassembled (vim), is
			// partial evidence once a control may have lost one of its parts.
			if (d["evidence_partial"] == true) != marked {
				t.Errorf("%s evidence_partial = %v, want %v", tc.path, d["evidence_partial"], marked)
			}
			if _, basis := got.idx.join(1, tc.path, tc.user); basis != tc.basis {
				t.Errorf("%s join basis = %q, want %s", tc.path, basis, tc.basis)
			}
		}
		vim := sudoCommandFor(t, got.records, "/usr/bin/vim")
		if vim["reassembly_gap_suspected"] != true || vim["command_fragments"] != 2 {
			t.Errorf("reassembled vim gap/fragments = %v/%v, want true/2", vim["reassembly_gap_suspected"], vim["command_fragments"])
		}
		if got.status["sudo_routed_count"] != 4 {
			t.Errorf("sudo_routed_count = %v, want 4 (control excluded)", got.status["sudo_routed_count"])
		}
	})
}

// A callback rejection of the notice a control marked stops consumption with
// that callback error, like any held-notice flush.
func TestSudoGapControlFlushCallbackRejection(t *testing.T) {
	start := time.Date(2026, 8, 27, 10, 0, 0, 0, time.UTC)
	handle := &orderedSudoLogHandle{query: sudoGapCombinedQuery, items: []collection.UnifiedLogItem{
		sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a", 4242, start),
		sudoGapItem(t),
		sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 4242, start.Add(500*time.Millisecond)),
		sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat", 4243, start.Add(600*time.Millisecond)),
	}}
	errReject := errors.New("sink rejected")
	calls := 0
	now := time.Date(2026, 8, 27, 17, 0, 0, 0, time.UTC)
	consumeErr := (tccSudoModule{}).consumeSudoLog(t.Context(), handle, now, collection.NewSnapshot("fixture", now, "fixture"), newSudoIndex(), &tccSudoStats{}, func(rec types.Record) error {
		calls++
		if rec.Data["parse_ambiguous"] != true {
			t.Errorf("first callback record parse_ambiguous = %v, want the marked held notice", rec.Data["parse_ambiguous"])
		}
		return errReject
	})
	if consumeErr == nil || !consumeErr.isCallback || !errors.Is(consumeErr, errReject) {
		t.Fatalf("consumeSudoLog() error = %v, want the callback rejection", consumeErr)
	}
	if calls != 1 {
		t.Errorf("callbacks = %d, want 1", calls)
	}
	if handle.ended {
		t.Error("consumption continued after the callback rejection")
	}
}

// Incomplete completions and invalid UTF-8 text.

// sudoForgedFirstPart is the first part of a split notice whose working
// directory forges " ; COMMAND=": the real COMMAND= would follow in a
// continuation part that never arrives. Only cases that must be marked use it.
const sudoForgedFirstPart = "alice : TTY=ttys001 ; PWD=/x ; COMMAND=/usr/bin/granted"

// sudoCompleteFirstPart is a complete, non-forged notice. The controls use it,
// so no test requires a forged path to join.
const sudoCompleteFirstPart = "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/granted"

type sudoSourceRun struct {
	records    []types.Record
	idx        *tccSudoIndex
	stats      *tccSudoStats
	consumeErr *sudoConsumeError
}

// runSudoSource runs the production consumeSudoLog over one fake source,
// including its source-end flush, and keeps the source error and stats.
func runSudoSource(t *testing.T, handle collection.UnifiedLogHandle) sudoSourceRun {
	t.Helper()
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	run := sudoSourceRun{idx: newSudoIndex(), stats: &tccSudoStats{}}
	run.consumeErr = (tccSudoModule{}).consumeSudoLog(t.Context(), handle, now, collection.NewSnapshot("fixture", now, "fixture"), run.idx, run.stats,
		func(rec types.Record) error { run.records = append(run.records, rec); return nil })
	if run.consumeErr != nil && run.consumeErr.isCallback {
		t.Fatalf("consumeSudoLog() callback error = %v", run.consumeErr)
	}
	return run
}

// A held notice completed at the end of a failed or cancelled source may be
// missing its continuation (and with it the real COMMAND=): it is marked like
// a gap-suspected notice and never joins by command path, while the
// acting-user correlation stays. A clean source end, a next-notice
// completion, and a window-gap completion still join by path.
func TestSudoIncompleteCompletionNotJoinedByPath(t *testing.T) {
	start := time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC)
	query := collection.UnifiedLogQuery{
		Scope:  collection.UnifiedLogInterestSudoCommands,
		Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
	}
	later := "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls"
	for _, tc := range []struct {
		name        string
		handle      func(t *testing.T) *fakeUnifiedLogHandle
		wantErr     bool
		completedBy string
		fragments   int
		wantJoin    bool
	}{
		{"consume error after the first part", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
			}, err: errors.New("reading shared log show: unexpected EOF")}
		}, true, sudoCompletedSourceEnd, 1, false},
		{"summary source failure after the first part", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
			}, summary: collection.UnifiedLogSummary{WaitError: "exit status 1"}}
		}, true, sudoCompletedSourceEnd, 1, false},
		{"summary source failure after two parts", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
				sudoProcessItem(t, "alice : (command continued) /a", 4242, start.Add(time.Microsecond)),
			}, summary: collection.UnifiedLogSummary{ReadError: "decode: invalid character"}}
		}, true, sudoCompletedSourceEnd, 2, false},
		{"clean source end (control)", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
			}}
		}, false, sudoCompletedSourceEnd, 1, true},
		{"clean source end after two parts (control)", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
				sudoProcessItem(t, "alice : (command continued) /a", 4242, start.Add(time.Microsecond)),
			}}
		}, false, sudoCompletedSourceEnd, 2, true},
		{"next notice before a failed source end (control)", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
				sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 4242, start.Add(500*time.Millisecond)),
			}, err: errors.New("reading shared log show: unexpected EOF")}
		}, true, sudoCompletedNextNotice, 1, true},
		// A window-gap completion is not marked incomplete.
		{"window gap completion (control)", func(t *testing.T) *fakeUnifiedLogHandle {
			return &fakeUnifiedLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
				sudoProcessItem(t, later, 4243, start.Add(sudoContinuationWindow+time.Microsecond)),
			}}
		}, false, sudoCompletedWindowGap, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runSudoSource(t, tc.handle(t))
			if (got.consumeErr != nil) != tc.wantErr {
				t.Fatalf("consumeSudoLog() error = %v, want source error %v", got.consumeErr, tc.wantErr)
			}
			d := sudoCommandFor(t, got.records, "/usr/bin/granted")
			if d["reassembly_completed_by"] != tc.completedBy {
				t.Errorf("reassembly_completed_by = %v, want %s", d["reassembly_completed_by"], tc.completedBy)
			}
			if (d["parse_ambiguous"] == true) == tc.wantJoin {
				t.Errorf("parse_ambiguous = %v, want marked %v", d["parse_ambiguous"], !tc.wantJoin)
			}
			// The gap-suspected marking: a reassembled notice also says so,
			// and every marked notice is partial evidence.
			wantGap := !tc.wantJoin && tc.fragments > 1
			if (d["reassembly_gap_suspected"] == true) != wantGap || (d["evidence_partial"] == true) != !tc.wantJoin {
				t.Errorf("reassembly_gap_suspected/evidence_partial = %v/%v, want %v/%v", d["reassembly_gap_suspected"], d["evidence_partial"], wantGap, !tc.wantJoin)
			}
			_, pathKey := got.idx.byPath["/usr/bin/granted"]
			if pathKey != tc.wantJoin {
				t.Errorf("command-path index holds /usr/bin/granted = %v, want %v", pathKey, tc.wantJoin)
			}
			wantBasis := "acting_user"
			if tc.wantJoin {
				wantBasis = "command_path"
			}
			if _, basis := got.idx.join(1, "/usr/bin/granted", "alice"); basis != wantBasis {
				t.Errorf("join basis = %q, want %s", basis, wantBasis)
			}
		})
	}
	// A source that ends with the cancellation cause leaves the held notice
	// incomplete.
	t.Run("cancelled source end", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		handle := &tccSequenceLogHandle{query: query, items: []collection.UnifiedLogItem{
			sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
		}, onItem: func(int) { cancel() }}
		now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
		idx := newSudoIndex()
		var records []types.Record
		consumeErr := (tccSudoModule{}).consumeSudoLog(ctx, handle, now, collection.NewSnapshot("fixture", now, "fixture"), idx, newTCCTestStats(tccAppendTo(&records)),
			tccAppendTo(&records))
		if consumeErr == nil || consumeErr.isCallback || consumeErr.err != context.Canceled {
			t.Fatalf("consumeSudoLog() error = %v, want the non-callback cancellation cause", consumeErr)
		}
		if d := sudoCommandFor(t, records, "/usr/bin/granted"); d["parse_ambiguous"] != true {
			t.Errorf("parse_ambiguous = %v, want true", d["parse_ambiguous"])
		}
		if _, basis := idx.join(1, "/usr/bin/granted", "alice"); basis != "acting_user" {
			t.Errorf("join basis = %q, want acting_user", basis)
		}
	})
}

// A TEXT cell that is not valid UTF-8 keeps its exact bytes in the blob
// representation (hex, base64, length, digest) at any length instead of
// being replaced with U+FFFD at JSON encoding; valid text is unchanged.
func TestTCCInvalidUTF8TextKeepsBytes(t *testing.T) {
	long := append([]byte{0xFF}, []byte(strings.Repeat("a", tccSudoBlobCap+904))...)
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
		retained := tc.source[:min(len(tc.source), tccSudoBlobCap)]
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
