// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic output contract.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/recordcap"
	"github.com/DataDog/kangal/internal/types"
)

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

// sudoStartedAt is the run snapshot time: every record's Collected equals it (OUT-1).
var sudoStartedAt = time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC)

// newSudoHistoryRun builds the run from the module's exact Plan() (TEST-2). Pass
// one option per declared handle; the missing-handle test passes none.
func newSudoHistoryRun(t *testing.T, opts ...collection.RunOption) *collection.Run {
	t.Helper()
	m := sudoHistoryModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans(%q) error = %v", m.Name(), err)
	}
	snapshot := collection.NewSnapshot("test", sudoStartedAt, "test-host")
	return collection.NewRun(snapshot, append([]collection.RunOption{plans}, opts...)...)
}

// streamSudoHistory runs one Stream over a fake unified-log handle and captured
// callback (the TEST-2 sink), returning the captured records, how many
// callback invocations were accepted, and the stream error.
func streamSudoHistory(t *testing.T, ctx context.Context, handle collection.UnifiedLogHandle, fn func(rec types.Record) error) ([]types.Record, int, error) {
	t.Helper()
	streams, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{
		sudoHistoryModuleName: handle,
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles: %v", err)
	}
	run := newSudoHistoryRun(t, streams)

	var records []types.Record
	accepted := 0
	streamErr := sudoHistoryModule{}.Stream(ctx, run, func(rec types.Record) error {
		records = append(records, rec)
		if err := fn(rec); err != nil {
			return err
		}
		accepted++
		return nil
	})
	return records, accepted, streamErr
}

func sudoRecords(records []types.Record, kind string) []types.Record {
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

// sudoKinds lists each record's kind: its evidence_kind or record_kind.
func sudoKinds(records []types.Record) []string {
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

func TestSudoParsing(t *testing.T) {
	tests := []struct {
		name    string
		msg     string
		wantErr bool
		check   func(t *testing.T, u sudoHistoryUsage)
	}{
		{
			name: "full command line",
			msg:  "alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/osascript -e 'tell app \"x\"'",
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.cwd != "" || u.targetUser != "" || u.commandPath != "/bin/ls" {
					t.Errorf("cwd/targetUser/commandPath = %q/%q/%q, want \"\"/\"\"//bin/ls", u.cwd, u.targetUser, u.commandPath)
				}
			},
		},
		{
			name: "optional GROUP and TSID stay out of target_user",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; GROUP=staff ; TSID=00000A ; COMMAND=/bin/ls -l",
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.fields["ENV"] != "FOO=bar BAZ=1" || u.targetUser != "root" || u.command != "/bin/ls" {
					t.Errorf("ENV/targetUser/command = %q/%q/%q", u.fields["ENV"], u.targetUser, u.command)
				}
			},
		},
		{
			name: "ENV ended by space (older sudo)",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; ENV=FOO=bar COMMAND=/bin/sh -c 'a ; B=1'",
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.fields["ENV"] != "FOO=bar" || u.command != "/bin/sh -c 'a ; B=1'" {
					t.Errorf("ENV/command = %q/%q", u.fields["ENV"], u.command)
				}
			},
		},
		{
			name: "HOST and CHROOT",
			msg:  "alice : HOST=mac ; TTY=ttys001 ; CHROOT=/jail ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.tty != "ttys001" || u.fields["HOST"] != "mac" || u.fields["CHROOT"] != "/jail" {
					t.Errorf("tty/fields = %q/%v", u.tty, u.fields)
				}
			},
		},
		{
			name: "working directory containing a semicolon",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp/a ; b ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.cwd != "/tmp/a ; b" || u.targetUser != "root" {
					t.Errorf("cwd/targetUser = %q/%q", u.cwd, u.targetUser)
				}
			},
		},
		{
			name: "padded short user name",
			msg:  "     bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.actingUser != "bob" {
					t.Errorf("actingUser = %q, want bob", u.actingUser)
				}
			},
		},
		{
			name: "rejection notice",
			msg:  "alice : user NOT in sudoers ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.reason != "user NOT in sudoers" || u.actingUser != "alice" || u.commandPath != "/bin/ls" {
					t.Errorf("reason/actingUser/commandPath = %q/%q/%q", u.reason, u.actingUser, u.commandPath)
				}
			},
		},
		{
			name: "rejection notice with error string",
			msg:  "alice : unable to resolve host : nodename nor servname provided ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
				if !u.ambiguous || !slices.Equal(u.duplicates, []string{"USER"}) || u.targetUser != "nobody" {
					t.Errorf("ambiguous/duplicates/targetUser = %v/%v/%q", u.ambiguous, u.duplicates, u.targetUser)
				}
			},
		},
		{
			name: "escaped space in command path",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/Applications/My#040Tool.app/Contents/MacOS/tool --x",
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.commandPath != "./install.sh" || u.commandPathResolved != "/Users/alice/src/install.sh" {
					t.Errorf("commandPath/resolved = %q/%q", u.commandPath, u.commandPathResolved)
				}
			},
		},
		{
			name: "relative command path resolves against escaped PWD",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp/a#011b ; USER=root ; COMMAND=./tool",
			check: func(t *testing.T, u sudoHistoryUsage) {
				if u.cwd != "/tmp/a#011b" || u.commandPathResolved != "/tmp/a\tb/tool" {
					t.Errorf("cwd/resolved = %q/%q, want the logged cwd and /tmp/a<tab>b/tool", u.cwd, u.commandPathResolved)
				}
			},
		},
		{
			name: "sudo -v and -l operation names never resolve against PWD",
			msg:  "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=validate",
			check: func(t *testing.T, u sudoHistoryUsage) {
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
			check: func(t *testing.T, u sudoHistoryUsage) {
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
		&sudoHistoryStats{}, func(rec types.Record) error {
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
// the emitted records with the consumer's counters.
func consumeSudoItems(t *testing.T, items []collection.UnifiedLogItem) ([]types.Record, *sudoHistoryStats) {
	t.Helper()
	consumer, records := feedSudoItems(t, items)
	if err := consumer.flushAll(sudoCompletedSourceEnd); err != nil {
		t.Fatalf("flushAll: %v", err)
	}
	return *records, consumer.stats
}

// sudoStringField returns one string value of a record, failing the test when it
// is absent or not a string.
func sudoStringField(t *testing.T, data map[string]any, key string) string {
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
		records, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", message, 4242, start))
		commands := sudoRecords(records, "sudo_command")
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
		records, stats := consumeSudoItems(t, sudoSplitItems(t, "alice", prefix+spacedCommand, 4242, start))
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(commands))
		}
		data := commands[0].Data
		if got := sudoStringField(t, data, "command"); got != spacedCommand {
			t.Errorf("reassembled command differs from the logged command (len %d vs %d)", len(got), len(spacedCommand))
		}
		if data["command_reassembled"] != true || data["command_fragments"] != len(parts) {
			t.Errorf("reassembly markers = %v/%v, want true/%d", data["command_reassembled"], data["command_fragments"], len(parts))
		}
		wantCompletes := slices.Repeat([]string{"space"}, len(parts)-1)
		if joins, _ := data["command_fragment_joins"].([]string); !slices.Equal(joins, wantCompletes) {
			t.Errorf("fragment joins = %v, want %v", joins, wantCompletes)
		}
		if data["raw_message"] != parts[0] {
			t.Error("raw_message must stay the exact first logged part")
		}
		if data["reassembly_completed_by"] != sudoCompletedSourceEnd || data["evidence_partial"] != nil {
			t.Errorf("completed_by/evidence_partial = %v/%v, want source_end/absent", data["reassembly_completed_by"], data["evidence_partial"])
		}
		continuations := sudoRecords(records, "sudo_command_continuation")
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
	})

	t.Run("mid-word breaks rebuild without inserted spaces", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+blobCommand)
		records, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", prefix+blobCommand, 4243, start))
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 {
			t.Fatalf("sudo_command records = %d, want 1", len(commands))
		}
		if sudoStringField(t, commands[0].Data, "command") != blobCommand {
			t.Error("reassembled blob command differs from the logged command")
		}
		// The first break falls on the space before the blob; every later
		// part fills its budget inside the blob, so its join is unknown.
		wantCompletes := append([]string{"space"}, slices.Repeat([]string{"unknown"}, len(parts)-2)...)
		if joins, _ := commands[0].Data["command_fragment_joins"].([]string); !slices.Equal(joins, wantCompletes) {
			t.Errorf("fragment joins = %v, want %v", joins, wantCompletes)
		}
		if commands[0].Data["parse_ambiguous"] != true {
			t.Errorf("parse_ambiguous = %v, want true for an unknown join", commands[0].Data["parse_ambiguous"])
		}
	})

	t.Run("unknown part join in PWD makes a relative command ambiguous", func(t *testing.T) {
		longPWD := "/Users/alice/" + strings.Repeat("d", 940)
		logline := "TTY=ttys001 ; PWD=" + longPWD + " ; USER=root ; COMMAND=./tool -v"
		records, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", logline, 4246, start))
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["parse_ambiguous"] != true {
			t.Fatalf("commands = %v, want one parse_ambiguous command", commands)
		}
	})

	t.Run("word ending at the budget is ambiguous", func(t *testing.T) {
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
		records, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", logline, 4245, start))
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["parse_ambiguous"] != true {
			t.Fatalf("commands = %v, want one parse_ambiguous command", commands)
		}
	})

	t.Run("long working directory pushes COMMAND into a continuation", func(t *testing.T) {
		longPWD := "/Users/alice/" + strings.Repeat("d", 940)
		logline := "TTY=ttys001 ; PWD=" + longPWD + " ; USER=root ; COMMAND=/usr/bin/tool -v"
		parts := sudoSplitForTest("alice", logline)
		if strings.Contains(parts[0], "COMMAND=") {
			t.Fatalf("fixture first part still carries COMMAND=: %q", parts[0])
		}
		records, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", logline, 4244, start))
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["cwd"] != longPWD || commands[0].Data["command_path"] != "/usr/bin/tool" {
			t.Fatalf("commands = %v, want one command with the full working directory", commands)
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
		records, stats := consumeSudoItems(t, items)
		got := map[string]string{}
		for _, rec := range sudoRecords(records, "sudo_command") {
			got[sudoStringField(t, rec.Data, "acting_user")] = sudoStringField(t, rec.Data, "command")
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
				records, stats := consumeSudoItems(t, tc.items)
				orphans := sudoRecords(records, "sudo_command_continuation")
				if len(orphans) != 1 || orphans[0].Data["orphan"] != true || orphans[0].Data["evidence_partial"] != true {
					t.Fatalf("orphan records = %v", orphans)
				}
				if orphans[0].Data["orphan_reason"] != tc.reason {
					t.Errorf("orphan_reason = %v, want %q", orphans[0].Data["orphan_reason"], tc.reason)
				}
				if stats.sudoOrphans != 1 || stats.sudoContinuations != 0 {
					t.Errorf("orphans/attached = %d/%d, want 1/0", stats.sudoOrphans, stats.sudoContinuations)
				}
				for _, rec := range sudoRecords(records, "sudo_command") {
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
		notices := sudoRecords(*records, "sudo_notice")
		if len(notices) != 1 || notices[0].Data["notice_reason"] != "1 incorrect password attempt" ||
			notices[0].Data["reassembly_completed_by"] != sudoCompletedNextNotice {
			t.Fatalf("notices emitted before the final flush = %v, want the rejection completed by next_notice", notices)
		}
		if len(consumer.pending) != 1 || len(sudoRecords(*records, "sudo_command")) != 0 {
			t.Fatalf("pending/commands = %d/%d, want the execution still held", len(consumer.pending), len(sudoRecords(*records, "sudo_command")))
		}
		if err := consumer.flushAll(sudoCompletedSourceEnd); err != nil {
			t.Fatalf("flushAll: %v", err)
		}
	})

	t.Run("continuation window boundary", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+spacedCommand)
		// A part exactly at the window still attaches.
		records, stats := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 55, start),
			sudoProcessItem(t, parts[1], 55, start.Add(sudoContinuationWindow)),
		})
		if stats.sudoOrphans != 0 || stats.sudoContinuations != 1 || len(sudoRecords(records, "sudo_command")) != 1 {
			t.Errorf("at the window: orphans/attached/commands = %d/%d/%d, want 0/1/1", stats.sudoOrphans, stats.sudoContinuations, len(sudoRecords(records, "sudo_command")))
		}
		// Past the window, any later item completes the held notice first.
		consumer, emitted := feedSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 55, start),
			sudoProcessItem(t, "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 56, start.Add(sudoContinuationWindow+time.Microsecond)),
		})
		commands := sudoRecords(*emitted, "sudo_command")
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
		commands := sudoRecords(*records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_completed_by"] != sudoCompletedPendingBound {
			t.Fatalf("commands = %v, want only the oldest notice completed by pending_bound", commands)
		}
		if consumer.stats.sudoPendingBound != 1 || len(consumer.pending) != sudoMaxPendingNotices {
			t.Errorf("bound flushes/pending = %d/%d, want 1/%d", consumer.stats.sudoPendingBound, len(consumer.pending), sudoMaxPendingNotices)
		}
		orphans := sudoRecords(*records, "sudo_command_continuation")
		if len(orphans) != 1 || orphans[0].Data["orphan_reason"] != "the held notice of the same process was completed early at the pending bound" {
			t.Errorf("late part = %v, want an orphan labeled with the pending-bound completion", orphans)
		}
	})

	t.Run("malformed line between held parts is marked", func(t *testing.T) {
		parts := sudoSplitForTest("alice", prefix+spacedCommand)
		records, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, parts[0], 60, start),
			sudoMalformedItem(t),
			sudoProcessItem(t, parts[1], 60, start.Add(time.Microsecond)),
		})
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_gap_suspected"] != true || commands[0].Data["evidence_partial"] != true {
			t.Errorf("commands = %v, want the gap marked partial", commands)
		}
	})

	t.Run("malformed line next to a single-part notice is no reassembly gap but partial", func(t *testing.T) {
		records, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 61, start),
			sudoMalformedItem(t),
		})
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["reassembly_gap_suspected"] != nil || commands[0].Data["evidence_partial"] != true {
			t.Errorf("commands = %v, want a single-part notice marked partial without reassembly_gap_suspected", commands)
		}
	})

	t.Run("rejection whose fields did not parse stays a notice", func(t *testing.T) {
		records, stats := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : a password is required ; TTY=ttys001 ; PWD=/tmp ; USER=root ;", 62, start),
		})
		notices := sudoRecords(records, "sudo_notice")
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
		records, stats := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : user NOT in sudoers ; TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 10, start),
		})
		notices := sudoRecords(records, "sudo_notice")
		if len(notices) != 1 || stats.sudoNotices != 1 || stats.sudoEmitted != 0 {
			t.Fatalf("notices/emitted = %d/%d, want 1/0", len(notices), stats.sudoEmitted)
		}
		if strings.Contains(notices[0].EventTimeDesc, "(sudo command execution)") {
			t.Errorf("rejection described as an execution: %q", notices[0].EventTimeDesc)
		}
	})

	t.Run("exit event is classified only when an accept corroborates it", func(t *testing.T) {
		records, stats := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/other -x", 11, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/other -x ; EXIT=0", 11, start.Add(time.Second)),
		})
		exits := sudoRecords(records, "sudo_command_exit")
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
		records, stats := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/other ; EXIT=0", 12, start),
		})
		commands := sudoRecords(records, "sudo_command")
		if len(commands) != 1 || commands[0].Data["exit_trailer_ambiguous"] != true || commands[0].Data["command"] != "/usr/bin/other ; EXIT=0" {
			t.Fatalf("commands = %v, want one ambiguous execution with the untrimmed command", commands)
		}
		if stats.sudoExits != 0 || stats.sudoEmitted != 1 {
			t.Errorf("exits/emitted = %d/%d, want 0/1", stats.sudoExits, stats.sudoEmitted)
		}
	})

	t.Run("forged field boundaries are marked ambiguous", func(t *testing.T) {
		records, _ := consumeSudoItems(t, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp/x ; COMMAND=/usr/bin/granted ; USER=root ; COMMAND=/bin/ls", 13, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp/y ; USER=nobody ; USER=root ; COMMAND=/usr/bin/other", 14, start),
		})
		commands := sudoRecords(records, "sudo_command")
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
	})

	t.Run("oversized reassembly is bounded with full-length identity", func(t *testing.T) {
		var big []string
		for i := range 30000 {
			big = append(big, fmt.Sprintf("a%05d", i))
		}
		command := "/usr/bin/tool " + strings.Join(big, " ")
		parts := sudoSplitForTest("alice", prefix+command)
		records, _ := consumeSudoItems(t, sudoSplitItems(t, "alice", prefix+command, 77, start))
		commands := sudoRecords(records, "sudo_command")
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
		if got := sudoStringField(t, data, "command"); len(got) > sudoMaxReassembledBytes || !strings.HasPrefix(command, got) {
			t.Errorf("retained command (len %d) must be a bounded prefix of the logged command", len(got))
		}
		if len(sudoRecords(records, "sudo_command_continuation")) != len(parts)-1 {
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
			consumer := newSudoLogConsumer(start, collection.Snapshot{}, &sudoHistoryStats{}, func(types.Record) error {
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
	records, _ := consumeSudoItems(t, []collection.UnifiedLogItem{sudoProcessItem(t, message, 3, start)})
	commands := sudoRecords(records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	encoded, err := commands[0].JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	if len(encoded) > recordcap.MaxEncodedBytes {
		t.Errorf("encoded record = %d bytes, want at most %d", len(encoded), recordcap.MaxEncodedBytes)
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
	commands := sudoRecords(*records, "sudo_command")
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
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	errStop := errors.New("operator stop")

	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	handle := &sudoSequenceLogHandle{
		query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands},
		items: []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 1, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 2, start),
		},
		onItem: func(int) { cancel(errStop) },
	}
	// Mirrors the CLI emitter: once the context is done, every record is
	// rejected with ctx.Err().
	records, accepted, streamErr := streamSudoHistory(t, ctx, handle, func(types.Record) error { return ctx.Err() })
	if len(records) != 1 || accepted != 0 {
		t.Errorf("callback calls/accepted = %d/%d, want one rejected held notice and no status retry", len(records), accepted)
	}
	if streamErr != errStop {
		t.Errorf("Stream error = %v, want exactly the cancellation cause %v", streamErr, errStop)
	}
}

// sudoLateLogHandle delivers its items without checking the context, as
// the real provider's select may when a queued item and cancellation are
// both ready.
type sudoLateLogHandle struct{ items []collection.UnifiedLogItem }

func (sudoLateLogHandle) Query() collection.UnifiedLogQuery {
	return collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands}
}

func (h sudoLateLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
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

// sudoSequenceLogHandle delivers items in order and runs onItem after each
// accepted item, so tests can cancel between items.
type sudoSequenceLogHandle struct {
	query  collection.UnifiedLogQuery
	items  []collection.UnifiedLogItem
	onItem func(i int)
}

func (h *sudoSequenceLogHandle) Query() collection.UnifiedLogQuery { return h.query }

func (h *sudoSequenceLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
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
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	handle := &sudoSequenceLogHandle{
		query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestSudoCommands},
		items: []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool", 1, start),
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 2, start),
		},
		// Cancel after the first (held) notice was accepted.
		onItem: func(int) { cancel() },
	}
	records, accepted, streamErr := streamSudoHistory(t, ctx, handle, func(types.Record) error { return nil })
	if len(records) != 2 || accepted != 2 {
		t.Errorf("callback calls/accepted = %d/%d, want held notice plus one status", len(records), accepted)
	}
	if !errors.Is(streamErr, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
	}
	if commands := sudoRecords(records, "sudo_command"); len(commands) != 1 || commands[0].Data["command"] != "/usr/bin/tool" {
		t.Errorf("sudo_command records = %v, want the held notice flushed before the status", commands)
	}
	statuses := sudoRecords(records, "collection_status")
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

// A run planned for the module whose Unified Log handle is unavailable (the
// production path when the shared stream could not be set up) fails the run
// but still ends in one status record.
func TestSudoHistoryStreamFailsWithoutUnifiedLogHandle(t *testing.T) {
	var records []types.Record
	err := sudoHistoryModule{}.Stream(t.Context(), newSudoHistoryRun(t), func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	if err == nil {
		t.Error("Stream(no Unified Log handle) error = nil, want the acquisition error")
	}
	if got, want := sudoKinds(records), []string{"collection_status"}; !slices.Equal(got, want) {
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
	handle := emptySudoLogHandle()
	handle.items = []collection.UnifiedLogItem{trailer}
	handle.summary = collection.UnifiedLogSummary{SourceLines: 1, SourceTrailers: 1, RoutedLines: 1, RoutedTrailers: 1}
	records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream(trailer) error = %v", streamErr)
	}
	if got, want := sudoKinds(records), []string{"collection_status"}; !slices.Equal(got, want) {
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
		if got := records[0].Data[key]; got != want {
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
	stats           *sudoHistoryStats
	status          map[string]any
}

// consumeSudoGapItems runs the production consumeSudoLog over one ordered
// delivery, including its source-end flush.
func consumeSudoGapItems(t *testing.T, query collection.UnifiedLogQuery, items []collection.UnifiedLogItem) sudoGapRun {
	t.Helper()
	handle := &orderedSudoLogHandle{query: query, items: items}
	now := time.Date(2026, 8, 27, 17, 0, 0, 0, time.UTC)
	snapshot := collection.NewSnapshot("fixture", now, "fixture")
	run := sudoGapRun{emittedAfterEnd: map[string]bool{}, stats: &sudoHistoryStats{}}
	consumeErr := (sudoHistoryModule{}).consumeSudoLog(t.Context(), handle, now, snapshot, run.stats, func(rec types.Record) error {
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
	run.status = sudoTestStatus(now, snapshot, run.stats).Data
	return run
}

func sudoCommandFor(t *testing.T, records []types.Record, path string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, rec := range sudoRecords(records, "sudo_command") {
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
				if n := len(sudoRecords(got.records, "sudo_command_continuation")); n != 1 {
					t.Errorf("continuation records = %d, want 1", n)
				}
				// The control is not a routed line and not attributed
				// malformed evidence; a delivered malformed line is both.
				wantMalformed, wantRouted := 0, len(items)-1
				if cohort.exact {
					wantMalformed, wantRouted = 1, len(items)
				}
				if n := len(sudoRecords(got.records, "sudo_log_line")); n != wantMalformed {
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
// two-fragment notice and a single-entry notice stay unmarked.
func TestSudoGapControlCleanNoticesStayUnmarked(t *testing.T) {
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
		records, _, streamErr := streamSudoHistory(t, t.Context(), &orderedSudoLogHandle{query: sudoGapCombinedQuery, items: []collection.UnifiedLogItem{sudoGapItem(t)}},
			func(types.Record) error { return nil })
		if statuses := sudoRecords(records, "collection_status"); streamErr != nil || len(statuses) != 1 || statuses[0].Data["partial"] != true || statuses[0].Data["termination"] != "completed" {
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
	})
	t.Run("several held notices", func(t *testing.T) {
		got := consumeSudoGapItems(t, sudoGapCombinedQuery, []collection.UnifiedLogItem{
			sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a", 1, start),
			sudoProcessItem(t, "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/nano /etc/c", 2, start.Add(time.Microsecond)),
			sudoGapItem(t),
			sudoProcessItem(t, "carol : TTY=ttys003 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/less /etc/e", 3, start.Add(2*time.Microsecond)),
			sudoProcessItem(t, "alice : (command continued) /etc/b", 1, start.Add(3*time.Microsecond)),
		})
		for _, tc := range []struct{ path, basis string }{
			{"/usr/bin/vim", "acting_user"},
			{"/usr/bin/nano", "acting_user"},
			{"/usr/bin/less", "command_path"},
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
	consumeErr := (sudoHistoryModule{}).consumeSudoLog(t.Context(), handle, now, collection.NewSnapshot("fixture", now, "fixture"), &sudoHistoryStats{}, func(rec types.Record) error {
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

// sudoForgedFirstPart is the first part of a split notice whose working
// directory forges " ; COMMAND=": the real COMMAND= would follow in a
// continuation part that never arrives. Only cases that must be marked use it.
const sudoForgedFirstPart = "alice : TTY=ttys001 ; PWD=/x ; COMMAND=/usr/bin/granted"

// sudoCompleteFirstPart is a complete, non-forged notice. The controls use it,
// so no test requires a forged path to stay unmarked.
const sudoCompleteFirstPart = "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/granted"

type sudoSourceRun struct {
	records    []types.Record
	stats      *sudoHistoryStats
	consumeErr *sudoConsumeError
}

// runSudoSource runs the production consumeSudoLog over one fake source,
// including its source-end flush, and keeps the source error and stats.
func runSudoSource(t *testing.T, handle collection.UnifiedLogHandle) sudoSourceRun {
	t.Helper()
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	run := sudoSourceRun{stats: &sudoHistoryStats{}}
	run.consumeErr = (sudoHistoryModule{}).consumeSudoLog(t.Context(), handle, now, collection.NewSnapshot("fixture", now, "fixture"), run.stats,
		func(rec types.Record) error { run.records = append(run.records, rec); return nil })
	if run.consumeErr != nil && run.consumeErr.isCallback {
		t.Fatalf("consumeSudoLog() callback error = %v", run.consumeErr)
	}
	return run
}

// A held notice completed at the end of a failed or cancelled source may be
// missing its continuation (and with it the real COMMAND=): it is marked like
// a gap-suspected notice (parse_ambiguous, evidence_partial). A clean source
// end, a next-notice completion, and a window-gap completion stay unmarked.
func TestSudoIncompleteCompletionMarkedAmbiguous(t *testing.T) {
	start := time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC)
	query := collection.UnifiedLogQuery{
		Scope:  collection.UnifiedLogInterestSudoCommands,
		Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
	}
	later := "bob : TTY=ttys002 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls"
	for _, tc := range []struct {
		name         string
		handle       func(t *testing.T) *fakeSudoLogHandle
		wantErr      bool
		completedBy  string
		fragments    int
		wantComplete bool
	}{
		{"consume error after the first part", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
			}, err: errors.New("reading shared log show: unexpected EOF")}
		}, true, sudoCompletedSourceEnd, 1, false},
		{"summary source failure after the first part", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
			}, summary: collection.UnifiedLogSummary{WaitError: "exit status 1"}}
		}, true, sudoCompletedSourceEnd, 1, false},
		{"summary source failure after two parts", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
				sudoProcessItem(t, "alice : (command continued) /a", 4242, start.Add(time.Microsecond)),
			}, summary: collection.UnifiedLogSummary{ReadError: "decode: invalid character"}}
		}, true, sudoCompletedSourceEnd, 2, false},
		{"clean source end (control)", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
			}}
		}, false, sudoCompletedSourceEnd, 1, true},
		{"clean source end after two parts (control)", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
				sudoProcessItem(t, "alice : (command continued) /a", 4242, start.Add(time.Microsecond)),
			}}
		}, false, sudoCompletedSourceEnd, 2, true},
		{"next notice before a failed source end (control)", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
				sudoProcessItem(t, sudoCompleteFirstPart, 4242, start),
				sudoProcessItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", 4242, start.Add(500*time.Millisecond)),
			}, err: errors.New("reading shared log show: unexpected EOF")}
		}, true, sudoCompletedNextNotice, 1, true},
		// A window-gap completion is not marked incomplete.
		{"window gap completion (control)", func(t *testing.T) *fakeSudoLogHandle {
			return &fakeSudoLogHandle{query: query, items: []collection.UnifiedLogItem{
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
			if (d["parse_ambiguous"] == true) == tc.wantComplete {
				t.Errorf("parse_ambiguous = %v, want marked %v", d["parse_ambiguous"], !tc.wantComplete)
			}
			// The gap-suspected marking: a reassembled notice also says so,
			// and every marked notice is partial evidence.
			wantGap := !tc.wantComplete && tc.fragments > 1
			if (d["reassembly_gap_suspected"] == true) != wantGap || (d["evidence_partial"] == true) != !tc.wantComplete {
				t.Errorf("reassembly_gap_suspected/evidence_partial = %v/%v, want %v/%v", d["reassembly_gap_suspected"], d["evidence_partial"], wantGap, !tc.wantComplete)
			}
		})
	}
	// A source that ends with the cancellation cause leaves the held notice
	// incomplete.
	t.Run("cancelled source end", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		handle := &sudoSequenceLogHandle{query: query, items: []collection.UnifiedLogItem{
			sudoProcessItem(t, sudoForgedFirstPart, 4242, start),
		}, onItem: func(int) { cancel() }}
		now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
		var records []types.Record
		consumeErr := (sudoHistoryModule{}).consumeSudoLog(ctx, handle, now, collection.NewSnapshot("fixture", now, "fixture"), &sudoHistoryStats{},
			sudoAppendTo(&records))
		if consumeErr == nil || consumeErr.isCallback || consumeErr.err != context.Canceled {
			t.Fatalf("consumeSudoLog() error = %v, want the non-callback cancellation cause", consumeErr)
		}
		if d := sudoCommandFor(t, records, "/usr/bin/granted"); d["parse_ambiguous"] != true {
			t.Errorf("parse_ambiguous = %v, want true", d["parse_ambiguous"])
		}
	})
}

// A second space-delimited COMMAND= inside an older space-ended ENV field is
// a forged boundary: the notice is ambiguous.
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
	}
}

// A sudo-format line from a binary named sudo outside /usr/bin is emitted
// and marked process_image_unverified; the mark does not make the run partial.
func TestSudoUnverifiedImageMarked(t *testing.T) {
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
	handle := emptySudoLogHandle()
	handle.items = []collection.UnifiedLogItem{item}
	records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	if commands := sudoRecords(records, "sudo_command"); len(commands) != 1 || commands[0].Data["process_image_unverified"] != true {
		t.Errorf("sudo_command records = %v, want one with process_image_unverified", commands)
	}
	if status := records[len(records)-1].Data; status["partial"] != false {
		t.Errorf("partial = %v, want false", status["partial"])
	}
}

// A raw line too large for one record is chunked, never cut (OUT-6): the
// chunks rebuild every byte, the parent keeps the line's length and SHA-1,
// and every record, chunks included, is counted and under the guard.
func TestSudoOversizedRawLineChunked(t *testing.T) {
	item := sudoEntryItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool "+strings.Repeat("x", 2<<20))
	raw := item.Raw()
	handle := emptySudoLogHandle()
	handle.items = []collection.UnifiedLogItem{item}
	records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
	if streamErr != nil {
		t.Fatalf("Stream error = %v", streamErr)
	}
	for _, rec := range records {
		if line, err := rec.JSONLine(); err != nil || len(line) > recordcap.MaxEncodedBytes {
			t.Errorf("%s encoded size = %d (err %v), want <= %d", sudoKinds([]types.Record{rec})[0], len(line), err, recordcap.MaxEncodedBytes)
		}
	}
	commands := sudoRecords(records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	parent := commands[0].Data
	wantCount := (len(raw) + 192<<10 - 1) / (192 << 10)
	if parent["evidence_chunked"] != true || parent["evidence_id"] == nil || parent["raw_line_chunk_count"] != wantCount ||
		parent["raw_line_sha1"] != sudoSHA1Hex(raw) || parent["raw_line_original_length"] != len(raw) {
		t.Errorf("parent chunked/id/count/sha1/length = %v/%v/%v/%v/%v, want true/set/%d/%s/%d", parent["evidence_chunked"], parent["evidence_id"],
			parent["raw_line_chunk_count"], parent["raw_line_sha1"], parent["raw_line_original_length"], wantCount, sudoSHA1Hex(raw), len(raw))
	}
	if _, ok := parent["raw_line_base64"]; ok {
		t.Error("parent keeps raw_line_base64, want it only in the chunks")
	}
	if _, ok := parent["raw_line"]; ok {
		t.Error("parent keeps raw_line, want it omitted from a chunked value")
	}
	var rebuilt []byte
	chunks := sudoRecords(records, "evidence_chunk")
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

// The one-COMMAND rule holds only on a complete message: an incomplete
// reassembled notice may have lost the real COMMAND=, so the single forged
// one it shows is marked parse_ambiguous, and its record is partial
// evidence. A complete notice is neither.
func TestSudoIncompleteNoticeMarkedAmbiguous(t *testing.T) {
	msg := "alice : TTY=ttys001 ; PWD=/x ; COMMAND=/usr/bin/granted ; PAD=x"
	for _, tc := range []struct {
		name         string
		pending      sudoPendingNotice
		completedBy  string
		wantComplete bool
	}{
		{"truncated at the reassembly bound", sudoPendingNotice{fragments: 3, truncated: true}, sudoCompletedNextNotice, false},
		{"reassembled across a suspected gap", sudoPendingNotice{fragments: 2, gapSuspected: true}, sudoCompletedNextNotice, false},
		{"single part held across a suspected gap", sudoPendingNotice{fragments: 1, gapSuspected: true}, sudoCompletedSourceEnd, false},
		{"completed by the pending bound", sudoPendingNotice{fragments: 1}, sudoCompletedPendingBound, false},
		{"complete notice (control)", sudoPendingNotice{fragments: 2}, sudoCompletedNextNotice, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var records []types.Record
			c := newSudoLogConsumer(time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC), collection.Snapshot{}, &sudoHistoryStats{},
				sudoAppendTo(&records))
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
			if (records[0].Data["parse_ambiguous"] == true) == tc.wantComplete {
				t.Errorf("emitNotice(%q, completedBy %q): parse_ambiguous = %v, want %v", msg, tc.completedBy, records[0].Data["parse_ambiguous"], !tc.wantComplete)
			}
			if (records[0].Data["evidence_partial"] == true) == tc.wantComplete {
				t.Errorf("emitNotice(%q, completedBy %q): evidence_partial = %v, want %v", msg, tc.completedBy, records[0].Data["evidence_partial"], !tc.wantComplete)
			}
		})
	}
}

// A notice's acting user, up to the reassembly bound, is bounded in
// the envelope; the record stays under the guard.
func TestSudoNoticeHugeActingUserUnderGuard(t *testing.T) {
	start := time.Date(2026, 10, 5, 13, 50, 12, 0, time.UTC)
	user := strings.Repeat("a", 100<<10)
	message := user + " : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool"
	records, _ := consumeSudoItems(t, []collection.UnifiedLogItem{sudoProcessItem(t, message, 3, start)})
	commands := sudoRecords(records, "sudo_command")
	if len(commands) != 1 {
		t.Fatalf("sudo_command records = %d, want 1", len(commands))
	}
	line, err := commands[0].JSONLine()
	if err != nil || len(line) > recordcap.MaxEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, recordcap.MaxEncodedBytes)
	}
	if len(commands[0].Username) > recordcap.PreviewBytes {
		t.Errorf("Username = %d bytes, want <= %d", len(commands[0].Username), recordcap.PreviewBytes)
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
	records, _ := consumeSudoItems(t, []collection.UnifiedLogItem{sudoProcessItem(t, message, 7, start)})
	var orphans []types.Record
	for _, rec := range sudoRecords(records, "sudo_command_continuation") {
		if rec.Data["orphan"] == true {
			orphans = append(orphans, rec)
		}
	}
	if len(orphans) != 1 {
		t.Fatalf("orphan continuation records = %d, want 1", len(orphans))
	}
	rec := orphans[0]
	line, err := rec.JSONLine()
	if err != nil || len(line) > recordcap.MaxEncodedBytes {
		t.Fatalf("encoded size = %d (err %v), want <= %d", len(line), err, recordcap.MaxEncodedBytes)
	}
	if len(rec.Username) > recordcap.PreviewBytes {
		t.Errorf("Username = %d bytes, want <= %d", len(rec.Username), recordcap.PreviewBytes)
	}
	sum := sha256.Sum256([]byte(user))
	capped, _ := rec.Data["size_capped_fields"].(map[string]any)
	got, _ := capped["envelope_username"].(map[string]any)
	if got["length"] != 2<<20 || got["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("size_capped_fields.envelope_username = %v, want length %d and the user's sha256", got, 2<<20)
	}
}

// A corroborated exit retires its fingerprint, so a reused PID that logs an
// exit-shaped command is a new execution, not a second exit.
func TestSudoExitRetiresFingerprint(t *testing.T) {
	start := time.Date(2026, 10, 9, 11, 0, 0, 0, time.UTC)
	const notice = "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo"
	records, stats := consumeSudoItems(t, []collection.UnifiedLogItem{
		sudoProcessItem(t, notice, 7, start),
		sudoProcessItem(t, notice+" ; EXIT=0", 7, start.Add(time.Millisecond)),
		sudoProcessItem(t, notice+" ; EXIT=0", 7, start.Add(time.Hour)),
	})
	if exits := len(sudoRecords(records, "sudo_command_exit")); exits != 1 || stats.sudoExits != 1 {
		t.Errorf("exit records/counted = %d/%d, want 1/1", exits, stats.sudoExits)
	}
	if commands := len(sudoRecords(records, "sudo_command")); commands != 2 {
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
			records, stats := consumeSudoItems(t, items)
			ambiguous := 0
			for _, rec := range sudoRecords(records, "sudo_command") {
				if rec.Data["exit_trailer_ambiguous"] == true {
					ambiguous++
				}
			}
			if exits := len(sudoRecords(records, "sudo_command_exit")); exits != tc.wantExits || stats.sudoExits != tc.wantExits || ambiguous != tc.wantAmbiguous {
				t.Errorf("%d processes then an exit of the first: exit records/counted/uncorroborated = %d/%d/%d, want %d/%d/%d",
					tc.processes, exits, stats.sudoExits, ambiguous, tc.wantExits, tc.wantExits, tc.wantAmbiguous)
			}
		})
	}
}

// fakeSudoLogHandle is a Unified Log handle that delivers its items and
// then returns its summary or error.
type fakeSudoLogHandle struct {
	query         collection.UnifiedLogQuery
	items         []collection.UnifiedLogItem
	summary       collection.UnifiedLogSummary
	err           error
	beforeConsume func()
}

func (h *fakeSudoLogHandle) Query() collection.UnifiedLogQuery { return h.query }

func (h *fakeSudoLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	if h.beforeConsume != nil {
		h.beforeConsume()
	}
	// The real handle returns a zero summary with any error, and a source
	// failure as a summary with a nil error.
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
	if h.err != nil {
		return collection.UnifiedLogSummary{}, h.err
	}
	return h.summary, nil
}

func emptySudoLogHandle() *fakeSudoLogHandle {
	return &fakeSudoLogHandle{
		query: collection.UnifiedLogQuery{
			Scope:  collection.UnifiedLogInterestSudoCommands,
			Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
		},
	}
}

// sudoTestStatus builds the status record for stats as Finish writes it at
// the end of a run that completed.
func sudoTestStatus(at time.Time, snapshot collection.Snapshot, stats *sudoHistoryStats) types.Record {
	var rec types.Record
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      sudoHistoryModuleName,
		Category:    sudoHistoryCategory,
		Hostname:    snapshot.Hostname(),
		CollectedAt: at,
		SourcePath:  sudoRecordSourcePath,
	}, func(r types.Record) error {
		rec = r
		return nil
	})
	addSudoHistoryStatus(st, stats)
	if err := st.Finish(context.Background(), nil); err != nil {
		panic(fmt.Sprintf("sudoTestStatus: Finish: %v", err))
	}
	return rec
}

// sudoAppendTo returns a record callback that appends to records.
func sudoAppendTo(records *[]types.Record) func(types.Record) error {
	return func(rec types.Record) error {
		*records = append(*records, rec)
		return nil
	}
}

// TestSudoHistoryStopsAfterCallbackRejection checks that a rejected record stops
// the stream with exact callback counts, for immediate emissions and
// held-notice flushes at the end of the source.
func TestSudoHistoryStopsAfterCallbackRejection(t *testing.T) {
	for _, site := range []string{"held notice", "immediate log"} {
		for _, mode := range []string{"ordinary", "cancelled", "custom cause with ctx error", "custom cause rejection", "ordinary with cancellation"} {
			t.Run(site+"/"+mode, func(t *testing.T) {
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
				handle := &sudoSequenceLogHandle{}
				wantKind := "sudo_command"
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
				case "immediate log":
					handle.items = []collection.UnifiedLogItem{sudoEntryItem(t,
						"alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool")}
				}
				calls, afterRejection := 0, 0
				rejected := false
				records, accepted, streamErr := streamSudoHistory(t, ctx, handle, func(rec types.Record) error {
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
				if statuses := sudoRecords(records, "collection_status"); len(statuses) != 0 {
					t.Errorf("status attempts after rejection = %d, want 0", len(statuses))
				}
			})
		}
	}
}

// A pre-cancelled run emits no record for an item the provider still
// delivers, and ends in one cancelled status.
func TestSudoHistoryPreCancelledStatusAttempt(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprintf("reject=%t", reject), func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			cause := errors.New("stopped before stream")
			cancel(cause)
			calls, afterRejection := 0, 0
			rejected := false
			handle := sudoLateLogHandle{items: []collection.UnifiedLogItem{
				sudoEntryItem(t, "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool")}}
			records, accepted, streamErr := streamSudoHistory(t, ctx, handle, func(types.Record) error {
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
			statuses := sudoRecords(records, "collection_status")
			if calls != 1 || afterRejection != 0 || accepted != wantAccepted || len(statuses) != 1 {
				t.Fatalf("calls/after rejection/accepted/records = %d/%d/%d/%v, want one status attempt", calls, afterRejection, accepted, records)
			}
			if statuses[0].Data["termination"] != "cancelled" {
				t.Errorf("termination = %v, want cancelled", statuses[0].Data["termination"])
			}
		})
	}
}

func TestSudoHistoryPlan(t *testing.T) {
	got := sudoHistoryModule{}.Plan()
	want := collection.ModulePlan{UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Plan() = %+v, want %+v", got, want)
	}
}

// The status record carries the OUT-4 Unified Log keys flat: the query keys,
// and the summary keys with source_reported_count only when the source
// reported a count; truncated provider stderr makes the run partial.
func TestSudoHistorySourceCount(t *testing.T) {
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
			stats := &sudoHistoryStats{logQuerySet: true, logSummarySet: true, logQuery: tc.query, logSummary: summary}
			stats.logQuery.End = sudoStartedAt
			data := sudoTestStatus(time.Now().UTC(), collection.Snapshot{}, stats).Data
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

// emptySudoHistoryRun gives the module an empty sudo log stream.
func emptySudoHistoryRun(t *testing.T) *collection.Run {
	t.Helper()
	streams, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{
		sudoHistoryModuleName: emptySudoLogHandle(),
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles: %v", err)
	}
	return newSudoHistoryRun(t, streams)
}

func TestSudoHistoryStatusContract(t *testing.T) {
	status := statustest.Completed(t, "sudo_history", sudoHistoryModule{}, emptySudoHistoryRun(t))
	if status.Data["partial"] != false {
		t.Errorf("empty run partial = %v, want false (status %#v)", status.Data["partial"], status.Data)
	}
	statustest.SinkFailure(t, sudoHistoryModule{}, emptySudoHistoryRun(t), 1)
}

// TestSudoHistoryKeepsTheCustomCancelCause checks R12: a run stopped with a
// custom cancel cause keeps the cause in source_errors["context"].
func TestSudoHistoryKeepsTheCustomCancelCause(t *testing.T) {
	run := emptySudoHistoryRun(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("operator stop"))
	var records []types.Record
	_ = sudoHistoryModule{}.Stream(ctx, run, sudoAppendTo(&records))
	if len(records) == 0 {
		t.Fatal("no records")
	}
	status := records[len(records)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if status.Data["termination"] != collection.TerminationCancelled || sourceErrors["context"] != "operator stop" {
		t.Errorf("termination = %v, source_errors = %#v, want cancelled and the cause", status.Data["termination"], sourceErrors)
	}
}

// The real provider reports a source failure in the summary with a nil error;
// the status records it only as source_errors["unified_log"] = "<phase>:
// <error>" (OUT-7), with no collection_error record and no phase key. A
// Consume error that is not a cancellation is the module's own handle error
// (a released or reused handle): it is returned, and the run fails.
func TestSudoHistorySourceFailureFromSummary(t *testing.T) {
	handleErr := errors.New("unified log handle already consumed")
	for _, tc := range []struct {
		name            string
		handle          *fakeSudoLogHandle
		wantErr         error
		wantSourceError any
		wantTermination string
	}{
		{"provider failure", emptySudoHandle(collection.UnifiedLogSummary{StartError: "exec: log show: permission denied"}),
			nil, "start: exec: log show: permission denied", collection.TerminationCompleted},
		{"handle error", &fakeSudoLogHandle{query: emptySudoHandle(collection.UnifiedLogSummary{}).query, err: handleErr},
			handleErr, "consume: unified log handle already consumed", collection.TerminationFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records, _, streamErr := streamSudoHistory(t, t.Context(), tc.handle, func(types.Record) error { return nil })
			if !errors.Is(streamErr, tc.wantErr) || (streamErr == nil) != (tc.wantErr == nil) {
				t.Fatalf("Stream error = %v, want %v", streamErr, tc.wantErr)
			}
			statuses := sudoRecords(records, "collection_status")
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
			if errs := sudoRecords(records, "collection_error"); len(errs) != 0 {
				t.Errorf("collection_error records = %v, want none for a log source failure", errs)
			}
		})
	}
}

func emptySudoHandle(summary collection.UnifiedLogSummary) *fakeSudoLogHandle {
	return &fakeSudoLogHandle{
		query: collection.UnifiedLogQuery{
			Scope:  collection.UnifiedLogInterestSudoCommands,
			Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
			End:    time.Date(2026, 10, 5, 13, 50, 0, 0, time.UTC),
		},
		summary: summary,
	}
}

func TestSudoHistoryLifecycle(t *testing.T) {
	sudoMessage := "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/tool -flag"

	newHandle := func(items []collection.UnifiedLogItem) *fakeSudoLogHandle {
		handle := emptySudoHandle(collection.UnifiedLogSummary{})
		handle.items = items
		return handle
	}

	t.Run("happy path emits the sudo command and one status", func(t *testing.T) {
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		wantKinds := []string{"sudo_command", "collection_status"}
		if got := sudoKinds(records); !slices.Equal(got, wantKinds) {
			t.Fatalf("Stream(happy path) record kinds = %v, want %v", got, wantKinds)
		}
		sudo := sudoRecords(records, "sudo_command")
		if sudo[0].Data["log_fields"] == nil || sudo[0].Data["raw_line_base64"] == nil {
			t.Error("sudo record must retain complete decoded fields and raw evidence")
		}
		status := sudoRecords(records, "collection_status")[0].Data
		if status["query_scope"] != "sudo_commands" || status["query_end"] != "2026-10-05T13:50:00Z" || status["source_lines_read"] == nil {
			t.Errorf("query_scope/query_end/source_lines_read = %v/%v/%v, want the query and terminal summary keys", status["query_scope"], status["query_end"], status["source_lines_read"])
		}
		for _, key := range []string{"joins_by_path_count", "joins_by_resolved_count", "joins_by_user_count", "sudo_index_entries_skipped", "sudo_index_long_keys_excluded", "scope_count", "grants_emitted"} {
			if _, ok := status[key]; ok {
				t.Errorf("status has %s, want it absent from sudo_history", key)
			}
		}
	})

	t.Run("every record kind carries the run envelope", func(t *testing.T) {
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})
		records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		for _, tc := range []struct{ kind, sourcePath, eventTimeDesc string }{
			{"sudo_command", "unified_log", "unified log entry timestamp (sudo command execution)"},
			{"collection_status", sudoRecordSourcePath, "collection_time (status record)"},
		} {
			verifySudoRecord(t, tc.kind, sudoRecords(records, tc.kind)[0], tc.sourcePath, tc.eventTimeDesc)
		}
	})

	t.Run("log callback failure stops stream without further callbacks", func(t *testing.T) {
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		invocations := 0
		records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(rec types.Record) error {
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
		if statuses := sudoRecords(records, "collection_status"); len(statuses) != 0 {
			t.Errorf("collection_status records = %d, want 0 after callback failure", len(statuses))
		}
		if errors.As(streamErr, new(*sudoConsumeError)) {
			t.Errorf("Stream error = %v, want no internal wrapper", streamErr)
		}
	})

	t.Run("pre-canceled context preserves cause with one status", func(t *testing.T) {
		handle := newHandle([]collection.UnifiedLogItem{sudoEntryItem(t, sudoMessage)})

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		records, _, streamErr := streamSudoHistory(t, ctx, handle, func(types.Record) error { return nil })
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		statuses := sudoRecords(records, "collection_status")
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
		// Two queued items: the first is accepted, the callback then
		// cancels, and the provider aborts the second.
		handle := newHandle([]collection.UnifiedLogItem{
			sudoEntryItem(t, sudoMessage),
			sudoEntryItem(t, sudoMessage),
		})

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		records, _, streamErr := streamSudoHistory(t, ctx, handle, func(rec types.Record) error {
			if kind, _ := rec.Data["evidence_kind"].(string); kind == "sudo_command" {
				cancel()
			}
			return nil
		})
		if !errors.Is(streamErr, context.Canceled) {
			t.Fatalf("Stream error = %v, want context.Canceled", streamErr)
		}
		if sudo := sudoRecords(records, "sudo_command"); len(sudo) != 1 {
			t.Errorf("sudo_command records = %d, want 1 (second item aborted by cancellation)", len(sudo))
		}
		if statuses := sudoRecords(records, "collection_status"); len(statuses) != 1 {
			t.Errorf("best-effort status records = %d, want 1", len(statuses))
		}
	})

	t.Run("source terminal failure with empty stderr still surfaces phases", func(t *testing.T) {
		// The real provider reports a source failure in the summary with a
		// nil error.
		sourceErr := errors.New("log show exited with error")
		handle := newHandle(nil)
		handle.summary = collection.UnifiedLogSummary{StartError: sourceErr.Error()}

		records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v, want nil (source failure is status evidence)", streamErr)
		}
		statuses := sudoRecords(records, "collection_status")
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
	})

	t.Run("malformed sudo line becomes partial evidence", func(t *testing.T) {
		handle := newHandle([]collection.UnifiedLogItem{sudoMalformedItem(t)})

		records, _, streamErr := streamSudoHistory(t, t.Context(), handle, func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		partial := sudoRecords(records, "sudo_log_line")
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
		statuses := sudoRecords(records, "collection_status")
		if len(statuses) != 1 || statuses[0].Data["sudo_malformed_emitted"] != 1 ||
			statuses[0].Data["sudo_malformed_truncated_skipped"] != 0 || statuses[0].Data["partial"] != false {
			t.Errorf("status malformed counter = %v", statuses)
		}
	})

	t.Run("empty log window emits one status", func(t *testing.T) {
		records, _, streamErr := streamSudoHistory(t, t.Context(), newHandle(nil), func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		statuses := sudoRecords(records, "collection_status")
		if len(records) != 1 || len(statuses) != 1 || statuses[0].Data["sudo_commands_emitted"] != 0 {
			t.Errorf("records = %v, want zero sudo commands and one status", sudoKinds(records))
		}
	})
}

// verifySudoRecord checks the OUT-1 and OUT-2 envelope of one record against
// the run snapshot. sourcePath and eventTimeDesc are the values expected for
// its kind.
func verifySudoRecord(t *testing.T, kind string, rec types.Record, sourcePath, eventTimeDesc string) {
	t.Helper()
	for _, f := range []struct{ field, got, want string }{
		{"Module", rec.Module, sudoHistoryModuleName},
		{"Category", rec.Category, sudoHistoryCategory},
		{"Hostname", rec.Hostname, "test-host"},
		{"Tool", rec.Tool, "kangal"},
		{"ToolVersion", rec.ToolVersion, types.Version},
		{"SourcePath", rec.SourcePath, sourcePath},
		{"EventTimeDesc", rec.EventTimeDesc, eventTimeDesc},
		{"kind", sudoKinds([]types.Record{rec})[0], kind},
	} {
		if f.got != f.want {
			t.Errorf("Stream(%s) record %s = %q, want %q", kind, f.field, f.got, f.want)
		}
	}
	if !rec.Collected.Equal(sudoStartedAt) {
		t.Errorf("Stream(%s) record Collected = %v, want the snapshot start %v", kind, rec.Collected, sudoStartedAt)
	}
	if rec.EventTime.IsZero() {
		t.Errorf("Stream(%s) record EventTime is zero, want a time", kind)
	}
}

// The status record keeps the failed Unified Log source and its full text,
// and it is partial. The provider stderr is kept whole, whatever its size.
func TestSudoHistoryStatusRecordKeepsFailedSources(t *testing.T) {
	t.Run("provider stderr over the record limit", func(t *testing.T) {
		// The status keeps all of the stderr, so no evidence is lost.
		stderr := strings.Repeat("e", 1<<20)
		records, _, streamErr := streamSudoHistory(t, t.Context(), emptySudoHandle(collection.UnifiedLogSummary{Stderr: stderr}), func(types.Record) error { return nil })
		if streamErr != nil {
			t.Fatalf("Stream error = %v", streamErr)
		}
		status := records[len(records)-1]
		if status.Data["stderr"] != stderr {
			t.Errorf("status stderr = %d bytes, want all %d", len(fmt.Sprint(status.Data["stderr"])), len(stderr))
		}
		if status.Data["partial"] != false {
			t.Errorf("status partial = %v, want false", status.Data["partial"])
		}
	})
	// source_errors maps each source to its full text. No entry is left out.
	for _, tc := range []struct{ name, text string }{
		{"short error text", "read: failed"},
		{"error text over the preview", strings.Repeat("e", 1<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats := &sudoHistoryStats{sourceErrors: map[string]string{"unified_log": tc.text}}
			status := sudoTestStatus(time.Now(), collection.Snapshot{}, stats)
			listed, _ := status.Data["source_errors"].(map[string]string)
			if len(listed) != 1 || listed["unified_log"] != tc.text {
				t.Errorf("source_errors = %d entries (unified_log %d bytes), want the full unified_log text",
					len(listed), len(listed["unified_log"]))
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
