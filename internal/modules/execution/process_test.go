// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// runnerFrom returns a processRunner that yields the given stdout.
func runnerFrom(stdout string) processRunner {
	return func(context.Context) (processCommandResult, error) {
		return processCommandResult{stdout: []byte(stdout)}, nil
	}
}

func errRunner(err error) processRunner {
	return func(context.Context) (processCommandResult, error) {
		return processCommandResult{stderr: "tool stderr"}, err
	}
}

// errRunnerWithStdout simulates a failed invocation that still produced
// usable (or partially usable) stdout: exec.Cmd.Output returns captured
// stdout alongside a non-nil error.
func errRunnerWithStdout(err error, stdout string) processRunner {
	return func(context.Context) (processCommandResult, error) {
		return processCommandResult{stdout: []byte(stdout), stderr: "tool failed with partial output"}, err
	}
}

func psArgsRow(pid, uid int, lstart, args string) string {
	return fmt.Sprintf("  %d %d %s %s\n", pid, uid, lstart, args)
}

// collectAll runs the module with the given runners and returns every emitted
// record keyed by record_kind.
func collectAll(t *testing.T, m processModule) map[string][]types.Record {
	t.Helper()
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream returned error: %v", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Errorf("Validate: %v", verr)
	}
	byKind := make(map[string][]types.Record)
	for _, r := range records {
		kind := r.Data["record_kind"].(string)
		byKind[kind] = append(byKind[kind], r)
	}
	return byKind
}

func fileDescriptors(t *testing.T, record types.Record) []map[string]any {
	t.Helper()
	descriptors, ok := record.Data["file_descriptors"].([]map[string]any)
	if !ok {
		t.Fatalf("%v file_descriptors has type %T, want []map[string]any",
			record.Data["record_kind"], record.Data["file_descriptors"])
	}
	return descriptors
}

// TestProcess_Nominal validates the must-have evidence: a process record with
// PID/PPID/UID/GID/status/start time/ps comm/command, with numeric
// descriptors and cwd embedded after lsof identity corroboration.
func TestProcess_Nominal(t *testing.T) {
	// ps structured: pid ppid ruid uid svuid rgid gid svgid ruser user stat | lstart(5) | etime | comm
	// 17 fixed fields + comm remainder. alice owns the process (no privilege drop).
	psA := "  846     1   502   502   502    20    20    20 alice alice S    Fri Jul 31 10:29:24 2026     18-06:29:14 /usr/bin/foo\n"
	// ps args: pid + effective uid + lstart + args remainder.
	psB := psArgsRow(846, 502, "Fri Jul 31 10:29:24 2026", "/usr/bin/foo --bar baz")
	// lsof -F0: process block with cwd + a numeric FD (vnode), a socket FD
	// (excluded), and a txt pseudo-FD (excluded).
	lsof := strings.Join([]string{
		"p846", "cfoo", "Lalice", "u502",
		"fcwd", "a ", "n/Users/alice",
		"ftxt", "tREG", "n/usr/lib/libfoo.dylib",
		"f0", "ar", "tCHR", "n/dev/tty",
		"f3", "au", "tREG", "n/tmp/report.txt", "s1024", "o42", "i12345", "d1,4",
		"f7", "au", "tIPv4", "PTCP", "n1.2.3.4:443->5.6.7.8:1024",
	}, "\x00") + "\x00"

	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)

	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	p := procs[0].Data
	if procs[0].Username != "alice" {
		t.Errorf("process record username = %q, want alice (real username of the process owner)", procs[0].Username)
	}
	if p["process_id"].(int) != 846 {
		t.Errorf("process_id = %v, want 846", p["process_id"])
	}
	if p["parent_process_id"].(int) != 1 {
		t.Errorf("parent_process_id = %v, want 1", p["parent_process_id"])
	}
	if p["real_uid"].(int) != 502 {
		t.Errorf("real_uid = %v, want 502", p["real_uid"])
	}
	if p["effective_uid"].(int) != 502 {
		t.Errorf("effective_uid = %v, want 502", p["effective_uid"])
	}
	if p["saved_uid"].(int) != 502 {
		t.Errorf("saved_uid = %v, want 502", p["saved_uid"])
	}
	if p["real_gid"].(int) != 20 {
		t.Errorf("real_gid = %v, want 20", p["real_gid"])
	}
	if p["effective_gid"].(int) != 20 {
		t.Errorf("effective_gid = %v, want 20", p["effective_gid"])
	}
	if p["saved_gid"].(int) != 20 {
		t.Errorf("saved_gid = %v, want 20", p["saved_gid"])
	}
	if p["real_username"].(string) != "alice" {
		t.Errorf("real_username = %v, want alice", p["real_username"])
	}
	if p["effective_username"].(string) != "alice" {
		t.Errorf("effective_username = %v, want alice", p["effective_username"])
	}
	if p["process_status_raw"].(string) != "S" {
		t.Errorf("process_status_raw = %v, want S", p["process_status_raw"])
	}
	if p["ps_comm"].(string) != "/usr/bin/foo" {
		t.Errorf("ps_comm = %v, want /usr/bin/foo", p["ps_comm"])
	}
	if p["command_association_state"] != processAssociationMatched || p["command_association_reason"] != argsAssociationReasonMatched {
		t.Errorf("command association = %v/%v, want matched/%s", p["command_association_state"], p["command_association_reason"], argsAssociationReasonMatched)
	}
	if p["working_directory"].(string) != "/Users/alice" {
		t.Errorf("working_directory = %v, want /Users/alice", p["working_directory"])
	}
	if p["command"].(string) != "/usr/bin/foo --bar baz" {
		t.Errorf("command = %q, want /usr/bin/foo --bar baz", p["command"])
	}
	if procs[0].EventTimeDesc != processEventTimeProcess {
		t.Errorf("process event_time_desc = %q, want %q", procs[0].EventTimeDesc, processEventTimeProcess)
	}
	// event_time is the parsed kernel start time. ps lstart is local wall
	// time; the expected instant therefore depends on the host's zone,
	// exactly like the collector's behavior.
	wantStart := time.Date(2026, time.July, 31, 10, 29, 24, 0, time.Local)
	if !procs[0].EventTime.Equal(wantStart) {
		t.Errorf("process event_time = %v, want %v", procs[0].EventTime, wantStart)
	}

	// f0 (CHR) and f3 (REG) are embedded; f7 (IPv4 socket) and txt are
	// excluded. No legacy standalone file_descriptor record remains.
	if got := len(byKind["file_descriptor"]); got != 0 {
		t.Fatalf("want 0 legacy file_descriptor records, got %d", got)
	}
	if p["file_descriptor_storage"] != descriptorStorageInline {
		t.Errorf("file_descriptor_storage = %v, want inline", p["file_descriptor_storage"])
	}
	fds := fileDescriptors(t, procs[0])
	if len(fds) != 2 {
		t.Fatalf("want 2 embedded descriptors (socket and txt excluded), got %d", len(fds))
	}
	fdByNum := make(map[int]map[string]any)
	for _, fd := range fds {
		fdByNum[fd["fd"].(int)] = fd
	}
	if _, ok := fdByNum[0]; !ok {
		t.Error("want fd 0 record")
	}
	if _, ok := fdByNum[3]; !ok {
		t.Error("want fd 3 record")
	}
	if _, ok := fdByNum[7]; ok {
		t.Error("fd 7 (socket) should be excluded")
	}
	fd3 := fdByNum[3]
	if fd3["file_type"].(string) != "REG" {
		t.Errorf("fd3 file_type = %v, want REG", fd3["file_type"])
	}
	if fd3["name"].(string) != "/tmp/report.txt" {
		t.Errorf("fd3 name = %v, want /tmp/report.txt", fd3["name"])
	}
	if fd3["size"].(string) != "1024" {
		t.Errorf("fd3 size = %v, want 1024", fd3["size"])
	}
	if fd3["access"].(string) != "u" {
		t.Errorf("fd3 access = %v, want u", fd3["access"])
	}
	if fd3["offset"].(string) != "42" {
		t.Errorf("fd3 offset = %v, want 42", fd3["offset"])
	}
	if fd3["inode"].(string) != "12345" {
		t.Errorf("fd3 inode = %v, want 12345", fd3["inode"])
	}
	if fd3["device"].(string) != "1,4" {
		t.Errorf("fd3 device = %v, want 1,4", fd3["device"])
	}
	if _, ok := p["file_descriptors_observed_at"].(string); !ok {
		t.Errorf("file_descriptors_observed_at = %T, want string", p["file_descriptors_observed_at"])
	}

	// status record surfaces the exclusion counts.
	status := byKind[processKindCollectionStatus]
	if len(status) != 1 {
		t.Fatalf("want 1 status record, got %d", len(status))
	}
	s := status[0].Data
	if s["processes_listed_count"].(int) != 1 {
		t.Errorf("processes_listed = %v, want 1", s["processes_listed_count"])
	}
	if s["processes_emitted"].(int) != 1 {
		t.Errorf("processes_emitted = %v, want 1", s["processes_emitted"])
	}
	if s["file_descriptors_listed_count"].(int) != 3 {
		t.Errorf("file_descriptors_listed = %v, want 3 (f0, f3, and the excluded socket f7)", s["file_descriptors_listed_count"])
	}
	if s["file_descriptors_emitted"].(int) != 2 {
		t.Errorf("file_descriptors_emitted = %v, want 2", s["file_descriptors_emitted"])
	}
	if s["file_descriptors_inline_count"].(int) != 2 || s["file_descriptors_chunked_count"].(int) != 0 {
		t.Errorf("descriptor storage counters = inline %v, chunked %v; want 2, 0",
			s["file_descriptors_inline_count"], s["file_descriptors_chunked_count"])
	}
	if s["file_descriptors_matched_count"].(int) != 2 || s["file_descriptors_unemitted_count"].(int) != 0 {
		t.Errorf("descriptor reconciliation = matched %v, unemitted %v; want 2, 0",
			s["file_descriptors_matched_count"], s["file_descriptors_unemitted_count"])
	}
	if s["socket_fds_excluded"].(int) != 1 {
		t.Errorf("socket_fds_excluded = %v, want 1", s["socket_fds_excluded"])
	}
	if s["pseudo_fds_excluded"].(int) != 1 {
		t.Errorf("pseudo_fds_excluded = %v, want 1", s["pseudo_fds_excluded"])
	}
	if s["working_directories_resolved_count"].(int) != 1 {
		t.Errorf("working_directories_resolved = %v, want 1", s["working_directories_resolved_count"])
	}
	if s["concurrent_invocation"].(bool) != true {
		t.Error("concurrent_invocation should be true")
	}
	if s["termination"].(string) != "completed" {
		t.Errorf("termination = %v, want completed", s["termination"])
	}
	if got := byKind[processKindCollectionStatus][0]; got.EventTimeDesc != collection.StatusEventTimeDesc || !got.EventTime.Equal(got.Collected) {
		t.Errorf("status event_time/desc = %v/%q, want collected %v and %q", got.EventTime, got.EventTimeDesc, got.Collected, collection.StatusEventTimeDesc)
	}
}

// TestProcess_NobodyUIDAssociation validates Darwin's signed rendering of the
// nobody UID. ps and lsof both print UINT32_MAX-1 as -2; it remains valid
// identity evidence rather than being confused with lsof's unavailable -1.
func TestProcess_NobodyUIDAssociation(t *testing.T) {
	psA := "  885     1    -2    -2    -2    -2    -2    -2 nobody nobody Ss   Thu Sep 10 18:14:54 2026     05-17:25:37 /usr/libexec/example\n"
	psB := psArgsRow(885, -2, "Thu Sep 10 18:14:54 2026", "/usr/libexec/example --flag")
	lsof := strings.Join([]string{
		"p885", "cexample", "Lnobody", "u-2",
		"f3", "ar", "tREG", "n/tmp/evidence",
	}, "\x00") + "\x00"

	byKind := collectAll(t, processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	})
	processes := byKind[processKindProcess]
	if len(processes) != 1 {
		t.Fatalf("process records = %d, want 1 fully associated record", len(processes))
	}
	process := processes[0]
	if process.Data["effective_uid"] != -2 {
		t.Errorf("effective_uid = %v, want -2", process.Data["effective_uid"])
	}
	if process.Data["command"] != "/usr/libexec/example --flag" {
		t.Errorf("command = %q, want matched args", process.Data["command"])
	}
	if process.Data["command_association_state"] != processAssociationMatched {
		t.Errorf("command association = %v, want matched", process.Data["command_association_state"])
	}
	if process.Data["association_state"] != processAssociationMatched {
		t.Errorf("lsof association = %v, want matched", process.Data["association_state"])
	}
	if got := len(fileDescriptors(t, process)); got != 1 {
		t.Errorf("file descriptors = %d, want 1", got)
	}
	if got := len(byKind[processKindCollectionError]); got != 0 {
		t.Errorf("collection errors = %d, want 0", got)
	}
}

// TestProcess_PSArgsPreservesEscapedNewlineAndLeadingWhitespace validates the
// actual Darwin ps contract: embedded controls are vis-escaped on one physical
// line, while source whitespace after the field separator remains evidence.
func TestProcess_PSArgsPreservesEscapedNewlineAndLeadingWhitespace(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n" +
		"  200     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:01:00 2026     18-05:00:00 /usr/sbin/cron\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		psArgsRow(200, 0, "Fri Jul 31 10:01:00 2026", "  /usr/sbin/cron\\012  300 payload")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 2 {
		t.Fatalf("want 2 process records, got %d", len(procs))
	}
	cmd200 := ""
	for _, r := range procs {
		if r.Data["process_id"].(int) == 200 {
			cmd200 = r.Data["command"].(string)
		}
	}
	wantCmd := "  /usr/sbin/cron\\012  300 payload"
	if cmd200 != wantCmd {
		t.Errorf("pid 200 command = %q, want exact vis-escaped and leading whitespace %q", cmd200, wantCmd)
	}
}

func TestProcess_PSArgsSamePIDMismatchStaysIndependent(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n"
	for _, tc := range []struct {
		name       string
		uid        int
		lstart     string
		wantReason string
	}{
		{name: "same user PID reuse", uid: 0, lstart: "Fri Jul 31 10:01:00 2026", wantReason: argsAssociationReasonStartTimeMismatch},
		{name: "different user PID reuse", uid: 502, lstart: "Fri Jul 31 10:00:00 2026", wantReason: argsAssociationReasonUIDMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			byKind := collectAll(t, processModule{
				psStructuredRunner: runnerFrom(psA),
				psArgsRunner:       runnerFrom(psArgsRow(100, tc.uid, tc.lstart, "/tmp/reused --flag")),
				lsofRunner:         runnerFrom(""),
			})
			processes := byKind[processKindProcess]
			if len(processes) != 2 {
				t.Fatalf("process observations = %d, want independent structured and args records", len(processes))
			}
			var structured, independent *types.Record
			for i := range processes {
				if _, ok := processes[i].Data["ps_args_start_time_raw"]; ok {
					independent = &processes[i]
				} else {
					structured = &processes[i]
				}
			}
			if structured == nil || independent == nil {
				t.Fatalf("could not distinguish structured and independent records: %#v", processes)
			}
			if _, ok := structured.Data["command"]; ok {
				t.Error("unverified args were attached to the structured process")
			}
			if structured.Data["command_association_state"] != processAssociationMismatch || structured.Data["command_association_reason"] != tc.wantReason {
				t.Errorf("structured command association = %v/%v, want mismatch/%s",
					structured.Data["command_association_state"], structured.Data["command_association_reason"], tc.wantReason)
			}
			if independent.Data["association_state"] != processAssociationMismatch || independent.Data["association_reason"] != tc.wantReason {
				t.Errorf("independent association = %v/%v, want mismatch/%s",
					independent.Data["association_state"], independent.Data["association_reason"], tc.wantReason)
			}
			if independent.Data["command"] != "/tmp/reused --flag" {
				t.Errorf("independent command = %q, want preserved args", independent.Data["command"])
			}
			status := byKind[processKindCollectionStatus][0].Data
			if status["ps_args_rows_matched_count"] != 0 || status["ps_args_rows_mismatched_count"] != 1 || status["ps_args_rows_unverified_count"] != 0 {
				t.Errorf("args counters = %v/%v/%v, want 0/1/0",
					status["ps_args_rows_matched_count"], status["ps_args_rows_mismatched_count"], status["ps_args_rows_unverified_count"])
			}
		})
	}
}

func TestProcess_PSStructuredPreservesCommWhitespace(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00   /tmp/my  app\n"
	byKind := collectAll(t, processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/tmp/my  app")),
		lsofRunner:         runnerFrom(""),
	})
	process := byKind[processKindProcess][0]
	if process.Data["ps_comm"] != "  /tmp/my  app" {
		t.Errorf("ps_comm = %q, want exact leading and repeated whitespace", process.Data["ps_comm"])
	}
	if _, ok := process.Data["executable_path"]; ok {
		t.Error("source-reported ps comm must not be labeled as a verified executable_path")
	}
}

func TestProcess_OnlyTCPUDPDescriptorsAreExcluded(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n"
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f3", "tIPv4", "PTCP", "n127.0.0.1:80",
		"f4", "tIPv6", "PUDP", "n[::1]:53",
		"f5", "tunix", "n/private/tmp/socket",
		"f6", "tIPv4", "PICMP", "nicmp endpoint",
		"f7", "tIPv6", "PIP", "nraw endpoint",
	}, "\x00") + "\x00"
	byKind := collectAll(t, processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")),
		lsofRunner:         runnerFrom(lsof),
	})
	fds := fileDescriptors(t, byKind[processKindProcess][0])
	if len(fds) != 3 {
		t.Fatalf("eligible descriptors = %d, want unix, ICMP, and raw IP", len(fds))
	}
	want := map[int]string{5: "", 6: "ICMP", 7: "IP"}
	for _, fd := range fds {
		fdNumber := fd["fd"].(int)
		protocol, _ := fd["protocol"].(string)
		if wantProtocol, ok := want[fdNumber]; !ok || protocol != wantProtocol {
			t.Errorf("descriptor %d protocol = %q, want retained set %v", fdNumber, protocol, want)
		}
	}
	status := byKind[processKindCollectionStatus][0].Data
	if status["socket_fds_excluded"] != 2 || status["file_descriptors_eligible_count"] != 3 || status["file_descriptors_unemitted_count"] != 0 {
		t.Errorf("descriptor status excluded/eligible/unemitted = %v/%v/%v, want 2/3/0",
			status["socket_fds_excluded"], status["file_descriptors_eligible_count"], status["file_descriptors_unemitted_count"])
	}
}

func TestProcess_LStartDSTFallbackUsesElapsedTime(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("time zone unavailable: %v", err)
	}
	snapshot := time.Date(2020, time.November, 1, 7, 30, 0, 0, time.UTC)
	raw := "Sun Nov 1 01:30:00 2020"
	for _, tc := range []struct {
		name    string
		elapsed string
		wantUTC time.Time
	}{
		{name: "first occurrence", elapsed: "02:00:00", wantUTC: time.Date(2020, time.November, 1, 5, 30, 0, 0, time.UTC)},
		{name: "second occurrence", elapsed: "01:00:00", wantUTC: time.Date(2020, time.November, 1, 6, 30, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, ambiguous := parsePSStartTime(raw, tc.elapsed, snapshot, loc)
			if !ok || ambiguous || !got.Equal(tc.wantUTC) {
				t.Errorf("parsePSStartTime() = %v, ok=%v ambiguous=%v; want %v, true, false", got, ok, ambiguous, tc.wantUTC)
			}
		})
	}
	if _, ok, ambiguous := parsePSStartTime(raw, "invalid", snapshot, loc); !ok || !ambiguous {
		t.Errorf("invalid elapsed during repeated hour = ok %v ambiguous %v, want true/true", ok, ambiguous)
	}
}

// TestProcess_FDNotInPSSnapshot validates the highest-risk forensic invariant:
// a descriptor whose PID vanished from the ps snapshot (non-atomic) is still
// emitted with a flag, not dropped.
func TestProcess_FDNotInPSSnapshot(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	// lsof reports two fds for pid 999, which is NOT in the ps snapshot.
	lsof := strings.Join([]string{
		"p999", "cghost", "Lroot", "u0",
		"f5", "ar", "tREG", "n/tmp/ghost.txt",
		"f6", "aw", "tREG", "n/tmp/ghost2.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 descriptor_owner record, got %d", len(owners))
	}
	owner := owners[0]
	if owner.Data["process_id"].(int) != 999 {
		t.Errorf("owner process_id = %v, want 999", owner.Data["process_id"])
	}
	if owner.Data["association_state"].(string) != processAssociationUnverified {
		t.Errorf("owner association_state = %v, want %q (genuine churn)", owner.Data["association_state"], processAssociationUnverified)
	}
	if owner.Data["association_reason"].(string) != processAssociationReasonLSOFOnly {
		t.Errorf("owner association_reason = %v, want %q", owner.Data["association_reason"], processAssociationReasonLSOFOnly)
	}
	if got := len(fileDescriptors(t, owner)); got != 2 {
		t.Errorf("embedded descriptor count = %d, want 2", got)
	}
	// The churn counter counts unique PIDs, not descriptors: two descriptors
	// of one churned process report one process.
	if byKind[processKindCollectionStatus][0].Data["processes_not_in_ps_snapshot_count"].(int) != 1 {
		t.Error("want processes_not_in_ps_snapshot = 1 in status (unique PIDs)")
	}
}

// TestProcess_LSOFWarningsInStatus validates that lsof stderr describing
// incomplete coverage surfaces as bounded durable status evidence, even on
// a fully successful invocation.
func TestProcess_LSOFWarningsInStatus(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stdout: []byte(""), stderr: "lsof: WARNING: cannot stat() file: /private"}, nil
		},
	}
	byKind := collectAll(t, m)
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	st := byKind[processKindCollectionStatus][0].Data
	if got := stderrIssueTexts(st); !slices.Equal(got, []string{"lsof: WARNING: cannot stat() file: /private"}) {
		t.Errorf("stderr issues = %v, want the lsof stderr text", got)
	}
	if st["partial"] != false {
		t.Errorf("partial = %v, want false: a stderr issue keeps the evidence", st["partial"])
	}
	if st["lsof_stderr"] != "lsof: WARNING: cannot stat() file: /private" {
		t.Errorf("lsof_stderr = %v, want the full lsof stderr", st["lsof_stderr"])
	}
	for _, key := range []string{"ps_stderr", "ps_args_stderr"} {
		if _, ok := st[key]; ok {
			t.Errorf("%s = %v, want no key when ps printed no stderr", key, st[key])
		}
	}
}

// TestProcess_FullStderrInStatus validates that the full stderr of lsof and
// of both ps runs stays in the status with no cap (R13), also when lsof
// prints many stderr lines.
func TestProcess_FullStderrInStatus(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	var lines []string
	for i := range 2000 {
		lines = append(lines, fmt.Sprintf("lsof: WARNING: cannot stat() file: /private/%d %s", i, strings.Repeat("x", 64)))
	}
	lsofStderr := strings.Join(lines, "\n")
	m := processModule{
		psStructuredRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stdout: []byte(psA), stderr: "ps: structured warning"}, nil
		},
		psArgsRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stdout: []byte(psB), stderr: "ps: args warning"}, nil
		},
		lsofRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stderr: lsofStderr}, nil
		},
	}
	byKind := collectAll(t, m)
	st := byKind[processKindCollectionStatus][0].Data
	for key, want := range map[string]string{
		"lsof_stderr":    lsofStderr,
		"ps_stderr":      "ps: structured warning",
		"ps_args_stderr": "ps: args warning",
	} {
		if st[key] != want {
			t.Errorf("%s = %q, want the full stderr %q", key, st[key], want)
		}
	}
	listed := 0
	for _, issue := range st["source_issues"].([]map[string]any) {
		if text, _ := issue["error"].(string); strings.Contains(text, "cannot stat() file") {
			listed++
		}
	}
	if listed != len(lines) {
		t.Errorf("lsof stderr issues = %d, want %d: every line is listed", listed, len(lines))
	}
}

// TestProcess_OrphanedCWD validates that an lsof cwd whose PID is not in the
// ps snapshot stays on an unverified descriptor_owner and is never attached
// to a ps process.
func TestProcess_OrphanedCWD(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"fcwd", "n/",
		"p777", "cghost",
		"fcwd", "n/var/root",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	// pid 100 gets cwd=/; pid 777 cwd is orphaned.
	procs := byKind[processKindProcess]
	if len(procs) == 0 {
		t.Fatal("want at least 1 process record")
	}
	if procs[0].Data["working_directory"].(string) != "/" {
		t.Errorf("pid 100 working_directory = %v, want /", procs[0].Data["working_directory"])
	}
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 descriptor_owner for pid 777, got %d", len(owners))
	}
	if got := owners[0].Data["working_directory"]; got != "/var/root" {
		t.Errorf("descriptor_owner working_directory = %v, want /var/root", got)
	}
	if got := owners[0].Data["association_reason"]; got != processAssociationReasonLSOFOnly {
		t.Errorf("descriptor_owner association_reason = %v, want %q", got, processAssociationReasonLSOFOnly)
	}
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"] == "orphaned_cwd" {
			t.Error("orphaned cwd should be preserved on an owner record, not reduced to an error")
		}
	}
	if st := byKind[processKindCollectionStatus]; len(st) != 1 {
		t.Fatalf("want 1 status record, got %d", len(st))
	} else if got := st[0].Data["orphaned_cwd_count"].(int); got != 1 {
		t.Errorf("orphaned_cwd counter = %d, want 1", got)
	}
}

// TestProcess_LSOFFailureDegraded validates that an lsof failure is non-fatal:
// process records still emit and the failure is surfaced.
func TestProcess_LSOFFailureDegraded(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         errRunner(errors.New("lsof: exit status 1")),
	}
	byKind := collectAll(t, m)
	if len(byKind[processKindProcess]) != 1 {
		t.Fatal("want 1 process record even when lsof fails")
	}
	if !hasProcessSourceFailure(byKind[processKindCollectionError], processSourceLSOF, processStageLSOF) {
		t.Errorf("collection_error records = %v, want an lsof source failure", byKind[processKindCollectionError])
	}
	if byKind[processKindCollectionStatus][0].Data["termination"].(string) != "completed" {
		t.Error("lsof failure alone should not fail the module")
	}
}

// TestProcess_PSFatal validates that a failed initial ps is fatal.
func TestProcess_PSFatal(t *testing.T) {
	m := processModule{
		psStructuredRunner: errRunner(errors.New("ps: exit status 1")),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         runnerFrom(""),
	}
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if err == nil {
		t.Fatal("want error when ps fails")
	}
	var psFailure, failedStatus bool
	for _, r := range records {
		if r.Data["record_kind"] == processKindCollectionStatus && r.Data["termination"] == "failed" {
			failedStatus = true
		}
	}
	psFailure = hasProcessSourceFailure(records, processSourcePS, processStagePSStructured)
	if !psFailure {
		t.Error("want a structured ps collection_error on the fatal ps path")
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Errorf("Validate: %v", verr)
	}
	if !failedStatus {
		t.Error("want a collection_status with termination failed on the fatal ps path")
	}
}

// TestProcess_PSFatalSalvagesIndependentSources validates that a total loss of
// the structured ps backbone remains fatal without discarding already-captured
// ps-args rows or lsof descriptor blocks. Neither source may be attached as a
// corroborated process association when structured identity is unavailable.
func TestProcess_PSFatalSalvagesIndependentSources(t *testing.T) {
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"fcwd", "n/",
		"f7", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: errRunner(errors.New("ps: exit status 1")),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd --flag")),
		lsofRunner:         runnerFrom(lsof),
	}
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err == nil {
		t.Fatal("want fatal structured ps error after independent evidence salvage")
	}

	byKind := make(map[string][]types.Record)
	for _, record := range records {
		byKind[record.Data["record_kind"].(string)] = append(byKind[record.Data["record_kind"].(string)], record)
	}
	processes := byKind[processKindProcess]
	if len(processes) != 1 {
		t.Fatalf("minimal process records = %d, want 1", len(processes))
	}
	process := processes[0]
	if process.Data["process_id"] != 100 || process.Data["command"] != "/sbin/launchd --flag" {
		t.Errorf("minimal process identity = pid %v command %v", process.Data["process_id"], process.Data["command"])
	}
	if process.Data["association_state"] != processAssociationUnverified ||
		process.Data["association_reason"] != processAssociationReasonPSTruncated {
		t.Errorf("minimal process association = %v/%v, want unverified/%s",
			process.Data["association_state"], process.Data["association_reason"], processAssociationReasonPSTruncated)
	}
	if _, ok := process.Data["file_descriptors"]; ok {
		t.Error("minimal args-only process must not receive lsof descriptors")
	}

	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("descriptor owners = %d, want 1", len(owners))
	}
	owner := owners[0]
	if owner.Data["association_state"] != processAssociationUnverified ||
		owner.Data["association_reason"] != processAssociationReasonPSTruncated {
		t.Errorf("descriptor owner association = %v/%v, want unverified/%s",
			owner.Data["association_state"], owner.Data["association_reason"], processAssociationReasonPSTruncated)
	}
	if _, ok := owner.Data["command"]; ok {
		t.Error("descriptor owner must not copy ps-args command context")
	}
	if descriptors := fileDescriptors(t, owner); len(descriptors) != 1 || descriptors[0]["fd"] != 7 {
		t.Errorf("salvaged descriptors = %v, want fd 7", descriptors)
	}

	statuses := byKind[processKindCollectionStatus]
	if len(statuses) != 1 {
		t.Fatalf("collection status records = %d, want 1", len(statuses))
	}
	status := statuses[0].Data
	if status["termination"] != "failed" || status["processes_listed_count"] != 1 || status["processes_emitted"] != 1 {
		t.Errorf("process status termination=%v listed=%v emitted=%v, want failed/1/1",
			status["termination"], status["processes_listed_count"], status["processes_emitted"])
	}
	if status["file_descriptors_listed_count"] != 1 || status["file_descriptors_eligible_count"] != 1 ||
		status["file_descriptors_emitted"] != 1 || status["file_descriptors_unemitted_count"] != 0 ||
		status["file_descriptors_unverified_count"] != 1 {
		t.Errorf("descriptor status listed=%v eligible=%v emitted=%v unemitted=%v unverified=%v, want 1/1/1/0/1",
			status["file_descriptors_listed_count"], status["file_descriptors_eligible_count"],
			status["file_descriptors_emitted"], status["file_descriptors_unemitted_count"],
			status["file_descriptors_unverified_count"])
	}
	if status["descriptor_owner_observations_emitted"] != 1 || status["processes_ps_snapshot_truncated_count"] != 1 ||
		status["ps_snapshot_truncated"] != true {
		t.Errorf("salvage status owners=%v truncated_processes=%v snapshot_truncated=%v, want 1/1/true",
			status["descriptor_owner_observations_emitted"], status["processes_ps_snapshot_truncated_count"],
			status["ps_snapshot_truncated"])
	}
}

// TestProcess_EarlyDiagnosticPreservesToolError validates that a sink failure
// while emitting a diagnostic cannot hide the source invocation error merely
// because the structured snapshot has not reached fatality classification yet.
func TestProcess_EarlyDiagnosticPreservesToolError(t *testing.T) {
	tests := []struct {
		name       string
		stdout     string
		errorClass string
	}{
		{name: "truncated tail", stdout: "unterminated structured row", errorClass: "ps_truncated_tail"},
		{name: "complete malformed row", stdout: "malformed\n", errorClass: "ps_line_too_short"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			toolErr := errors.New("structured ps failed")
			sinkErr := errors.New("sink rejected diagnostic")
			m := processModule{
				psStructuredRunner: errRunnerWithStdout(toolErr, tt.stdout),
				psArgsRunner:       runnerFrom(""),
				lsofRunner:         runnerFrom(""),
			}
			var sawDiagnostic, sawStatus bool
			err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
				switch record.Data["record_kind"] {
				case processKindDiagnostic:
					if record.Data["class"] == tt.errorClass {
						sawDiagnostic = true
						return sinkErr
					}
				case processKindCollectionStatus:
					sawStatus = true
				}
				return nil
			})
			if !errors.Is(err, toolErr) {
				t.Errorf("Stream error = %v, want original tool error", err)
			}
			if !errors.Is(err, sinkErr) {
				t.Errorf("Stream error = %v, want sink error", err)
			}
			if !sawDiagnostic {
				t.Errorf("sink did not receive %s diagnostic", tt.errorClass)
			}
			if sawStatus {
				t.Error("status must not be attempted after a sink callback failure")
			}
		})
	}
}

// TestProcess_StatusFailurePreservesSourceErrors validates the Stream-level
// boundary: degraded source failures remain nonfatal when status delivery
// succeeds, but every source cause must survive if the status callback fails.
func TestProcess_StatusFailurePreservesSourceErrors(t *testing.T) {
	psStructuredErr := errors.New("structured ps failed")
	psArgsErr := errors.New("args ps failed")
	lsofErr := errors.New("lsof failed")
	statusErr := errors.New("sink rejected status")
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f7", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: errRunnerWithStdout(psStructuredErr, psA),
		psArgsRunner:       errRunnerWithStdout(psArgsErr, psB),
		lsofRunner:         errRunnerWithStdout(lsofErr, lsof),
	}
	statusAttempts := 0
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
		if record.Data["record_kind"] == processKindCollectionStatus {
			statusAttempts++
			return statusErr
		}
		return nil
	})
	for name, want := range map[string]error{
		"structured ps": psStructuredErr,
		"args ps":       psArgsErr,
		"lsof":          lsofErr,
		"status sink":   statusErr,
	} {
		if !errors.Is(err, want) {
			t.Errorf("Stream error = %v, want %s error", err, name)
		}
	}
	if statusAttempts != 1 {
		t.Errorf("status callback attempts = %d, want 1", statusAttempts)
	}
}

// TestProcess_SharedSourceErrorIdentity validates that identical underlying
// sentinel errors still retain one contextual wrapper for every failed source.
func TestProcess_SharedSourceErrorIdentity(t *testing.T) {
	sharedErr := context.Canceled
	statusErr := errors.New("sink rejected status")
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f7", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: errRunnerWithStdout(sharedErr, psA),
		psArgsRunner:       errRunnerWithStdout(sharedErr, psB),
		lsofRunner:         errRunnerWithStdout(sharedErr, lsof),
	}
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
		if record.Data["record_kind"] == processKindCollectionStatus {
			return statusErr
		}
		return nil
	})
	if !errors.Is(err, sharedErr) || !errors.Is(err, statusErr) {
		t.Fatalf("Stream error = %v, want shared source and status errors", err)
	}
	for _, source := range []string{"ps structured", "ps args", processSourceLSOF} {
		marker := "process: " + source + ":"
		if count := strings.Count(err.Error(), marker); count != 1 {
			t.Errorf("error contains %q %d times, want exactly once: %v", marker, count, err)
		}
	}
}

// TestProcess_UnparseableLStart validates that an unparseable lstart keeps the
// raw value and falls back to the snapshot start time for event_time.
func TestProcess_UnparseableLStart(t *testing.T) {
	// lstart is 5 tokens that fail time.Parse (realistic malformed case).
	psA := "  100     1     0     0     0     0     0     0 root root Ss   XYZ ABC 31 10:29:24 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "XYZ ABC 31 10:29:24 2026", "/sbin/launchd")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	p := byKind[processKindProcess][0]
	if _, ok := p.Data["process_start_time"]; ok {
		t.Error("want no process_start_time when lstart is unparseable")
	}
	if p.Data["process_start_time_raw"].(string) != "XYZ ABC 31 10:29:24 2026" {
		t.Errorf("process_start_time_raw = %v, want XYZ ABC 31 10:29:24 2026", p.Data["process_start_time_raw"])
	}
	if !strings.Contains(p.EventTimeDesc, "unparseable") {
		t.Errorf("event_time_desc should note unparseable lstart, got %q", p.EventTimeDesc)
	}
	if got := len(byKind[processKindDiagnostic]); got < 1 {
		t.Fatalf("want a ps_unparseable_lstart diagnostic, got %d diagnostic records", got)
	}
	if d := byKind[processKindDiagnostic][0].EventTimeDesc; d != processEventTimeError {
		t.Errorf("diagnostic event_time_desc = %q, want %q", d, processEventTimeError)
	}
	// The raw lstart stays in process_start_time_raw: a neutral count (R4).
	if st := byKind[processKindCollectionStatus]; len(st) != 1 {
		t.Fatalf("want 1 status record, got %d", len(st))
	} else if st[0].Data["parse_unparsed_count"] != 1 || st[0].Data["parse_errors"] != 0 || st[0].Data["partial"] != false {
		t.Errorf("status = %v, want parse_unparsed_count 1, parse_errors 0 and partial false", st[0].Data)
	}
}

// TestProcess_LargeArgvKept validates that a command line larger than the old
// 920 KiB record limit is kept whole: the run does not fail and the record is
// not partial.
func TestProcess_LargeArgvKept(t *testing.T) {
	command := "/sbin/launchd " + strings.Repeat("a", 1<<20)
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", command)
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("process records = %d, want 1", len(procs))
	}
	if procs[0].Data["command"] != command {
		t.Errorf("command length = %d, want %d (full argv)", len(procs[0].Data["command"].(string)), len(command))
	}
	if procs[0].Data["evidence_partial"] == true {
		t.Error("large argv record is partial, want complete")
	}
	status := byKind[processKindCollectionStatus][0].Data
	if status["termination"] != "completed" || status["partial"] != false {
		t.Errorf("status termination=%v partial=%v, want completed/false",
			status["termination"], status["partial"])
	}
}

// TestProcess_DescriptorChunkBoundary locks the inclusive inline boundary. An
// inline descriptor-bearing record may be exactly processDescriptorChunkBytes;
// one additional byte switches the descriptor set to chunk storage without
// loss.
func TestProcess_DescriptorChunkBoundary(t *testing.T) {
	at := time.Unix(0, 0).UTC()
	newState := func() *processRunState {
		return &processRunState{
			snapshotStart: at,
			hostname:      "host",
			collectionID:  "collection",
			stats:         newProcessStats(),
		}
	}
	parent := types.Record{
		Module:        processModuleName,
		Category:      processCategory,
		CollectionID:  "collection",
		Hostname:      "host",
		Username:      "root",
		Collected:     at,
		EventTime:     at,
		EventTimeDesc: processEventTimeProcess,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind":       processKindProcess,
			"process_id":        100,
			"command":           strings.Repeat("p", 4096),
			"association_state": processAssociationMatched,
		},
	}
	observation := lsofProcessObservation{
		index: 0,
		pid:   100,
		pidOK: true,
		descriptors: []lsofFD{{
			fd:       7,
			fileType: "REG",
			name:     "/tmp/",
		}},
	}
	inlineCandidate := func(observation lsofProcessObservation) types.Record {
		candidate := cloneProcessRecord(parent)
		candidate.Data["file_descriptor_storage"] = descriptorStorageInline
		candidate.Data["file_descriptor_count"] = len(observation.descriptors)
		descriptors := make([]map[string]any, len(observation.descriptors))
		for i, descriptor := range observation.descriptors {
			descriptors[i] = newDescriptorData(descriptor)
		}
		candidate.Data["file_descriptors"] = descriptors
		return candidate
	}
	inlineSize := encodedRecordSize(inlineCandidate(observation))
	padding := processDescriptorChunkBytes - inlineSize
	if padding <= 1 {
		t.Fatalf("inline padding = %d, want room to construct exact boundary", padding)
	}
	exactName := observation.descriptors[0].name + strings.Repeat("x", padding)
	observation.descriptors[0].name = exactName
	if size := encodedRecordSize(inlineCandidate(observation)); size != processDescriptorChunkBytes {
		t.Fatalf("inline exact size = %d, want %d", size, processDescriptorChunkBytes)
	}

	exactState := newState()
	var exactRecords []types.Record
	emitted, err := emitDescriptorSet(t.Context(), exactState, parent, observation, func(record types.Record) error {
		exactRecords = append(exactRecords, record)
		return nil
	})
	if err != nil || !emitted {
		t.Fatalf("emit exact-limit inline set = emitted %v, error %v", emitted, err)
	}
	if len(exactRecords) != 1 {
		t.Fatalf("exact-limit records = %d, want one inline parent", len(exactRecords))
	}
	if storage := exactRecords[0].Data["file_descriptor_storage"]; storage != descriptorStorageInline {
		t.Fatalf("exact-limit storage = %v, want %q", storage, descriptorStorageInline)
	}
	if exactState.stats.fileDescriptorsInline != 1 || exactState.stats.fileDescriptorsEmitted != 1 {
		t.Errorf("exact inline counters inline=%d emitted=%d, want 1/1",
			exactState.stats.fileDescriptorsInline, exactState.stats.fileDescriptorsEmitted)
	}

	overflowObservation := observation
	overflowObservation.descriptors = slices.Clone(observation.descriptors)
	overflowObservation.descriptors[0].name = exactName + "x"
	overflowState := newState()
	var overflowRecords []types.Record
	emitted, err = emitDescriptorSet(t.Context(), overflowState, parent, overflowObservation, func(record types.Record) error {
		overflowRecords = append(overflowRecords, record)
		return nil
	})
	if err != nil || !emitted {
		t.Fatalf("emit one-byte-over inline set = emitted %v, error %v", emitted, err)
	}
	if len(overflowRecords) != 2 || overflowRecords[0].Data["file_descriptor_storage"] != descriptorStorageChunked ||
		overflowRecords[1].Data["record_kind"] != descriptorChunkKind {
		t.Fatalf("one-byte-over records = %d, want chunked parent plus one chunk", len(overflowRecords))
	}
	chunkDescriptors := fileDescriptors(t, overflowRecords[1])
	if len(chunkDescriptors) != 1 || chunkDescriptors[0]["name"] != exactName+"x" {
		t.Error("one-byte-over chunk did not preserve the descriptor exactly")
	}
	if overflowState.stats.fileDescriptorsChunked != 1 || overflowState.stats.fileDescriptorsEmitted != 1 ||
		overflowState.stats.descriptorChunksEmitted != 1 || overflowState.stats.descriptorSetsChunked != 1 {
		t.Errorf("overflow counters chunked=%d emitted=%d chunks=%d sets=%d, want 1/1/1/1",
			overflowState.stats.fileDescriptorsChunked, overflowState.stats.fileDescriptorsEmitted,
			overflowState.stats.descriptorChunksEmitted, overflowState.stats.descriptorSetsChunked)
	}
}

// TestProcess_DescriptorChunkingLossless validates the exceptional overflow
// shape end to end: a complete parent and every chunk fit after the real
// collection ID is present, and concatenating chunks reconstructs every
// descriptor in deterministic source order without truncating JSON-sensitive
// path bytes.
func TestProcess_DescriptorChunkingLossless(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsofFields := []string{"p100", "claunchd", "Lroot", "u0", "fcwd", "n/"}
	wantNames := make([]string, 60)
	for i := range wantNames {
		wantNames[i] = fmt.Sprintf("/tmp/%03d-%s", i, strings.Repeat("\"\\é", 4000))
		lsofFields = append(lsofFields,
			fmt.Sprintf("f%d", i), "ar", "tREG", "n"+wantNames[i], fmt.Sprintf("i%d", 1000+i))
	}
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(strings.Join(lsofFields, "\x00") + "\x00"),
	}
	collectionID := strings.Repeat("collection-id-", 300)
	run := newTestCollectionRunWithSnapshot(
		m,
		collection.NewSnapshot(collectionID, time.Now(), "host"),
	)
	var records []types.Record
	if err := m.Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatalf("Stream returned error: %v", err)
	}

	var parent *types.Record
	var chunks []types.Record
	var status *types.Record
	for i := range records {
		record := records[i]
		if record.CollectionID != collectionID {
			t.Errorf("record %d collection_id length = %d, want %d", i, len(record.CollectionID), len(collectionID))
		}
		if record.Hostname != "host" {
			t.Errorf("record %d hostname = %q, want snapshot hostname", i, record.Hostname)
		}
		encoded, err := record.JSONLine()
		if err != nil {
			t.Fatalf("record %d JSONLine: %v", i, err)
		}
		if len(encoded) > processDescriptorChunkBytes {
			t.Errorf("record %d encoded size = %d, exceeds %d", i, len(encoded), processDescriptorChunkBytes)
		}
		switch record.Data["record_kind"] {
		case processKindProcess:
			parentRecord := record
			parent = &parentRecord
		case descriptorChunkKind:
			chunks = append(chunks, record)
		case processKindCollectionStatus:
			statusRecord := record
			status = &statusRecord
		}
	}
	if parent == nil {
		t.Fatal("want a chunked process parent")
	}
	if parent.Data["file_descriptor_storage"] != descriptorStorageChunked {
		t.Fatalf("file_descriptor_storage = %v, want chunked", parent.Data["file_descriptor_storage"])
	}
	if _, ok := parent.Data["file_descriptors"]; ok {
		t.Error("chunked parent must not also carry an inline descriptor array")
	}
	if len(chunks) < 2 {
		t.Fatalf("descriptor chunks = %d, want at least 2", len(chunks))
	}
	if parent.Data["descriptor_chunk_count"] != len(chunks) {
		t.Errorf("parent descriptor_chunk_count = %v, want %d", parent.Data["descriptor_chunk_count"], len(chunks))
	}
	setID := parent.Data["descriptor_set_id"]
	var rebuilt []map[string]any
	for i, chunk := range chunks {
		if chunk.Data["descriptor_set_id"] != setID {
			t.Errorf("chunk %d descriptor_set_id = %v, want %v", i, chunk.Data["descriptor_set_id"], setID)
		}
		if chunk.Data["descriptor_chunk_index"] != i {
			t.Errorf("chunk %d descriptor_chunk_index = %v", i, chunk.Data["descriptor_chunk_index"])
		}
		if chunk.Data["descriptor_chunk_count"] != len(chunks) {
			t.Errorf("chunk %d descriptor_chunk_count = %v, want %d", i, chunk.Data["descriptor_chunk_count"], len(chunks))
		}
		if chunk.Data["descriptor_start_index"] != len(rebuilt) {
			t.Errorf("chunk %d descriptor_start_index = %v, want %d", i, chunk.Data["descriptor_start_index"], len(rebuilt))
		}
		chunkDescriptors := fileDescriptors(t, chunk)
		if chunk.Data["chunk_file_descriptor_count"] != len(chunkDescriptors) {
			t.Errorf("chunk %d count = %v, want %d", i, chunk.Data["chunk_file_descriptor_count"], len(chunkDescriptors))
		}
		for _, field := range []string{"command", "real_uid", "association_state", "lsof_command", "working_directory"} {
			if value, ok := chunk.Data[field]; ok {
				t.Errorf("chunk %d repeats parent field %q = %v", i, field, value)
			}
		}
		rebuilt = append(rebuilt, chunkDescriptors...)
	}
	if len(rebuilt) != len(wantNames) {
		t.Fatalf("rebuilt descriptors = %d, want %d", len(rebuilt), len(wantNames))
	}
	for i, descriptor := range rebuilt {
		if descriptor["fd"] != i || descriptor["name"] != wantNames[i] || descriptor["inode"] != fmt.Sprintf("%d", 1000+i) {
			t.Errorf("rebuilt descriptor %d = fd %v name-match %t inode %v", i,
				descriptor["fd"], descriptor["name"] == wantNames[i], descriptor["inode"])
		}
	}
	if status == nil {
		t.Fatal("want collection_status")
	}
	s := status.Data
	if s["file_descriptors_listed_count"] != len(wantNames) || s["file_descriptors_emitted"] != len(wantNames) ||
		s["file_descriptors_chunked_count"] != len(wantNames) || s["file_descriptors_unemitted_count"] != 0 {
		t.Errorf("descriptor counters listed=%v emitted=%v chunked=%v unemitted=%v, want %d/%d/%d/0",
			s["file_descriptors_listed_count"], s["file_descriptors_emitted"], s["file_descriptors_chunked_count"],
			s["file_descriptors_unemitted_count"], len(wantNames), len(wantNames), len(wantNames))
	}
	if s["descriptor_chunks_emitted"] != len(chunks) || s["descriptor_sets_chunked_count"] != 1 {
		t.Errorf("chunk counters = %v chunks, %v sets; want %d, 1",
			s["descriptor_chunks_emitted"], s["descriptor_sets_chunked_count"], len(chunks))
	}
}

// TestProcess_ChunkCountWidth validates the planner's fixed point at the
// one-to-two-digit chunk-count boundary. Final chunk metadata must participate
// in the chunk size: one byte of spare capacity is sufficient, while a
// descriptor that fits only with the provisional one-digit count still gets
// its own chunk.
func TestProcess_ChunkCountWidth(t *testing.T) {
	state := &processRunState{
		snapshotStart: time.Unix(0, 0).UTC(),
		hostname:      "host",
		collectionID:  "collection",
	}
	parent := types.Record{
		Module:       processModuleName,
		Category:     processCategory,
		CollectionID: state.collectionID,
		Hostname:     state.hostname,
		Tool:         "kangal",
		ToolVersion:  types.Version,
		Data:         map[string]any{"record_kind": processKindProcess},
	}
	observation := lsofProcessObservation{index: 0, pid: 100, pidOK: true}
	descriptor := map[string]any{"fd": 1, "file_type": "REG", "name": "/tmp/"}
	oneDigit := newDescriptorChunk(state, parent, observation, "lsof:0", 0, 1, 0,
		[]map[string]any{descriptor})
	size := encodedRecordSize(oneDigit)
	descriptor["name"] = descriptor["name"].(string) + strings.Repeat("x", processDescriptorChunkBytes-size)

	descriptors := make([]map[string]any, 10)
	for i := range descriptors {
		descriptors[i] = descriptor
	}
	overRanges := planDescriptorChunks(state, parent, observation, "lsof:0", descriptors)
	if len(overRanges) != 10 {
		t.Fatalf("over-size chunk ranges = %d, want 10 (one descriptor each)", len(overRanges))
	}

	descriptor["name"] = strings.TrimSuffix(descriptor["name"].(string), "x")
	ranges := planDescriptorChunks(state, parent, observation, "lsof:0", descriptors)
	if len(ranges) != 10 {
		t.Fatalf("chunk ranges = %d, want 10", len(ranges))
	}
	for i, chunkRange := range ranges {
		chunk := newDescriptorChunk(state, parent, observation, "lsof:0", i, len(ranges),
			chunkRange.start, descriptors[chunkRange.start:chunkRange.end])
		chunkSize := encodedRecordSize(chunk)
		if chunkSize > processDescriptorChunkBytes {
			t.Errorf("finalized chunk %d size = %d, exceeds %d", i, chunkSize, processDescriptorChunkBytes)
		}
	}
}

// TestProcess_DescriptorLargerThanChunkKept validates that one descriptor
// larger than the chunk size is kept whole in its own chunk, and the run
// completes without partial evidence.
func TestProcess_DescriptorLargerThanChunkKept(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	largeName := "/tmp/" + strings.Repeat("x", processDescriptorChunkBytes)
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f7", "ar", "tREG", "n" + largeName,
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 || procs[0].Data["file_descriptor_storage"] != descriptorStorageChunked {
		t.Fatalf("process records = %v, want one chunked parent", procs)
	}
	chunks := byKind[descriptorChunkKind]
	if len(chunks) != 1 {
		t.Fatalf("descriptor chunks = %d, want 1", len(chunks))
	}
	descriptors := fileDescriptors(t, chunks[0])
	if len(descriptors) != 1 || descriptors[0]["fd"] != 7 || descriptors[0]["name"] != largeName {
		t.Error("large descriptor not kept whole in its chunk")
	}
	status := byKind[processKindCollectionStatus][0].Data
	if status["termination"] != "completed" || status["partial"] != false ||
		status["file_descriptors_emitted"] != 1 || status["file_descriptors_unemitted_count"] != 0 {
		t.Errorf("status termination=%v partial=%v emitted=%v unemitted=%v, want completed/false/1/0",
			status["termination"], status["partial"], status["file_descriptors_emitted"],
			status["file_descriptors_unemitted_count"])
	}
}

// TestProcess_ChunkCancellationCountsEmittedParent validates that a context
// cancellation after the chunked parent callback does not make the final
// status deny the parent and cwd that were already accepted.
func TestProcess_ChunkCancellationCountsEmittedParent(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsofFields := []string{"p100", "claunchd", "Lroot", "u0", "fcwd", "n/"}
	for i := 0; i < 60; i++ {
		lsofFields = append(lsofFields,
			fmt.Sprintf("f%d", i), "ar", "tREG", "n/tmp/"+strings.Repeat("x", 20<<10))
	}
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(strings.Join(lsofFields, "\x00") + "\x00"),
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var records []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(record types.Record) error {
		records = append(records, record)
		if record.Data["record_kind"] == processKindProcess &&
			record.Data["file_descriptor_storage"] == descriptorStorageChunked {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	var processCount, chunkCount int
	var status types.Record
	for _, record := range records {
		switch record.Data["record_kind"] {
		case processKindProcess:
			processCount++
		case descriptorChunkKind:
			chunkCount++
		case processKindCollectionStatus:
			status = record
		}
	}
	if processCount != 1 || chunkCount != 0 {
		t.Errorf("emitted process/chunk records = %d/%d, want 1/0", processCount, chunkCount)
	}
	if status.Data == nil {
		t.Fatal("want collection_status after context cancellation")
	}
	if status.Data["termination"] != "cancelled" || status.Data["processes_emitted"] != 1 ||
		status.Data["working_directories_resolved_count"] != 1 || status.Data["file_descriptors_emitted"] != 0 ||
		status.Data["file_descriptors_unemitted_count"] != 60 {
		t.Errorf("cancelled status termination=%v processes=%v cwd=%v descriptors=%v unemitted=%v; want cancelled/1/1/0/60",
			status.Data["termination"], status.Data["processes_emitted"], status.Data["working_directories_resolved_count"],
			status.Data["file_descriptors_emitted"], status.Data["file_descriptors_unemitted_count"])
	}
}

// TestProcess_RepeatedLSOFPIDBlocksRemainIndependent validates that a PID
// repeated by lsof is never collapsed or attached to ps, even when both
// source blocks independently appear to match the same user and command.
func TestProcess_RepeatedLSOFPIDBlocksRemainIndependent(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0", "fcwd", "n/first", "f1", "ar", "tREG", "n/tmp/first",
		"p100", "claunchd", "Lroot", "u0", "fcwd", "n/second", "f2", "ar", "tREG", "n/tmp/second",
	}, "\x00") + "\x00"
	byKind := collectAll(t, processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	})
	processes := byKind[processKindProcess]
	if len(processes) != 1 {
		t.Fatalf("process count = %d, want 1", len(processes))
	}
	for _, field := range []string{"association_state", "working_directory", "file_descriptors"} {
		if value, ok := processes[0].Data[field]; ok {
			t.Errorf("ps process carries ambiguous lsof field %q = %v", field, value)
		}
	}
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 2 {
		t.Fatalf("descriptor_owner count = %d, want 2", len(owners))
	}
	for i, owner := range owners {
		if owner.Data["association_reason"] != pidAmbiguousReason {
			t.Errorf("owner %d association_reason = %v, want %q", i, owner.Data["association_reason"], pidAmbiguousReason)
		}
		if owner.Data["lsof_observation_index"] != i {
			t.Errorf("owner %d lsof_observation_index = %v", i, owner.Data["lsof_observation_index"])
		}
		fds := fileDescriptors(t, owner)
		if len(fds) != 1 || fds[0]["fd"] != i+1 {
			t.Errorf("owner %d descriptors = %v, want fd %d", i, fds, i+1)
		}
	}
	status := byKind[processKindCollectionStatus][0].Data
	if status["file_descriptors_unverified_count"] != 2 || status["descriptor_owner_observations_emitted"] != 2 {
		t.Errorf("status unverified=%v owners=%v, want 2/2",
			status["file_descriptors_unverified_count"], status["descriptor_owner_observations_emitted"])
	}
}

// TestProcess_RepeatedLSOFPIDCountsSnapshotAbsence validates that ambiguity
// changes the association reason without hiding unique churn or truncation
// coverage counters.
func TestProcess_RepeatedLSOFPIDCountsSnapshotAbsence(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p999", "cghost", "Lroot", "u0", "f1", "ar", "tREG", "n/tmp/first",
		"p999", "cghost", "Lroot", "u0", "f2", "ar", "tREG", "n/tmp/second",
	}, "\x00") + "\x00"
	for _, tc := range []struct {
		name          string
		psRunner      processRunner
		wantChurned   int
		wantTruncated int
	}{
		{name: "complete snapshot", psRunner: runnerFrom(psA), wantChurned: 1},
		{name: "truncated snapshot", psRunner: errRunnerWithStdout(errors.New("ps killed"), psA), wantTruncated: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			byKind := collectAll(t, processModule{
				psStructuredRunner: tc.psRunner,
				psArgsRunner:       runnerFrom(psB),
				lsofRunner:         runnerFrom(lsof),
			})
			owners := byKind[descriptorOwnerKind]
			if len(owners) != 2 {
				t.Fatalf("descriptor_owner count = %d, want 2", len(owners))
			}
			for _, owner := range owners {
				if owner.Data["association_reason"] != pidAmbiguousReason {
					t.Errorf("association_reason = %v, want %q", owner.Data["association_reason"], pidAmbiguousReason)
				}
			}
			status := byKind[processKindCollectionStatus][0].Data
			if status["processes_not_in_ps_snapshot_count"] != tc.wantChurned ||
				status["processes_ps_snapshot_truncated_count"] != tc.wantTruncated {
				t.Errorf("absence counters = churned %v, truncated %v; want %d, %d",
					status["processes_not_in_ps_snapshot_count"], status["processes_ps_snapshot_truncated_count"],
					tc.wantChurned, tc.wantTruncated)
			}
		})
	}
}

// TestProcess_DescriptorOwnerChunkingKeepsSetsIndependent validates overflow
// for non-matched owners: repeated-PID source blocks receive distinct set IDs,
// link only to descriptor_owner parents, and reconstruct independently without
// copied ps or lsof parent context on their chunks.
func TestProcess_DescriptorOwnerChunkingKeepsSetsIndependent(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsofFields := make([]string, 0, 500)
	wantNames := make(map[string][]string)
	for observation := 0; observation < 2; observation++ {
		setID := fmt.Sprintf("lsof:%d", observation)
		lsofFields = append(lsofFields, "p999", "cghost", "Lroot", "u0", "fcwd", fmt.Sprintf("n/owner-%d", observation))
		for fd := 0; fd < 50; fd++ {
			name := fmt.Sprintf("/tmp/owner-%d/%03d-%s", observation, fd, strings.Repeat("x", 20<<10))
			wantNames[setID] = append(wantNames[setID], name)
			lsofFields = append(lsofFields, fmt.Sprintf("f%d", fd), "ar", "tREG", "n"+name)
		}
	}
	byKind := collectAll(t, processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(strings.Join(lsofFields, "\x00") + "\x00"),
	})
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 2 {
		t.Fatalf("descriptor_owner count = %d, want 2", len(owners))
	}
	chunksBySet := make(map[string][]types.Record)
	for _, chunk := range byKind[descriptorChunkKind] {
		setID := chunk.Data["descriptor_set_id"].(string)
		chunksBySet[setID] = append(chunksBySet[setID], chunk)
		if chunk.Data["owner_record_kind"] != descriptorOwnerKind {
			t.Errorf("chunk owner_record_kind = %v, want descriptor_owner", chunk.Data["owner_record_kind"])
		}
		for _, field := range []string{"command", "real_uid", "association_state", "lsof_command", "working_directory"} {
			if value, ok := chunk.Data[field]; ok {
				t.Errorf("chunk %s repeats parent field %q = %v", setID, field, value)
			}
		}
	}
	for observation, owner := range owners {
		setID := fmt.Sprintf("lsof:%d", observation)
		if owner.Data["descriptor_set_id"] != setID {
			t.Errorf("owner %d descriptor_set_id = %v, want %s", observation, owner.Data["descriptor_set_id"], setID)
		}
		if owner.Data["file_descriptor_storage"] != descriptorStorageChunked {
			t.Errorf("owner %d storage = %v, want chunked", observation, owner.Data["file_descriptor_storage"])
		}
		if owner.Data["association_reason"] != pidAmbiguousReason {
			t.Errorf("owner %d association_reason = %v, want ambiguous", observation, owner.Data["association_reason"])
		}
		chunks := chunksBySet[setID]
		if len(chunks) < 2 || owner.Data["descriptor_chunk_count"] != len(chunks) {
			t.Fatalf("owner %d chunks = %d, declared %v; want at least 2 and exact", observation, len(chunks), owner.Data["descriptor_chunk_count"])
		}
		var rebuilt []map[string]any
		for chunkIndex, chunk := range chunks {
			if chunk.Data["descriptor_chunk_index"] != chunkIndex || chunk.Data["descriptor_start_index"] != len(rebuilt) {
				t.Errorf("set %s chunk %d index/start = %v/%v, want %d/%d", setID, chunkIndex,
					chunk.Data["descriptor_chunk_index"], chunk.Data["descriptor_start_index"], chunkIndex, len(rebuilt))
			}
			rebuilt = append(rebuilt, fileDescriptors(t, chunk)...)
		}
		if len(rebuilt) != len(wantNames[setID]) {
			t.Fatalf("set %s rebuilt descriptors = %d, want %d", setID, len(rebuilt), len(wantNames[setID]))
		}
		for i, descriptor := range rebuilt {
			if descriptor["fd"] != i || descriptor["name"] != wantNames[setID][i] {
				t.Errorf("set %s descriptor %d = fd %v name-match %t", setID, i,
					descriptor["fd"], descriptor["name"] == wantNames[setID][i])
			}
		}
	}
	status := byKind[processKindCollectionStatus][0].Data
	if status["file_descriptors_chunked_count"] != 100 || status["file_descriptors_unemitted_count"] != 0 ||
		status["descriptor_sets_chunked_count"] != 2 || status["descriptor_owner_observations_emitted"] != 2 {
		t.Errorf("status chunked=%v unemitted=%v sets=%v owners=%v, want 100/0/2/2",
			status["file_descriptors_chunked_count"], status["file_descriptors_unemitted_count"],
			status["descriptor_sets_chunked_count"], status["descriptor_owner_observations_emitted"])
	}
}

// TestProcess_IdentityFields validates that real, effective, and saved
// UID/GID are parsed and emitted separately, including the case where a
// privilege-dropping process makes real and effective identity differ.
func TestProcess_IdentityFields(t *testing.T) {
	// ps structured: pid ppid ruid uid svuid rgid gid svgid ruser user stat | lstart(5) | etime | comm
	// A root process that setuid'd to alice: real=0, eff=502, saved=502.
	psA := "  100     1     0   502   502     0    20    20 root alice Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 502, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	p := procs[0].Data
	if p["real_uid"].(int) != 0 {
		t.Errorf("real_uid = %v, want 0", p["real_uid"])
	}
	if p["effective_uid"].(int) != 502 {
		t.Errorf("effective_uid = %v, want 502", p["effective_uid"])
	}
	if p["saved_uid"].(int) != 502 {
		t.Errorf("saved_uid = %v, want 502", p["saved_uid"])
	}
	if p["real_gid"].(int) != 0 {
		t.Errorf("real_gid = %v, want 0", p["real_gid"])
	}
	if p["effective_gid"].(int) != 20 {
		t.Errorf("effective_gid = %v, want 20", p["effective_gid"])
	}
	if p["saved_gid"].(int) != 20 {
		t.Errorf("saved_gid = %v, want 20", p["saved_gid"])
	}
	if p["real_username"].(string) != "root" {
		t.Errorf("real_username = %v, want root", p["real_username"])
	}
	if p["effective_username"].(string) != "alice" {
		t.Errorf("effective_username = %v, want alice", p["effective_username"])
	}
}

// TestProcess_PSMalformedLines validates the D3 boundary/malformed contract:
// a ps structured line with too few fields, or one whose first token is not
// an integer PID, is skipped with sanitized parser_diagnostic evidence and
// fails the run because the structured snapshot has no usable backbone.
func TestProcess_PSMalformedLines(t *testing.T) {
	for _, tc := range []struct {
		name string
		psA  string
		want string
	}{
		{
			name: "too few fields",
			psA:  "  100     1     0     0 root Ss Fri Jul 31 10:00:00 2026\n",
			want: "ps_line_too_short",
		},
		{
			name: "unparseable pid",
			psA:  "  abc     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n",
			want: "ps_unparseable_pid",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := processModule{
				psStructuredRunner: runnerFrom(tc.psA),
				psArgsRunner:       runnerFrom(""),
				lsofRunner:         runnerFrom(""),
			}
			var records []types.Record
			err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
				records = append(records, record)
				return nil
			})
			if err == nil {
				t.Fatal("want fatal error when structured ps has no usable rows")
			}
			byKind := make(map[string][]types.Record)
			for _, record := range records {
				kind := record.Data["record_kind"].(string)
				byKind[kind] = append(byKind[kind], record)
			}
			if len(byKind[processKindProcess]) != 0 {
				t.Errorf("want 0 process records for malformed line, got %d", len(byKind[processKindProcess]))
			}
			classes := map[string]bool{}
			for _, record := range byKind[processKindDiagnostic] {
				classes[record.Data["class"].(string)] = true
			}
			if !classes[tc.want] {
				t.Errorf("diagnostic classes = %v, want %q", classes, tc.want)
			}
			if !hasProcessSourceFailure(byKind[processKindCollectionError], processSourcePS, processStagePSStructured) {
				t.Errorf("collection_error records = %v, want a structured ps source failure", byKind[processKindCollectionError])
			}
			status := byKind[processKindCollectionStatus]
			if len(status) != 1 || status[0].Data["termination"] != "failed" || status[0].Data["ps_snapshot_truncated"] != true {
				t.Errorf("status = %v, want one failed truncated snapshot", status)
			}
		})
	}
}

// TestProcess_LongMalformedLineKeptWhole validates that a malformed line
// longer than the old 512-byte excerpt limit stays whole in raw. The
// diagnostic is not partial because the raw value is kept.
func TestProcess_LongMalformedLineKeptWhole(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	longLine := "  abc " + strings.Repeat("z", 4096)
	m := processModule{
		psStructuredRunner: runnerFrom(psA + longLine + "\n"),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	var diag *types.Record
	for i := range byKind[processKindDiagnostic] {
		if byKind[processKindDiagnostic][i].Data["class"] == "ps_line_too_short" {
			diag = &byKind[processKindDiagnostic][i]
		}
	}
	if diag == nil {
		t.Fatal("want a ps_line_too_short diagnostic")
	}
	if diag.Data["raw"] != longLine {
		t.Errorf("raw length = %d, want %d (full line)", len(diag.Data["raw"].(string)), len(longLine))
	}
	if _, ok := diag.Data["raw_truncated"]; ok {
		t.Error("raw_truncated is set, want no such field")
	}
	if diag.Data["evidence_partial"] == true {
		t.Error("diagnostic with full raw is partial, want complete")
	}
	status := byKind[processKindCollectionStatus][0].Data
	if status["parse_unparsed_count"] != 1 || status["parse_errors"] != 0 || status["partial"] != false {
		t.Errorf("status parse_unparsed_count=%v parse_errors=%v partial=%v, want 1/0/false",
			status["parse_unparsed_count"], status["parse_errors"], status["partial"])
	}
}

// TestProcess_PSArgsUnjoinablePID validates that a ps args row whose leading
// integer PID is absent from the concurrent structured snapshot becomes an
// independent unverified process instead of being dropped or appended to the
// previous record's args. Any lsof observation remains a separate owner.
func TestProcess_PSArgsUnjoinablePID(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n"
	// PID 200 raced in after the structured ps snapshot; it must not corrupt
	// PID 100's command line or lose its own command evidence.
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		psArgsRow(200, 0, "Fri Jul 31 10:01:00 2026", "/usr/bin/rogue --unrelated")
	lsof := strings.Join([]string{
		"p200", "crogue", "Lroot", "u0",
		"fcwd", "tDIR", "n/tmp",
		"f3", "ar", "tREG", "n/tmp/rogue",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)

	if len(byKind[processKindProcess]) != 2 {
		t.Fatalf("want 2 process records, got %d", len(byKind[processKindProcess]))
	}
	processesByPID := make(map[int]types.Record)
	for _, process := range byKind[processKindProcess] {
		processesByPID[process.Data["process_id"].(int)] = process
	}
	launchd, ok := processesByPID[100]
	if !ok {
		t.Fatal("want structured process record for pid 100")
	}
	if cmd := launchd.Data["command"].(string); cmd != "/sbin/launchd" {
		t.Errorf("command = %q, want %q (unjoinable row must not be appended)", cmd, "/sbin/launchd")
	}
	raced, ok := processesByPID[200]
	if !ok {
		t.Fatal("want args-only process record for raced pid 200")
	}
	if cmd := raced.Data["command"].(string); cmd != "/usr/bin/rogue --unrelated" {
		t.Errorf("raced process command = %q, want exact command", cmd)
	}
	if raced.Data["association_state"] != processAssociationUnverified ||
		raced.Data["association_reason"] != argsChurnReason {
		t.Errorf("raced process association = %v/%v, want %q/%q",
			raced.Data["association_state"], raced.Data["association_reason"],
			processAssociationUnverified, argsChurnReason)
	}
	for _, field := range []string{"file_descriptors", "working_directory", "lsof_command", "real_uid"} {
		if _, ok := raced.Data[field]; ok {
			t.Errorf("raced args-only process unexpectedly carries %q", field)
		}
	}
	if raced.Username != "" {
		t.Errorf("raced args-only process username = %q, want empty", raced.Username)
	}
	if raced.EventTimeDesc != processEventTimeMinimal {
		t.Errorf("raced args-only event_time_desc = %q, want %q", raced.EventTimeDesc, processEventTimeMinimal)
	}
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 independent descriptor_owner, got %d", len(owners))
	}
	if owners[0].Data["process_id"] != 200 ||
		owners[0].Data["association_reason"] != processAssociationReasonLSOFOnly {
		t.Errorf("descriptor owner identity = pid %v reason %v, want 200/%q",
			owners[0].Data["process_id"], owners[0].Data["association_reason"], processAssociationReasonLSOFOnly)
	}
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "ps_args_unjoinable_pid" {
			found = true
			if e.Data["process_id"].(int) != 200 {
				t.Errorf("ps_args_unjoinable_pid process_id = %v, want 200", e.Data["process_id"])
			}
		}
	}
	if !found {
		t.Error("want a ps_args_unjoinable_pid diagnostic")
	}
	statusRecords := byKind[processKindCollectionStatus]
	if len(statusRecords) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(statusRecords))
	}
	status := statusRecords[0].Data
	if status["processes_listed_count"] != 2 || status["processes_emitted"] != 2 {
		t.Errorf("process counters = listed %v emitted %v, want 2/2",
			status["processes_listed_count"], status["processes_emitted"])
	}
	if status["parse_unparsed_count"] != 1 || status["parse_errors"] != 0 {
		t.Errorf("parse_unparsed_count/parse_errors = %v/%v, want 1/0: the unjoinable row stays in a minimal record",
			status["parse_unparsed_count"], status["parse_errors"])
	}
}

// TestProcess_LSOFUnparseablePID validates that an lsof block whose p field
// is not an integer PID is surfaced as a parser_diagnostic and does not
// misattribute its descriptors to the previous process block.
func TestProcess_LSOFUnparseablePID(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	// A p field that is not an integer (an lsof output contract violation)
	// must reset the PID context, not inherit pid 100.
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n/tmp/a.txt",
		"pXYZ", "cghost",
		"f2", "ar", "tREG", "n/tmp/b.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	matchedFDs := fileDescriptors(t, procs[0])
	if len(matchedFDs) != 1 || matchedFDs[0]["fd"] != 1 {
		t.Fatalf("matched descriptors = %v, want only fd 1", matchedFDs)
	}
	if procs[0].Data["association_state"] != processAssociationMatched {
		t.Errorf("pid 100 association_state = %v, want matched", procs[0].Data["association_state"])
	}
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 descriptor_owner for the malformed PID block, got %d", len(owners))
	}
	owner := owners[0]
	if _, ok := owner.Data["process_id"]; ok {
		t.Errorf("malformed PID owner has process_id = %v; want the field omitted", owner.Data["process_id"])
	}
	unknownFDs := fileDescriptors(t, owner)
	if len(unknownFDs) != 1 || unknownFDs[0]["fd"] != 2 {
		t.Fatalf("unknown-owner descriptors = %v, want only fd 2", unknownFDs)
	}
	if owner.Data["lsof_command"].(string) != "ghost" {
		t.Errorf("owner lsof_command = %v, want ghost", owner.Data["lsof_command"])
	}
	if owner.Data["association_state"].(string) != processAssociationUnverified {
		t.Errorf("owner association_state = %v, want %q", owner.Data["association_state"], processAssociationUnverified)
	}
	if owner.Data["association_reason"].(string) != pidUnavailableReason {
		t.Errorf("owner association_reason = %v, want %q", owner.Data["association_reason"], pidUnavailableReason)
	}
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "lsof_unparseable_pid" {
			found = true
		}
	}
	if !found {
		t.Error("want an lsof_unparseable_pid diagnostic")
	}
}

// TestProcess_PSArgsMalformedPhysicalLine validates that Darwin ps output is
// line-oriented: a physical line without the fixed identity prefix is durable
// parse-error evidence, never guessed to be a continuation.
func TestProcess_PSArgsMalformedPhysicalLine(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00 /sbin/launchd\n"
	psB := "orphan line with no preceding pid\n"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	if len(byKind[processKindProcess]) != 1 {
		t.Fatalf("want 1 process record, got %d", len(byKind[processKindProcess]))
	}
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "ps_args_line_too_short" {
			found = true
		}
	}
	if !found {
		t.Error("want a ps_args_line_too_short diagnostic")
	}
}

// TestProcess_EmptyCommOmitsPSComm validates that an empty source comm is
// omitted rather than promoted to a misleading executable path.
func TestProcess_EmptyCommOmitsPSComm(t *testing.T) {
	// 17 fields exactly: pid ppid ruid uid svuid rgid gid svgid ruser user stat | lstart(5) | etime | (no comm)
	psA := "  100     1     0     0     0     0     0     0 root root Ss Fri Jul 31 10:00:00 2026 18-06:00:00\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	if _, ok := procs[0].Data["ps_comm"]; ok {
		t.Error("want ps_comm omitted when source comm is empty")
	}
	if _, ok := procs[0].Data["executable_path"]; ok {
		t.Error("ps comm must not be labeled executable_path")
	}
}

// TestProcess_Empty validates that a successful ps invocation with no usable
// structured rows is a failed, explicitly truncated snapshot.
func TestProcess_Empty(t *testing.T) {
	m := processModule{
		psStructuredRunner: runnerFrom(""),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         runnerFrom(""),
	}
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err == nil {
		t.Fatal("want fatal error for a structured ps snapshot with no usable rows")
	}
	byKind := make(map[string][]types.Record)
	for _, record := range records {
		kind := record.Data["record_kind"].(string)
		byKind[kind] = append(byKind[kind], record)
	}
	if len(byKind[processKindProcess]) != 0 {
		t.Errorf("want 0 process records, got %d", len(byKind[processKindProcess]))
	}
	if len(byKind[descriptorOwnerKind]) != 0 || len(byKind[descriptorChunkKind]) != 0 {
		t.Error("empty snapshot should not emit descriptor owners or chunks")
	}
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	s := byKind[processKindCollectionStatus][0].Data
	if s["processes_listed_count"].(int) != 0 || s["file_descriptors_emitted"].(int) != 0 {
		t.Error("empty host should surface zero counters, not omit the status record")
	}
	if s["termination"].(string) != "failed" || s["ps_snapshot_truncated"] != true {
		t.Errorf("termination/truncation = %v/%v, want failed/true", s["termination"], s["ps_snapshot_truncated"])
	}
	errs := byKind[processKindCollectionError]
	if len(errs) != 1 || errs[0].Data["error"] != "ps structured: ps structured output contained no usable rows" {
		t.Errorf("collection_error records = %v, want one structured ps failure without usable rows", errs)
	}
}

// TestProcess_CallbackCancellation validates that a sink error stops streaming.
func TestProcess_CallbackCancellation(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n" +
		"  200     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:01:00 2026     18-05:00:00 /usr/sbin/cron\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		psArgsRow(200, 0, "Fri Jul 31 10:01:00 2026", "/usr/sbin/cron")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	sinkErr := errors.New("sink closed")
	calls := 0
	var statusRecords int
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		calls++
		if r.Data["record_kind"] == processKindCollectionStatus {
			statusRecords++
		}
		if calls == 1 {
			return sinkErr
		}
		return nil
	})
	if err == nil {
		t.Fatal("want error when sink fails")
	}
	if !errors.Is(err, sinkErr) {
		t.Errorf("Stream error = %v, want it to wrap the sink error", err)
	}
	if calls != 1 {
		t.Errorf("sink called %d times, want 1 (a failed callback must not be invoked again)", calls)
	}
	if statusRecords != 0 {
		t.Errorf("status records emitted after callback failure = %d, want 0", statusRecords)
	}
}

// TestProcess_ChunkCallbackStopsStream validates callback failure after a
// chunked parent is accepted: only chunk zero is attempted, later chunks and
// the collection status are suppressed, and the sink error remains discoverable.
func TestProcess_ChunkCallbackStopsStream(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsofFields := []string{"p100", "claunchd", "Lroot", "u0", "fcwd", "n/"}
	for i := 0; i < 60; i++ {
		lsofFields = append(lsofFields,
			fmt.Sprintf("f%d", i), "ar", "tREG", "n/tmp/"+strings.Repeat("x", 20<<10))
	}
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(strings.Join(lsofFields, "\x00") + "\x00"),
	}
	sinkErr := errors.New("sink rejected chunk")
	var parentAttempts, chunkAttempts, statusAttempts int
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
		switch record.Data["record_kind"] {
		case processKindProcess:
			if record.Data["file_descriptor_storage"] == descriptorStorageChunked {
				parentAttempts++
				if count := record.Data["descriptor_chunk_count"].(int); count < 2 {
					t.Errorf("descriptor_chunk_count = %d, want at least 2", count)
				}
			}
		case descriptorChunkKind:
			chunkAttempts++
			return sinkErr
		case processKindCollectionStatus:
			statusAttempts++
		}
		return nil
	})
	if !errors.Is(err, sinkErr) {
		t.Fatalf("Stream error = %v, want sink error", err)
	}
	if parentAttempts != 1 || chunkAttempts != 1 {
		t.Errorf("parent/chunk callback attempts = %d/%d, want 1/1", parentAttempts, chunkAttempts)
	}
	if statusAttempts != 0 {
		t.Errorf("status callback attempts = %d, want 0", statusAttempts)
	}
}

// TestProcess_PSFailureSinkFailureJoin validates that when the sink fails
// while the module is emitting the structured ps collection_error,
// the returned error preserves BOTH the sink failure and the original ps
// tool failure.
func TestProcess_PSFailureSinkFailureJoin(t *testing.T) {
	toolErr := errors.New("ps: exit status 1")
	m := processModule{
		psStructuredRunner: errRunner(toolErr),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         runnerFrom(""),
	}
	sinkErr := errors.New("consumer closed")
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		return sinkErr
	})
	if err == nil {
		t.Fatal("want error when both ps and the sink fail")
	}
	if !errors.Is(err, sinkErr) {
		t.Errorf("Stream error does not wrap the sink error: %v", err)
	}
	if !errors.Is(err, toolErr) {
		t.Errorf("Stream error does not wrap the original ps tool error: %v", err)
	}
}

// TestProcess_LSOFIdentityFields validates that lsof block identity remains
// on the process only after a match and otherwise remains on its independent
// descriptor_owner observation.
func TestProcess_LSOFIdentityFields(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n/tmp/a.txt",
		"p777", "cghost", "Ldaemon", "u-1",
		"f2", "ar", "tREG", "n/tmp/b.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	matched := procs[0]
	if got := len(fileDescriptors(t, matched)); got != 1 {
		t.Fatalf("matched process descriptor count = %d, want 1", got)
	}
	if matched.Data["lsof_command"].(string) != "launchd" {
		t.Errorf("matched lsof_command = %v, want launchd", matched.Data["lsof_command"])
	}
	if matched.Data["association_state"].(string) != processAssociationMatched {
		t.Errorf("matched association_state = %v, want %q", matched.Data["association_state"], processAssociationMatched)
	}
	if _, ok := matched.Data["uid_mismatch"]; ok {
		t.Error("matched process must not carry uid_mismatch")
	}
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 descriptor_owner, got %d", len(owners))
	}
	owner := owners[0]
	if owner.Data["association_state"].(string) != processAssociationUnverified {
		t.Errorf("owner association_state = %v, want %q", owner.Data["association_state"], processAssociationUnverified)
	}
	if owner.Data["association_reason"].(string) != processAssociationReasonLSOFOnly {
		t.Errorf("owner association_reason = %v, want %q", owner.Data["association_reason"], processAssociationReasonLSOFOnly)
	}
	if got := len(fileDescriptors(t, owner)); got != 1 {
		t.Errorf("owner descriptor count = %d, want 1", got)
	}
	if owner.Data["lsof_command"].(string) != "ghost" {
		t.Errorf("owner lsof_command = %v, want ghost", owner.Data["lsof_command"])
	}
	if owner.Data["lsof_login"].(string) != "daemon" {
		t.Errorf("owner lsof_login = %v, want daemon", owner.Data["lsof_login"])
	}
	if owner.Username != "daemon" {
		t.Errorf("owner username = %q, want daemon", owner.Username)
	}
	if owner.Data["lsof_uid"].(string) != "-1" {
		t.Errorf("owner lsof_uid = %v, want -1 (raw value)", owner.Data["lsof_uid"])
	}
}

// TestProcess_CancelledStatus validates that a cancelled context still
// surfaces a collection_status record with termination cancelled: the
// module ran and was cancelled, which is distinguishable from never
// running.
func TestProcess_CancelledStatus(t *testing.T) {
	m := processModule{
		psStructuredRunner: runnerFrom(""),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         runnerFrom(""),
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var records []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	var status []types.Record
	for _, r := range records {
		if r.Data["record_kind"] == processKindCollectionStatus {
			status = append(status, r)
		}
	}
	if len(status) != 1 {
		t.Fatalf("want 1 status record on cancellation, got %d", len(status))
	}
	if s := status[0].Data["termination"].(string); s != "cancelled" {
		t.Errorf("termination = %q, want cancelled", s)
	}
}

// TestProcess_CancelledStatusCapturesSources validates that cancellation after
// all runners complete cannot hide their failure and bounded warning evidence
// merely because parsing is skipped.
func TestProcess_CancelledStatusCapturesSources(t *testing.T) {
	psStructuredErr := errors.New("structured ps failed")
	psArgsErr := errors.New("args ps failed")
	lsofErr := errors.New("lsof failed")
	m := processModule{
		psStructuredRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stderr: "structured warning"}, psStructuredErr
		},
		psArgsRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stderr: "args warning"}, psArgsErr
		},
		lsofRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stderr: "bounded lsof warning"}, lsofErr
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var status *types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(record types.Record) error {
		if record.Data["record_kind"] == processKindCollectionStatus {
			statusRecord := record
			status = &statusRecord
		}
		return nil
	})
	for name, want := range map[string]error{
		"cancellation":  context.Canceled,
		"structured ps": psStructuredErr,
		"args ps":       psArgsErr,
		"lsof":          lsofErr,
	} {
		if !errors.Is(err, want) {
			t.Errorf("Stream error = %v, want %s error", err, name)
		}
	}
	if status == nil {
		t.Fatal("want collection_status on cancellation")
	}
	if status.Data["termination"] != "cancelled" {
		t.Errorf("termination = %v, want cancelled", status.Data["termination"])
	}
	if errs := processSourceErrors(status.Data); errs["ps"] == "" || errs["lsof"] == "" {
		t.Errorf("cancelled status source_errors = %v, want ps and lsof", errs)
	}
	if got := stderrIssueTexts(status.Data); !slices.Equal(got, []string{"bounded lsof warning"}) {
		t.Errorf("stderr issues = %v, want the lsof warning", got)
	}
	for key, want := range map[string]string{
		"lsof_stderr":    "bounded lsof warning",
		"ps_stderr":      "structured warning",
		"ps_args_stderr": "args warning",
	} {
		if status.Data[key] != want {
			t.Errorf("%s = %v, want %q", key, status.Data[key], want)
		}
	}
	if status.Data["ps_snapshot_truncated"] != true {
		t.Errorf("ps_snapshot_truncated = %v, want true", status.Data["ps_snapshot_truncated"])
	}
}

// TestProcess_CancelledToolsAreNotSourceFailures checks that a tool that
// failed because the run was cancelled is not a source failure (R12): the
// status has no ps or lsof source_errors entry.
func TestProcess_CancelledToolsAreNotSourceFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cancelled := func(name string) processRunner {
		return func(context.Context) (processCommandResult, error) {
			return processCommandResult{}, fmt.Errorf("%s: %w", name, context.Canceled)
		}
	}
	m := processModule{psStructuredRunner: cancelled("ps"), psArgsRunner: cancelled("ps"), lsofRunner: cancelled("lsof")}
	var status *types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(record types.Record) error {
		if record.Data["record_kind"] == processKindCollectionStatus {
			statusRecord := record
			status = &statusRecord
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	if status == nil {
		t.Fatal("want collection_status on cancellation")
	}
	if errs := processSourceErrors(status.Data); errs["ps"] != "" || errs["lsof"] != "" {
		t.Errorf("source_errors = %v, want no ps or lsof entry for a cancelled run", errs)
	}
}

// TestProcess_LocalePinned validates the deterministic-locale pin at the
// runProcessCommand seam: with a non-C locale in the environment, ps must
// still emit C-format lstart tokens (English weekday and month). This uses
// the sanctioned t.Setenv carve-out for locale pinning — it changes no
// evidence root and no fixture path.
func TestProcess_LocalePinned(t *testing.T) {
	out, err := exec.Command("/usr/bin/locale", "-a").Output()
	if err != nil {
		t.Skipf("locale -a unavailable: %v", err)
	}
	// Use the first non-C UTF-8 locale the host actually has; hardcoding a
	// name that the host lacks would silently fall back to C and the pin
	// would go untested (a vacuous pass).
	locale := ""
	for _, l := range strings.Fields(string(out)) {
		if l != "C" && l != "POSIX" && (strings.Contains(l, "UTF-8") || strings.Contains(l, "utf8")) {
			locale = l
			break
		}
	}
	if locale == "" {
		t.Skip("no non-C UTF-8 locale available to exercise the pin")
	}
	t.Setenv("LC_ALL", locale)
	res, err := runProcessCommand(t.Context(), 10*time.Second, "/bin/ps", "-o", "lstart=", "-p", "1")
	if err != nil {
		// Some sandboxes forbid the test process from forking system tools;
		// the pin assertion only holds where ps can run, so record the
		// limitation instead of failing.
		var execErr *exec.Error
		if errors.As(err, &execErr) || strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("cannot execute /bin/ps in this environment: %v", err)
		}
		t.Fatalf("ps under pinned locale failed: %v", err)
	}
	lstart := strings.TrimSpace(string(res.stdout))
	// C format: "Tue Sep  1 09:49:03 2026" — English weekday and month
	// tokens. Under an unpinned fr_FR.UTF-8 host locale ps emits "lun. sept."
	// and every process_start_time would be lost.
	cFormat := regexp.MustCompile(`^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d+ \d\d:\d\d:\d\d \d{4}$`)
	if !cFormat.MatchString(lstart) {
		t.Errorf("ps lstart under LC_ALL=%s = %q, want C-format tokens (locale not pinned)", locale, lstart)
	}
}

// TestProcess_ArgsFailureSalvage validates that a failed args-ps invocation
// with usable stdout degrades: process records still emit with salvaged
// command lines, the failure is surfaced, and the run completes.
func TestProcess_ArgsFailureSalvage(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       errRunnerWithStdout(errors.New("ps: signal: killed"), psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	if p := procs[0].Data["command"].(string); p != "/sbin/launchd" {
		t.Errorf("salvaged command = %q, want /sbin/launchd", p)
	}
	if got := len(byKind[processKindCollectionError]); got != 0 {
		t.Errorf("collection_error records = %d, want 0: the failed args ps printed usable output", got)
	}
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	st := byKind[processKindCollectionStatus][0].Data
	if got := processSourceErrors(st)["ps"]; !strings.HasPrefix(got, processStagePSArgs+": ") {
		t.Errorf("source_errors[ps] = %q, want the args ps failure retained on the degraded args path", got)
	}
	if st["termination"].(string) != "completed" {
		t.Errorf("termination = %v, want completed (args failure is non-fatal)", st["termination"])
	}
}

// TestProcess_ArgsTruncatedTail validates that a killed args-ps invocation
// whose stdout ends mid-line drops the partial tail and surfaces the drop:
// a partial line is not whole evidence.
func TestProcess_ArgsTruncatedTail(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	// Full row for pid 100, then a row for pid 200 cut mid-line with no
	// trailing newline.
	bOut := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		"  200 0 Fri Jul 31 10:01:00 2026 /sbin/cro"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       errRunnerWithStdout(errors.New("ps: signal: killed"), bOut),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "ps_args_truncated_tail" {
			found = true
			// The tail bytes stay as raw. The diagnostic stays partial
			// because the tool failed and the rest of the line is lost.
			if e.Data["raw"] != "  200 0 Fri Jul 31 10:01:00 2026 /sbin/cro" {
				t.Errorf("ps_args_truncated_tail raw = %q, want the cut tail bytes", e.Data["raw"])
			}
			if e.Data["evidence_partial"] != true {
				t.Errorf("ps_args_truncated_tail evidence_partial = %v, want true", e.Data["evidence_partial"])
			}
		}
	}
	if !found {
		t.Error("want a ps_args_truncated_tail diagnostic")
	}
	status := byKind[processKindCollectionStatus][0].Data
	issues, _ := status["source_issues"].([]map[string]any)
	if status["parse_errors"] != 1 || status["evidence_partial_emitted"] != 1 || status["partial"] != true ||
		len(issues) != 1 || issues[0]["kind"] != "ps_args_truncated_tail" {
		t.Errorf("status = %v, want parse_errors 1, evidence_partial_emitted 1, partial and one ps_args_truncated_tail issue", status)
	}
	procs := byKind[processKindProcess]
	if len(procs) != 1 || procs[0].Data["process_id"].(int) != 100 {
		t.Fatalf("want exactly the complete pid 100 record, got %d records", len(procs))
	}
	if p := procs[0].Data["command"].(string); p != "/sbin/launchd" {
		t.Errorf("pid 100 command = %q, want the salvaged /sbin/launchd", p)
	}
}

// TestProcess_LSOFPartialSalvage validates that a failed lsof invocation
// with usable stdout emits the salvaged descriptor records as partial
// evidence while surfacing the failure.
func TestProcess_LSOFPartialSalvage(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         errRunnerWithStdout(errors.New("lsof: exit status 1"), lsof),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 salvaged process record, got %d", len(procs))
	}
	fds := fileDescriptors(t, procs[0])
	if len(fds) != 1 || fds[0]["name"] != "/tmp/a.txt" {
		t.Errorf("salvaged descriptors = %v, want one /tmp/a.txt descriptor", fds)
	}
	if got := len(byKind[processKindCollectionError]); got != 0 {
		t.Errorf("collection_error records = %d, want 0: the failed lsof printed usable output", got)
	}
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	st := byKind[processKindCollectionStatus][0].Data
	if processSourceErrors(st)["lsof"] == "" {
		t.Error("want source_errors[lsof] retained in status")
	}
	if len(stderrIssueTexts(st)) == 0 {
		t.Error("want stderr issues surfaced from the failed invocation's stderr")
	}
	if st["termination"].(string) != "completed" {
		t.Errorf("termination = %v, want completed", st["termination"])
	}
}

// TestProcess_LSOFPartialSalvageAcceptsTrailingFraming validates that the
// newline lsof writes after its final NUL-delimited field is framing, not an
// unterminated field. A failed invocation must preserve the complete records
// without manufacturing a truncation diagnostic.
func TestProcess_LSOFPartialSalvageAcceptsTrailingFraming(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00\n"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         errRunnerWithStdout(errors.New("lsof: exit status 1"), lsof),
	}

	byKind := collectAll(t, m)
	if got := len(fileDescriptors(t, byKind[processKindProcess][0])); got != 1 {
		t.Fatalf("want 1 complete salvaged embedded descriptor, got %d", got)
	}
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "lsof_truncated_tail" {
			t.Error("complete NUL-plus-newline framing reported as lsof_truncated_tail")
		}
	}
	status := byKind[processKindCollectionStatus][0].Data
	if got := status["parse_errors"].(int); got != 0 {
		t.Errorf("parse_errors = %d, want 0", got)
	}
}

// TestProcess_LSOFPreservesTrailingNewlineInField validates that only lsof's
// leading record-set framing is removed. A newline before the terminating NUL
// is part of the field value and must survive in the descriptor name.
func TestProcess_LSOFPreservesTrailingNewlineInField(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	wantName := "/tmp/name-with-trailing-newline\n"
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n" + wantName,
	}, "\x00") + "\x00\n"
	byKind := collectAll(t, processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	})
	descriptors := fileDescriptors(t, byKind[processKindProcess][0])
	if len(descriptors) != 1 || descriptors[0]["name"] != wantName {
		t.Errorf("descriptor name = %q, want %q", descriptors[0]["name"], wantName)
	}
}

// TestProcess_LSOFTruncatedTail validates that lsof stdout ending mid-field
// (no trailing NUL) drops the partial tail field and surfaces the drop.
func TestProcess_LSOFTruncatedTail(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	// The final "ar" access field is cut with no trailing NUL.
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00p999\x00cgho"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         errRunnerWithStdout(errors.New("lsof: exit status 1"), lsof),
	}
	byKind := collectAll(t, m)
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "lsof_truncated_tail" {
			found = true
			if e.Data["raw"] != "cgho" || e.Data["evidence_partial"] != true {
				t.Errorf("lsof_truncated_tail raw = %q partial = %v, want the cut tail bytes and partial",
					e.Data["raw"], e.Data["evidence_partial"])
			}
		}
	}
	if !found {
		t.Error("want an lsof_truncated_tail diagnostic")
	}
	if got := len(fileDescriptors(t, byKind[processKindProcess][0])); got != 1 {
		t.Fatalf("want 1 complete salvaged embedded descriptor, got %d", got)
	}
}

// TestProcess_PSStructuredDegrade validates the salvage-or-fail criterion's
// degrade branch: a failed structured ps with at least one usable core
// continues with a truncated snapshot — partial process records emit,
// args-only rows beyond the snapshot become minimal process records, and FDs
// carry honest association states.
func TestProcess_PSStructuredDegrade(t *testing.T) {
	// One complete structured row for pid 100, then a partial row cut
	// mid-line for pid 200 (no trailing newline).
	aOut := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n  200     1     0     0     0     0     0"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		psArgsRow(200, 0, "Fri Jul 31 10:01:00 2026", "/usr/sbin/cron")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"f1", "ar", "tREG", "n/tmp/a.txt",
		"p200", "ccron", "Lroot", "u0",
		"f0", "ar", "tCHR", "n/dev/tty",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: errRunnerWithStdout(errors.New("ps: signal: killed"), aOut),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	// Salvage-or-fail: one usable core degrades instead of failing.
	procs := byKind[processKindProcess]
	pByPID := make(map[int]types.Record)
	for _, p := range procs {
		pByPID[p.Data["process_id"].(int)] = p
	}
	p100, ok := pByPID[100]
	if !ok {
		t.Fatal("want a salvaged process record for pid 100")
	}
	if p100.Data["command"].(string) != "/sbin/launchd" {
		t.Errorf("pid 100 command = %v, want salvaged /sbin/launchd", p100.Data["command"])
	}
	// The args row for pid 200 is beyond the truncated snapshot: it becomes
	// a minimal record carrying only the identity evidence that exists.
	p200, ok := pByPID[200]
	if !ok {
		t.Fatal("want a minimal process record for pid 200 (args row beyond truncated snapshot)")
	}
	if p200.Data["association_state"].(string) != processAssociationUnverified {
		t.Errorf("pid 200 association_state = %v, want %q", p200.Data["association_state"], processAssociationUnverified)
	}
	if p200.Data["association_reason"].(string) != processAssociationReasonPSTruncated {
		t.Errorf("pid 200 association_reason = %v, want %q", p200.Data["association_reason"], processAssociationReasonPSTruncated)
	}
	if p200.Data["command"].(string) != "/usr/sbin/cron" {
		t.Errorf("pid 200 command = %v, want /usr/sbin/cron", p200.Data["command"])
	}
	if _, ok := p200.Data["real_uid"]; ok {
		t.Error("minimal record must not carry identity it cannot prove")
	}
	if p200.Username != "" {
		t.Errorf("minimal record username = %q, want empty (no proven owner)", p200.Username)
	}
	if p200.EventTimeDesc != processEventTimeMinimal {
		t.Errorf("minimal record event_time_desc = %q, want %q (never a false kernel-start claim)", p200.EventTimeDesc, processEventTimeMinimal)
	}
	// PID 100's corroborated descriptor is embedded in its process. PID 200's
	// lsof block remains a separate unverified owner because structured ps
	// ended before that PID.
	if p100.Data["association_state"].(string) != processAssociationMatched {
		t.Errorf("pid 100 association_state = %v, want %q", p100.Data["association_state"], processAssociationMatched)
	}
	if got := len(fileDescriptors(t, p100)); got != 1 {
		t.Errorf("pid 100 descriptor count = %d, want 1", got)
	}
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 descriptor_owner for pid 200, got %d", len(owners))
	}
	if owners[0].Data["association_state"].(string) != processAssociationUnverified {
		t.Errorf("pid 200 owner association_state = %v, want %q", owners[0].Data["association_state"], processAssociationUnverified)
	}
	if owners[0].Data["association_reason"].(string) != processAssociationReasonPSTruncated {
		t.Errorf("pid 200 owner association_reason = %v, want %q", owners[0].Data["association_reason"], processAssociationReasonPSTruncated)
	}
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	st := byKind[processKindCollectionStatus][0].Data
	if st["ps_snapshot_truncated"].(bool) != true {
		t.Error("want ps_snapshot_truncated: true in status")
	}
	if st["processes_ps_snapshot_truncated_count"].(int) != 1 {
		t.Errorf("processes_ps_snapshot_truncated = %v, want 1 (unique PID)", st["processes_ps_snapshot_truncated_count"])
	}
	if st["processes_not_in_ps_snapshot_count"].(int) != 0 {
		t.Errorf("processes_not_in_ps_snapshot = %v, want 0 (truncation is not churn)", st["processes_not_in_ps_snapshot_count"])
	}
	if st["processes_listed_count"].(int) != 2 {
		t.Errorf("processes_listed = %v, want 2 (one core + one recovered args row)", st["processes_listed_count"])
	}
	if processSourceErrors(st)["ps"] == "" {
		t.Error("want source_errors[ps] retained in status")
	}
	if st["termination"].(string) != "completed" {
		t.Errorf("termination = %v, want completed (degraded with evidence)", st["termination"])
	}
	// The cut structured tail line was dropped and surfaced.
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"].(string) == "ps_truncated_tail" {
			found = true
		}
	}
	if !found {
		t.Error("want a ps_truncated_tail diagnostic")
	}
}

// TestProcess_PSStructuredZeroCoresFails validates the salvage-or-fail
// criterion's fail branch: a failed structured ps with zero usable cores
// cannot support any process or descriptor evidence, so the run fails.
func TestProcess_PSStructuredZeroCoresFails(t *testing.T) {
	m := processModule{
		psStructuredRunner: errRunnerWithStdout(errors.New("ps: exit status 1"), ""),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         runnerFrom(""),
	}
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if err == nil {
		t.Fatal("want error when the structured ps fails with zero usable cores")
	}
	var psFailure, failedStatus bool
	for _, r := range records {
		if r.Data["record_kind"] == processKindCollectionStatus && r.Data["termination"] == "failed" {
			failedStatus = true
		}
	}
	psFailure = hasProcessSourceFailure(records, processSourcePS, processStagePSStructured)
	if !psFailure || !failedStatus {
		t.Errorf("want structured ps collection_error and failed status; got error=%v status=%v", psFailure, failedStatus)
	}
}

// TestProcess_DualPSFailure validates that when both ps invocations fail,
// source_errors["ps"] retains both errors rather than the last one winning.
func TestProcess_DualPSFailure(t *testing.T) {
	aErr := errors.New("ps structured: killed")
	bErr := errors.New("ps args: timeout")
	m := processModule{
		psStructuredRunner: errRunner(aErr),
		psArgsRunner:       errRunner(bErr),
		lsofRunner:         runnerFrom(""),
	}
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if err == nil {
		t.Fatal("want error when the structured ps fails with zero cores")
	}
	statusRecords := 0
	for _, r := range records {
		if r.Data["record_kind"] == processKindCollectionStatus {
			statusRecords++
		}
	}
	if statusRecords != 1 {
		t.Fatalf("want exactly 1 status record, got %d", statusRecords)
	}
	st := records[len(records)-1]
	if st.Data["record_kind"] != processKindCollectionStatus {
		t.Fatalf("last record = %v, want collection_status", st.Data["record_kind"])
	}
	psErrText := processSourceErrors(st.Data)["ps"]
	if !strings.Contains(psErrText, "killed") || !strings.Contains(psErrText, "timeout") {
		t.Errorf("source_errors[ps] = %q, want both ps failures retained", psErrText)
	}
}

// TestProcess_TotalOutageRetainsAllSourceErrors validates the round-3 hoist:
// when the structured ps fails with zero cores AND lsof also fails, the
// fatal early return must still leave BOTH source errors durably in the
// status record — a total outage must not hide the lsof half of the story.
func TestProcess_TotalOutageRetainsAllSourceErrors(t *testing.T) {
	aErr := errors.New("ps structured: killed")
	lErr := errors.New("lsof: not permitted")
	m := processModule{
		psStructuredRunner: errRunner(aErr),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         errRunner(lErr),
	}
	var records []types.Record
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if err == nil {
		t.Fatal("want error when the structured ps fails with zero cores")
	}
	statusRecords := 0
	for _, r := range records {
		if r.Data["record_kind"] == processKindCollectionStatus {
			statusRecords++
		}
	}
	if statusRecords != 1 {
		t.Fatalf("want exactly 1 status record, got %d", statusRecords)
	}
	st := records[len(records)-1]
	if st.Data["record_kind"] != processKindCollectionStatus {
		t.Fatalf("last record = %v, want collection_status", st.Data["record_kind"])
	}
	if psErrText := processSourceErrors(st.Data)["ps"]; !strings.Contains(psErrText, "killed") {
		t.Errorf("source_errors[ps] = %q, want the structured ps failure", psErrText)
	}
	if lErrText := processSourceErrors(st.Data)["lsof"]; !strings.Contains(lErrText, "not permitted") {
		t.Errorf("source_errors[lsof] = %q, want the lsof failure retained on the fatal path", lErrText)
	}
	if term := st.Data["termination"].(string); term != "failed" {
		t.Errorf("termination = %q, want failed", term)
	}
}

// TestProcess_DuplicateArgsContested validates that a second args row for
// an already-recorded PID never silently overwrites the first: the duplicate
// is surfaced with a bounded raw excerpt and the survivor is marked contested.
func TestProcess_DuplicateArgsContested(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/spoofed")
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	if c := procs[0].Data["command"].(string); c != "/sbin/launchd" {
		t.Errorf("command = %q, want first-wins /sbin/launchd, not the overwritten row", c)
	}
	if contested, ok := procs[0].Data["command_contested"].(bool); !ok || !contested {
		t.Error("want command_contested: true on the surviving record")
	}
	classes := map[string]bool{}
	rawExcerpt := ""
	for _, e := range byKind[processKindDiagnostic] {
		classes[e.Data["class"].(string)] = true
		if e.Data["class"] == "ps_args_duplicate_pid" {
			rawExcerpt, _ = e.Data["raw"].(string)
		}
	}
	if !classes["ps_args_duplicate_pid"] {
		t.Error("want a ps_args_duplicate_pid diagnostic")
	}
	if !strings.Contains(rawExcerpt, "/sbin/spoofed") {
		t.Errorf("duplicate diagnostic raw excerpt = %q, want the rejected row", rawExcerpt)
	}
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	// The rejected row stays whole in the diagnostic raw excerpt (R4).
	if st := byKind[processKindCollectionStatus][0].Data; st["parse_unparsed_count"] != 1 || st["parse_errors"] != 0 {
		t.Errorf("parse_unparsed_count/parse_errors = %v/%v, want 1/0", st["parse_unparsed_count"], st["parse_errors"])
	}
}

// TestProcess_DuplicateMinimalArgsContested validates the same first-wins rule
// for args-only rows recovered beyond truncated structured output. This
// exercises the minimal-record map independently of a structured record.
func TestProcess_DuplicateMinimalArgsContested(t *testing.T) {
	psB := psArgsRow(200, 0, "Fri Jul 31 10:01:00 2026", "/usr/bin/first --kept") +
		psArgsRow(200, 0, "Fri Jul 31 10:01:00 2026", "/usr/bin/spoofed")
	argsByPID, minimalByPID, contestedByPID, errs := parsePSArgs([]byte(psB), map[int]processCore{}, true)
	if len(argsByPID) != 0 {
		t.Fatalf("structured args records = %d, want 0", len(argsByPID))
	}
	evidence, ok := minimalByPID[200]
	if !ok {
		t.Fatal("want args-only evidence for pid 200")
	}
	if evidence.command != "/usr/bin/first --kept" {
		t.Errorf("minimal command = %q, want first complete row", evidence.command)
	}
	if evidence.association.reason != processAssociationReasonPSTruncated {
		t.Errorf("minimal reason = %q, want %q", evidence.association.reason, processAssociationReasonPSTruncated)
	}
	if !contestedByPID[200] {
		t.Error("want pid 200 marked contested")
	}
	if len(errs) != 1 {
		t.Fatalf("parse errors = %d, want 1 duplicate", len(errs))
	}
	classes := map[string]bool{}
	for _, parseErr := range errs {
		classes[parseErr.class] = true
	}
	if !classes["ps_args_duplicate_pid"] {
		t.Errorf("parse error classes = %v, want duplicate", classes)
	}

	state := &processRunState{snapshotStart: time.Now(), stats: newProcessStats()}
	var records []types.Record
	if err := emitMinimalProcessRecords(t.Context(), state, minimalByPID, contestedByPID, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatalf("emit minimal record: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("minimal records = %d, want 1", len(records))
	}
	if contested, ok := records[0].Data["command_contested"].(bool); !ok || !contested {
		t.Error("want command_contested: true on the minimal record")
	}
}

// TestProcess_UnparseableIdentityFields validates that a failed integer
// conversion in the identity columns never emits a zero that never existed:
// the numeric field is omitted and one bounded per-field diagnostic carries
// the occurrence count and the first raw token.
func TestProcess_UnparseableIdentityFields(t *testing.T) {
	// ppid and ruid are non-integers; the rest of the line is valid.
	psA := "  100     x     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psA += "  200     y     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:01:00 2026     18-05:00:00 /usr/sbin/cron\n"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(""),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	wantRaw := map[int]string{100: "x", 200: "y"}
	for _, p := range byKind[processKindProcess] {
		if _, ok := p.Data["parent_process_id"]; ok {
			t.Error("parent_process_id must be omitted when its conversion failed, not emitted as 0 (valid root ppid)")
		}
		if got := p.Data["parent_process_id_raw"]; got != wantRaw[p.Data["process_id"].(int)] {
			t.Errorf("parent_process_id_raw = %v, want the raw token %q", got, wantRaw[p.Data["process_id"].(int)])
		}
		if p.Data["real_uid"].(int) != 0 {
			t.Errorf("real_uid = %v, want 0 (this column parsed)", p.Data["real_uid"])
		}
	}
	var diag *types.Record
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"] == "ps_unparseable_field" && e.Data["field"] == "parent_process_id" {
			diagnosticRecord := e
			diag = &diagnosticRecord
		}
	}
	if diag == nil {
		t.Fatal("want a ps_unparseable_field diagnostic for parent_process_id")
	}
	if diag.Data["count"].(int) != 2 {
		t.Errorf("diagnostic count = %v, want 2 occurrences (one bounded diagnostic, both counted)", diag.Data["count"])
	}
	if diag.Data["raw"].(string) != "x" {
		t.Errorf("diagnostic raw = %q, want the first occurrence's token", diag.Data["raw"])
	}
	if len(byKind[processKindCollectionStatus]) != 1 {
		t.Fatalf("want exactly 1 status record, got %d", len(byKind[processKindCollectionStatus]))
	}
	// Each raw token stays in its process record: a neutral count (R4).
	if st := byKind[processKindCollectionStatus][0].Data; st["parse_unparsed_count"] != 2 || st["parse_errors"] != 0 || st["partial"] != false {
		t.Errorf("status = %v, want parse_unparsed_count 2 (occurrences, not diagnostic records), parse_errors 0 and partial false", st)
	}
}

// TestProcess_FDProcessContext validates that process context is single-
// sourced on the parent and never repeated inside descriptor objects.
func TestProcess_FDProcessContext(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	longCommand := strings.Repeat("é", 300)
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd  "+longCommand)
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u0",
		"fcwd", "n/",
		"f1", "ar", "tREG", "n/tmp/a.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	process := procs[0]
	if got := process.Data["command"]; got != "/sbin/launchd  "+longCommand {
		t.Error("process command was truncated or changed")
	}
	if process.Data["working_directory"] != "/" {
		t.Errorf("working_directory = %v, want /", process.Data["working_directory"])
	}
	fds := fileDescriptors(t, process)
	if len(fds) != 1 {
		t.Fatalf("want 1 embedded descriptor, got %d", len(fds))
	}
	for _, field := range []string{
		"process_id", "parent_process_id", "process_start_time", "real_uid",
		"real_username", "process_status_raw", "ps_comm", "command",
		"working_directory", "association_state", "lsof_command",
	} {
		if value, ok := fds[0][field]; ok {
			t.Errorf("descriptor object repeats parent field %q = %v", field, value)
		}
	}
}

// TestProcess_AssociationRequiresCorroboration validates the conservative
// cross-source join contract: uid plus command corroboration is matched, a
// numeric uid conflict is mismatch, and a same-user command ambiguity remains
// unverified. Only the matched record may repeat ps context.
func TestProcess_AssociationRequiresCorroboration(t *testing.T) {
	// ps: pid 100 ruid=0 uid=0; pid 200 ruid=0 uid=502 (privilege drop);
	// pid 300 is a same-user process with a different command identity.
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psA += "  200     1     0   502   502     0    20    20 root alice S   Fri Jul 31 10:01:00 2026     18-05:00:00 /usr/sbin/cron\n"
	psA += "  300     1   502   502   502    20    20    20 alice alice S   Fri Jul 31 10:02:00 2026     18-04:00:00 /usr/bin/python3\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd") +
		psArgsRow(200, 502, "Fri Jul 31 10:01:00 2026", "/usr/sbin/cron") +
		psArgsRow(300, 502, "Fri Jul 31 10:02:00 2026", "/usr/bin/python3 worker.py")
	// lsof: pid 100 uid 502 (matches neither 0 nor 0 → mismatch); pid 200
	// uid 0 and command cron both corroborate ps despite the privilege drop;
	// pid 300 has a matching uid but a different command, so same-user PID
	// reuse cannot be excluded and the join stays unverified.
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u502",
		"fcwd", "n/private/tmp/mismatch-cwd",
		"f1", "ar", "tREG", "n/tmp/a.txt",
		"p200", "ccron", "Ldaemon", "u0",
		"f1", "ar", "tREG", "n/tmp/b.txt",
		"p300", "cnode", "Lalice", "u502",
		"f1", "ar", "tREG", "n/tmp/c.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	processByPID := make(map[int]types.Record)
	for _, process := range byKind[processKindProcess] {
		processByPID[process.Data["process_id"].(int)] = process
	}
	ownerByPID := make(map[int]types.Record)
	for _, owner := range byKind[descriptorOwnerKind] {
		ownerByPID[owner.Data["process_id"].(int)] = owner
	}
	if len(ownerByPID) != 2 {
		t.Fatalf("descriptor_owner count = %d, want 2", len(ownerByPID))
	}
	mismatch := ownerByPID[100]
	if got := mismatch.Data["association_state"]; got != processAssociationMismatch {
		t.Errorf("owner 100 association_state = %v, want %q", got, processAssociationMismatch)
	}
	if got := mismatch.Data["association_reason"]; got != processAssociationReasonUIDMismatch {
		t.Errorf("fd 100 association_reason = %v, want %q", got, processAssociationReasonUIDMismatch)
	}
	if mm, ok := mismatch.Data["uid_mismatch"].(bool); !ok || !mm {
		t.Errorf("fd 100 uid_mismatch = %v, want true", mismatch.Data["uid_mismatch"])
	}
	if got := mismatch.Data["working_directory"]; got != "/private/tmp/mismatch-cwd" {
		t.Errorf("owner 100 working_directory = %v, want retained same-source lsof cwd", got)
	}
	assertNoRepeatedPSContext(t, mismatch)
	if _, ok := processByPID[100].Data["working_directory"]; ok {
		t.Error("mismatched lsof cwd must not attach to the ps process")
	}
	if _, ok := processByPID[100].Data["file_descriptors"]; ok {
		t.Error("mismatched lsof descriptors must not attach to the ps process")
	}

	matched := processByPID[200]
	if got := matched.Data["association_state"]; got != processAssociationMatched {
		t.Errorf("process 200 association_state = %v, want %q", got, processAssociationMatched)
	}
	if got := matched.Data["association_reason"]; got != processAssociationReasonMatched {
		t.Errorf("fd 200 association_reason = %v, want %q", got, processAssociationReasonMatched)
	}
	if got := len(fileDescriptors(t, matched)); got != 1 {
		t.Errorf("process 200 descriptor count = %d, want 1", got)
	}
	if _, ok := matched.Data["uid_mismatch"]; ok {
		t.Error("fd 200 must not carry uid_mismatch")
	}

	unverified := ownerByPID[300]
	if got := unverified.Data["association_state"]; got != processAssociationUnverified {
		t.Errorf("fd 300 association_state = %v, want %q", got, processAssociationUnverified)
	}
	if got := unverified.Data["association_reason"]; got != processAssociationReasonCommandUncorroborated {
		t.Errorf("fd 300 association_reason = %v, want %q", got, processAssociationReasonCommandUncorroborated)
	}
	assertNoRepeatedPSContext(t, unverified)
}

func assertNoRepeatedPSContext(t *testing.T, fd types.Record) {
	t.Helper()
	for _, field := range []string{
		"parent_process_id", "process_start_time", "process_start_time_raw",
		"real_uid", "effective_uid", "saved_uid", "real_gid", "effective_gid", "saved_gid",
		"real_username", "effective_username", "process_status_raw", "elapsed_time",
		"ps_comm", "command", "command_truncated", "command_association_state", "command_association_reason",
	} {
		if value, ok := fd.Data[field]; ok {
			t.Errorf("unmatched descriptor owner contains ps field %q = %v", field, value)
		}
	}
}

// TestProcess_LSOFUIDUnavailable validates the -1 sentinel: lsof emits -1
// when it cannot resolve a uid; that is unavailable evidence, never a
// mismatch, and it surfaces once per run as a bounded diagnostic.
func TestProcess_LSOFUIDUnavailable(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	psB := psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")
	lsof := strings.Join([]string{
		"p100", "claunchd", "Lroot", "u-1",
		"f1", "ar", "tREG", "n/tmp/a.txt",
		"f2", "ar", "tREG", "n/tmp/c.txt",
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psB),
		lsofRunner:         runnerFrom(lsof),
	}
	byKind := collectAll(t, m)
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("descriptor_owner count = %d, want 1", len(owners))
	}
	owner := owners[0]
	if got := owner.Data["association_state"]; got != processAssociationUnverified {
		t.Errorf("association_state = %v, want %q", got, processAssociationUnverified)
	}
	if got := owner.Data["association_reason"]; got != processAssociationReasonLSOFUIDUnavailable {
		t.Errorf("association_reason = %v, want %q", got, processAssociationReasonLSOFUIDUnavailable)
	}
	if _, ok := owner.Data["uid_mismatch"]; ok {
		t.Error("u-1 is unavailable evidence, never a uid_mismatch")
	}
	if got := len(fileDescriptors(t, owner)); got != 2 {
		t.Errorf("owner descriptor count = %d, want 2", got)
	}
	assertNoRepeatedPSContext(t, owner)
	diagCount := 0
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"] == "lsof_uid_unavailable" {
			diagCount++
		}
	}
	if diagCount != 1 {
		t.Errorf("lsof_uid_unavailable diagnostics = %d, want exactly one per run", diagCount)
	}
}

// processSourceErrors returns the source_errors map of a status record.
func hasProcessSourceFailure(records []types.Record, source, stage string) bool {
	for _, record := range records {
		if record.Data["record_kind"] != processKindCollectionError || record.Data["source"] != source {
			continue
		}
		if text, _ := record.Data["error"].(string); strings.HasPrefix(text, stage+": ") {
			return true
		}
	}
	return false
}

func processSourceErrors(data map[string]any) map[string]string {
	errs, _ := data["source_errors"].(map[string]string)
	return errs
}

// stderrIssueTexts returns the error text of each stderr issue of a status
// record.
func stderrIssueTexts(data map[string]any) []string {
	issues, _ := data["source_issues"].([]map[string]any)
	var texts []string
	for _, issue := range issues {
		if issue["kind"] == "stderr" {
			texts = append(texts, issue["error"].(string))
		}
	}
	return texts
}

// minimalProcessModule lists one process and no descriptor. A ps snapshot
// without a row is a failed run, so the fixture has one row.
func minimalProcessModule() processModule {
	return processModule{
		psStructuredRunner: runnerFrom("  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")),
		lsofRunner:         runnerFrom(""),
	}
}

func TestStatusContractProcess(t *testing.T) {
	m := minimalProcessModule()
	rec := statustest.Completed(t, "process", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false", rec.Data["partial"])
	}
}

func TestStatusContractProcessSinkFailure(t *testing.T) {
	m := minimalProcessModule()
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}

// TestProcess_InvalidUTF8KeepsExactBytes checks that ps bytes that are not
// valid UTF-8 keep their exact bytes in <field>_base64, because JSON output
// replaces those bytes with U+FFFD.
func TestProcess_InvalidUTF8KeepsExactBytes(t *testing.T) {
	badLine := "  300 \xff\xfe short"
	badComm := "/tmp/a\xffb"
	badArgs := "/tmp/a\xffb --x \xc3"
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 " + badComm + "\n" +
		badLine + "\n"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", badArgs)),
		lsofRunner:         runnerFrom(""),
	}
	byKind := collectAll(t, m)
	found := false
	for _, e := range byKind[processKindDiagnostic] {
		if e.Data["class"] == "ps_line_too_short" {
			found = true
			wantBase64(t, e.Data, "raw", badLine)
		}
	}
	if !found {
		t.Fatal("want a ps_line_too_short diagnostic")
	}
	procs := byKind[processKindProcess]
	if len(procs) != 1 {
		t.Fatalf("want 1 process record, got %d", len(procs))
	}
	wantBase64(t, procs[0].Data, "command", badArgs)
	wantBase64(t, procs[0].Data, "ps_comm", badComm)
}

// wantBase64 checks that data keeps want under key and its exact bytes under
// key + "_base64".
func wantBase64(t *testing.T, data map[string]any, key, want string) {
	t.Helper()
	if data[key] != want {
		t.Errorf("%s = %q, want %q", key, data[key], want)
	}
	got, _ := data[key+"_base64"].(string)
	raw, err := base64.StdEncoding.DecodeString(got)
	if err != nil || string(raw) != want {
		t.Errorf("%s_base64 = %q, want the exact bytes %q", key, got, want)
	}
}

// TestProcess_LSOFInvalidUTF8KeepsExactBytes checks the same rule for lsof
// text: owner fields, the cwd, a descriptor name, and lsof stderr.
func TestProcess_LSOFInvalidUTF8KeepsExactBytes(t *testing.T) {
	psA := "  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"
	badCommand, badLogin, badCwd, badName := "x\xffy", "u\xfe", "/tmp/d\xff", "/tmp/f\xc3"
	badStderr := "lsof: WARNING: /tmp/s\xff"
	lsof := strings.Join([]string{
		"p999", "c" + badCommand, "L" + badLogin, "u501",
		"fcwd", "n" + badCwd,
		"f3", "ar", "tREG", "n" + badName,
	}, "\x00") + "\x00"
	m := processModule{
		psStructuredRunner: runnerFrom(psA),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")),
		lsofRunner: func(context.Context) (processCommandResult, error) {
			return processCommandResult{stdout: []byte(lsof), stderr: badStderr}, nil
		},
	}
	byKind := collectAll(t, m)
	owners := byKind[descriptorOwnerKind]
	if len(owners) != 1 {
		t.Fatalf("want 1 descriptor_owner record, got %d", len(owners))
	}
	wantBase64(t, owners[0].Data, "lsof_command", badCommand)
	wantBase64(t, owners[0].Data, "lsof_login", badLogin)
	wantBase64(t, owners[0].Data, "working_directory", badCwd)
	fds := fileDescriptors(t, owners[0])
	if len(fds) != 1 {
		t.Fatalf("want 1 descriptor, got %d", len(fds))
	}
	wantBase64(t, fds[0], "name", badName)
	if _, ok := fds[0]["file_type_base64"]; ok {
		t.Error("file_type_base64 is present, want it only for text that is not valid UTF-8")
	}
	wantBase64(t, byKind[processKindCollectionStatus][0].Data, "lsof_stderr", badStderr)
}

// TestPutProcessText_ValidUTF8 checks that valid UTF-8 gets no base64 copy.
func TestPutProcessText_ValidUTF8(t *testing.T) {
	data := map[string]any{}
	putProcessText(data, "raw", "/bin/zsh -c 'é'")
	if _, ok := data["raw_base64"]; ok || data["raw"] != "/bin/zsh -c 'é'" {
		t.Errorf("data = %v, want only raw", data)
	}
}
