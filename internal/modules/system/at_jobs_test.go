// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func newTestAtJobsModuleWithTargets(jobsDirs, spoolDirs, accessControlFiles []string) atJobsModule {
	m := newAtJobsModule()
	// Keep at_jobs unit tests hermetic by default; tests that verify at -c
	// behavior explicitly enable it.
	m.atCDisabled = true
	m.targetsResolver = func() atTargets {
		return atTargets{
			JobsDirs:           append([]string(nil), jobsDirs...),
			SpoolDirs:          append([]string(nil), spoolDirs...),
			AccessControlFiles: append([]string(nil), accessControlFiles...),
		}
	}
	return m
}

func TestParseAtJobFilenameReferenceExample(t *testing.T) {
	got := parseAtJobFilename("a0001a019bdcd2")
	want := atFilename{
		Queue:               "a",
		JobIDHex:            "0001a",
		JobID:               26,
		ScheduledMinutes:    26991826,
		ScheduledMinutesHex: "019bdcd2",
		ScheduledTime:       time.Unix(1619509560, 0).UTC(),
		Canonical:           true,
		ParseMode:           "apple_sscanf",
	}
	if got != want {
		t.Fatalf("parseAtJobFilename() = %+v, want %+v", got, want)
	}
}

func TestIsAtJobSpoolFilenameRejectsNonSpoolEntries(t *testing.T) {
	cases := []struct {
		desc string
		name string
		want bool
	}{
		{desc: "empty name", name: "", want: false},
		{desc: "control SEQ", name: ".SEQ", want: false},
		{desc: "control lockfile", name: ".lockfile", want: false},
		{desc: "hidden non-control name", name: ".unexpected", want: false},
		{desc: "equals-prefixed name", name: "=a0001a019bdcd2", want: false},
		{desc: "invalid name", name: "not-a-spool-name", want: false},
		{desc: "valid spool file", name: "a0001a019bdcd2", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			if got := isAtJobSpoolFilename(tc.name); got != tc.want {
				t.Errorf("isAtJobSpoolFilename(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestParseAtJobBodyFixture(t *testing.T) {
	content := readFixture(t, "a0001a019bdcd2")
	got := parseAtJobBody(content)
	if got.UID != "501" {
		t.Errorf("UID = %q, want 501", got.UID)
	}
	if got.GID != "20" {
		t.Errorf("GID = %q, want 20", got.GID)
	}
	if got.MailTo != "jsmith" {
		t.Errorf("MailTo = %q, want jsmith", got.MailTo)
	}
	if got.MailOnEmpty {
		t.Errorf("MailOnEmpty = true, want false")
	}
	if got.Umask != "22" {
		t.Errorf("Umask = %q, want 22", got.Umask)
	}
	if got.Shell != "#!/bin/sh" {
		t.Errorf("Shell = %q, want #!/bin/sh", got.Shell)
	}
	if !strings.Contains(got.Command, "logger") {
		t.Errorf("Command = %q, want containing logger", got.Command)
	}
	if len(got.Commands) != 1 {
		t.Errorf("Commands len = %d, want 1", len(got.Commands))
	}
}

func TestParseAtJobBodyCases(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		check func(t *testing.T, got atBody)
	}{
		{
			name: "quoted env exports",
			body: "#!/bin/sh\n" +
				"# atrun uid=501 gid=20\n" +
				`HOME="/Users/jsmith"; export HOME` + "\n" +
				"/usr/bin/true\n",
			check: func(t *testing.T, got atBody) {
				if got.EnvExports["HOME"] != "/Users/jsmith" {
					t.Errorf("HOME = %q, want /Users/jsmith", got.EnvExports["HOME"])
				}
			},
		},
		{
			name: "preserves echo command after cd wrapper",
			body: "#!/bin/sh\n" +
				"# atrun uid=501 gid=20\n" +
				"cd /tmp || {\n" +
				" echo 'Cannot cd' 1>&2\n" +
				" exit 1\n" +
				"}\n" +
				"echo hello\n",
			check: func(t *testing.T, got atBody) {
				if got.Command != "echo hello" {
					t.Errorf("Command = %q, want echo hello", got.Command)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.check(t, parseAtJobBody([]byte(tc.body)))
		})
	}
}

// A job body line larger than 4 MiB is parsed whole.
func TestParseAtJobBodyLargeLine(t *testing.T) {
	line := strings.Repeat("x", 4<<20+1)
	got := parseAtJobBody([]byte("#!/bin/sh\n# atrun uid=501 gid=20\n" + line + "\n"))
	if got.Command != line {
		t.Fatalf("Command length = %d, want %d", len(got.Command), len(line))
	}
}

func TestParseAtqOutput(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want atqLine
	}{
		{
			name: "macOS Apple spool filename in Job#",
			in: "Date                 Owner Queue Job#\n" +
				"Thu Apr 27 07:46:00 2021 jsmith a a0001a019bdcd2\n",
			want: atqLine{
				JobID:         "a0001a019bdcd2",
				SpoolFilename: "a0001a019bdcd2",
				JobIDDecimal:  26,
				Queue:         "a",
				AtqQueue:      "a",
				User:          "jsmith",
				RunAt:         "Thu Apr 27 07:46:00 2021",
			},
		},
		{
			name: "macOS decimal Job# compatibility",
			in: "Date                 Owner Queue Job#\n" +
				"Thu Apr 27 07:46:00 2021 jsmith a 26\n",
			want: atqLine{
				JobID:        "26",
				JobIDDecimal: 26,
				Queue:        "a",
				AtqQueue:     "a",
				User:         "jsmith",
				RunAt:        "Thu Apr 27 07:46:00 2021",
			},
		},
		{
			name: "apple posix atq",
			in:   "26    Tue Apr 27 07:46:00 2021\n",
			want: atqLine{
				JobID:        "26",
				JobIDDecimal: 26,
				RunAt:        "Tue Apr 27 07:46:00 2021",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseAtqOutput(tc.in)
			if len(got) != 1 {
				t.Fatalf("got %d lines, want 1", len(got))
			}
			ln := got[0]
			if ln.JobID != tc.want.JobID || ln.Queue != tc.want.Queue || ln.User != tc.want.User {
				t.Errorf("parsed line = %+v, want job=%q queue=%q user=%q", ln, tc.want.JobID, tc.want.Queue, tc.want.User)
			}
			if tc.want.JobIDDecimal > 0 && ln.JobIDDecimal != tc.want.JobIDDecimal {
				t.Errorf("JobIDDecimal = %d, want %d", ln.JobIDDecimal, tc.want.JobIDDecimal)
			}
			if tc.want.SpoolFilename != "" && ln.SpoolFilename != tc.want.SpoolFilename {
				t.Errorf("SpoolFilename = %q, want %q", ln.SpoolFilename, tc.want.SpoolFilename)
			}
			if tc.want.RunAt != "" && ln.RunAt != tc.want.RunAt {
				t.Errorf("RunAt = %q, want %q", ln.RunAt, tc.want.RunAt)
			}
			if ln.Err != "" {
				t.Fatalf("Err = %q", ln.Err)
			}
		})
	}
}

func TestParseAtqRunAtUsesLocalWallTime(t *testing.T) {
	tm, ok := parseAtqRunAt("Thu Apr 27 07:46:00 2021")
	if !ok {
		t.Fatal("parseAtqRunAt failed")
	}
	wantLocal, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", "Thu Apr 27 07:46:00 2021", time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if !tm.Equal(wantLocal.UTC()) {
		t.Errorf("got %v, want %v", tm, wantLocal.UTC())
	}
}

func TestParseAtAccessControlUsersStrictLineMatching(t *testing.T) {
	content := "# allow file\nalice\n alice\nalice \n\tbob\nbob\n"
	got := parseAtAccessControlUsers(content)
	want := []string{"alice", "bob"}
	if !equalStrings(got, want) {
		t.Errorf("users = %v, want %v", got, want)
	}
}

func TestParseAtAccessControlUsersRequiresTrailingNewline(t *testing.T) {
	content := "alice"
	got := parseAtAccessControlUsers(content)
	if len(got) != 0 {
		t.Fatalf("users = %v, want empty (unterminated final line must be ignored)", got)
	}
}

func TestParseAtJobFilenameRejectsNonASCIIQueue(t *testing.T) {
	got := parseAtJobFilename("é0001a019bdcd2")
	if got.Err == "" {
		t.Fatalf("expected parse error for non-ASCII queue prefix, got %+v", got)
	}
}

func TestParseAtqMacOSLineRejectsNonASCIIQueue(t *testing.T) {
	line := "Thu Apr 27 07:46:00 2021 jsmith é 26"
	if _, ok := parseAtqMacOSLine(line); ok {
		t.Fatalf("parseAtqMacOSLine accepted non-ASCII queue line: %q", line)
	}
}

func TestCollectAtqRecordsAttemptedCommandError(t *testing.T) {
	m := newAtJobsModule()
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "", "", "atq (test)", errors.New("permission denied")
	}
	got := m.collectAtq(t.Context())
	if !got.Attempted {
		t.Fatal("Attempted = false, want true")
	}
	if got.Invocation != "atq (test)" {
		t.Fatalf("Invocation = %q, want atq (test)", got.Invocation)
	}
	if !strings.Contains(got.Err, "permission denied") {
		t.Fatalf("Err = %q, want permission denied", got.Err)
	}
}

func TestParseLaunchctlPrintDisabledRealOutput(t *testing.T) {
	out := `disabled services = {
	    "com.apple.auditd" => enabled
	    "com.apple.CSCSupportd" => disabled
	    "com.apple.atrun" => enabled
	}
	`
	disabled, found := parseLaunchctlPrintDisabled(out, atAtrunLabel)
	if !found {
		t.Fatal("expected to find com.apple.atrun in print-disabled output")
	}
	if disabled {
		t.Errorf("disabled = true, want false (enabled)")
	}

	out = strings.Replace(out, `"com.apple.atrun" => enabled`, `"com.apple.atrun" => disabled`, 1)
	disabled, found = parseLaunchctlPrintDisabled(out, atAtrunLabel)
	if !found {
		t.Fatal("expected to find com.apple.atrun when disabled")
	}
	if !disabled {
		t.Errorf("disabled = false, want true")
	}

	disabled, found = parseLaunchctlPrintDisabled(`com.apple.atrun = 1`, atAtrunLabel)
	if !found || !disabled {
		t.Errorf("legacy boolean form: found=%v disabled=%v", found, disabled)
	}
}

func TestAtOpenedFileIntegrityIssues(t *testing.T) {
	lstat := atFileStatSnapshot{Dev: 1, Ino: 42, UID: 501, GID: 20, Size: 100}
	opened := lstat
	if issues := atOpenedFileIntegrityIssues(lstat, opened); len(issues) != 0 {
		t.Fatalf("expected no issues, got %v", issues)
	}
	opened.Ino = 99
	issues := atOpenedFileIntegrityIssues(lstat, opened)
	if !slices.Contains(issues, "opened_file_ino_mismatch") {
		t.Fatalf("issues = %v", issues)
	}
}

func TestAtExecutionStateUsesCollectionTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a0001a019bdcd2")
	writeBytes(t, path, readFixture(t, "a0001a019bdcd2"))

	scheduled := time.Unix(1619509560, 0).UTC()
	collectedAt := scheduled.Add(2 * time.Hour)

	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := &atFileEntry{
		Filename: parseAtJobFilename("a0001a019bdcd2"),
		FileInfo: fi,
	}
	data := map[string]any{}
	atExecutionStateFields(data, entry, collectedAt)
	if data["execution_state"] != "queued_due" {
		t.Errorf("execution_state = %v, want queued_due", data["execution_state"])
	}

	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	fi, err = os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	entry.FileInfo = fi
	data = map[string]any{}
	atExecutionStateFields(data, entry, collectedAt)
	if data["execution_state"] != "processed_pending_unlink" {
		t.Errorf("execution_state = %v, want processed_pending_unlink", data["execution_state"])
	}

	data = map[string]any{}
	atExecutionStateFields(data, entry, scheduled.Add(-time.Hour))
	if data["execution_state"] != "processed" {
		t.Errorf("execution_state = %v, want processed (not yet due at collection time)", data["execution_state"])
	}
}

func TestAtJobsSymlinkDoesNotDedupeRealSpoolFile(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	realPath := filepath.Join(jobsDir, "a0001a019bdcd2")
	writeBytes(t, realPath, readFixture(t, "a0001a019bdcd2"))
	linkPath := filepath.Join(jobsDir, "b0002b019bdcd2")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var realJob, linkJob *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] != atKindJob {
			continue
		}
		switch recs[i].SourcePath {
		case realPath:
			realJob = &recs[i]
		case linkPath:
			linkJob = &recs[i]
		}
	}
	if realJob == nil {
		t.Fatal("missing real spool file job record")
	}
	if linkJob == nil {
		t.Fatal("missing symlink spool job record")
	}
	if _, ok := realJob.Data["content_raw"]; !ok {
		t.Fatal("real job should include content_raw")
	}
	if _, ok := linkJob.Data["content_raw"]; ok {
		t.Fatal("symlink job must not include content_raw")
	}
	issues, _ := linkJob.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("symlink integrity_issues = %v", issues)
	}
}

func TestAtrunPlistFallback(t *testing.T) {
	dir := t.TempDir()
	plistPath := filepath.Join(dir, "com.apple.atrun.plist")
	writeFile(t, plistPath, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Disabled</key><true/></dict></plist>`)

	m := newAtJobsModule()
	m.atrunPlistPath = plistPath
	daemon := &atDaemonStatus{
		statusInfo: statusInfo{
			Source: "launchctl print system/com.apple.atrun",
			Error:  "Could not find service",
		},
	}
	m.applyAtrunPlistFallback(daemon)
	if daemon.Disabled == nil {
		t.Fatal("Disabled not set from plist fallback")
	}
	if !*daemon.Disabled {
		t.Errorf("Disabled = false, want true")
	}
	if !strings.Contains(daemon.Source, "plist fallback") {
		t.Errorf("Source = %q, want plist fallback annotation", daemon.Source)
	}
}

func TestStreamAtJobsFromFixtureDir(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	denyPath := filepath.Join("testdata", "at_jobs", "at.deny")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{denyPath})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		disabled := true
		return &atDaemonStatus{
			statusInfo: statusInfo{Source: "test", State: "not running"},
			Disabled:   &disabled,
		}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("expected records")
	}

	var jobRec, fileRec, statusRec *types.Record
	for i := range recs {
		switch recs[i].Data["record_kind"] {
		case atKindJob:
			jobRec = &recs[i]
		case atKindFile:
			if recs[i].Data["policy"] == "at.deny" {
				fileRec = &recs[i]
			}
		case atKindAtrunDaemon:
			statusRec = &recs[i]
		}
	}

	t.Run("job record", func(t *testing.T) {
		if jobRec == nil {
			t.Fatal("missing job record")
		}
		verifyAtRecordStructure(t, *jobRec, atModuleName, atCategory)
		if jobRec.Data["job_id"] != int64(26) {
			t.Errorf("job_id = %v, want 26", jobRec.Data["job_id"])
		}
		cmd, ok := jobRec.Data["command"].(string)
		if !ok {
			t.Fatalf("Data[\"command\"] type = %T, want string", jobRec.Data["command"])
		}
		if !strings.Contains(cmd, "logger") {
			t.Errorf("command = %q, want containing logger", cmd)
		}
		daemon, ok := jobRec.Data["at_daemon"].(map[string]any)
		if !ok {
			t.Fatalf("Data[\"at_daemon\"] type = %T, want map[string]any", jobRec.Data["at_daemon"])
		}
		if daemon["disabled"] != true {
			t.Errorf("at_daemon.disabled = %v, want true", daemon["disabled"])
		}
	})

	t.Run("file record", func(t *testing.T) {
		if fileRec == nil {
			t.Fatal("missing at.deny file record")
		}
		users, _ := fileRec.Data["users"].([]string)
		if !slices.Contains(users, "jsmith") {
			t.Errorf("users = %v, want jsmith", users)
		}
	})

	t.Run("status record", func(t *testing.T) {
		if statusRec == nil {
			t.Fatal("missing standalone atrun status record")
		}
		if statusRec.Data["source_type"] != string(atSourceAtrunDaemon) {
			t.Errorf("source_type = %v, want %q", statusRec.Data["source_type"], atSourceAtrunDaemon)
		}
		if _, ok := statusRec.Data["at_daemon"]; !ok {
			t.Error("at_daemon missing from status record")
		}
	})
}

func TestAtJobsEmitsDaemonStatusOnEmptyQueue(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	disabled := true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{
			statusInfo: statusInfo{Source: "test"},
			Disabled:   &disabled,
		}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var statusCount int
	for _, r := range recs {
		if r.Data["record_kind"] == atKindAtrunDaemon {
			statusCount++
		}
		if r.Data["record_kind"] == atKindJob {
			t.Fatalf("unexpected job record on empty queue: %+v", r.Data)
		}
	}
	if statusCount != 1 {
		t.Fatalf("status record count = %d, want 1", statusCount)
	}
}

func TestAtJobsStatusRecordEmitted(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	disabled := true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{
			statusInfo: statusInfo{Source: "test"},
			Disabled:   &disabled,
		}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var statusCount int
	for _, r := range recs {
		if r.Data["record_kind"] == atKindAtrunDaemon {
			statusCount++
		}
	}
	if statusCount != 1 {
		t.Fatalf("status record count = %d, want 1", statusCount)
	}
}

func TestAtJobsReconciliationWithAtq(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return macOSAtqFixtureLine(), "", "atq (test)", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	if job.Data["seen_in_file"] != true {
		t.Errorf("seen_in_file = %v, want true", job.Data["seen_in_file"])
	}
	if job.Data["seen_in_atq"] != true {
		t.Errorf("seen_in_atq = %v, want true", job.Data["seen_in_atq"])
	}
	if _, ok := job.Data["source_mismatch_reason"]; ok {
		t.Errorf("unexpected source_mismatch_reason on matched job")
	}
}

func TestAtJobsCommandOnlyRecord(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "Date                 Owner Queue Job#\n" +
			"Fri May 26 12:00:00 2026 jsmith b 99\n", "", "atq (test)", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing command-only job")
	}
	if job.Data["source_type"] != string(atSourceCommandOnly) {
		t.Errorf("source_type = %v", job.Data["source_type"])
	}
	if job.Data["seen_in_file"] != false {
		t.Errorf("seen_in_file = %v, want false", job.Data["seen_in_file"])
	}
	if job.Data["seen_in_atq"] != true {
		t.Errorf("seen_in_atq = %v, want true", job.Data["seen_in_atq"])
	}
	if job.SourcePath != "" {
		t.Errorf("SourcePath = %q, want empty", job.SourcePath)
	}
	wantLocal, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", "Fri May 26 12:00:00 2026", time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if !job.EventTime.Equal(wantLocal.UTC()) {
		t.Errorf("EventTime = %v, want %v", job.EventTime, wantLocal.UTC())
	}
}

func TestAtJobsCommandOnlyRecordIncludesAtCByDefault(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atCDisabled = false
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "Date                 Owner Queue Job#\n" +
			"Fri May 26 12:00:00 2026 jsmith b 99\n", "", "atq (test)", nil
	}
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		return "#!/bin/sh\necho from at -c\n", "at -c " + jobID, nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob && recs[i].Data["source_type"] == string(atSourceCommandOnly) {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing command-only job")
	}
	if got, _ := job.Data["at_c_output"].(string); got == "" {
		t.Fatalf("at_c_output missing")
	}
	if got, _ := job.Data["at_c_command_invocation"].(string); got != "at -c 99" {
		t.Fatalf("at_c_command_invocation = %q, want %q", got, "at -c 99")
	}
}

func TestAtJobsEmitsUnparsedAtqLines(t *testing.T) {
	dir := t.TempDir()

	atqStdout := "Date                 Owner Queue Job#\n" +
		"Thu Apr 27 07:46:00 2021 jsmith a 26\n" +
		"this is not a valid atq row\n"

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return atqStdout, "", "atq -v", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var jobCount int
	var parseErrCount int
	var statusRec *types.Record
	for i := range recs {
		switch recs[i].Data["record_kind"] {
		case atKindAtrunDaemon:
			statusRec = &recs[i]
		case atKindJob:
			jobCount++
			if _, ok := recs[i].Data["command_output_raw"]; ok {
				t.Fatalf("command_only record must not duplicate full atq stdout: %+v", recs[i].Data)
			}
			rawLine, _ := recs[i].Data["atq_raw_line"].(string)
			if rawLine == "" {
				t.Fatalf("atq_raw_line missing on job record: %+v", recs[i].Data)
			}
			if _, ok := recs[i].Data["atq_parse_error"]; ok {
				parseErrCount++
				if rawLine != "this is not a valid atq row" {
					t.Errorf("unparsed atq_raw_line = %q", rawLine)
				}
			}
		}
	}
	if jobCount != 2 {
		t.Fatalf("job record count = %d, want 2", jobCount)
	}
	if parseErrCount != 1 {
		t.Fatalf("records with atq_parse_error = %d, want 1", parseErrCount)
	}
	if statusRec == nil {
		t.Fatal("missing status record")
	}
	statusOut, _ := statusRec.Data["atq_output_raw"].(string)
	if statusOut == "" {
		t.Fatal("atq_output_raw missing from status record")
	}
	if !strings.Contains(statusOut, "Date") || !strings.Contains(statusOut, "not a valid atq row") {
		t.Fatalf("atq_output_raw = %q, want full atq stdout", statusOut)
	}
}

func TestAtJobsEmptyAtqSetsMismatchReason(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "", "", "atq (test)", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	if job.Data["seen_in_atq"] != false {
		t.Errorf("seen_in_atq = %v", job.Data["seen_in_atq"])
	}
	reason, _ := job.Data["source_mismatch_reason"].(string)
	if reason == "" {
		t.Fatal("expected source_mismatch_reason when atq returned empty output")
	}
}

func TestAtJobsScheduledTimePreserved(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	for _, r := range recs {
		if r.Data["record_kind"] == atKindJob {
			return
		}
	}
	t.Fatal("expected job record")
}

func TestAtJobsAtqCommandError(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "", "", "atq (test)", errors.New("permission denied")
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	if job.Data["seen_in_atq"] != false {
		t.Errorf("seen_in_atq = %v", job.Data["seen_in_atq"])
	}
	if errMsg, _ := job.Data["atq_command_error"].(string); !strings.Contains(errMsg, "permission denied") {
		t.Errorf("atq_command_error = %q", errMsg)
	}
	if _, ok := job.Data["source_mismatch_reason"]; ok {
		t.Errorf("source_mismatch_reason should be absent when atq failed")
	}
}

func TestAtJobsSkipsAppleControlArtifactsAsJobs(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
	writeFile(t, filepath.Join(jobsDir, ".SEQ"), "0001a\n")
	writeFile(t, filepath.Join(jobsDir, ".lockfile"), "lock\n")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var jobCount, controlCount int
	for _, r := range recs {
		base := filepath.Base(r.SourcePath)
		switch r.Data["record_kind"] {
		case atKindJob:
			jobCount++
			if base == ".SEQ" || base == ".lockfile" {
				t.Fatalf("control artifact emitted as job: %q", r.SourcePath)
			}
		case atKindFile:
			if r.Data["source_type"] == string(atSourceJobSpoolControl) {
				controlCount++
			}
		}
	}
	if jobCount != 1 {
		t.Fatalf("job record count = %d, want 1", jobCount)
	}
	if controlCount != 2 {
		t.Fatalf("job_spool_control records = %d, want 2", controlCount)
	}
}

func TestAtJobsEqualsPrefixedSpoolFileEmitted(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	equalsPath := filepath.Join(jobsDir, "=a0001a019bdcd2")
	writeFile(t, equalsPath, "payload\n")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var equalsJob *types.Record
	for i := range recs {
		if recs[i].SourcePath == equalsPath {
			equalsJob = &recs[i]
		}
	}
	if equalsJob == nil {
		t.Fatal("missing partial record for =-prefixed spool file")
	}
	if equalsJob.Data["source_type"] != string(atSourceJobFile) {
		t.Errorf("source_type = %v", equalsJob.Data["source_type"])
	}
	if _, ok := equalsJob.Data["filename_parse_error"].(string); !ok {
		t.Fatal("filename_parse_error missing")
	}
}

func TestAtJobsHiddenNonControlSpoolFileEmitted(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	hiddenPath := filepath.Join(jobsDir, ".unexpected")
	writeFile(t, hiddenPath, "hidden spool payload\n")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var hiddenJob *types.Record
	for i := range recs {
		if recs[i].SourcePath == hiddenPath {
			hiddenJob = &recs[i]
		}
	}
	if hiddenJob == nil {
		t.Fatal("missing partial record for hidden non-control spool file")
	}
	if hiddenJob.Data["record_kind"] != atKindJob {
		t.Fatalf("record_kind = %v, want job", hiddenJob.Data["record_kind"])
	}
	if hiddenJob.Data["source_type"] != string(atSourceJobFile) {
		t.Errorf("source_type = %v", hiddenJob.Data["source_type"])
	}
	if _, ok := hiddenJob.Data["filename_parse_error"].(string); !ok {
		t.Fatal("filename_parse_error missing")
	}
	if hiddenJob.Data["execution_eligible"] != false {
		t.Errorf("execution_eligible = %v, want false", hiddenJob.Data["execution_eligible"])
	}
}

func TestAtJobsMalformedSpoolFilenameEmitsPartialRecord(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	badPath := filepath.Join(jobsDir, "not-a-spool-name")
	writeFile(t, badPath, "unexpected spool payload\n")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var badJob *types.Record
	for i := range recs {
		if recs[i].SourcePath == badPath {
			badJob = &recs[i]
		}
	}
	if badJob == nil {
		t.Fatal("missing partial record for malformed spool filename")
	}
	if badJob.Data["record_kind"] != atKindJob {
		t.Fatalf("record_kind = %v, want job", badJob.Data["record_kind"])
	}
	if badJob.Data["source_type"] != string(atSourceJobFile) {
		t.Errorf("source_type = %v", badJob.Data["source_type"])
	}
	if _, ok := badJob.Data["filename_parse_error"].(string); !ok {
		t.Fatal("filename_parse_error missing")
	}
	if badJob.Data["execution_eligible"] != false {
		t.Errorf("execution_eligible = %v, want false", badJob.Data["execution_eligible"])
	}
	if badJob.Data["seen_in_atq"] != false {
		t.Errorf("seen_in_atq = %v, want false", badJob.Data["seen_in_atq"])
	}
	assertRecordFileObject(t, "malformed job", badJob.Data, "file", badPath, "sha1")
}

func TestAtJobsMalformedSymlinkSpoolEntry(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	if err := os.MkdirAll(jobsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target-payload")
	writeFile(t, target, "secret target content\n")
	linkPath := filepath.Join(jobsDir, "not-a-spool-name")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var linkJob *types.Record
	for i := range recs {
		if recs[i].SourcePath == linkPath {
			linkJob = &recs[i]
		}
	}
	if linkJob == nil {
		t.Fatal("missing partial record for malformed symlink spool entry")
	}
	if _, ok := linkJob.Data["content_raw"]; ok {
		t.Fatal("symlink spool entry must not include followed target content_raw")
	}
	if _, ok := linkJob.Data["filename_parse_error"].(string); !ok {
		t.Fatal("filename_parse_error missing")
	}
	issues, _ := linkJob.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v, want symbolic_link", issues)
	}
}

func TestAtJobsAtqErrorOnEmptyQueueInStatusRecord(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "", "", "atq (test)", errors.New("permission denied")
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var statusRec *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindAtrunDaemon {
			statusRec = &recs[i]
		}
	}
	if statusRec == nil {
		t.Fatal("missing status record")
	}
	if statusRec.Data["atq_command_attempted"] != true {
		t.Errorf("atq_command_attempted = %v, want true", statusRec.Data["atq_command_attempted"])
	}
	errMsg, _ := statusRec.Data["atq_command_error"].(string)
	if !strings.Contains(errMsg, "permission denied") {
		t.Errorf("atq_command_error = %q", errMsg)
	}
	for _, r := range recs {
		if r.Data["record_kind"] == atKindJob {
			t.Fatalf("unexpected job record on empty queue: %+v", r.Data)
		}
	}
}

func TestAtJobsAtqDisabledOnEmptyQueueStatusRecord(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var statusRec *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindAtrunDaemon {
			statusRec = &recs[i]
		}
	}
	if statusRec == nil {
		t.Fatal("missing status record")
	}
	if statusRec.Data["atq_command_attempted"] != false {
		t.Errorf("atq_command_attempted = %v, want false", statusRec.Data["atq_command_attempted"])
	}
	if _, ok := statusRec.Data["atq_command_error"]; ok {
		t.Errorf("unexpected atq_command_error when command disabled: %v", statusRec.Data["atq_command_error"])
	}
}

func TestAtJobsAtDenySymlinkDoesNotFollowTarget(t *testing.T) {
	dir := t.TempDir()
	realDeny := filepath.Join(dir, "at.deny.real")
	writeFile(t, realDeny, "jsmith\n")
	linkPath := filepath.Join(dir, "at.deny")
	if err := os.Symlink(realDeny, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets(nil, nil, []string{linkPath})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var fileRec *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindFile && recs[i].SourcePath == linkPath {
			fileRec = &recs[i]
		}
	}
	if fileRec == nil {
		t.Fatal("missing at.deny symlink file record")
	}
	if _, ok := fileRec.Data["content_raw"]; ok {
		t.Fatal("symlink at.deny must not include target content_raw")
	}
	if _, ok := fileRec.Data["sha1"]; ok {
		t.Fatal("symlink at.deny must not include target sha1")
	}
	issues, _ := fileRec.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v, want symbolic_link", issues)
	}
	if _, ok := fileRec.Data["read_error"].(string); !ok {
		t.Fatal("read_error missing for symlink at.deny")
	}
}

func TestAtJobsACLSymlinkAndTargetBothEmitted(t *testing.T) {
	dir := t.TempDir()
	realDeny := filepath.Join(dir, "at.deny.real")
	writeFile(t, realDeny, "jsmith\n")
	linkPath := filepath.Join(dir, "at.deny")
	if err := os.Symlink(realDeny, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets(nil, nil, []string{linkPath, realDeny})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var linkRec, realRec *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] != atKindFile {
			continue
		}
		switch recs[i].SourcePath {
		case linkPath:
			linkRec = &recs[i]
		case realDeny:
			realRec = &recs[i]
		}
	}
	if linkRec == nil {
		t.Fatal("missing symlink at.deny file record")
	}
	if realRec == nil {
		t.Fatal("missing target at.deny file record")
	}
	if _, ok := linkRec.Data["content_raw"]; ok {
		t.Fatal("symlink at.deny must not include target content_raw")
	}
	if _, ok := linkRec.Data["sha1"]; ok {
		t.Fatal("symlink at.deny must not include target sha1")
	}
	if _, ok := realRec.Data["content_raw"].(string); !ok {
		t.Fatal("target at.deny should include content_raw")
	}
	users, _ := realRec.Data["users"].([]string)
	if !slices.Contains(users, "jsmith") {
		t.Errorf("target users = %v, want jsmith", users)
	}
}

func TestAtJobsAtCProvenanceNormalAndIneligible(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	realPath := filepath.Join(jobsDir, "a0001a019bdcd2")
	writeBytes(t, realPath, readFixture(t, "a0001a019bdcd2"))
	linkPath := filepath.Join(jobsDir, "b0002b019bdcd2")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = false
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		return "at-c-body-" + jobID, "at -c " + jobID, nil
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var realJob, linkJob *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] != atKindJob {
			continue
		}
		switch recs[i].SourcePath {
		case realPath:
			realJob = &recs[i]
		case linkPath:
			linkJob = &recs[i]
		}
	}
	if realJob == nil || linkJob == nil {
		t.Fatal("missing real or symlink job record")
	}
	for _, rec := range []*types.Record{realJob, linkJob} {
		if rec.Data["at_c_source"] != "live_at_command_by_job_ref" {
			t.Errorf("%s at_c_source = %v", rec.SourcePath, rec.Data["at_c_source"])
		}
		if rec.Data["at_c_job_id"] == nil {
			t.Errorf("%s at_c_job_id missing", rec.SourcePath)
		}
	}
	if linkJob.Data["at_c_record_ineligible"] != true {
		t.Errorf("symlink job at_c_record_ineligible = %v, want true", linkJob.Data["at_c_record_ineligible"])
	}
	if realJob.Data["execution_eligible"] == true {
		if _, ok := realJob.Data["at_c_record_ineligible"]; ok {
			t.Errorf("eligible job should not set at_c_record_ineligible: %v", realJob.Data["at_c_record_ineligible"])
		}
	}
	if got, _ := linkJob.Data["at_c_output"].(string); got == "" {
		t.Fatal("ineligible symlink job should still capture at -c output")
	}
}

func TestAtJobsDuplicateAtqFingerprintEmitted(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "Date                 Owner Queue Job#\n" +
			"Thu Apr 27 07:46:00 2021 jsmith a a0001a019bdcd2\n" +
			"Fri May 26 12:00:00 2026 jsmith a a0001a019bdcd2\n", "", "atq (test)", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var dupCount int
	for _, r := range recs {
		if r.Data["record_kind"] != atKindJob {
			continue
		}
		if errMsg, _ := r.Data["atq_parse_error"].(string); errMsg == "duplicate atq fingerprint" {
			dupCount++
		}
	}
	if dupCount != 1 {
		t.Fatalf("duplicate atq job records = %d, want 1", dupCount)
	}
}

func TestParseAtqMacOSLineDoneQueue(t *testing.T) {
	line := "Thu Apr 27 07:46:00 2021 jsmith a(done) a0001a019bdcd2"
	got, ok := parseAtqMacOSLine(line)
	if !ok {
		t.Fatalf("parseAtqMacOSLine failed")
	}
	if got.Status != "done" {
		t.Errorf("Status = %q, want done", got.Status)
	}
	if got.AtqQueue != "a(done)" {
		t.Errorf("AtqQueue = %q", got.AtqQueue)
	}
}

func TestUnescapeAppleAtShellValue(t *testing.T) {
	got := unescapeAppleAtShellValue(`203.0.113.1\ 49152\ 198.51.100.2\ 22`)
	want := "203.0.113.1 49152 198.51.100.2 22"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestParseAtJobBodyUserPhaseExportsAreCommands(t *testing.T) {
	body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
		`export SSH_CLIENT=203.0.113.1\ 49152\ 22` + "\n" +
		"cd /tmp || {\n" +
		" echo 'Cannot cd' 1>&2\n" +
		" exit 1\n" +
		"}\n" +
		"export MALICIOUS=1\n" +
		"MALICIOUS=1; export MALICIOUS\n" +
		"/usr/bin/true\n"
	got := parseAtJobBody([]byte(body))
	if got.EnvExports["SSH_CLIENT"] != "203.0.113.1 49152 22" {
		t.Errorf("SSH_CLIENT = %q, want preamble export", got.EnvExports["SSH_CLIENT"])
	}
	if _, ok := got.EnvExports["MALICIOUS"]; ok {
		t.Errorf("MALICIOUS in env_exports = %q, want user command phase only", got.EnvExports["MALICIOUS"])
	}
	wantCmds := []string{"export MALICIOUS=1", "MALICIOUS=1; export MALICIOUS", "/usr/bin/true"}
	if len(got.Commands) != len(wantCmds) {
		t.Fatalf("Commands = %#v, want %#v", got.Commands, wantCmds)
	}
	for i, want := range wantCmds {
		if got.Commands[i] != want {
			t.Errorf("Commands[%d] = %q, want %q", i, got.Commands[i], want)
		}
	}
	if got.Command != "/usr/bin/true" {
		t.Errorf("Command = %q", got.Command)
	}
}

func TestParseAtJobBodyAppleExportEnv(t *testing.T) {
	body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
		`export SSH_CONNECTION=203.0.113.1\ 49152\ 198.51.100.2\ 22` + "\n" +
		`export SSH_CLIENT=203.0.113.1\ 49152\ 22` + "\n" +
		"cd /Users/jsmith || {\n" +
		" echo 'Cannot cd' 1>&2\n" +
		" exit 1\n" +
		"}\n" +
		"unset OLDPWD\n" +
		"/usr/bin/true\n"
	got := parseAtJobBody([]byte(body))
	if got.EnvExports["SSH_CONNECTION"] != "203.0.113.1 49152 198.51.100.2 22" {
		t.Errorf("SSH_CONNECTION = %q", got.EnvExports["SSH_CONNECTION"])
	}
	if got.EnvExports["SSH_CLIENT"] != "203.0.113.1 49152 22" {
		t.Errorf("SSH_CLIENT = %q", got.EnvExports["SSH_CLIENT"])
	}
	if got.Command != "/usr/bin/true" {
		t.Errorf("Command = %q", got.Command)
	}
}

func TestParseAtJobBodyPhases(t *testing.T) {
	t.Run("apple order skips post-wrapper OLDPWD", func(t *testing.T) {
		body := "#!/bin/sh\n# atrun uid=501 gid=20\n# mail jsmith 0\numask 22\n" +
			"PATH=/bin; export PATH\n" +
			"cd /Users/jsmith || {\n" +
			" echo 'Cannot cd' 1>&2\n" +
			" exit 1\n" +
			"}\n" +
			"unset OLDPWD\n" +
			"/usr/bin/logger -t task done\n"
		got := parseAtJobBody([]byte(body))
		if got.Umask != "22" {
			t.Errorf("Umask = %q, want 22", got.Umask)
		}
		if len(got.Commands) != 1 || !strings.Contains(got.Commands[0], "logger") {
			t.Fatalf("Commands = %#v, want single logger command", got.Commands)
		}
	})

	t.Run("OLDPWD export assign skipped", func(t *testing.T) {
		body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
			"cd /tmp || {\n exit 1\n}\n" +
			"OLDPWD=/some/path; export OLDPWD\n" +
			"/usr/bin/true\n"
		got := parseAtJobBody([]byte(body))
		if len(got.Commands) != 1 || got.Command != "/usr/bin/true" {
			t.Fatalf("Commands = %#v, Command = %q", got.Commands, got.Command)
		}
	})

	t.Run("post-wrapper umask preserved in commands", func(t *testing.T) {
		body := "#!/bin/sh\n# atrun uid=501 gid=20\numask 22\n" +
			"cd /tmp || {\n exit 1\n}\n" +
			"umask 077\n" +
			"/usr/bin/true\n"
		got := parseAtJobBody([]byte(body))
		if got.Umask != "22" {
			t.Errorf("Umask = %q, want preamble 22", got.Umask)
		}
		if len(got.Commands) != 2 || got.Commands[0] != "umask 077" {
			t.Fatalf("Commands = %#v", got.Commands)
		}
	})

	t.Run("post-wrapper cd preserved in commands", func(t *testing.T) {
		body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
			"cd /Users/jsmith || {\n exit 1\n}\n" +
			"cd /tmp || exit 1\n" +
			"/usr/bin/true\n"
		got := parseAtJobBody([]byte(body))
		want := []string{"cd /tmp || exit 1", "/usr/bin/true"}
		if len(got.Commands) != len(want) {
			t.Fatalf("Commands = %#v, want %#v", got.Commands, want)
		}
		for i := range want {
			if got.Commands[i] != want[i] {
				t.Errorf("Commands[%d] = %q, want %q", i, got.Commands[i], want[i])
			}
		}
	})

	t.Run("post-wrapper atrun comment does not overwrite uid", func(t *testing.T) {
		body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
			"cd /tmp || {\n exit 1\n}\n" +
			"# atrun uid=999 gid=999\n" +
			"/usr/bin/true\n"
		got := parseAtJobBody([]byte(body))
		if got.UID != "501" || got.GID != "20" {
			t.Errorf("UID/GID = %s/%s, want 501/20", got.UID, got.GID)
		}
		if len(got.Commands) != 2 || got.Commands[0] != "# atrun uid=999 gid=999" {
			t.Fatalf("Commands = %#v", got.Commands)
		}
	})

	t.Run("wrapper non-boilerplate line preserved as command evidence", func(t *testing.T) {
		body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
			"cd /tmp || {\n" +
			" echo 'Cannot cd' 1>&2\n" +
			" suspicious_wrapper_line\n" +
			" exit 1\n" +
			"}\n" +
			"/usr/bin/true\n"
		got := parseAtJobBody([]byte(body))
		want := []string{" suspicious_wrapper_line", "/usr/bin/true"}
		if len(got.Commands) != len(want) {
			t.Fatalf("Commands = %#v, want %#v", got.Commands, want)
		}
		for i := range want {
			if got.Commands[i] != want[i] {
				t.Errorf("Commands[%d] = %q, want %q", i, got.Commands[i], want[i])
			}
		}
	})
}

// A file larger than the old 4 MiB limit is read whole.
func TestReadAtJobFileNoFollowReadsWholeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large")
	content := bytes.Repeat([]byte("x"), 4<<20+1)
	writeBytes(t, path, content)
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	got, issues, err := readFileNoFollow(path, fi)
	if err != nil || len(issues) != 0 || !bytes.Equal(got, content) {
		t.Fatalf("readFileNoFollow() = %d bytes, %v, %v, want all %d bytes", len(got), issues, err, len(content))
	}
}

func TestAtAppendIntegrityIssuesOutputSpool(t *testing.T) {
	data := map[string]any{}
	atAppendIntegrityIssues(data, []string{"opened_file_ino_mismatch"})
	issues, ok := data["integrity_issues"].([]string)
	if !ok || len(issues) != 1 || issues[0] != "opened_file_ino_mismatch" {
		t.Fatalf("integrity_issues = %#v", data["integrity_issues"])
	}
	atAppendIntegrityIssues(data, nil)
	if _, ok := data["integrity_issues"]; !ok {
		t.Fatal("expected existing integrity_issues to remain when appending empty")
	}
}

func TestParseAtJobFilenameNoncanonicalSuffix(t *testing.T) {
	got := parseAtJobFilename("a0001a019bdcd2extra")
	if got.Err != "" {
		t.Fatalf("unexpected error: %s", got.Err)
	}
	if got.ParseMode != "noncanonical_suffix" {
		t.Errorf("ParseMode = %q", got.ParseMode)
	}
	if got.TrailingSuffix != "extra" {
		t.Errorf("TrailingSuffix = %q", got.TrailingSuffix)
	}
	if got.Canonical {
		t.Error("Canonical = true, want false")
	}
}

func TestParseAtJobFilenameShortTruncatedSchedule(t *testing.T) {
	got := parseAtJobFilename("a0001a019bdcd")
	if got.Err != "" {
		t.Fatalf("unexpected error: %s", got.Err)
	}
	if got.ScheduledMinutesHex != "019bdcd" {
		t.Errorf("ScheduledMinutesHex = %q, want 019bdcd (Apple sscanf, not final-8)", got.ScheduledMinutesHex)
	}
	if got.Canonical {
		t.Error("Canonical = true for truncated schedule")
	}
	legacySchedule := "a019bdcd"
	if got.ScheduledMinutesHex == legacySchedule {
		t.Fatalf("matched legacy final-8 schedule %q", legacySchedule)
	}
}

func TestParseAtJobFilenameInvalidHex(t *testing.T) {
	got := parseAtJobFilename("a000gz019bdcd2")
	if got.Err == "" {
		t.Fatalf("expected parse error, got %+v", got)
	}
}

func TestAtJobsPartialRecordRetainsFilenameFields(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	path := filepath.Join(jobsDir, "a0001a019bdcd2")
	if err := os.MkdirAll(jobsDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing-target"), path); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	if job.Data["job_id"] != int64(26) {
		t.Errorf("job_id = %v, want 26", job.Data["job_id"])
	}
	if job.Data["queue"] != "a" {
		t.Errorf("queue = %v, want a", job.Data["queue"])
	}
	if _, ok := job.Data["scheduled_time"]; !ok {
		t.Errorf("scheduled_time missing from partial record")
	}
	if _, ok := job.Data["content_raw"]; ok {
		t.Errorf("content_raw should be absent when symlink content is not read")
	}
	if job.Data["execution_eligible"] != false {
		t.Errorf("execution_eligible = %v, want false", job.Data["execution_eligible"])
	}
	issues, _ := job.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Errorf("integrity_issues = %v, want symbolic_link", issues)
	}
}

func TestAtJobsUIDGidMismatchIntegrity(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	body := []byte("#!/bin/sh\n# atrun uid=1 gid=1\n# mail root 0\n/usr/bin/true\n")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), body)

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	issues, _ := job.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "body_uid_mismatch") || !slices.Contains(issues, "body_gid_mismatch") {
		t.Fatalf("integrity_issues = %v, want uid/gid mismatch", issues)
	}
	if job.Data["execution_eligible"] != false {
		t.Errorf("execution_eligible = %v, want false", job.Data["execution_eligible"])
	}
}

func TestAtJobsOutputSpoolRecord(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	writeFile(t, filepath.Join(spoolDir, "a0001a019bdcd2"), "mail body\n")

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, []string{spoolDir}, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var spool *types.Record
	for i := range recs {
		if recs[i].Data["source_type"] == string(atSourceOutputSpool) {
			spool = &recs[i]
		}
	}
	if spool == nil {
		t.Fatal("missing output spool record")
	}
	if spool.Data["record_kind"] != atKindFile {
		t.Errorf("record_kind = %v", spool.Data["record_kind"])
	}
}

func TestAtJobsOutputSpoolEmptyFileSHA1(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	writeFile(t, filepath.Join(spoolDir, "a0001a019bdcd2"), "")

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, []string{spoolDir}, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var spool *types.Record
	for i := range recs {
		if recs[i].Data["source_type"] == string(atSourceOutputSpool) {
			spool = &recs[i]
		}
	}
	if spool == nil {
		t.Fatal("missing output spool record")
	}
	if _, ok := spool.Data["sha1"]; !ok {
		t.Fatal("sha1 missing for empty output spool file")
	}
	if spool.Data["sha1"] != sha1Sum(nil) {
		t.Errorf("sha1 = %v, want empty hash", spool.Data["sha1"])
	}
}

func TestAtJobsOutputSpoolSymlinkPreservesArtifact(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	realPath := filepath.Join(spoolDir, "a0001a019bdcd2")
	writeFile(t, realPath, "payload\n")
	linkPath := filepath.Join(spoolDir, "b0002b019bdcd2")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, []string{spoolDir}, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var realRec, linkRec *types.Record
	for i := range recs {
		if recs[i].Data["source_type"] != string(atSourceOutputSpool) {
			continue
		}
		switch recs[i].SourcePath {
		case realPath:
			realRec = &recs[i]
		case linkPath:
			linkRec = &recs[i]
		}
	}
	if realRec == nil || linkRec == nil {
		t.Fatalf("missing spool records: real=%v link=%v", realRec != nil, linkRec != nil)
	}
	if _, ok := linkRec.Data["read_error"]; !ok {
		t.Fatal("symlink output spool record should include read_error")
	}
	issues, _ := linkRec.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v, want symbolic_link", issues)
	}
}

func TestAtJobsMissingArtifacts(t *testing.T) {
	dir := t.TempDir()
	m := newTestAtJobsModuleWithTargets(
		[]string{filepath.Join(dir, "missing-jobs")},
		[]string{filepath.Join(dir, "missing-spool")},
		[]string{filepath.Join(dir, "missing-acl")},
	)
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream should not error on missing artifacts: %v", err)
	}
	for _, r := range recs {
		switch r.Data["record_kind"] {
		case atKindJob, atKindFile:
			t.Fatalf("unexpected %s record when artifacts are missing: %+v", r.Data["record_kind"], r.Data)
		}
	}
}

func TestAtJobsEmitsScheduledJob(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var jobCount int
	for _, r := range recs {
		if r.Data["record_kind"] == atKindJob {
			jobCount++
		}
	}
	if jobCount == 0 {
		t.Fatal("expected job record")
	}
}

func TestAtJobsStreamCallsCallback(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	var count int
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		count++
		_ = r
		return nil
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if count == 0 {
		t.Fatal("Stream should invoke callback at least once")
	}
}

func TestAtJobsStreamStopsOnCallbackError(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	sentinel := fmt.Errorf("stop")
	calls := 0
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(types.Record) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Stream returned %v, want sentinel error", err)
	}
	if calls != 1 {
		t.Fatalf("callback calls = %d, want 1: no call after the sink error", calls)
	}
}

func TestAtJobsContextCancellation(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := collectSystemTestModule(ctx, m, nil)
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream returned %v, want context.Canceled or nil", err)
	}
}

func TestAtCDefaultAttemptsFileBackedJob(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = false
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	var atcCalls []string
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		atcCalls = append(atcCalls, jobID)
		return "#!/bin/sh\n/usr/bin/logger\n", "at -c " + jobID, nil
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(atcCalls) != 1 || atcCalls[0] != "a0001a019bdcd2" {
		t.Fatalf("at -c calls = %v, want [a0001a019bdcd2]", atcCalls)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
			break
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	if inv, _ := job.Data["at_c_command_invocation"].(string); inv != "at -c a0001a019bdcd2" {
		t.Fatalf("at_c_command_invocation = %q, want at -c a0001a019bdcd2", inv)
	}
	if ref, _ := job.Data["at_c_job_ref"].(string); ref != "a0001a019bdcd2" {
		t.Fatalf("at_c_job_ref = %q, want a0001a019bdcd2", ref)
	}
}

func TestAtCDisablePreventsExecution(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	var called bool
	m.atcRunner = func(_ context.Context, _ string) (string, string, error) {
		called = true
		return "", "", nil
	}

	if _, err := collectSystemTestModule(t.Context(), m, nil); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if called {
		t.Fatal("at -c runner should not be called when at -c is disabled")
	}
}

func TestAtCErrorRecordedAndCollectionSucceeds(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = false
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		return "", "at -c " + jobID, errors.New("permission denied")
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream should succeed when at -c fails: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
			break
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	if got, _ := job.Data["at_c_command_error"].(string); !strings.Contains(got, "permission denied") {
		t.Fatalf("at_c_command_error = %q, want permission denied", got)
	}
}

// TestAtCCancelledIsNotIssue checks that an at -c run that the cancellation
// stopped is not a failure (R12): the status has no issue and no
// at_c_command_errors count for it.
func TestAtCCancelledIsNotIssue(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = false
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		cancel()
		return "", "at -c " + jobID, errors.New("signal: killed")
	}

	recs, err := collectSystemTestModule(ctx, m, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	var status *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == "collection_status" {
			status = &recs[i]
		}
	}
	if status == nil {
		t.Fatal("missing status record")
	}
	if status.Data["source_issue_count"] != 0 || status.Data["at_c_command_errors"] != 0 {
		t.Errorf("source_issue_count = %v, at_c_command_errors = %v, want 0 and 0 for a cancelled at -c",
			status.Data["source_issue_count"], status.Data["at_c_command_errors"])
	}
}

func TestAtCDefaultAttemptsCommandOnlyAtqJob(t *testing.T) {
	dir := t.TempDir()

	m := newTestAtJobsModuleWithTargets([]string{filepath.Join(dir, "empty-jobs")}, nil, []string{filepath.Join(dir, "missing")})
	m.atCDisabled = false
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "Date                 Owner Queue Job#\n" +
			"Fri May 26 12:00:00 2026 jsmith b 99\n", "", "atq (test)", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	var atcCalls []string
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		atcCalls = append(atcCalls, jobID)
		return "body", "at -c " + jobID, nil
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(atcCalls) != 1 || atcCalls[0] != "99" {
		t.Fatalf("at -c calls = %v, want [99]", atcCalls)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob && recs[i].Data["source_type"] == string(atSourceCommandOnly) {
			job = &recs[i]
			break
		}
	}
	if job == nil {
		t.Fatal("missing command-only job")
	}
	if got, _ := job.Data["at_c_command_invocation"].(string); got != "at -c 99" {
		t.Fatalf("at_c_command_invocation = %q, want at -c 99", got)
	}
}

func TestAtCOutputRecordedWithoutError(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = false
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		return "#!/bin/sh\n/usr/bin/logger\n", "at -c " + jobID, nil
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing job record")
	}
	out, _ := job.Data["at_c_output"].(string)
	if out == "" {
		t.Fatal("at_c_output missing")
	}
	if _, ok := job.Data["at_c_command_error"]; ok {
		t.Errorf("unexpected at_c_command_error: %v", job.Data["at_c_command_error"])
	}
}

func verifyAtRecordStructure(t *testing.T, rec types.Record, moduleName, category string) {
	t.Helper()
	if rec.Module != moduleName {
		t.Errorf("module = %q, want %q", rec.Module, moduleName)
	}
	if rec.Category != category {
		t.Errorf("category = %q, want %q", rec.Category, category)
	}
	if rec.Hostname == "" {
		t.Error("hostname should not be empty")
	}
	if rec.Collected.IsZero() {
		t.Error("collected time should not be zero")
	}
	if rec.Tool != "kangal" {
		t.Errorf("tool = %q, want kangal", rec.Tool)
	}
	if rec.Data == nil {
		t.Error("data should not be nil")
	}
}

func macOSAtqFixtureLine() string {
	return "Date                 Owner Queue Job#\n" +
		"Thu Apr 27 07:46:00 2021 jsmith a a0001a019bdcd2\n"
}

func macOSAtqDoneFixtureLine() string {
	return "Date                 Owner Queue Job#\n" +
		"Thu Apr 27 07:46:00 2021 jsmith a(done) a0001a019bdcd2\n"
}

func TestCollectAtqUsesVerboseInvocation(t *testing.T) {
	m := newAtJobsModule()
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return macOSAtqDoneFixtureLine(), "", "atq -v", nil
	}
	res := m.collectAtq(t.Context())
	if res.Invocation != "atq -v" {
		t.Fatalf("Invocation = %q, want atq -v", res.Invocation)
	}
	var done *atqLine
	for _, ln := range res.Jobs {
		if ln.Status == "done" {
			done = &ln
			break
		}
	}
	if done == nil {
		t.Fatal("expected done row from atq -v output")
	}
}

func TestCollectAtqPreservesStdoutOnError(t *testing.T) {
	m := newAtJobsModule()
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return macOSAtqFixtureLine(), "", "atq -v", errors.New("permission denied")
	}
	res := m.collectAtq(t.Context())
	if !strings.Contains(res.Err, "permission denied") {
		t.Fatalf("Err = %q", res.Err)
	}
	if len(res.Jobs) != 1 {
		t.Fatalf("Jobs = %d, want 1 parsed from stdout despite error", len(res.Jobs))
	}
}

func TestAtJobsCollectAtqErrorPreservesStdoutOnStatusRecord(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return macOSAtqFixtureLine(), "", "atq -v", errors.New("permission denied")
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var statusRec *types.Record
	var job *types.Record
	for i := range recs {
		switch recs[i].Data["record_kind"] {
		case atKindAtrunDaemon:
			statusRec = &recs[i]
		case atKindJob:
			if recs[i].Data["source_type"] == string(atSourceJobFile) {
				job = &recs[i]
			}
		}
	}
	if statusRec == nil {
		t.Fatal("missing status record")
	}
	if !strings.Contains(statusRec.Data["atq_command_error"].(string), "permission denied") {
		t.Fatalf("atq_command_error = %v", statusRec.Data["atq_command_error"])
	}
	if _, ok := statusRec.Data["atq_output_raw"].(string); !ok {
		t.Fatal("atq_output_raw missing from status record")
	}
	if job == nil {
		t.Fatal("missing reconciled job despite atq error")
	}
	if job.Data["seen_in_atq"] != true {
		t.Errorf("seen_in_atq = %v, want true", job.Data["seen_in_atq"])
	}
}

func TestAtJobsPOSIXAtqUniqueFileMatch(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "26    Tue Apr 27 07:46:00 2021\n", "", "atq -v", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var job *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == atKindJob && recs[i].Data["source_type"] == string(atSourceJobFile) {
			job = &recs[i]
		}
	}
	if job == nil {
		t.Fatal("missing file-backed job")
	}
	if job.Data["seen_in_atq"] != true {
		t.Errorf("seen_in_atq = %v, want true", job.Data["seen_in_atq"])
	}
}

func TestAtJobsPOSIXAtqAmbiguousJobIDEmitsCommandOnly(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
	writeBytes(t, filepath.Join(jobsDir, "b0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqRunner = func(_ context.Context) (string, string, string, error) {
		return "26    Tue Apr 27 07:46:00 2021\n", "", "atq -v", nil
	}
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var fileJobs int
	var cmdOnly *types.Record
	for _, r := range recs {
		if r.Data["record_kind"] != atKindJob {
			continue
		}
		if r.Data["source_type"] == string(atSourceCommandOnly) {
			cmdOnly = &r
		}
		if r.Data["source_type"] == string(atSourceJobFile) {
			fileJobs++
			if r.Data["seen_in_atq"] == true {
				t.Errorf("ambiguous file-backed job should not match POSIX atq: %s", r.SourcePath)
			}
		}
	}
	if fileJobs != 2 {
		t.Fatalf("file-backed jobs = %d, want 2", fileJobs)
	}
	if cmdOnly == nil {
		t.Fatal("missing command_only job for ambiguous POSIX atq row")
	}
	reason, _ := cmdOnly.Data["source_mismatch_reason"].(string)
	if reason != "ambiguous matching at job files for POSIX atq job id" {
		t.Fatalf("source_mismatch_reason = %q", reason)
	}
	if cmdOnly.Data["atq_candidate_file_count"] != 2 {
		t.Fatalf("atq_candidate_file_count = %v, want 2", cmdOnly.Data["atq_candidate_file_count"])
	}
}

func TestJobSpoolControlRecords(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeFile(t, filepath.Join(jobsDir, ".lockfile"), "locked\n")
	seqPath := filepath.Join(jobsDir, ".SEQ")
	realSEQ := filepath.Join(dir, "seq.real")
	writeFile(t, realSEQ, "0001a\n")
	if err := os.Symlink(realSEQ, seqPath); err != nil {
		t.Fatal(err)
	}

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	byPath := map[string]*types.Record{}
	for i := range recs {
		if recs[i].Data["source_type"] == string(atSourceJobSpoolControl) {
			byPath[recs[i].SourcePath] = &recs[i]
		}
	}
	seq := byPath[seqPath]
	if seq == nil {
		t.Fatal("missing .SEQ control record")
	}
	if _, ok := seq.Data["content_raw"]; ok {
		t.Fatal("symlink .SEQ control record must not include followed content_raw")
	}
	issues, _ := seq.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v", issues)
	}
	if byPath[filepath.Join(jobsDir, ".lockfile")] == nil {
		t.Fatal("missing .lockfile control record")
	}
}

func TestJobSpoolMalformedSEQControlRecord(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeFile(t, filepath.Join(jobsDir, ".SEQ"), "not-hex\n")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	for _, r := range recs {
		if r.Data["source_type"] == string(atSourceJobSpoolControl) && filepath.Base(r.SourcePath) == ".SEQ" {
			if _, ok := r.Data["seq_parse_error"].(string); !ok {
				t.Fatal("seq_parse_error missing for malformed .SEQ")
			}
			return
		}
	}
	t.Fatal("missing malformed .SEQ control record")
}

func TestAtJobsSymlinkCanonicalSourcePath(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	realJob := filepath.Join(jobsDir, "a0001a019bdcd2")
	writeBytes(t, realJob, readFixture(t, "a0001a019bdcd2"))
	jobLink := filepath.Join(jobsDir, "b0002b019bdcd2")
	if err := os.Symlink(realJob, jobLink); err != nil {
		t.Fatal(err)
	}
	spoolDir := filepath.Join(dir, "spool")
	realSpool := filepath.Join(spoolDir, "a0001a019bdcd2")
	writeFile(t, realSpool, "mail\n")
	spoolLink := filepath.Join(spoolDir, "b0002b019bdcd2")
	if err := os.Symlink(realSpool, spoolLink); err != nil {
		t.Fatal(err)
	}

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, []string{spoolDir}, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	for _, r := range recs {
		canon, _ := r.Data["canonical_source_path"].(string)
		switch r.SourcePath {
		case jobLink:
			if canon != filepath.Clean(jobLink) {
				t.Errorf("job symlink canonical_source_path = %q, want %q", canon, filepath.Clean(jobLink))
			}
		case spoolLink:
			if canon != filepath.Clean(spoolLink) {
				t.Errorf("spool symlink canonical_source_path = %q, want %q", canon, filepath.Clean(spoolLink))
			}
		}
	}
}

// A large output spool file is kept whole, with its full-file SHA-1.
func TestAtJobsOutputSpoolLargeContentKeptWhole(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	large := strings.Repeat("x", 256<<10+1024)
	writeFile(t, filepath.Join(spoolDir, "a0001a019bdcd2"), large)

	m := newTestAtJobsModuleWithTargets(nil, []string{spoolDir}, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var spool *types.Record
	for i := range recs {
		if recs[i].Data["source_type"] == string(atSourceOutputSpool) {
			spool = &recs[i]
		}
	}
	if spool == nil {
		t.Fatal("missing output spool record")
	}
	for _, key := range []string{"content_truncated", "sha1_truncated_content", "read_error", "evidence_partial"} {
		if _, ok := spool.Data[key]; ok {
			t.Errorf("%s = %v, want absent", key, spool.Data[key])
		}
	}
	if spool.Data["content_raw"] != large || spool.Data["sha1"] != sha1Sum([]byte(large)) {
		t.Fatal("content_raw or sha1 is not of the whole file")
	}
}

// Non-UTF-8 job and output spool content uses the emond names:
// content_binary and content_base64, with no content_raw.
func TestAtJobsNonUTF8ContentUsesContentBase64(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	spoolDir := filepath.Join(dir, "spool")
	jobBody := append(readFixture(t, "a0001a019bdcd2"), 0xff, 0xfe, '\n')
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), jobBody)
	spoolBody := []byte("out\xff\xfe")
	writeBytes(t, filepath.Join(spoolDir, "a0002a019bdcd2"), spoolBody)

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, []string{spoolDir}, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}

	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	want := map[string][]byte{
		string(atKindJob):           jobBody,
		string(atSourceOutputSpool): spoolBody,
	}
	seen := map[string]bool{}
	for _, rec := range recs {
		key, _ := rec.Data["record_kind"].(string)
		if key != atKindJob {
			key, _ = rec.Data["source_type"].(string)
		}
		body, ok := want[key]
		if !ok {
			continue
		}
		seen[key] = true
		if rec.Data["content_base64"] != base64.StdEncoding.EncodeToString(body) {
			t.Errorf("%s content_base64 = %v, want all bytes", key, rec.Data["content_base64"])
		}
		if rec.Data["content_binary"] != true {
			t.Errorf("%s content_binary = %v, want true", key, rec.Data["content_binary"])
		}
		for _, absent := range []string{"content_raw", "content_raw_base64", "content_truncated", "evidence_partial"} {
			if _, ok := rec.Data[absent]; ok {
				t.Errorf("%s %s = %v, want absent", key, absent, rec.Data[absent])
			}
		}
		if rec.Data["sha1"] != sha1Sum(body) {
			t.Errorf("%s sha1 = %v, want SHA-1 of all bytes", key, rec.Data["sha1"])
		}
	}
	for key := range want {
		if !seen[key] {
			t.Errorf("missing %s record", key)
		}
	}
}

func TestParseAtJobBodyMultilineExport(t *testing.T) {
	body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
		`export VAR=alpha"` + "\n" +
		`"beta` + "\n" +
		"/usr/bin/true\n"
	got := parseAtJobBody([]byte(body))
	if got.EnvExports["VAR"] != "alpha\nbeta" {
		t.Errorf("VAR = %q, want alpha\\nbeta", got.EnvExports["VAR"])
	}
	if got.Command != "/usr/bin/true" {
		t.Errorf("Command = %q", got.Command)
	}
}

func TestParseAtJobBodyMultilineCdWrapper(t *testing.T) {
	body := "#!/bin/sh\n# atrun uid=501 gid=20\n" +
		`cd /tmp/with"` + "\n" +
		`"newline || {` + "\n" +
		" echo fail 1>&2\n" +
		" exit 1\n" +
		"}\n" +
		"/usr/bin/true\n"
	got := parseAtJobBody([]byte(body))
	if len(got.Commands) != 1 || got.Command != "/usr/bin/true" {
		t.Fatalf("Commands = %#v, want only /usr/bin/true", got.Commands)
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "at_jobs", name))
	if err != nil {
		t.Fatalf("reading fixture %q: %v", name, err)
	}
	return b
}

func writeBytes(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// newEmptyAtJobsModule returns an at_jobs module with empty sources. It runs
// no host command.
func newEmptyAtJobsModule(t *testing.T) atJobsModule {
	t.Helper()
	dir := t.TempDir()
	m := newTestAtJobsModuleWithTargets(
		[]string{filepath.Join(dir, "jobs")},
		[]string{filepath.Join(dir, "spool")},
		[]string{filepath.Join(dir, "at.allow")},
	)
	m.atqDisabled = true
	m.atrunResolver = func(context.Context) *atDaemonStatus { return &atDaemonStatus{} }
	return m
}

func TestAtJobsStatusContract(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	rec := statustest.Completed(t, "at_jobs", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false on an empty fixture", rec.Data["partial"])
	}
	statustest.SinkFailure(t, newEmptyAtJobsModule(t), newTestCollectionRun(m), 1)
}

func TestAtJobsStatusRecordsAtqFailure(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atqDisabled = false
	m.atqRunner = func(context.Context) (string, string, string, error) {
		return "", "", "atq -v", errors.New("exit status 1: permission denied")
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if !strings.Contains(sourceErrors["atq"], "permission denied") {
		t.Errorf("source_errors = %v, want an atq entry", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
	var errorRecs, daemonRecs int
	for _, r := range recs {
		switch r.Data["record_kind"] {
		case collection.ErrorRecordKind:
			errorRecs++
			if r.Data["source"] != "atq" {
				t.Errorf("collection_error source = %v, want atq", r.Data["source"])
			}
		case atKindAtrunDaemon:
			daemonRecs++
			if !strings.Contains(fmt.Sprint(r.Data["atq_command_error"]), "permission denied") {
				t.Errorf("atrun_daemon atq_command_error = %v", r.Data["atq_command_error"])
			}
		}
	}
	if errorRecs != 1 || daemonRecs != 1 {
		t.Errorf("collection_error records = %d, atrun_daemon records = %d, want 1 and 1", errorRecs, daemonRecs)
	}
}

func TestAtJobsStatusRecordsAtrunPlistFailure(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atrunResolver = func(context.Context) *atDaemonStatus {
		return &atDaemonStatus{PlistReadEvidence: map[string]any{"path": "/x/com.apple.atrun.plist", "parse_error": "open: permission denied"}}
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors["/x/com.apple.atrun.plist"] != "read: open: permission denied" {
		t.Errorf("source_errors = %v, want the atrun plist entry", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
	var daemonRecs int
	for _, r := range recs {
		if r.Data["record_kind"] == atKindAtrunDaemon {
			daemonRecs++
			if r.Data["evidence_partial"] != true {
				t.Errorf("atrun_daemon evidence_partial = %v, want true: the atrun plist was not read", r.Data["evidence_partial"])
			}
		}
	}
	if daemonRecs != 1 {
		t.Errorf("atrun_daemon records = %d, want 1", daemonRecs)
	}
}

// An atrun plist that does not decode, but whose bytes the record keeps, is
// a neutral count (R4): no collection_error, no partial.
func TestAtJobsStatusAtrunPlistUnparsedKeepsEvidence(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atrunResolver = func(context.Context) *atDaemonStatus {
		return &atDaemonStatus{PlistReadEvidence: map[string]any{
			"path": "/x/com.apple.atrun.plist", "parse_error": "plist: invalid", "evidence_partial": true,
			"plist_raw_base64": "bm90IGEgcGxpc3Q=", "plist_raw_sha1": "x", "plist_raw_original_length": 11,
		}}
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false", status.Data["partial"])
	}
	if status.Data["atrun_plist_unparsed_count"] != 1 {
		t.Errorf("atrun_plist_unparsed_count = %v, want 1", status.Data["atrun_plist_unparsed_count"])
	}
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ErrorRecordKind {
			t.Errorf("collection_error record %v, want none", r.Data)
		}
		if r.Data["record_kind"] == atKindAtrunDaemon && r.Data["evidence_partial"] != nil {
			t.Errorf("atrun_daemon evidence_partial = %v, want no key", r.Data["evidence_partial"])
		}
	}
}

// A failed atq that printed job lines keeps its output (R2): source_errors
// only, no collection_error, and the job lines become records.
func TestAtJobsStatusAtqFailureWithOutput(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atqDisabled = false
	m.atqRunner = func(context.Context) (string, string, string, error) {
		return "Date                 Owner Queue Job#\nFri May 26 12:00:00 2026 jsmith b 99\n", "", "atq (test)", errors.New("exit status 1")
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors["atq"] != "run: exit status 1" {
		t.Errorf("source_errors = %v, want the atq entry", status.Data["source_errors"])
	}
	var jobs int
	for _, r := range recs {
		switch r.Data["record_kind"] {
		case collection.ErrorRecordKind:
			t.Errorf("collection_error record %v, want none", r.Data)
		case atKindJob:
			jobs++
		}
	}
	if jobs != 1 {
		t.Errorf("job records = %d, want 1 from the atq output", jobs)
	}
}

// R8: two job directories that resolve to the same path are read once.
func TestAtJobsStatusDedupesAliasedJobDirectories(t *testing.T) {
	dir := t.TempDir()
	realJobs := filepath.Join(dir, "private", "jobs")
	writeBytes(t, filepath.Join(realJobs, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
	writeBytes(t, filepath.Join(realJobs, ".SEQ"), []byte("2\n"))
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(filepath.Join(dir, "private"), alias); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	m := newEmptyAtJobsModule(t)
	m.targetsResolver = func() atTargets {
		return atTargets{
			JobsDirs: []string{realJobs, filepath.Join(alias, "jobs"), filepath.Join(dir, "private", "absent"), filepath.Join(alias, "absent")},
		}
	}
	rec := statustest.Completed(t, "at_jobs", m, newTestCollectionRun(m))
	if rec.Data["spool_control_files_emitted"] != 1 {
		t.Errorf("spool_control_files_emitted = %v, want 1 (.SEQ once)", rec.Data["spool_control_files_emitted"])
	}
	if rec.Data["jobs_emitted"] != 1 {
		t.Errorf("jobs_emitted = %v, want 1", rec.Data["jobs_emitted"])
	}
	if rec.Data["artifacts_excluded"] != 1 {
		t.Errorf("artifacts_excluded = %v, want 1 (the absent directory once)", rec.Data["artifacts_excluded"])
	}
}

// R8: a failed at -c on a job whose spool file the module read is an
// enrichment issue. The record keeps the spool content and gets no
// evidence_partial. On a command-only job, the at -c output is the only job
// content: the record gets evidence_partial and at_c_command_errors counts it.
func TestAtJobsStatusAtCFailure(t *testing.T) {
	for _, tc := range []struct {
		name              string
		spoolFile         bool
		wantPartialRec    bool
		wantIssueKind     string
		wantAtCErrors     int
		wantStatusPartial bool
	}{
		{name: "spool file read", spoolFile: true, wantIssueKind: atCEnrichmentIssueKind},
		{name: "command only", wantPartialRec: true, wantIssueKind: "at_c", wantAtCErrors: 1, wantStatusPartial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newEmptyAtJobsModule(t)
			m.atCDisabled = false
			m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
				return "", "at -c " + jobID, errors.New("permission denied")
			}
			if tc.spoolFile {
				jobsDir := filepath.Join(t.TempDir(), "jobs")
				writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
				m.targetsResolver = func() atTargets { return atTargets{JobsDirs: []string{jobsDir}} }
			} else {
				m.atqDisabled = false
				m.atqRunner = func(context.Context) (string, string, string, error) {
					return "Date                 Owner Queue Job#\nFri May 26 12:00:00 2026 jsmith b 99\n", "", "atq (test)", nil
				}
			}
			recs, err := collectSystemTestModule(t.Context(), m, nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			if verr := statustest.Validate(recs); verr != nil {
				t.Fatalf("Validate: %v", verr)
			}
			var job map[string]any
			for _, r := range recs {
				if r.Data["record_kind"] == atKindJob {
					job = r.Data
				}
			}
			if job == nil {
				t.Fatal("missing job record")
			}
			if got := job["evidence_partial"] == true; got != tc.wantPartialRec {
				t.Errorf("job evidence_partial = %v, want %v", job["evidence_partial"], tc.wantPartialRec)
			}
			status := recs[len(recs)-1].Data
			issues, _ := status["source_issues"].([]map[string]any)
			if len(issues) != 1 || issues[0]["kind"] != tc.wantIssueKind {
				t.Errorf("source_issues = %v, want one %s issue", issues, tc.wantIssueKind)
			}
			if status["at_c_command_errors"] != tc.wantAtCErrors {
				t.Errorf("at_c_command_errors = %v, want %d", status["at_c_command_errors"], tc.wantAtCErrors)
			}
			if status["partial"] != tc.wantStatusPartial {
				t.Errorf("partial = %v, want %v", status["partial"], tc.wantStatusPartial)
			}
			if got := collection.IssueKeepsEvidence(tc.wantIssueKind); got == tc.wantStatusPartial {
				t.Errorf("collection.IssueKeepsEvidence(%q) = %v, want %v", tc.wantIssueKind, got, !tc.wantStatusPartial)
			}
		})
	}
}

// R2: a job file whose content read fails keeps its record with read_error
// and evidence_partial, counts in read_errors and is an issue.
func TestAtJobsStatusReadErrorIsItemFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file without read permission")
	}
	jobsDir := filepath.Join(t.TempDir(), "jobs")
	path := filepath.Join(jobsDir, "a0001a019bdcd2")
	writeBytes(t, path, readFixture(t, "a0001a019bdcd2"))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	m := newEmptyAtJobsModule(t)
	m.targetsResolver = func() atTargets { return atTargets{JobsDirs: []string{jobsDir}} }
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1].Data
	if status["read_errors"] != 1 || status["partial"] != true || status[collection.EvidencePartialCounter] != 1 {
		t.Errorf("read_errors = %v, partial = %v, %s = %v, want 1, true, 1", status["read_errors"], status["partial"], collection.EvidencePartialCounter, status[collection.EvidencePartialCounter])
	}
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ErrorRecordKind {
			t.Errorf("collection_error record %v, want none for an item failure", r.Data)
		}
	}
}

func TestAtJobsStatusCountsAbsentSourcesAsExcluded(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	rec := statustest.Completed(t, "at_jobs", m, newTestCollectionRun(m))
	if rec.Data["artifacts_excluded"] != 3 {
		t.Errorf("artifacts_excluded = %v, want 3 (jobs, spool and at.allow are absent)", rec.Data["artifacts_excluded"])
	}
	for _, key := range []string{"access_control_files_emitted", "spool_control_files_emitted", "jobs_emitted", "output_spool_files_emitted"} {
		if rec.Data[key] != 0 {
			t.Errorf("%s = %v, want 0", key, rec.Data[key])
		}
	}
}

// Every at_jobs record that hashed the whole content of its file has that
// SHA-1 also in data.file.sha1: a job, a spool control file, an output spool
// file and an access control file.
func TestAtJobsFileObjectHasWholeContentSHA1(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
	writeFile(t, filepath.Join(jobsDir, ".SEQ"), "0001a\n")
	spoolDir := filepath.Join(dir, "spool")
	writeFile(t, filepath.Join(spoolDir, "a0001a019bdcd2"), "output\n")
	allow := filepath.Join(dir, "at.allow")
	writeFile(t, allow, "alice\n")

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, []string{spoolDir}, []string{allow})
	m.atqDisabled = true
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		digest, ok := r.Data["sha1"].(string)
		if !ok {
			continue
		}
		seen[fmt.Sprint(r.Data["record_kind"], "/", r.Data["source_type"])] = true
		file, _ := r.Data["file"].(map[string]any)
		if file["sha1"] != digest {
			t.Errorf("%s %s: file.sha1 = %v, want data.sha1 %s", r.Data["record_kind"], r.SourcePath, file["sha1"], digest)
		}
	}
	if len(seen) < 4 {
		t.Errorf("records with sha1 = %v, want a job, a spool control, an output spool and an access control record", seen)
	}
}

// The stderr of an atq run that exits 0 is kept whole on the atrun_daemon
// record, as base64 when it is not valid UTF-8, and is a stderr issue.
func TestAtqStderrOnSuccessKept(t *testing.T) {
	for _, tc := range []struct{ stderr, key string }{
		{"atq: warning\n", "atq_stderr"},
		{"atq: \xff\xfe", "atq_stderr_base64"},
	} {
		m := newEmptyAtJobsModule(t)
		m.atqDisabled = false
		m.atqRunner = func(context.Context) (string, string, string, error) {
			return "", tc.stderr, "atq -v", nil
		}
		recs, err := collectSystemTestModule(t.Context(), m, nil)
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		want := tc.stderr
		if tc.key == "atq_stderr_base64" {
			want = base64.StdEncoding.EncodeToString([]byte(tc.stderr))
		}
		var daemon, status map[string]any
		for _, r := range recs {
			switch r.Data["record_kind"] {
			case atKindAtrunDaemon:
				daemon = r.Data
			case collection.StatusRecordKind:
				status = r.Data
			}
		}
		if daemon[tc.key] != want {
			t.Errorf("%s = %v, want %q", tc.key, daemon[tc.key], want)
		}
		issues, _ := status["source_issues"].([]map[string]any)
		if len(issues) != 1 || issues[0]["kind"] != "stderr" || status["partial"] != false {
			t.Errorf("status = %v, want one stderr issue and partial false", status)
		}
	}
}

// atq output larger than 1 MiB is kept whole on the atrun_daemon record.
func TestAtqLargeOutputKeptWhole(t *testing.T) {
	out := "Date                 Owner Queue Job#\n" + strings.Repeat("this is not a valid atq row\n", (1<<20)/28+1)
	m := newEmptyAtJobsModule(t)
	m.atqDisabled = false
	m.atqRunner = func(context.Context) (string, string, string, error) {
		return out, "", "atq -v", nil
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	for _, r := range recs {
		if r.Data["record_kind"] == atKindAtrunDaemon {
			if r.Data["atq_output_raw"] != out {
				t.Fatalf("atq_output_raw = %d bytes, want all %d bytes", len(fmt.Sprint(r.Data["atq_output_raw"])), len(out))
			}
			return
		}
	}
	t.Fatal("missing atrun_daemon record")
}

// at -c output larger than 1 MiB is kept whole on the job record.
func TestAtCLargeOutputKeptWhole(t *testing.T) {
	dir := t.TempDir()
	jobsDir := filepath.Join(dir, "jobs")
	writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
	out := "#!/bin/sh\n" + strings.Repeat("/usr/bin/logger padding\n", (1<<20)/24+1)

	m := newTestAtJobsModuleWithTargets([]string{jobsDir}, nil, []string{filepath.Join(dir, "missing")})
	m.atqDisabled = true
	m.atCDisabled = false
	m.atrunResolver = func(_ context.Context) *atDaemonStatus {
		return &atDaemonStatus{statusInfo: statusInfo{Source: "test"}}
	}
	m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
		return out, "at -c " + jobID, nil
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	for _, r := range recs {
		if r.Data["record_kind"] == atKindJob {
			if r.Data["at_c_output"] != out {
				t.Fatalf("at_c_output = %d bytes, want all %d bytes", len(fmt.Sprint(r.Data["at_c_output"])), len(out))
			}
			return
		}
	}
	t.Fatal("missing job record")
}

// runAtCommand keeps more than 1 MiB of stderr whole: in the error when the
// command fails, and in the returned stderr when it exits 0.
func TestRunAtCommandKeepsWholeStderr(t *testing.T) {
	const size = 1<<20 + 7
	want := strings.Repeat("E", size)
	script := fmt.Sprintf("head -c %d /dev/zero | tr '\\000' E >&2; exit $0", size)
	for _, exit := range []string{"1", "0"} {
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script, exit)
		_, stderr, err := runAtCommand(cmd)
		if stderr != want {
			t.Fatalf("exit %s: stderr = %d bytes, want all %d bytes", exit, len(stderr), size)
		}
		switch exit {
		case "1":
			if err == nil || !strings.HasSuffix(err.Error(), ": "+want) {
				t.Fatalf("exit 1: error does not hold all of stderr (%d bytes)", len(fmt.Sprint(err)))
			}
		case "0":
			if err != nil {
				t.Fatalf("exit 0: err = %v", err)
			}
		}
	}
}

// A FIFO that replaced a regular file after its lstat does not block the
// open, and the reader refuses it with no bytes.
func TestReadAtJobFileNoFollowRefusesFIFO(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	writeBytes(t, regular, []byte("job"))
	fi, err := os.Lstat(regular)
	if err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	type result struct {
		content []byte
		issues  []string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		content, issues, err := readFileNoFollow(fifo, fi)
		done <- result{content, issues, err}
	}()
	select {
	case got := <-done:
		if got.err == nil || got.content != nil || len(got.issues) == 0 {
			t.Fatalf("readFileNoFollow(FIFO) = %q, %v, %v, want an error, no bytes and integrity issues", got.content, got.issues, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readFileNoFollow blocked on a FIFO")
	}
}

// Command output that is not valid UTF-8 goes to the _base64 field with
// every byte: at -c output and atq output.
func TestAtCommandOutputNonUTF8KeepsExactBase64(t *testing.T) {
	const raw = "echo hi\xff\xfe\n"
	want := base64.StdEncoding.EncodeToString([]byte(raw))

	m := newAtJobsModule()
	m.atcRunner = func(context.Context, string) (string, string, error) {
		return raw, "at -c 1", nil
	}
	st := collection.NewStatus(collection.StatusEnvelope{Module: atModuleName, Category: atCategory}, func(types.Record) error { return nil })
	rec := types.Record{Data: map[string]any{}}
	m.enrichWithAtC(t.Context(), st, &rec, "1", 1, false, true)
	if rec.Data["at_c_output_base64"] != want {
		t.Errorf("at_c_output_base64 = %#v, want %q", rec.Data["at_c_output_base64"], want)
	}
	if _, ok := rec.Data["at_c_output"]; ok {
		t.Errorf("at_c_output = %#v, want absent", rec.Data["at_c_output"])
	}

	data := map[string]any{}
	addAtqCommandStatusFields(data, false, &atqResult{Attempted: true, Raw: raw})
	if data["atq_output_raw_base64"] != want {
		t.Errorf("atq_output_raw_base64 = %#v, want %q", data["atq_output_raw_base64"], want)
	}
	if _, ok := data["atq_output_raw"]; ok {
		t.Errorf("atq_output_raw = %#v, want absent", data["atq_output_raw"])
	}
}
