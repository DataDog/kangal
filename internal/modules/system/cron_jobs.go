// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	cronModuleName       = "cron_jobs"
	cronCategory         = "system"
	cronCommandTimeout   = 5 * time.Second
	cronCommandStderrCap = 4 * 1024
	maxCronLineBytes     = 4 * 1024 * 1024
)

type cronJobsModule struct {
	// crontabDisabled lets tests skip `crontab -l`. Production always runs it.
	crontabDisabled bool
}

func (cronJobsModule) Name() string { return cronModuleName }

func (cronJobsModule) Description() string {
	return "Enumerate macOS cron persistence: user/system crontabs, cron.allow/deny, and crontab -l output."
}

func (cronJobsModule) Category() string { return cronCategory }

func (cronJobsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(cronJobsModule{}) }

// Compile-time interface verification.
var _ registry.Module = cronJobsModule{}

func (m cronJobsModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("cron_jobs: starting collection")

	targets := cronTargetsResolver()
	log.Debug().
		Strs("user_tab_dirs", targets.UserTabDirs).
		Strs("cron_jobs_dirs", targets.CronJobsDirs).
		Strs("system_paths", targets.SystemPaths).
		Strs("access_control_files", targets.AccessControlFiles).
		Bool("command_disabled", m.crontabDisabled).
		Msg("cron_jobs: resolved sources")

	if err := emitAccessControlFiles(ctx, targets.AccessControlFiles, fn); err != nil {
		return err
	}

	bundleCount, err := emitCronTabsAndReconcile(ctx, targets, m.crontabDisabled, fn)
	if err != nil {
		return err
	}

	log.Debug().Int("bundles_processed", bundleCount).Msg("cron_jobs: finished collection")
	return nil
}

type cronTargets struct {
	UserTabDirs        []string
	CronJobsDirs       []string
	SystemPaths        []string // mix of files and directories
	AccessControlFiles []string
}

// cronTargetsResolver returns the real system sources. It is a test injection
// point: tests swap it for fixture targets and restore it with t.Cleanup, so
// those tests must not call t.Parallel().
var cronTargetsResolver = func() cronTargets {
	return cronTargets{
		UserTabDirs: []string{
			"/private/var/at/tabs",
			"/var/at/tabs",
			"/usr/lib/cron/tabs",
		},
		CronJobsDirs: []string{
			"/usr/lib/cron/jobs",
		},
		SystemPaths: []string{
			"/etc/crontab",
			"/etc/cron.d",
		},
		AccessControlFiles: []string{
			"/usr/lib/cron/cron.allow",
			"/usr/lib/cron/cron.deny",
		},
	}
}

// =============================================================================
// Cron source types
// =============================================================================

type cronSourceType string

const (
	cronSourceUserTab       cronSourceType = "user_tab"
	cronSourceCronJobFile   cronSourceType = "cron_job_file"
	cronSourceSystemCrontab cronSourceType = "system_crontab"
	cronSourceAccessControl cronSourceType = "access_control"
	cronSourceCommandOnly   cronSourceType = "command_only"
)

// Values written to the data.record_kind field.
const (
	cronKindFile = "file"
	cronKindJob  = "job"
)

type cronLineType string

const (
	cronLineComment cronLineType = "comment"
	cronLineEnv     cronLineType = "env"
	cronLineJob     cronLineType = "job"
	cronLineUnknown cronLineType = "unknown"
)

// parsedCronLine captures the result of parsing a single line from a cron
// artifact. RawLine is always the original (untrimmed) line for forensic
// fidelity; structured fields are populated based on Type.
type parsedCronLine struct {
	LineNumber       int
	RawLine          string
	Type             cronLineType
	Comment          string
	EnvName          string
	EnvValue         string
	EnvQuoted        bool
	Schedule         string
	Minute           string
	Hour             string
	DayOfMonth       string
	Month            string
	DayOfWeek        string
	SpecialSchedule  string
	NumericSeconds   string
	UserField        string
	UserGroup        string
	UserLoginClass   string
	CommandOptions   []string
	Command          string
	CommandBeforePct string
	StdinAfterPct    string
	HasPercent       bool
	ParseError       string
	LeadingComments  []string
}

// =============================================================================
// Cron tab parsing
// =============================================================================

// parseCronContent walks raw crontab content and returns one parsedCronLine
// per non-blank line. Blank lines are dropped from the output but counted
// for line-number accuracy. When isSystemCrontab is true, the parser expects
// a six-field grammar with a user token. The returned error is set when the
// scanner aborts early (e.g. a single line exceeds maxCronLineBytes); callers
// surface it on the file record so analysts can tell parsing was incomplete.
func parseCronContent(content string, isSystemCrontab bool) ([]parsedCronLine, error) {
	var out []parsedCronLine
	var leading []string

	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), maxCronLineBytes)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		line := parsedCronLine{LineNumber: lineNo, RawLine: raw}

		if strings.HasPrefix(trimmed, "#") {
			line.Type = cronLineComment
			line.Comment = strings.TrimPrefix(trimmed, "#")
			line.Comment = strings.TrimLeft(line.Comment, " \t")
			leading = append(leading, line.Comment)
			out = append(out, line)
			continue
		}

		if name, value, quoted, ok := parseCronEnv(trimmed); ok {
			line.Type = cronLineEnv
			line.EnvName = name
			line.EnvValue = value
			line.EnvQuoted = quoted
			line.LeadingComments = takeLeading(&leading)
			out = append(out, line)
			continue
		}

		if isCronJobLine(trimmed) {
			line.Type = cronLineJob
			parseCronJobLine(&line, trimmed, isSystemCrontab)
			if line.ParseError != "" {
				line.Type = cronLineUnknown
			}
			line.LeadingComments = takeLeading(&leading)
			out = append(out, line)
			continue
		}

		line.Type = cronLineUnknown
		line.ParseError = "unrecognized cron line"
		line.LeadingComments = takeLeading(&leading)
		out = append(out, line)
	}

	return out, scanner.Err()
}

func takeLeading(leading *[]string) []string {
	if len(*leading) == 0 {
		return nil
	}
	out := make([]string, len(*leading))
	copy(out, *leading)
	*leading = nil
	return out
}

// envAssignmentRe matches lines like `NAME=value` or `NAME = value`. The
// value half is captured greedily because crontab(5) preserves any non-leading
// whitespace inside the value. Quoting is handled in a post-processing step.
var envAssignmentRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)

func parseCronEnv(line string) (name, value string, quoted, ok bool) {
	m := envAssignmentRe.FindStringSubmatch(line)
	if m == nil {
		return "", "", false, false
	}
	value = strings.TrimRight(m[2], " \t")
	value, quoted = unquoteShellValue(value)
	return m[1], value, quoted, true
}

// isCronJobLine returns true when the first non-whitespace character looks like
// a cron schedule prefix: digit, asterisk, or `@`.
func isCronJobLine(line string) bool {
	if line == "" {
		return false
	}
	c := line[0]
	switch {
	case c >= '0' && c <= '9':
		return true
	case c == '*' || c == '@':
		return true
	default:
		return false
	}
}

func parseCronJobLine(line *parsedCronLine, trimmed string, isSystemCrontab bool) {
	// Special schedules (`@daily`, `@reboot`, `@<seconds>`) take a single
	// schedule token followed by either a user (system crontabs) and command,
	// or just the command (user crontabs).
	if strings.HasPrefix(trimmed, "@") {
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			line.ParseError = "empty special schedule line"
			return
		}
		special := fields[0]
		line.Schedule = special
		line.SpecialSchedule = special
		if len(special) > 1 {
			rest := special[1:]
			if isAllDigits(rest) {
				line.NumericSeconds = rest
			}
		}
		remainder := strings.TrimSpace(strings.TrimPrefix(trimmed, special))
		if isSystemCrontab {
			user, after := splitUserToken(remainder)
			if user == "" {
				line.ParseError = "missing user field in system crontab special line"
				return
			}
			line.UserField = user
			parseUserToken(line)
			remainder = after
		}
		extractOptionsAndCommand(line, remainder)
		if line.Command == "" {
			line.ParseError = "missing command in special schedule line"
		}
		return
	}

	// Standard 5-field (user crontab) or 6-field (system crontab) schedule.
	expected := 6
	if isSystemCrontab {
		expected = 7
	}
	parts := strings.Fields(trimmed)
	if len(parts) < expected {
		line.ParseError = fmt.Sprintf("expected at least %d fields, got %d", expected, len(parts))
		return
	}
	line.Minute = parts[0]
	line.Hour = parts[1]
	line.DayOfMonth = parts[2]
	line.Month = parts[3]
	line.DayOfWeek = parts[4]
	line.Schedule = strings.Join(parts[:5], " ")

	scheduleEnd := indexAfterSchedule(trimmed)
	remainder := strings.TrimSpace(trimmed[scheduleEnd:])
	if isSystemCrontab {
		user, after := splitUserToken(remainder)
		if user == "" {
			line.ParseError = "missing user field in system crontab line"
			return
		}
		line.UserField = user
		parseUserToken(line)
		remainder = after
	}
	extractOptionsAndCommand(line, remainder)
	if line.Command == "" {
		line.ParseError = "missing command in cron line"
	}
}

// indexAfterSchedule returns the byte offset at the start of field 6 (the
// command, or user field for system crontabs). It walks the trimmed string
// counting whitespace-separated fields rather than re-splitting so that
// multi-space gaps in commands (and tabs) are preserved verbatim.
func indexAfterSchedule(trimmed string) int {
	field := 0
	inField := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isSpace := c == ' ' || c == '\t'
		if isSpace {
			if inField {
				inField = false
				field++
				if field == 5 {
					// skip remaining whitespace before field 6
					j := i
					for j < len(trimmed) && (trimmed[j] == ' ' || trimmed[j] == '\t') {
						j++
					}
					return j
				}
			}
			continue
		}
		inField = true
	}
	return len(trimmed)
}

// splitUserToken extracts the leading user[:group][/login_class] token from
// remainder and returns the rest. Empty string for user means no token found.
func splitUserToken(remainder string) (string, string) {
	if remainder == "" {
		return "", ""
	}
	idx := strings.IndexAny(remainder, " \t")
	if idx == -1 {
		return remainder, ""
	}
	user := remainder[:idx]
	rest := strings.TrimLeft(remainder[idx:], " \t")
	return user, rest
}

func parseUserToken(line *parsedCronLine) {
	tok := line.UserField
	if tok == "" {
		return
	}
	if slash := strings.Index(tok, "/"); slash != -1 {
		line.UserLoginClass = tok[slash+1:]
		tok = tok[:slash]
	}
	if colon := strings.Index(tok, ":"); colon != -1 {
		line.UserGroup = tok[colon+1:]
		tok = tok[:colon]
	}
	line.UserField = tok
}

// extractOptionsAndCommand consumes leading cron command options (`-n`, `-q`)
// and stores the remaining command verbatim. It also splits the command on
// the first unescaped `%` per crontab(5) percent semantics and exposes both
// halves while preserving the raw command in line.Command.
func extractOptionsAndCommand(line *parsedCronLine, remainder string) {
	for {
		remainder = strings.TrimLeft(remainder, " \t")
		if !strings.HasPrefix(remainder, "-") {
			break
		}
		nextSpace := strings.IndexAny(remainder, " \t")
		if nextSpace == -1 {
			if isCronCommandOption(remainder) {
				line.CommandOptions = append(line.CommandOptions, remainder)
				remainder = ""
			}
			break
		}
		opt := remainder[:nextSpace]
		if !isCronCommandOption(opt) {
			break
		}
		// Stop at `--` (option terminator) but record it.
		line.CommandOptions = append(line.CommandOptions, opt)
		remainder = remainder[nextSpace:]
		if opt == "--" {
			remainder = strings.TrimLeft(remainder, " \t")
			break
		}
	}
	line.Command = remainder

	if remainder == "" {
		return
	}

	for i := 0; i < len(remainder); i++ {
		if remainder[i] == '%' {
			if i > 0 && remainder[i-1] == '\\' {
				continue
			}
			line.HasPercent = true
			line.CommandBeforePct = remainder[:i]
			line.StdinAfterPct = remainder[i+1:]
			return
		}
	}
}

func isCronCommandOption(opt string) bool {
	switch opt {
	case "-n", "-q", "--":
		return true
	default:
		return false
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// =============================================================================
// cron.allow / cron.deny
// =============================================================================

func emitAccessControlFiles(ctx context.Context, files []string, fn func(types.Record) error) error {
	for _, path := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fi, err := os.Lstat(path)
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("cron_jobs: access control file unreadable; skipping")
			continue
		}
		meta := buildFileMetadata(path, fi)
		eventTime, eventDesc := meta.eventTime()
		policy := strings.ToLower(filepath.Base(path))

		data := map[string]any{
			"source_type":           string(cronSourceAccessControl),
			"path":                  path,
			"canonical_source_path": canonicalPath(path),
			"policy":                policy,
			"file":                  meta.toMap(),
		}

		content, err := os.ReadFile(path)
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("cron_jobs: access control file content unreadable; emitting partial record")
			data["read_error"] = err.Error()
		} else {
			data["content_raw"] = string(content)
			data["sha1"] = sha1Sum(content)
			users, scanErr := parseAccessControlUsers(string(content))
			data["users"] = users
			if scanErr != nil {
				log.Debug().Err(scanErr).Str("path", path).Msg("cron_jobs: scanner aborted on access control file; surfacing scan_error")
				data["scan_error"] = scanErr.Error()
			}
		}

		rec := types.Record{
			Module:        cronModuleName,
			Category:      cronCategory,
			Hostname:      meta.Hostname,
			Username:      meta.OwnerUser,
			Collected:     time.Now().UTC(),
			EventTime:     eventTime,
			EventTimeDesc: eventDesc,
			SourcePath:    path,
			Tool:          "kangal",
			ToolVersion:   types.Version,
			Data:          data,
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// usernameRe matches typical macOS usernames per crontab(1) FILES section.
// Lines that fail this match are treated as comments per the man page.
var usernameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

func parseAccessControlUsers(content string) ([]string, error) {
	var users []string
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if usernameRe.MatchString(line) {
			users = append(users, line)
		}
	}
	return users, scanner.Err()
}

// =============================================================================
// Crontab files + crontab -l reconciliation
// =============================================================================

// fileEntry pairs a parsedCronLine with its source-file context for reconciliation.
type fileEntry struct {
	Line         parsedCronLine
	Source       cronSourceType
	SourcePath   string
	Username     string
	Meta         fileMetadata
	DaemonStatus *statusInfo
}

// emitCronTabsAndReconcile parses every cron tab/jobs/system-crontab file,
// then runs `crontab -l` for each known user (including `-u` mode when
// running as root) and emits records, merging matched entries and emitting
// command-only records when no matching file entry exists.
func emitCronTabsAndReconcile(ctx context.Context, t cronTargets, crontabDisabled bool, fn func(types.Record) error) (int, error) {
	bundles := map[string]*fileBundle{} // keyed by canonical path

	addFile := func(path string, source cronSourceType, username string, isSystemCrontab bool) {
		canon := canonicalPath(path)
		if _, ok := bundles[canon]; ok {
			return
		}
		fi, err := os.Lstat(path)
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("cron_jobs: cron file unreadable; skipping")
			return
		}
		meta := buildFileMetadata(path, fi)
		bundle := &fileBundle{
			username:        username,
			source:          source,
			sourcePath:      path,
			meta:            meta,
			isSystemCrontab: isSystemCrontab,
		}
		content, err := os.ReadFile(path)
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("cron_jobs: cron file content unreadable; emitting partial record")
			bundle.readError = err.Error()
			bundles[canon] = bundle
			return
		}
		bundle.content = content

		lines, scanErr := parseCronContent(string(content), isSystemCrontab)
		if scanErr != nil {
			log.Debug().Err(scanErr).Str("path", path).Msg("cron_jobs: scanner aborted; surfacing scan_error on file record")
			bundle.scanError = scanErr.Error()
		}
		for _, ln := range lines {
			user := username
			if isSystemCrontab && ln.Type == cronLineJob && ln.UserField != "" {
				user = ln.UserField
			}
			var daemonStatus *statusInfo
			if source == cronSourceSystemCrontab {
				daemonStatus = bundle.daemonStatus
			}
			bundle.entries = append(bundle.entries, fileEntry{
				Line:         ln,
				Source:       source,
				SourcePath:   path,
				Username:     user,
				Meta:         meta,
				DaemonStatus: daemonStatus,
			})
		}
		bundles[canon] = bundle
	}

	// User tab directories: filename is the username.
	for _, dir := range t.UserTabDirs {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			log.Debug().Err(err).Str("dir", dir).Msg("cron_jobs: user tabs dir unreadable; skipping")
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			addFile(filepath.Join(dir, ent.Name()), cronSourceUserTab, ent.Name(), false)
		}
	}

	// Cron jobs directories: filename is the username (Apple historical layout).
	for _, dir := range t.CronJobsDirs {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			log.Debug().Err(err).Str("dir", dir).Msg("cron_jobs: cron jobs dir unreadable; skipping")
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			addFile(filepath.Join(dir, ent.Name()), cronSourceCronJobFile, ent.Name(), false)
		}
	}

	// System crontab paths: each path is a file or directory of files.
	for _, p := range t.SystemPaths {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		fi, err := os.Lstat(p)
		if err != nil {
			log.Debug().Err(err).Str("path", p).Msg("cron_jobs: system crontab path unreadable; skipping")
			continue
		}
		if fi.IsDir() {
			ents, err := os.ReadDir(p)
			if err != nil {
				log.Debug().Err(err).Str("dir", p).Msg("cron_jobs: system crontab dir unreadable; skipping")
				continue
			}
			for _, e := range ents {
				if e.IsDir() {
					continue
				}
				addFile(filepath.Join(p, e.Name()), cronSourceSystemCrontab, "", true)
			}
		} else {
			addFile(p, cronSourceSystemCrontab, "", true)
		}
	}

	if status, ok := resolveSystemCronRuntimeStatus(ctx, bundles); ok {
		for _, bundle := range bundles {
			if bundle.source == cronSourceSystemCrontab {
				bundle.daemonStatus = &status
				for i := range bundle.entries {
					bundle.entries[i].DaemonStatus = &status
				}
			}
		}
	}

	// Build user list for command reconciliation.
	users := collectReconcileUsers(bundles)

	// Run `crontab -l` per user when not disabled. Parse the complete command
	// output so matched file-backed jobs can be enriched with runtime context,
	// while command-only jobs retain the full command output as their only
	// available evidence. Failed invocations are tracked separately so file
	// records can carry crontab_command_error instead of the misleading
	// source_mismatch_reason.
	cmdContextsByUser := map[string]cronCommandContext{}
	cmdErrorsByUser := map[string]cronCommandError{}
	if !crontabDisabled {
		for _, user := range users {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			out, invocation, runErr := runCrontabCommand(ctx, user)
			if runErr != nil {
				log.Debug().Err(runErr).Str("user", user).Str("invocation", invocation).Msg("cron_jobs: crontab -l failed; recording error and skipping reconciliation for this user")
				cmdErrorsByUser[user] = cronCommandError{Invocation: invocation, Err: runErr.Error()}
				continue
			}
			cmdContextsByUser[user] = parseCronCommandOutput(out, invocation)
		}
	}

	// Emit one file record per cron file plus per-job records (active and
	// commented-out). Comment, env, and unknown lines do not produce their own
	// records — their text is preserved verbatim in the file record's
	// content_raw field.
	for _, canon := range sortedKeys(bundles) {
		bundle := bundles[canon]
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}

		var activeJobs, commentedJobs int
		var jobRecords []types.Record
		for i := range bundle.entries {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			entry := &bundle.entries[i]
			switch entry.Line.Type {
			case cronLineJob:
				activeJobs++
				seenInCmd := false
				fp := ""
				invocation := ""
				var cmdJob *cronCommandJob
				var cmdErr *cronCommandError
				if entry.Source != cronSourceSystemCrontab {
					fp = jobFingerprint(entry.Line)
					if cmdCtx, ok := cmdContextsByUser[entry.Username]; ok {
						invocation = cmdCtx.Invocation
						if foundJob, found := cmdCtx.Jobs[fp]; found {
							seenInCmd = true
							cmdJob = &foundJob
							delete(cmdCtx.Jobs, fp)
							cmdContextsByUser[entry.Username] = cmdCtx
						}
					} else if e, ok := cmdErrorsByUser[entry.Username]; ok {
						cmdErr = &e
					}
				}
				if rec := buildJobRecord(entry, seenInCmd, fp, invocation, cmdJob, cmdErr); rec != nil {
					jobRecords = append(jobRecords, *rec)
				}
			case cronLineComment:
				parsed, ok := detectCommentedJob(entry.Line.Comment, bundle.isSystemCrontab)
				if !ok {
					continue
				}
				commentedJobs++
				parsed.LineNumber = entry.Line.LineNumber
				parsed.RawLine = entry.Line.RawLine
				parsed.LeadingComments = entry.Line.LeadingComments
				if rec := buildCommentedJobRecord(entry, parsed); rec != nil {
					jobRecords = append(jobRecords, *rec)
				}
			}
		}

		if rec := buildFileRecord(bundle, activeJobs, commentedJobs); rec != nil {
			if err := fn(*rec); err != nil {
				return 0, err
			}
		}
		for _, rec := range jobRecords {
			if err := fn(rec); err != nil {
				return 0, err
			}
		}
	}

	// Emit command-only entries (no file match remaining).
	for _, user := range sortedKeys(cmdContextsByUser) {
		cmdCtx := cmdContextsByUser[user]
		if len(cmdCtx.Jobs) == 0 {
			continue
		}
		for _, fp := range sortedKeys(cmdCtx.Jobs) {
			cmdJob := cmdCtx.Jobs[fp]
			rec := buildCommandOnlyRecord(user, cmdCtx, cmdJob, fp)
			if rec == nil {
				continue
			}
			if err := fn(*rec); err != nil {
				return 0, err
			}
		}
	}

	return len(bundles), nil
}

func collectReconcileUsers(bundles map[string]*fileBundle) []string {
	// crontab(1) on macOS only honors `-u <user>` for root callers. Running
	// `crontab -l` as a non-root user always returns that user's own crontab
	// regardless of the requested user, so attempting per-user iteration would
	// produce duplicated, mis-attributed runtime evidence. Restrict the
	// reconciliation set to the current user when we are not root.
	if os.Geteuid() != 0 {
		if u := currentUsername(); u != "" {
			return []string{u}
		}
		return nil
	}

	seen := map[string]struct{}{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		seen[u] = struct{}{}
	}
	for _, b := range bundles {
		if b.source == cronSourceSystemCrontab {
			continue
		}
		add(b.username)
		for _, e := range b.entries {
			add(e.Username)
		}
	}
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	slices.Sort(out)
	return out
}

// cronCurrentUser returns the account that runs Kangal. Tests replace it
// (ACQ-8 seam).
var cronCurrentUser = user.Current

// currentUsername returns the name of the account that runs Kangal. Kangal gets
// the account name from the account database. This is the account that
// `crontab -l` reads without -u. It never reads USER or LOGNAME, which the
// caller's shell controls (pitfall C1). If the lookup fails or returns no
// name, it returns "uid:<n>" with the real uid. Then `crontab -l` still runs
// and its records keep a label (OUT-7).
func currentUsername() string {
	u, err := cronCurrentUser()
	if err == nil && u.Username != "" {
		return u.Username
	}
	fallback := fmt.Sprintf("uid:%d", os.Getuid())
	log.Debug().Err(err).Str("fallback_name", fallback).Msg("cron_jobs: cannot get the name of the account that runs Kangal; using the uid as the name")
	return fallback
}

type fileBundle struct {
	entries         []fileEntry
	username        string
	source          cronSourceType
	sourcePath      string
	meta            fileMetadata
	content         []byte
	readError       string
	scanError       string
	isSystemCrontab bool
	daemonStatus    *statusInfo
}

type cronCommandContext struct {
	Raw        string
	Invocation string
	Jobs       map[string]cronCommandJob
}

type cronCommandError struct {
	Invocation string
	Err        string
}

type cronCommandJob struct {
	Line            parsedCronLine
	EffectiveEnv    map[string]string
	LeadingComments []string
}

func parseCronCommandOutput(out, invocation string) cronCommandContext {
	ctx := cronCommandContext{
		Raw:        out,
		Invocation: invocation,
		Jobs:       make(map[string]cronCommandJob),
	}
	effectiveEnv := map[string]string{}
	var leading []string
	scanner := bufio.NewScanner(strings.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), maxCronLineBytes)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			comment := strings.TrimLeft(strings.TrimPrefix(trimmed, "#"), " \t")
			leading = append(leading, comment)
			continue
		}
		if name, value, _, ok := parseCronEnv(trimmed); ok {
			effectiveEnv[name] = value
			continue
		}
		if isCronJobLine(trimmed) {
			ln := parsedCronLine{LineNumber: lineNo, RawLine: raw, Type: cronLineJob}
			parseCronJobLine(&ln, trimmed, false)
			if ln.ParseError != "" {
				leading = nil
				continue
			}
			ln.LeadingComments = append([]string(nil), leading...)
			ctx.Jobs[jobFingerprint(ln)] = cronCommandJob{
				Line:            ln,
				EffectiveEnv:    cloneStringMap(effectiveEnv),
				LeadingComments: append([]string(nil), ln.LeadingComments...),
			}
			leading = nil
			continue
		}
		leading = nil
	}
	if err := scanner.Err(); err != nil {
		log.Debug().Err(err).Str("invocation", invocation).Msg("cron_jobs: scanner aborted on crontab -l output")
	}
	return ctx
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

var daemonStatusResolver = resolveDaemonStatus

func resolveSystemCronRuntimeStatus(ctx context.Context, bundles map[string]*fileBundle) (statusInfo, bool) {
	for _, bundle := range bundles {
		if bundle.source == cronSourceSystemCrontab {
			return daemonStatusResolver(ctx), true
		}
	}
	return statusInfo{}, false
}

func resolveDaemonStatus(ctx context.Context) statusInfo {
	callCtx, cancel := context.WithTimeout(ctx, cronCommandTimeout)
	defer cancel()

	out, err := runLaunchctl(callCtx, "print", "system/com.vix.cron")
	info, ok := parseLaunchctlOutput(string(out))
	if !ok {
		info = statusInfo{}
	}
	info.Source = "launchctl print system/com.vix.cron"
	if err != nil {
		info.Error = err.Error()
	}
	return info
}

func addDaemonStatus(data map[string]any, status *statusInfo) {
	if status == nil {
		return
	}
	data["cron_daemon"] = status.toMap()
}

// jobFingerprint returns a canonical fingerprint for a parsed job line for
// reconciliation between file-derived and crontab-derived entries.
func jobFingerprint(ln parsedCronLine) string {
	parts := []string{ln.Schedule, strings.Join(ln.CommandOptions, " "), strings.TrimSpace(ln.Command)}
	if ln.UserField != "" {
		parts = append(parts, "user="+ln.UserField)
	}
	return strings.Join(parts, "|")
}

func buildFileRecord(bundle *fileBundle, activeJobs, commentedJobs int) *types.Record {
	eventTime, eventDesc := bundle.meta.eventTime()

	data := map[string]any{
		"source_type":           string(bundle.source),
		"record_kind":           cronKindFile,
		"path":                  bundle.sourcePath,
		"canonical_source_path": canonicalPath(bundle.sourcePath),
		"file":                  bundle.meta.toMap(),
		"active_job_count":      activeJobs,
		"commented_job_count":   commentedJobs,
	}
	if bundle.readError != "" {
		data["read_error"] = bundle.readError
	} else {
		data["content_raw"] = string(bundle.content)
		data["sha1"] = sha1Sum(bundle.content)
	}
	if bundle.scanError != "" {
		data["scan_error"] = bundle.scanError
	}
	addDaemonStatus(data, bundle.daemonStatus)
	if bundle.username != "" {
		data["username"] = bundle.username
	}

	username := bundle.username
	if username == "" {
		username = bundle.meta.OwnerUser
	}
	return &types.Record{
		Module:        cronModuleName,
		Category:      cronCategory,
		Hostname:      bundle.meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    bundle.sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func buildJobRecord(entry *fileEntry, seenInCmd bool, matchFp, invocation string, cmdJob *cronCommandJob, cmdErr *cronCommandError) *types.Record {
	eventTime, eventDesc := entry.Meta.eventTime()

	data := jobLineData(entry.Line)
	data["source_type"] = string(entry.Source)
	data["record_kind"] = cronKindJob
	data["autorun"] = true
	data["path"] = entry.SourcePath
	data["canonical_source_path"] = canonicalPath(entry.SourcePath)
	data["file"] = entry.Meta.toMap()
	data["line_number"] = entry.Line.LineNumber
	data["raw_line"] = entry.Line.RawLine
	if entry.Username != "" {
		data["username"] = entry.Username
	}
	if leading := stripJobShapedComments(entry.Line.LeadingComments, entry.Source == cronSourceSystemCrontab); len(leading) > 0 {
		data["leading_comments"] = leading
	}
	if entry.Source == cronSourceSystemCrontab {
		data["runtime_check_scope"] = "cron_daemon"
		data["runtime_check_note"] = "system crontab entries are not exposed by crontab -l; cron daemon status is collected instead"
	} else {
		data["match_fingerprint"] = matchFp
		data["seen_in_file"] = true
		data["seen_in_crontab_cmd"] = seenInCmd
		switch {
		case cmdErr != nil:
			// Reconciliation could not run for this user. Surface the
			// failure separately so dashboards can distinguish tooling
			// errors from genuine runtime/disk drift.
			data["crontab_command_invocation"] = cmdErr.Invocation
			data["crontab_command_error"] = cmdErr.Err
		case invocation != "":
			data["crontab_command_invocation"] = invocation
			if !seenInCmd {
				data["source_mismatch_reason"] = "no matching entry in crontab -l output"
			}
		}
		if cmdJob != nil {
			if len(cmdJob.EffectiveEnv) > 0 {
				data["effective_env"] = cmdJob.EffectiveEnv
			}
			if len(cmdJob.LeadingComments) > 0 && len(entry.Line.LeadingComments) == 0 {
				data["command_leading_comments"] = cmdJob.LeadingComments
			}
		}
	}
	addDaemonStatus(data, entry.DaemonStatus)

	username := entry.Username
	if username == "" {
		username = entry.Meta.OwnerUser
	}
	return &types.Record{
		Module:        cronModuleName,
		Category:      cronCategory,
		Hostname:      entry.Meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    entry.SourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// buildCommentedJobRecord emits a record for a job-shaped line that was
// commented out. The parsed line carries the structured schedule/command
// fields recovered from the comment text. Reconciliation does not apply —
// commented entries are by definition not in `crontab -l`.
func buildCommentedJobRecord(entry *fileEntry, parsed parsedCronLine) *types.Record {
	eventTime, eventDesc := entry.Meta.eventTime()

	data := jobLineData(parsed)
	data["source_type"] = string(entry.Source)
	data["record_kind"] = cronKindJob
	data["autorun"] = false
	data["commented_out"] = true
	data["path"] = entry.SourcePath
	data["canonical_source_path"] = canonicalPath(entry.SourcePath)
	data["file"] = entry.Meta.toMap()
	data["line_number"] = parsed.LineNumber
	data["raw_line"] = parsed.RawLine
	if entry.Username != "" {
		data["username"] = entry.Username
	}
	if leading := stripJobShapedComments(parsed.LeadingComments, entry.Source == cronSourceSystemCrontab); len(leading) > 0 {
		data["leading_comments"] = leading
	}
	if entry.Source == cronSourceSystemCrontab {
		data["runtime_check_scope"] = "cron_daemon"
		data["runtime_check_note"] = "system crontab entries are not exposed by crontab -l; cron daemon status is collected instead"
	}
	addDaemonStatus(data, entry.DaemonStatus)

	username := entry.Username
	if username == "" {
		username = entry.Meta.OwnerUser
	}
	return &types.Record{
		Module:        cronModuleName,
		Category:      cronCategory,
		Hostname:      entry.Meta.Hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    entry.SourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func jobLineData(ln parsedCronLine) map[string]any {
	data := make(map[string]any, 16)
	data["schedule"] = ln.Schedule
	data["command"] = ln.Command
	if ln.SpecialSchedule != "" {
		data["special_schedule"] = ln.SpecialSchedule
	}
	if ln.NumericSeconds != "" {
		data["numeric_seconds"] = ln.NumericSeconds
	}
	if ln.Minute != "" {
		data["minute"] = ln.Minute
		data["hour"] = ln.Hour
		data["day_of_month"] = ln.DayOfMonth
		data["month"] = ln.Month
		data["day_of_week"] = ln.DayOfWeek
	}
	if ln.UserField != "" {
		data["user_field"] = ln.UserField
	}
	if ln.UserGroup != "" {
		data["user_group"] = ln.UserGroup
	}
	if ln.UserLoginClass != "" {
		data["user_login_class"] = ln.UserLoginClass
	}
	if len(ln.CommandOptions) > 0 {
		data["command_options"] = ln.CommandOptions
	}
	if ln.HasPercent {
		data["command_before_percent"] = ln.CommandBeforePct
		data["stdin_payload_after_percent"] = ln.StdinAfterPct
		data["has_percent_payload"] = true
	}
	return data
}

// stripJobShapedComments drops comment text that itself parses as a cron job
// from a leading_comments slice. Such lines are surfaced as their own
// commented-out job records, so leaving them in leading_comments would
// duplicate the evidence.
func stripJobShapedComments(comments []string, isSystemCrontab bool) []string {
	if len(comments) == 0 {
		return comments
	}
	out := make([]string, 0, len(comments))
	for _, c := range comments {
		if _, ok := detectCommentedJob(c, isSystemCrontab); ok {
			continue
		}
		out = append(out, c)
	}
	return out
}

// detectCommentedJob inspects a comment's stripped text and returns a parsed
// cron line if the text looks like a job (digit, `*`, or `@` start). Used to
// surface commented-out backdoors that an attacker could toggle in/out.
func detectCommentedJob(commentText string, isSystemCrontab bool) (parsedCronLine, bool) {
	trimmed := strings.TrimLeft(commentText, " \t")
	if !isCronJobLine(trimmed) {
		return parsedCronLine{}, false
	}
	ln := parsedCronLine{Type: cronLineJob}
	parseCronJobLine(&ln, trimmed, isSystemCrontab)
	if ln.ParseError != "" || ln.Command == "" || ln.Schedule == "" {
		return parsedCronLine{}, false
	}
	return ln, true
}

func buildCommandOnlyRecord(user string, cmdCtx cronCommandContext, cmdJob cronCommandJob, matchFp string) *types.Record {
	now := time.Now().UTC()
	data := jobLineData(cmdJob.Line)
	data["source_type"] = string(cronSourceCommandOnly)
	data["record_kind"] = cronKindJob
	data["autorun"] = true
	data["line_number"] = cmdJob.Line.LineNumber
	data["raw_line"] = cmdJob.Line.RawLine
	data["username"] = user
	data["match_fingerprint"] = matchFp
	data["seen_in_file"] = false
	data["seen_in_crontab_cmd"] = true
	data["source_mismatch_reason"] = "no matching cron file entry on disk"
	data["command_output_raw"] = cmdCtx.Raw
	if cmdCtx.Invocation != "" {
		data["crontab_command_invocation"] = cmdCtx.Invocation
	}
	if len(cmdJob.EffectiveEnv) > 0 {
		data["effective_env"] = cmdJob.EffectiveEnv
	}
	if len(cmdJob.LeadingComments) > 0 {
		data["command_leading_comments"] = cmdJob.LeadingComments
	}
	return &types.Record{
		Module:        cronModuleName,
		Category:      cronCategory,
		Hostname:      cachedHostname(),
		Username:      user,
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "crontab -l invocation time (no on-disk file source)",
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// crontabRunner is overridden by tests to inject deterministic crontab output.
var crontabRunner = defaultCrontabRunner

func runCrontabCommand(ctx context.Context, user string) (string, string, error) {
	return crontabRunner(ctx, user)
}

// newCrontabCommand builds the crontab command from its fixed system path, so
// it is found when PATH is empty or lacks /usr/bin (env -i, minimal wrappers).
func newCrontabCommand(ctx context.Context, args []string) *exec.Cmd {
	return exec.CommandContext(ctx, "/usr/bin/crontab", args...)
}

// crontabCommand builds the crontab command for defaultCrontabRunner. Tests
// replace it to check that the runner uses newCrontabCommand (ACQ-8 seam).
var crontabCommand = newCrontabCommand

func defaultCrontabRunner(ctx context.Context, user string) (string, string, error) {
	args := []string{"-l"}
	invocation := "crontab -l"
	if user != "" && os.Geteuid() == 0 {
		args = []string{"-u", user, "-l"}
		invocation = fmt.Sprintf("crontab -u %s -l", user)
	}

	callCtx, cancel := context.WithTimeout(ctx, cronCommandTimeout)
	defer cancel()

	cmd := crontabCommand(callCtx, args)
	stdout, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr := string(ee.Stderr)
			if len(stderr) > cronCommandStderrCap {
				stderr = stderr[:cronCommandStderrCap]
			}
			return string(stdout), invocation, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr))
		}
		return string(stdout), invocation, err
	}
	return string(stdout), invocation, nil
}
