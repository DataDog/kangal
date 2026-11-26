// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	cronModuleName     = "cron_jobs"
	cronCategory       = "system"
	cronCommandTimeout = 5 * time.Second
)

// cronCrontabTimeout bounds one crontab -l run. Tests shorten it (ACQ-8 seam).
var cronCrontabTimeout = cronCommandTimeout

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
	// ACQ-9 allows counts, not the path lists.
	log.Debug().
		Int("user_tab_dir_count", len(targets.UserTabDirs)).
		Int("system_path_count", len(targets.SystemPaths)).
		Int("access_control_file_count", len(targets.AccessControlFiles)).
		Msg("cron_jobs: resolved sources")

	stats := &cronStats{collectedAt: time.Now().UTC(), unavailable: map[string]struct{}{}}
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      cronModuleName,
		Category:    cronCategory,
		Hostname:    cachedHostname(),
		CollectedAt: stats.collectedAt,
	}, fn)
	stats.st = st
	err := collectCron(ctx, targets, m.crontabDisabled, stats, stats.counting(st.Emit))
	stats.addTo(st)
	return st.Finish(ctx, err)
}

func collectCron(ctx context.Context, targets cronTargets, crontabDisabled bool, stats *cronStats, fn func(types.Record) error) error {
	if err := emitAccessControlFiles(ctx, targets.AccessControlFiles, stats, fn); err != nil {
		return err
	}
	bundleCount, err := emitCronTabsAndReconcile(ctx, targets, crontabDisabled, stats, fn)
	if err != nil {
		return err
	}
	log.Debug().Int("bundles_processed", bundleCount).Int("records_emitted", stats.recordsEmitted).
		Int("error_records_emitted", stats.errorRecordsEmitted).Msg("cron_jobs: finished collection")
	return nil
}

// =============================================================================
// Collection status and source errors (OUT-4, OUT-7)
// =============================================================================

// cronStats holds the counters of one run for the collection_status record.
// The Status helper owns the record and the exit-path rule (OUT-4).
type cronStats struct {
	st                      *collection.Status
	collectedAt             time.Time
	recordsEmitted          int                 // records the sink accepted before the status record
	filesEmitted            int                 // file records: cron files and access control files
	jobsEmitted             int                 // job records: active, commented-out and command-only
	errorRecordsEmitted     int                 // collection_error records
	artifactsExcluded       int                 // configured or listed paths that do not exist
	readErrors              int                 // file records with read_error
	scanUnparsed            int                 // records with scan_error; the record keeps the full raw text (R4)
	commandsAttempted       int                 // crontab -l runs
	commandsSucceeded       int                 // crontab -l runs with exit status 0, each with a crontab_output record
	commandsEmpty           int                 // crontab -l reported "no crontab for <user>"
	commandErrors           int                 // other crontab -l failures for a user whose crontab file Kangal did not read, each in source_errors["crontab"]
	commandEnrichmentFailed int                 // other crontab -l failures for a user whose crontab file Kangal read, each an enrichment issue (R20)
	outputsEmitted          int                 // crontab_output records
	unavailable             map[string]struct{} // canonical paths already counted or reported
}

// counting wraps the sink. It counts each record the sink accepts (file, job
// and crontab_output records). sourceFailure counts the collection_error
// records.
func (s *cronStats) counting(fn func(types.Record) error) func(types.Record) error {
	return func(rec types.Record) error {
		if err := fn(rec); err != nil {
			return err
		}
		s.recordsEmitted++
		kind, _ := rec.Data["record_kind"].(string)
		switch kind {
		case cronKindJob:
			s.jobsEmitted++
		case cronKindOutput:
			s.outputsEmitted++
		}
		// File records and access-control records (which have no
		// record_kind) are file evidence; only they count read and scan errors.
		isFile := kind == cronKindFile || (kind == "" && rec.Data["source_type"] == string(cronSourceAccessControl))
		if !isFile {
			return nil
		}
		s.filesEmitted++
		if text, ok := rec.Data["read_error"].(string); ok {
			// The record keeps read_error and evidence_partial (R2).
			s.readErrors++
			path, _ := rec.Data["path"].(string)
			s.st.Issue(collection.Issue{Kind: "read", Path: path, Error: text})
		}
		if _, ok := rec.Data["scan_error"]; ok {
			s.scanUnparsed++
		}
		return nil
	}
}

// sourceUnavailable records a configured or listed path that cannot be read.
// A path that does not exist is absent and only counted. Any other error is a
// failed source: st.SourceFailure writes source_errors[path] and a
// collection_error record (R1, R3). Paths with the same canonical path (macOS
// links /var/at/tabs and /usr/lib/cron/tabs to /private/var/at/tabs) count
// once, under the first path seen.
func (s *cronStats) sourceUnavailable(sourceType cronSourceType, path, stage string, err error) error {
	canon := canonicalPath(path)
	if _, seen := s.unavailable[canon]; seen {
		log.Debug().Err(err).Str("path", path).Msg("cron_jobs: source already reported through another path; skipping")
		return nil
	}
	s.unavailable[canon] = struct{}{}
	if errors.Is(err, fs.ErrNotExist) {
		s.artifactsExcluded++
		log.Debug().Err(err).Str("path", path).Msg("cron_jobs: source not present; skipping")
		return nil
	}
	log.Debug().Err(err).Str("path", path).Msg("cron_jobs: source unreadable; emitting collection_error")
	return s.sourceFailure(collection.Failure{Source: path, Path: path, Stage: stage, Err: err}, sourceType)
}

// sourceFailure records one failed source through st.Fail and counts its
// collection_error record. The record keeps the source_type of the source
// (R10).
func (s *cronStats) sourceFailure(f collection.Failure, sourceType cronSourceType) error {
	fields := maps.Clone(f.Fields)
	if fields == nil {
		fields = map[string]any{}
	}
	fields["source_type"] = string(sourceType)
	f.Fields = fields
	if err := s.st.Fail(f); err != nil {
		return err
	}
	s.recordsEmitted++
	s.errorRecordsEmitted++
	return nil
}

// addTo writes the counters of the run to the status. A read error, and a
// crontab -l error for a user whose crontab file Kangal did not read, set
// partial (U6). A crontab -l error for a user whose crontab file Kangal read
// is enrichment (R20), and a scan error keeps the raw text: both are neutral
// counts (R4).
func (s *cronStats) addTo(st *collection.Status) {
	st.Add("files_emitted", s.filesEmitted)
	st.Add("jobs_emitted", s.jobsEmitted)
	st.Add("error_records_emitted", s.errorRecordsEmitted)
	st.Add("artifacts_excluded", s.artifactsExcluded)
	st.Add("read_errors", s.readErrors)
	st.Add("scan_unparsed_count", s.scanUnparsed)
	st.Add("crontab_commands_attempted_count", s.commandsAttempted)
	st.Add("crontab_commands_succeeded_count", s.commandsSucceeded)
	st.Add("crontab_commands_empty_count", s.commandsEmpty)
	st.Add("crontab_command_errors", s.commandErrors)
	st.Add("crontab_enrichment_failed_count", s.commandEnrichmentFailed)
	st.Add("crontab_outputs_emitted", s.outputsEmitted)
}

type cronTargets struct {
	UserTabDirs        []string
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
	cronSourceSystemCrontab cronSourceType = "system_crontab"
	cronSourceAccessControl cronSourceType = "access_control"
	cronSourceCommandOnly   cronSourceType = "command_only"
	// cronSourceCrontabCommand labels a crontab_output record.
	cronSourceCrontabCommand cronSourceType = "crontab_command"
	// cronSourceAccountLookup labels the collection_error of a failed
	// lookup of the account that runs Kangal.
	cronSourceAccountLookup cronSourceType = "account_lookup"
)

// Values written to the data.record_kind field.
const (
	cronKindFile   = "file"
	cronKindJob    = "job"
	cronKindOutput = "crontab_output"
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
// a six-field grammar with a user token. Lines have no length limit. The
// returned error is set only on a read error; callers surface it on the file
// record so analysts can tell parsing was incomplete.
func parseCronContent(content string, isSystemCrontab bool) ([]parsedCronLine, error) {
	var out []parsedCronLine
	var leading []string

	scanner := newCronLineReader(content)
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
			userToken, after := splitUserToken(remainder)
			if userToken == "" {
				line.ParseError = "missing user field in system crontab special line"
				return
			}
			line.UserField = userToken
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
		userToken, after := splitUserToken(remainder)
		if userToken == "" {
			line.ParseError = "missing user field in system crontab line"
			return
		}
		line.UserField = userToken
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
// remainder and returns the rest. Empty string for userToken means no token found.
func splitUserToken(remainder string) (string, string) {
	if remainder == "" {
		return "", ""
	}
	idx := strings.IndexAny(remainder, " \t")
	if idx == -1 {
		return remainder, ""
	}
	userToken := remainder[:idx]
	rest := strings.TrimLeft(remainder[idx:], " \t")
	return userToken, rest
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

func emitAccessControlFiles(ctx context.Context, files []string, stats *cronStats, fn func(types.Record) error) error {
	for _, path := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fi, err := os.Lstat(path)
		if err != nil {
			if err := stats.sourceUnavailable(cronSourceAccessControl, path, "lstat", err); err != nil {
				return err
			}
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
			data["evidence_partial"] = true
		} else {
			data["content_raw"] = string(content)
			data["sha1"] = sha1Sum(content)
			if fi.Mode().IsRegular() {
				// The read follows a link, so only a regular file has
				// the hash of the file that the object describes.
				setFileObjectSHA1(data, "file", data["sha1"].(string))
			}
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
			Collected:     stats.collectedAt,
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
	scanner := newCronLineReader(content)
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
func emitCronTabsAndReconcile(ctx context.Context, t cronTargets, crontabDisabled bool, stats *cronStats, fn func(types.Record) error) (int, error) {
	// Bundles are keyed by the canonical directory, the file name and the
	// source type. A linked directory (/var/at/tabs) gives one record per
	// file, a link inside a source (tabs/bob -> alice) keeps its own name,
	// and a file linked from two sources keeps a record for each source.
	bundles := map[string]*fileBundle{}

	addFile := func(path string, source cronSourceType, username string, isSystemCrontab bool) error {
		canon := filepath.Join(canonicalPath(filepath.Dir(path)), filepath.Base(path)) + "\x00" + string(source)
		if _, ok := bundles[canon]; ok {
			return nil
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return stats.sourceUnavailable(source, path, "lstat", err)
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
			return nil
		}
		bundle.content = content

		lines, scanErr := parseCronContent(string(content), isSystemCrontab)
		if scanErr != nil {
			log.Debug().Err(scanErr).Str("path", path).Msg("cron_jobs: scanner aborted; surfacing scan_error on file record")
			bundle.scanError = scanErr.Error()
		}
		for _, ln := range lines {
			lineUser := username
			if isSystemCrontab && ln.Type == cronLineJob && ln.UserField != "" {
				lineUser = ln.UserField
			}
			var daemonStatus *statusInfo
			if source == cronSourceSystemCrontab {
				daemonStatus = bundle.daemonStatus
			}
			bundle.entries = append(bundle.entries, fileEntry{
				Line:         ln,
				Source:       source,
				SourcePath:   path,
				Username:     lineUser,
				Meta:         meta,
				DaemonStatus: daemonStatus,
			})
		}
		bundles[canon] = bundle
		return nil
	}

	// User tab directories: filename is the username.
	for _, dir := range t.UserTabDirs {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			if err := stats.sourceUnavailable(cronSourceUserTab, dir, "read_dir", err); err != nil {
				return 0, err
			}
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			if err := addFile(filepath.Join(dir, ent.Name()), cronSourceUserTab, ent.Name(), false); err != nil {
				return 0, err
			}
		}
	}

	// System crontab paths: each path is a file or directory of files.
	for _, p := range t.SystemPaths {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		fi, err := os.Lstat(p)
		if err != nil {
			if err := stats.sourceUnavailable(cronSourceSystemCrontab, p, "lstat", err); err != nil {
				return 0, err
			}
			continue
		}
		if !fi.IsDir() {
			if err := addFile(p, cronSourceSystemCrontab, "", true); err != nil {
				return 0, err
			}
			continue
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			if err := stats.sourceUnavailable(cronSourceSystemCrontab, p, "read_dir", err); err != nil {
				return 0, err
			}
			continue
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			if err := addFile(filepath.Join(p, e.Name()), cronSourceSystemCrontab, "", true); err != nil {
				return 0, err
			}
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

	// Run `crontab -l` per user when not disabled. Parse the complete command
	// output so matched file-backed jobs can be enriched with runtime context,
	// while command-only jobs retain the full command output as their only
	// available evidence. Failed invocations are tracked separately so file
	// job records can carry crontab_command_error instead of the misleading
	// source_mismatch_reason.
	cmdContextsByUser := map[string]cronCommandContext{}
	cmdErrorsByUser := map[string]cronCommandError{}
	if !crontabDisabled {
		// Build user list for command reconciliation.
		users, lookupErr := collectReconcileUsers(bundles)
		if lookupErr != nil {
			if err := emitCronAccountLookupError(stats, users, lookupErr); err != nil {
				return 0, err
			}
		}
		for _, username := range users {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			stats.commandsAttempted++
			run, runErr := runCrontabCommand(ctx, username)
			out, invocation := run.Stdout, run.Invocation
			if runErr != nil {
				// A run that the cancellation stopped is not a source
				// failure (R12): Finish records the cancel cause.
				if collection.CancelledFailure(ctx, runErr) {
					return 0, context.Cause(ctx)
				}
				// Log only the exec error: the full text quotes stderr, which
				// belongs in the records (ACQ-9).
				log.Debug().Err(cronExecError(runErr)).Str("user", username).Bool("has_output", out != "").Msg("cron_jobs: crontab -l failed; recording the error")
				if isCronNoCrontab(runErr) {
					// The user has no crontab: an absent source, not a failure.
					cmdErrorsByUser[username] = cronCommandError{Invocation: invocation, Err: runErr.Error()}
					stats.commandsEmpty++
					continue
				}
				if userCrontabRead(bundles, username) {
					// Kangal read the user's crontab file, so crontab -l only
					// adds context to records already collected: the failure
					// is an enrichment issue and does not set partial (R20).
					stats.commandEnrichmentFailed++
					stats.st.Issue(collection.Issue{Kind: cronEnrichmentIssueKind, Path: invocation, Error: runErr.Error(), Account: username})
					if out == "" {
						cmdErrorsByUser[username] = cronCommandError{Invocation: invocation, Err: runErr.Error()}
						if run.Stderr != "" {
							if err := fn(buildCrontabOutputRecord(stats.collectedAt, username, run, runErr, nil)); err != nil {
								return 0, err
							}
						}
						continue
					}
				} else {
					stats.commandErrors++
				}
				if out == "" {
					// No usable output: the source failed (R2). An output
					// record keeps a non-empty stderr (OUT-6).
					cmdErrorsByUser[username] = cronCommandError{Invocation: invocation, Err: runErr.Error()}
					if run.Stderr != "" {
						if err := fn(buildCrontabOutputRecord(stats.collectedAt, username, run, runErr, nil)); err != nil {
							return 0, err
						}
					}
					// The record names the account whose crontab failed (R10).
					failure := collection.Failure{Source: "crontab", Stage: invocation, Err: runErr, Username: username, Fields: map[string]any{"username": username}}
					if err := stats.sourceFailure(failure, cronSourceCrontabCommand); err != nil {
						return 0, err
					}
					continue
				}
				// The command failed but printed output: Kangal keeps and
				// parses it, and the failure goes to source_errors only (R2),
				// unless it is an enrichment failure.
				if !userCrontabRead(bundles, username) {
					stats.st.SourceError("crontab", invocation+": "+runErr.Error())
				}
			} else {
				stats.commandsSucceeded++
			}
			cmdCtx, scanErr := parseCronCommandOutput(out, invocation)
			if runErr != nil {
				cmdCtx.RunError = runErr.Error()
			}
			if scanErr != nil {
				// The command ran, but Kangal could not read all of its output.
				// The crontab_output record keeps the full output (R4).
				cmdCtx.ScanError = scanErr.Error()
				stats.scanUnparsed++
			}
			if err := fn(buildCrontabOutputRecord(stats.collectedAt, username, run, runErr, scanErr)); err != nil {
				return 0, err
			}
			cmdContextsByUser[username] = cmdCtx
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
				outputIncomplete := false
				var cmdJob *cronCommandJob
				var cmdErr *cronCommandError
				if entry.Source != cronSourceSystemCrontab {
					fp = jobFingerprint(entry.Line)
					if cmdCtx, ok := cmdContextsByUser[entry.Username]; ok {
						invocation = cmdCtx.Invocation
						outputIncomplete = cmdCtx.ScanError != ""
						if cmdCtx.RunError != "" {
							// The output of a failed run can be incomplete.
							cmdErr = &cronCommandError{Invocation: cmdCtx.Invocation, Err: cmdCtx.RunError}
						}
						// Each file job consumes one output line with its fingerprint.
						if found := cmdCtx.Jobs[fp]; len(found) > 0 {
							seenInCmd = true
							cmdJob = &found[0]
							if len(found) == 1 {
								delete(cmdCtx.Jobs, fp)
							} else {
								cmdCtx.Jobs[fp] = found[1:]
							}
						}
					} else if e, ok := cmdErrorsByUser[entry.Username]; ok {
						cmdErr = &e
					}
				}
				if rec := buildJobRecord(stats.collectedAt, entry, seenInCmd, outputIncomplete, fp, invocation, cmdJob, cmdErr); rec != nil {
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
				if rec := buildCommentedJobRecord(stats.collectedAt, entry, parsed); rec != nil {
					jobRecords = append(jobRecords, *rec)
				}
			}
		}

		if rec := buildFileRecord(stats.collectedAt, bundle, activeJobs, commentedJobs); rec != nil {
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
	for _, username := range sortedKeys(cmdContextsByUser) {
		cmdCtx := cmdContextsByUser[username]
		if len(cmdCtx.Jobs) == 0 {
			continue
		}
		for _, fp := range sortedKeys(cmdCtx.Jobs) {
			for _, cmdJob := range cmdCtx.Jobs[fp] {
				rec := buildCommandOnlyRecord(stats.collectedAt, username, cmdCtx, cmdJob, fp)
				if rec == nil {
					continue
				}
				if err := fn(*rec); err != nil {
					return 0, err
				}
			}
		}
	}

	return len(bundles), nil
}

// cronEnrichmentIssueKind is the issue kind of a failed crontab -l run for a
// user whose crontab file Kangal read. The file record keeps the evidence, so
// the issue loses no evidence (R20).
const cronEnrichmentIssueKind = "enrichment"

// userCrontabRead reports whether Kangal read the crontab file of username
// in a user tab directory. Then crontab -l is enrichment, not the only
// evidence of the user's jobs.
func userCrontabRead(bundles map[string]*fileBundle, username string) bool {
	for _, b := range bundles {
		if b.source == cronSourceUserTab && b.username == username && b.readError == "" {
			return true
		}
	}
	return false
}

// collectReconcileUsers returns the users for crontab -l. As a normal user,
// it also returns the account lookup error, with the uid fallback name as the
// one user.
func collectReconcileUsers(bundles map[string]*fileBundle) ([]string, error) {
	// crontab(1) on macOS only honors `-u <user>` for root callers. Running
	// `crontab -l` as a non-root user always returns that user's own crontab
	// regardless of the requested user, so attempting per-user iteration would
	// produce duplicated, mis-attributed runtime evidence. Restrict the
	// reconciliation set to the current user when we are not root.
	if os.Geteuid() != 0 {
		username, err := currentUsername()
		return []string{username}, err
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
	return out, nil
}

// emitCronAccountLookupError emits the collection_error for a failed lookup of
// the account that runs Kangal. crontab -l still runs, without -u, and the
// fallback name labels its records. The error text holds the uid and the
// fallback name (R1).
func emitCronAccountLookupError(stats *cronStats, users []string, lookupErr error) error {
	fallback := ""
	if len(users) > 0 {
		fallback = users[0]
	}
	err := fmt.Errorf("uid %d, fallback name %q: %w", os.Getuid(), fallback, lookupErr)
	return stats.sourceFailure(collection.Failure{Source: "user.Current", Stage: "lookup", Err: err, Fields: map[string]any{"uid": os.Getuid(), "fallback_name": fallback}}, cronSourceAccountLookup)
}

// cronCurrentUser returns the account that runs Kangal. Tests replace it
// (ACQ-8 seam).
var cronCurrentUser = user.Current

// currentUsername returns the name of the account that runs Kangal. Kangal gets
// the account name from the account database. This is the account that
// `crontab -l` reads without -u. It never reads USER or LOGNAME, which the
// caller's shell controls (pitfall C1). If the lookup fails or returns no
// name, it returns "uid:<n>" with the real uid and the error. Then
// `crontab -l` still runs, its records keep a label, and the caller reports
// the error (OUT-7).
func currentUsername() (string, error) {
	u, err := cronCurrentUser()
	if err == nil && u.Username != "" {
		return u.Username, nil
	}
	if err == nil {
		err = errCronEmptyUsername
	}
	fallback := fmt.Sprintf("uid:%d", os.Getuid())
	log.Debug().Err(err).Str("user", fallback).Msg("cron_jobs: cannot get the name of the account that runs Kangal; using the uid as the name")
	return fallback, err
}

// errCronEmptyUsername reports an account lookup that returned no name.
var errCronEmptyUsername = errors.New("account database returned an empty user name")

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
	ScanError  string // set when Kangal could not parse the output to the end
	// RunError is the error of a crontab -l run that failed but printed
	// output. Kangal parses that output, but it can be incomplete.
	RunError string
	// Jobs maps a fingerprint to every output line with it, in output order.
	// Identical lines are separate jobs for cron.
	Jobs map[string][]cronCommandJob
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

// parseCronCommandOutput parses crontab -l output. Lines have no length
// limit. On a read error, it returns the jobs read before it and the error.
func parseCronCommandOutput(out, invocation string) (cronCommandContext, error) {
	ctx := cronCommandContext{
		Raw:        out,
		Invocation: invocation,
		Jobs:       make(map[string][]cronCommandJob),
	}
	effectiveEnv := map[string]string{}
	var leading []string
	scanner := newCronLineReader(out)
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
			fp := jobFingerprint(ln)
			ctx.Jobs[fp] = append(ctx.Jobs[fp], cronCommandJob{
				Line:            ln,
				EffectiveEnv:    cloneStringMap(effectiveEnv),
				LeadingComments: append([]string(nil), ln.LeadingComments...),
			})
			leading = nil
			continue
		}
		leading = nil
	}
	if err := scanner.Err(); err != nil {
		log.Debug().Err(err).Msg("cron_jobs: read error in crontab -l output")
		return ctx, err
	}
	return ctx, nil
}

// cronContentReader returns the reader for cron text that is already in
// memory. Tests replace it to inject a read error (ACQ-8 seam).
var cronContentReader = func(content string) io.Reader { return strings.NewReader(content) }

// cronLineReader reads lines with no length limit, so a long line never stops
// parsing. Like bufio.ScanLines, it drops the line end ("\n" or "\r\n") and
// gives no empty line after a final newline. Err returns a read error other
// than io.EOF.
type cronLineReader struct {
	r    *bufio.Reader
	line string
	err  error
	done bool
}

func newCronLineReader(content string) *cronLineReader {
	return &cronLineReader{r: bufio.NewReader(cronContentReader(content))}
}

func (l *cronLineReader) Scan() bool {
	if l.done {
		return false
	}
	line, err := l.r.ReadString('\n')
	if err != nil {
		l.done = true
		if !errors.Is(err, io.EOF) {
			l.err = err
		}
		if line == "" {
			return false
		}
	}
	line = strings.TrimSuffix(line, "\n")
	l.line = strings.TrimSuffix(line, "\r")
	return true
}

func (l *cronLineReader) Text() string { return l.line }

func (l *cronLineReader) Err() error { return l.err }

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

func buildFileRecord(collectedAt time.Time, bundle *fileBundle, activeJobs, commentedJobs int) *types.Record {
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
		data["evidence_partial"] = true
	} else {
		data["content_raw"] = string(bundle.content)
		data["sha1"] = sha1Sum(bundle.content)
		if bundle.meta.info != nil && bundle.meta.info.Mode().IsRegular() {
			// The read follows a link, so only a regular file has the
			// hash of the file that the object describes.
			setFileObjectSHA1(data, "file", data["sha1"].(string))
		}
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
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    bundle.sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// buildJobRecord builds the record for one active file job. outputIncomplete
// is true when Kangal could not parse the user's crontab -l output to the end.
func buildJobRecord(collectedAt time.Time, entry *fileEntry, seenInCmd, outputIncomplete bool, matchFp, invocation string, cmdJob *cronCommandJob, cmdErr *cronCommandError) *types.Record {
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
			switch {
			case seenInCmd:
			case outputIncomplete:
				// The job can be in the part of the output after the stop point.
				data["source_mismatch_reason"] = "crontab -l output incomplete; no matching entry in the parsed part"
			default:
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
		Collected:     collectedAt,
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
func buildCommentedJobRecord(collectedAt time.Time, entry *fileEntry, parsed parsedCronLine) *types.Record {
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
		Collected:     collectedAt,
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

// buildCommandOnlyRecord builds the record for a crontab -l job with no file
// match. The output has no source timestamp, so the record uses the run's
// collection time (OUT-2).
func buildCommandOnlyRecord(collectedAt time.Time, username string, cmdCtx cronCommandContext, cmdJob cronCommandJob, matchFp string) *types.Record {
	data := jobLineData(cmdJob.Line)
	data["source_type"] = string(cronSourceCommandOnly)
	data["record_kind"] = cronKindJob
	data["autorun"] = true
	data["line_number"] = cmdJob.Line.LineNumber
	data["raw_line"] = cmdJob.Line.RawLine
	data["username"] = username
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
	if cmdCtx.ScanError != "" {
		// The job comes from the part of the output before the stop point.
		data["scan_error"] = cmdCtx.ScanError
		data["evidence_partial"] = true
	}
	if cmdCtx.RunError != "" {
		// The job comes from the output of a run that failed.
		data["crontab_command_error"] = cmdCtx.RunError
		data["evidence_partial"] = true
	}
	return &types.Record{
		Module:        cronModuleName,
		Category:      cronCategory,
		Hostname:      cachedHostname(),
		Username:      username,
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: cronOutputTimeDesc,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// cronOutputFields keeps the full crontab -l output in the OUT-6 form:
// base64, SHA-1 and length always, and the printable text when it is valid
// UTF-8. The writer chunks a large record; Kangal does not cap the output.
func cronOutputFields(out string) map[string]any { return cronBytesFields("command_output", out) }

// cronBytesFields keeps one full command stream in the OUT-6 form under the
// field name: <name>_base64, <name>_sha1 and <name>_original_length, and
// <name>_raw (the module's printable form) when the bytes are valid UTF-8.
func cronBytesFields(name, value string) map[string]any {
	fields := map[string]any{
		name + "_base64":          base64.StdEncoding.EncodeToString([]byte(value)),
		name + "_sha1":            sha1Sum([]byte(value)),
		name + "_original_length": len(value),
	}
	if utf8.ValidString(value) {
		fields[name+"_raw"] = value
	}
	return fields
}

// cronOutputTimeDesc labels the time of records from crontab -l output.
const cronOutputTimeDesc = "collection_time (crontab -l output has no source timestamp)"

// buildCrontabOutputRecord builds the crontab_output record for one crontab -l
// run. A non-empty stderr is kept too. runErr is the error of a run that
// failed (crontab_command_error). scanErr is the error that stopped the parse
// of the output (scan_error); the record keeps the full output.
func buildCrontabOutputRecord(collectedAt time.Time, username string, run cronCommandRun, runErr, scanErr error) types.Record {
	invocation := run.Invocation
	data := cronOutputFields(run.Stdout)
	if run.Stderr != "" {
		maps.Copy(data, cronBytesFields("command_stderr", run.Stderr))
	}
	if runErr != nil {
		data["crontab_command_error"] = runErr.Error()
	}
	if scanErr != nil {
		data["scan_error"] = scanErr.Error()
	}
	data["record_kind"] = cronKindOutput
	data["source_type"] = string(cronSourceCrontabCommand)
	data["username"] = username
	data["crontab_command_invocation"] = invocation
	return types.Record{
		Module:        cronModuleName,
		Category:      cronCategory,
		Hostname:      cachedHostname(),
		Username:      username,
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: cronOutputTimeDesc,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// errCronNoCrontab marks a crontab -l run that found no crontab for the user.
var errCronNoCrontab = errors.New("no crontab for user")

// cronNoCrontabError keeps the text of the crontab -l failure and matches
// errCronNoCrontab with errors.Is.
type cronNoCrontabError struct{ err error }

func (e cronNoCrontabError) Error() string   { return e.err.Error() }
func (e cronNoCrontabError) Unwrap() []error { return []error{errCronNoCrontab, e.err} }

// isCronNoCrontab reports whether crontab -l found no crontab for the user.
func isCronNoCrontab(err error) bool { return errors.Is(err, errCronNoCrontab) }

// cronCommandRun is the result of one crontab -l run. Stdout and Stderr are
// kept in full, also when the run fails.
type cronCommandRun struct {
	Stdout     string
	Stderr     string
	Invocation string
}

// crontabRunner is overridden by tests to inject deterministic crontab output.
var crontabRunner = defaultCrontabRunner

func runCrontabCommand(ctx context.Context, username string) (cronCommandRun, error) {
	return crontabRunner(ctx, username)
}

// cronExecError returns the exec error without the stderr text, for logs.
func cronExecError(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee
	}
	return err
}

// cronCommandWaitDelay bounds the wait for the crontab command's pipes after
// it is killed (BOUNDS).
const cronCommandWaitDelay = 5 * time.Second

// newCrontabCommand builds the crontab command from its fixed system path, so
// it is found when PATH is empty or lacks /usr/bin (env -i, minimal wrappers).
func newCrontabCommand(ctx context.Context, args []string) *exec.Cmd {
	return exec.CommandContext(ctx, "/usr/bin/crontab", args...)
}

// crontabCommand builds the crontab command for defaultCrontabRunner. Tests
// replace it to check that the runner uses newCrontabCommand (ACQ-8 seam).
var crontabCommand = newCrontabCommand

func defaultCrontabRunner(ctx context.Context, username string) (cronCommandRun, error) {
	args := []string{"-l"}
	invocation := "crontab -l"
	if username != "" && os.Geteuid() == 0 {
		args = []string{"-u", username, "-l"}
		invocation = fmt.Sprintf("crontab -u %s -l", username)
	}

	callCtx, cancel := context.WithTimeout(ctx, cronCrontabTimeout)
	defer cancel()

	cmd := crontabCommand(callCtx, args)
	cmd.WaitDelay = cronCommandWaitDelay
	// Capture stderr in full: Output keeps only part of a large stderr.
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	stdout, err := cmd.Output()
	run := cronCommandRun{Stdout: string(stdout), Stderr: stderrBuf.String(), Invocation: invocation}
	if err != nil && ctx.Err() == nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("%w (timed out after %s: %w)", err, cronCrontabTimeout, context.DeadlineExceeded)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr := strings.TrimSpace(run.Stderr)
			runErr := err
			if stderr != "" {
				runErr = fmt.Errorf("%w: %s", err, stderr)
			}
			// crontab(1) prints "crontab: no crontab for <user>" and exits 1
			// when the user has no crontab.
			if ee.ExitCode() == 1 && strings.HasPrefix(stderr, "crontab: no crontab for ") {
				runErr = cronNoCrontabError{err: runErr}
			}
			return run, runErr
		}
		return run, err
	}
	return run, nil
}
