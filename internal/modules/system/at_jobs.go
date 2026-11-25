// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	atModuleName           = "at_jobs"
	atCategory             = "system"
	atCommandTimeout       = 5 * time.Second
	atCommandStderrCap     = 4 * 1024
	atCommandStdoutCap     = 256 * 1024
	atAtrunLabel           = "system/com.apple.atrun"
	atAtrunPlistPath       = "/System/Library/LaunchDaemons/com.apple.atrun.plist"
	atOverridePlistPath    = "/Library/LaunchDaemons/com.apple.atrun.plist"
	maxAtJobFileBytes      = 4 * 1024 * 1024
	maxAtOutputSpoolBytes  = 256 * 1024
	atFilenameCanonicalLen = 14 // queue + 5 hex job id + 8 hex schedule (Apple at.c/atrun.c)
)

type atJobsModule struct {
	atrunResolver   func(context.Context) *atDaemonStatus
	targetsResolver func() atTargets
	atqRunner       func(context.Context) (string, string, error)
	atcRunner       func(context.Context, string) (string, string, error)
	atrunPlistPath  string
	// atqDisabled and atCDisabled let tests skip host commands. Production
	// always runs both.
	atqDisabled bool
	atCDisabled bool
}

func newAtJobsModule() atJobsModule {
	return atJobsModule{
		atqRunner:      defaultAtqRunner,
		atcRunner:      defaultAtcRunner,
		atrunPlistPath: atAtrunPlistPath,
	}
}

func (atJobsModule) Name() string { return atModuleName }

func (atJobsModule) Description() string {
	return "Enumerate macOS at(1) scheduled jobs: spool files, at.allow/deny, atq output, and atrun daemon status."
}

func (atJobsModule) Category() string { return atCategory }

func (atJobsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(newAtJobsModule()) }

// Compile-time interface verification.
var _ registry.Module = atJobsModule{}

// Stream emits the at(1) records, the atrun_daemon record and one
// collection_status record. The status record comes from st.Finish on every
// exit path.
func (m atJobsModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      atModuleName,
		Category:    atCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, fn)
	return st.Finish(ctx, m.stream(ctx, st, collectedAt))
}

func (m atJobsModule) stream(ctx context.Context, st *collection.Status, collectedAt time.Time) error {
	log.Debug().
		Msg("at_jobs: starting collection")
	if err := ctx.Err(); err != nil {
		return err
	}

	targets := m.resolveTargets()
	log.Debug().
		Strs("jobs_dirs", targets.JobsDirs).
		Strs("access_control_files", targets.AccessControlFiles).
		Bool("command_disabled", m.atqDisabled).
		Bool("at_c_disabled", m.atCDisabled).
		Msg("at_jobs: resolved sources")

	daemonStatus := m.resolveAtrun(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := emitAtDaemonFailures(st, daemonStatus); err != nil {
		return err
	}

	if err := streamAtACL(ctx, st, targets.AccessControlFiles, collectedAt); err != nil {
		return err
	}

	jobCount, atqRes, err := m.streamAtJobs(ctx, st, targets, daemonStatus, collectedAt)
	if err != nil {
		return err
	}

	spoolCount, err := streamAtOutputSpool(ctx, st, targets.SpoolDirs, collectedAt)
	if err != nil {
		return err
	}

	if err := emitAtqOutcome(ctx, st, &atqRes); err != nil {
		return err
	}
	rec := buildAtDaemonRecord(daemonStatus, collectedAt, m.effectiveAtrunPlistPath(), m.atqDisabled, &atqRes)
	if err := st.Emit(rec); err != nil {
		return err
	}

	log.Debug().
		Int("job_records_processed", jobCount).
		Int("output_spool_records_processed", spoolCount).
		Msg("at_jobs: finished collection")
	return nil
}

// emitAtDaemonFailures records each atrun daemon source that failed: the
// atrun plist, the override plist and `launchctl print-disabled system`. A
// failed `launchctl print` is not a failure: launchd does not know the job
// when atrun is not loaded, and the at_daemon map keeps the error text. An
// atrun plist that does not decode but whose bytes the record keeps is not a
// failure either (R4): it counts in atrun_plist_unparsed_count.
func emitAtDaemonFailures(st *collection.Status, daemon *atDaemonStatus) error {
	if daemon == nil {
		return nil
	}
	if ev := daemon.PlistReadEvidence; ev != nil {
		if daemon.plistLost() {
			path, _ := ev["path"].(string)
			text, _ := ev["parse_error"].(string)
			if err := st.SourceFailure(cmp.Or(path, atAtrunPlistPath), path, "read", errors.New(text)); err != nil {
				return err
			}
		} else {
			st.Add("atrun_plist_unparsed_count", 1)
		}
	}
	if daemon.OverridePlistErr != "" {
		if err := st.SourceFailure(atOverridePlistPath, atOverridePlistPath, "stat", errors.New(daemon.OverridePlistErr)); err != nil {
			return err
		}
	}
	if daemon.printDisabledErr != "" {
		return st.SourceFailure("launchctl", "", "print-disabled system", errors.New(daemon.printDisabledErr))
	}
	return nil
}

// emitAtqOutcome records a failed atq command under source_errors["atq"],
// and a cut atq output as an issue. A failed atq with no usable output also
// gets a collection_error record. A failed atq that printed job lines gets
// only the source_errors entry, because the module parses those lines (R2).
// An atq run that the cancellation stopped is not a source failure (R12):
// Finish records the cancel cause.
func emitAtqOutcome(ctx context.Context, st *collection.Status, atqRes *atqResult) error {
	if atqRes == nil || !atqRes.Attempted {
		return nil
	}
	if len(atqRes.Raw) > atCommandStdoutCap {
		st.Issue(collection.Issue{Kind: "output_truncated", Path: cmp.Or(atqRes.Invocation, "atq"),
			Error: fmt.Sprintf("atq output is larger than %d bytes; the atrun_daemon record keeps the first %d bytes", atCommandStdoutCap, atCommandStdoutCap)})
	}
	if atqRes.Err == "" || collection.CancelledFailure(ctx, errors.New(atqRes.Err)) {
		return nil
	}
	if strings.TrimSpace(atqRes.Raw) != "" {
		st.SourceError("atq", "run: "+atqRes.Err)
		return nil
	}
	return st.SourceFailure("atq", "", "run", errors.New(atqRes.Err))
}

func (m atJobsModule) resolveAtrun(ctx context.Context) *atDaemonStatus {
	if m.atrunResolver != nil {
		return m.atrunResolver(ctx)
	}
	return m.resolveAtrunDaemonStatus(ctx)
}

func (m atJobsModule) resolveTargets() atTargets {
	if m.targetsResolver != nil {
		return m.targetsResolver()
	}
	return resolveAtTargets()
}

type atTargets struct {
	JobsDirs           []string
	SpoolDirs          []string
	AccessControlFiles []string
}

// resolveAtTargets returns the real job spool, output spool, and access-control
// paths. Tests replace it through atJobsModule.targetsResolver.
func resolveAtTargets() atTargets {
	return atTargets{
		JobsDirs: []string{
			"/private/var/at/jobs",
			"/var/at/jobs",
			"/usr/lib/cron/jobs",
		},
		SpoolDirs: []string{
			"/private/var/at/spool",
			"/var/at/spool",
			"/usr/lib/cron/spool",
		},
		AccessControlFiles: []string{
			"/private/var/at/at.deny",
			"/usr/lib/cron/at.allow",
			"/usr/lib/cron/at.deny",
		},
	}
}

type atSourceType string

const (
	atSourceJobFile         atSourceType = "job_file"
	atSourceAccessControl   atSourceType = "access_control"
	atSourceCommandOnly     atSourceType = "command_only"
	atSourceOutputSpool     atSourceType = "output_spool"
	atSourceJobSpoolControl atSourceType = "job_spool_control"
	atSourceAtrunDaemon     atSourceType = "atrun_daemon"
)

const (
	atKindFile        = "file"
	atKindJob         = "job"
	atKindAtrunDaemon = "atrun_daemon"
)

// atFilename decodes Apple/macOS at spool filenames such as a0001a019bdcd2:
// queue letter + up-to-5-hex-digit job id + 8-hex-digit schedule (minutes since epoch).
type atFilename struct {
	Queue               string
	JobIDHex            string
	JobID               int64
	ScheduledMinutes    uint64
	ScheduledMinutesHex string
	ScheduledTime       time.Time
	Canonical           bool
	ParseMode           string
	TrailingSuffix      string
	Err                 string
}

// atBody captures structured fields from the at-generated shell wrapper.
type atBody struct {
	ContentRaw  string
	UID         string
	GID         string
	MailTo      string
	MailOnEmpty bool
	Umask       string
	EnvExports  map[string]string
	Shell       string
	Command     string
	Commands    []string
	Err         string
}

type atqLine struct {
	RunAt              string
	Queue              string
	AtqQueue           string
	User               string
	JobID              string
	JobIDDecimal       int64
	SpoolFilename      string
	Status             string
	RawLine            string
	Err                string
	CandidateFileCount int
	MatchIssue         string
}

type atFileEntry struct {
	Filename          atFilename
	Body              atBody
	SourcePath        string
	Meta              fileMetadata
	FileInfo          os.FileInfo
	Content           []byte
	ReadError         string
	ReadFailed        bool // the read failed; a symbolic link is not a failure
	IsSymlink         bool
	LinkCount         uint64
	ExecutionEligible bool
	IntegrityIssues   []string
	// ContentMatchesStat is true when the descriptor that Kangal read has
	// the identity of the Lstat in Meta (no open integrity issue).
	ContentMatchesStat bool
}

// streamAtACL emits one file record per at.allow/at.deny artifact.
func streamAtACL(ctx context.Context, st *collection.Status, files []string, collectedAt time.Time) error {
	seen := map[string]struct{}{}
	st.Add("access_control_files_emitted", 0)
	for _, path := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		fi, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			st.Add("artifacts_excluded", 1)
			log.Debug().Str("path", path).Msg("at_jobs: access control file absent; skipping")
			continue
		}
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("at_jobs: access control file unreadable; skipping")
			if err := st.SourceFailure(path, path, "lstat", err); err != nil {
				return err
			}
			continue
		}
		dedupeKey := canonicalPath(path)
		if fi.Mode()&os.ModeSymlink != 0 {
			// Symlink ACL paths are distinct evidence; do not collapse onto target canonical path.
			dedupeKey = filepath.Clean(path)
		}
		if _, ok := seen[dedupeKey]; ok {
			continue
		}
		seen[dedupeKey] = struct{}{}

		canon := dedupeKey
		meta := buildFileMetadata(path, fi)
		eventTime, eventDesc := meta.eventTime()
		policy := strings.ToLower(filepath.Base(path))

		data := map[string]any{
			"source_type":           string(atSourceAccessControl),
			"record_kind":           atKindFile,
			"path":                  path,
			"canonical_source_path": canon,
			"policy":                policy,
			"file":                  meta.toMap(),
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			// Collect symlink metadata only; do not follow to target content.
			data["read_error"] = "access control file is a symbolic link; content not read"
			atAppendIntegrityIssues(data, []string{"symbolic_link"})
		} else {
			content, openIssues, err := readAtJobFileNoFollow(path, fi, maxAtJobFileBytes)
			atAppendIntegrityIssues(data, openIssues)
			if err != nil {
				log.Debug().Err(err).Str("path", path).Msg("at_jobs: access control file content unreadable; emitting partial record")
				data["read_error"] = err.Error()
				data["evidence_partial"] = true
				atAddReadError(st, path, err)
			} else {
				data["content_raw"] = string(content)
				data["sha1"] = sha1Sum(content)
				if len(openIssues) == 0 {
					setFileObjectSHA1(data, "file", data["sha1"].(string))
				}
				data["users"] = parseAtAccessControlUsers(string(content))
			}
		}

		rec := types.Record{
			Module:        atModuleName,
			Category:      atCategory,
			Hostname:      meta.Hostname,
			Username:      meta.OwnerUser,
			Collected:     collectedAt,
			EventTime:     eventTime,
			EventTimeDesc: eventDesc,
			SourcePath:    path,
			Tool:          "kangal",
			ToolVersion:   types.Version,
			Data:          data,
		}
		if err := st.Emit(rec); err != nil {
			return err
		}
		st.Add("access_control_files_emitted", 1)
	}
	return nil
}

// atAddReadError records one file whose content read failed (R2). The
// caller keeps the file record with read_error and evidence_partial true.
func atAddReadError(st *collection.Status, path string, err error) {
	st.Add("read_errors", 1)
	st.Issue(collection.Issue{Kind: "read", Path: path, Error: err.Error()})
}

// parseAtAccessControlUsers mirrors Apple at(1) semantics: user entries must start
// at column 0 and end at newline, with no surrounding whitespace.
func parseAtAccessControlUsers(content string) []string {
	var users []string
	start := 0
	for i := 0; i < len(content); i++ {
		if content[i] != '\n' {
			continue
		}
		line := content[start:i]
		if line == "" || strings.HasPrefix(line, "#") {
			start = i + 1
			continue
		}
		if usernameRe.MatchString(line) {
			users = append(users, line)
		}
		start = i + 1
	}
	return users
}

func emitJobSpoolControlFile(ctx context.Context, st *collection.Status, path string, collectedAt time.Time) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	fi, err := os.Lstat(path)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("at_jobs: job spool control file unreadable; skipping")
		return st.SourceFailure(path, path, "lstat", err)
	}
	meta := buildFileMetadata(path, fi)
	eventTime, eventDesc := meta.eventTime()
	base := filepath.Base(path)
	data := map[string]any{
		"source_type":           string(atSourceJobSpoolControl),
		"record_kind":           atKindFile,
		"path":                  path,
		"canonical_source_path": atCanonicalSourcePath(path, fi),
		"control_name":          base,
		"file":                  atJobFileMetadataMap(&atFileEntry{Meta: meta, FileInfo: fi, LinkCount: fileNlink(fi), IsSymlink: fi.Mode()&os.ModeSymlink != 0}),
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		data["read_error"] = "job spool control file is a symbolic link; content not read"
		atAppendIntegrityIssues(data, []string{"symbolic_link"})
	} else {
		content, openIssues, readErr := readAtJobFileNoFollow(path, fi, maxAtJobFileBytes)
		atAppendIntegrityIssues(data, openIssues)
		if readErr != nil {
			data["read_error"] = readErr.Error()
			data["evidence_partial"] = true
			atAddReadError(st, path, readErr)
		} else {
			data["content_raw"] = string(content)
			data["sha1"] = sha1Sum(content)
			if len(openIssues) == 0 {
				setFileObjectSHA1(data, "file", data["sha1"].(string))
			}
			if base == ".SEQ" {
				parseAtSeqFields(data, content)
			}
		}
	}
	rec := types.Record{
		Module:        atModuleName,
		Category:      atCategory,
		Hostname:      meta.Hostname,
		Username:      meta.OwnerUser,
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
	if err := st.Emit(rec); err != nil {
		return err
	}
	st.Add("spool_control_files_emitted", 1)
	return nil
}

func parseAtSeqFields(data map[string]any, content []byte) {
	raw := strings.TrimSpace(string(content))
	if raw == "" {
		data["seq_parse_error"] = "empty .SEQ file"
		return
	}
	hexVal := strings.TrimSpace(raw)
	if dec, err := strconv.ParseInt(hexVal, 16, 64); err == nil {
		data["seq_value_hex"] = hexVal
		data["seq_value_decimal"] = dec
		return
	}
	if dec, err := strconv.ParseInt(hexVal, 10, 64); err == nil {
		data["seq_value_hex"] = strconv.FormatInt(dec, 16)
		data["seq_value_decimal"] = dec
		return
	}
	data["seq_value_hex"] = hexVal
	data["seq_parse_error"] = "malformed .SEQ value"
}

func (m atJobsModule) streamAtJobs(ctx context.Context, st *collection.Status, t atTargets, daemon *atDaemonStatus, collectedAt time.Time) (int, atqResult, error) {
	entries := map[string]*atFileEntry{} // keyed by canonical path
	var spoolIngested, invalidSpoolNames, atqMatched int
	st.Add("spool_control_files_emitted", 0)
	st.Add("jobs_emitted", 0)
	st.Add("read_errors", 0)
	st.Add("at_c_command_errors", 0)

	ingestJobSpoolFile := func(path string, parsed atFilename) error {
		fi, err := os.Lstat(path)
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("at_jobs: job file unreadable; skipping")
			return st.SourceFailure(path, path, "lstat", err)
		}
		if fi.IsDir() {
			return nil
		}
		dedupeKey := atJobSpoolDedupeKey(path, fi)
		if _, ok := entries[dedupeKey]; ok {
			return nil
		}
		meta := buildFileMetadata(path, fi)
		entry := &atFileEntry{
			Filename:          parsed,
			SourcePath:        path,
			Meta:              meta,
			FileInfo:          fi,
			ExecutionEligible: parsed.Err == "",
		}
		if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
			entry.LinkCount = uint64(stat.Nlink)
			if stat.Nlink > 1 {
				entry.ExecutionEligible = false
				entry.IntegrityIssues = append(entry.IntegrityIssues, "hardlink_count_gt_1")
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			entry.IsSymlink = true
			entry.ExecutionEligible = false
			entry.IntegrityIssues = append(entry.IntegrityIssues, "symbolic_link")
			entry.ReadError = "job spool entry is a symbolic link; content not read (atrun would abort)"
			entries[dedupeKey] = entry
			spoolIngested++
			log.Debug().Str("path", path).Str("target", meta.Symlink).Msg("at_jobs: symlink spool entry; emitting partial integrity record")
			return nil
		}
		content, openIssues, err := readAtJobFileNoFollow(path, fi, maxAtJobFileBytes)
		if len(openIssues) > 0 {
			entry.IntegrityIssues = append(entry.IntegrityIssues, openIssues...)
			entry.ExecutionEligible = false
		}
		if err != nil {
			log.Debug().Err(err).Str("path", path).Msg("at_jobs: job file content unreadable; emitting partial record")
			entry.ReadError = err.Error()
			entry.ReadFailed = true
			atAddReadError(st, path, err)
			entries[dedupeKey] = entry
			spoolIngested++
			return nil
		}
		entry.Content = content
		entry.ContentMatchesStat = len(openIssues) == 0
		body, parseErr := parseAtJobBody(content)
		if parseErr != nil {
			body.Err = fmt.Errorf("%s: %w", path, parseErr).Error()
		}
		entry.Body = body
		entry.IntegrityIssues = append(entry.IntegrityIssues, atBodyIntegrityIssues(body, fi)...)
		if len(entry.IntegrityIssues) > 0 {
			entry.ExecutionEligible = false
		}
		entries[dedupeKey] = entry
		spoolIngested++
		base := filepath.Base(path)
		if parsed.Err != "" {
			log.Debug().
				Str("path", path).
				Str("filename", base).
				Str("parse_error", parsed.Err).
				Msg("at_jobs: malformed spool filename; emitting partial record")
		} else {
			log.Debug().Str("path", path).Str("filename", base).Msg("at_jobs: ingested spool file")
		}
		return nil
	}

	addJobFile := func(path string) error {
		base := filepath.Base(path)
		if base == "" || base == ".SEQ" || base == ".lockfile" {
			return nil
		}
		parsed := parseAtJobFilename(base)
		if parsed.Err != "" {
			invalidSpoolNames++
		}
		return ingestJobSpoolFile(path, parsed)
	}

	atqRes := atqResult{Attempted: false}
	for _, dir := range atUniqueDirs(t.JobsDirs) {
		if ctx.Err() != nil {
			return 0, atqRes, ctx.Err()
		}
		ents, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			st.Add("artifacts_excluded", 1)
			log.Debug().Str("dir", dir).Msg("at_jobs: jobs directory absent; skipping")
			continue
		}
		if err != nil {
			log.Debug().Err(err).Str("dir", dir).Msg("at_jobs: cannot read jobs directory; skipping")
			if err := st.SourceFailure(dir, dir, "read_dir", err); err != nil {
				return 0, atqRes, err
			}
			continue
		}
		log.Debug().Str("dir", dir).Int("entries", len(ents)).Msg("at_jobs: read jobs directory")
		for _, ent := range ents {
			if ctx.Err() != nil {
				return 0, atqRes, ctx.Err()
			}
			path := filepath.Join(dir, ent.Name())
			base := ent.Name()
			if base == ".SEQ" || base == ".lockfile" {
				if err := emitJobSpoolControlFile(ctx, st, path, collectedAt); err != nil {
					return 0, atqRes, err
				}
				continue
			}
			if err := addJobFile(path); err != nil {
				return 0, atqRes, err
			}
		}
	}

	if m.atqDisabled {
		log.Debug().Msg("at_jobs: atq skipped (command disabled)")
	} else {
		atqRes = m.collectAtq(ctx)
	}

	matchedAtq := map[string]struct{}{}
	filesByJobID := map[int64]int{}
	for _, entry := range entries {
		if entry.Filename.Err == "" && entry.Filename.JobID > 0 {
			filesByJobID[entry.Filename.JobID]++
		}
	}
	emitted := 0
	atqRanOK := atqRes.Attempted && atqRes.Err == ""

	for _, canon := range sortedKeys(entries) {
		entry := entries[canon]
		if ctx.Err() != nil {
			return emitted, atqRes, ctx.Err()
		}

		line, seenInAtq := matchAtqForEntry(entry, atqRes, filesByJobID)
		if seenInAtq {
			markAtqLineMatched(matchedAtq, line, entry)
			atqMatched++
		}

		rec := buildAtJobRecord(entry, daemon, collectedAt, seenInAtq, atqRanOK, &atqRes, line)
		if ref, jobID := atCRefForFileEntry(entry); !m.atCDisabled && ref != "" {
			m.enrichWithAtC(ctx, st, rec, ref, jobID, !entry.ExecutionEligible, entry.ReadError == "")
		}
		if err := st.Emit(*rec); err != nil {
			return emitted, atqRes, err
		}
		st.Add("jobs_emitted", 1)
		emitted++
	}

	for _, fp := range sortedKeys(atqRes.Jobs) {
		line := atqRes.Jobs[fp]
		if atqLineWasMatched(matchedAtq, line) {
			continue
		}
		line = annotatePOSIXAtqCommandOnlyLine(line, filesByJobID)
		rec := buildAtCommandOnlyRecord(line, daemon, atqRes, collectedAt)
		if ref, jobID := atCRefForLine(line); !m.atCDisabled && ref != "" {
			m.enrichWithAtC(ctx, st, rec, ref, jobID, false, false)
		}
		if err := st.Emit(*rec); err != nil {
			return emitted, atqRes, err
		}
		st.Add("jobs_emitted", 1)
		emitted++
	}

	for _, line := range atqRes.UnparsedLines {
		line = annotatePOSIXAtqCommandOnlyLine(line, filesByJobID)
		rec := buildAtCommandOnlyRecord(line, daemon, atqRes, collectedAt)
		if ref, jobID := atCRefForLine(line); !m.atCDisabled && ref != "" {
			m.enrichWithAtC(ctx, st, rec, ref, jobID, false, false)
		}
		if err := st.Emit(*rec); err != nil {
			return emitted, atqRes, err
		}
		st.Add("jobs_emitted", 1)
		emitted++
	}

	log.Debug().
		Int("spool_files_ingested", spoolIngested).
		Int("invalid_spool_filenames", invalidSpoolNames).
		Int("atq_jobs_matched", atqMatched).
		Int("records_emitted", emitted).
		Msg("at_jobs: completed job reconciliation")
	return emitted, atqRes, nil
}

// isAtJobSpoolControlArtifact reports Apple at spool control files that are not jobs.
func isAtJobSpoolControlArtifact(name string) bool {
	if name == "" {
		return true
	}
	return name == ".SEQ" || name == ".lockfile"
}

// isAtJobSpoolFilename reports whether name looks like a valid at spool filename.
func isAtJobSpoolFilename(name string) bool {
	if isAtJobSpoolControlArtifact(name) {
		return false
	}
	return parseAtJobFilename(name).Err == ""
}

// parseAtJobFilename decodes queue, job id, and scheduled run time from a spool filename
// using Apple at.c/atrun.c sscanf("%c%5lx%8lx") field widths (up to 5 job hex, up to 8 schedule hex).
func parseAtJobFilename(name string) atFilename {
	out := atFilename{ParseMode: "apple_sscanf"}
	if len(name) < 2 {
		out.Err = "filename too short for at spool encoding"
		return out
	}
	if !isASCIIQueueLetter(name[0]) {
		out.Err = "missing queue letter prefix"
		return out
	}
	out.Queue = string(name[0])

	rest := name[1:]
	jobEnd := 0
	for jobEnd < len(rest) && jobEnd < 5 && isHexByte(rest[jobEnd]) {
		jobEnd++
	}
	if jobEnd == 0 {
		out.Err = "filename missing job id hex"
		return out
	}
	schedStart := jobEnd
	schedEnd := schedStart
	for schedEnd < len(rest) && schedEnd-schedStart < 8 && isHexByte(rest[schedEnd]) {
		schedEnd++
	}
	if schedEnd == schedStart {
		out.Err = "filename missing schedule hex"
		return out
	}

	out.JobIDHex = rest[:jobEnd]
	out.ScheduledMinutesHex = rest[schedStart:schedEnd]
	if len(rest) > schedEnd {
		out.TrailingSuffix = rest[schedEnd:]
		out.ParseMode = "noncanonical_suffix"
	}
	out.Canonical = jobEnd == 5 && schedEnd-schedStart == 8 && out.TrailingSuffix == ""

	jobID, err := strconv.ParseInt(out.JobIDHex, 16, 64)
	if err != nil {
		out.Err = "invalid job id hex: " + err.Error()
		return out
	}
	out.JobID = jobID
	minutes, err := strconv.ParseUint(out.ScheduledMinutesHex, 16, 64)
	if err != nil {
		out.Err = "invalid schedule hex: " + err.Error()
		return out
	}
	out.ScheduledMinutes = minutes
	out.ScheduledTime = time.Unix(int64(minutes)*60, 0).UTC()
	return out
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isASCIIQueueLetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

var (
	atrunUIDRe       = regexp.MustCompile(`(?i)^#\s*atrun\s+uid=(\d+)\s+gid=(\d+)`)
	atrunMailRe      = regexp.MustCompile(`(?i)^#\s*mail\s+(\S+)\s+(\d+)`)
	atUmaskRe        = regexp.MustCompile(`(?i)^umask\s+(\S+)`)
	atExportAssignRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=(.*);\s*export\s+([A-Za-z_][A-Za-z0-9_]*)\s*$`)
	atExportShellRe  = regexp.MustCompile(`(?s)^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	atOldpwdExportRe = regexp.MustCompile(`^OLDPWD=(.*);\s*export\s+OLDPWD\s*$`)
	atqQueueFieldRe  = regexp.MustCompile(`^([a-zA-Z])(?:\(done\))?$`)
)

type atBodyParsePhase int

const (
	atBodyPhasePreamble atBodyParsePhase = iota
	atBodyPhaseWrapper
	atBodyPhaseOldpwd
	atBodyPhaseCommand
)

func isAtCdWrapperStart(trimmed string) bool {
	return strings.HasPrefix(trimmed, "cd ") && strings.Contains(trimmed, "||")
}

func isAtWrapperBoilerplateLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "cd ") ||
		strings.HasPrefix(trimmed, "echo ") ||
		strings.HasPrefix(trimmed, "exit ") ||
		trimmed == "{"
}

func isAtOldpwdBoilerplate(trimmed string) bool {
	if trimmed == "unset OLDPWD" {
		return true
	}
	return atOldpwdExportRe.MatchString(trimmed)
}

func parseAtJobBodyPreambleLine(out *atBody, trimmed string) bool {
	if strings.HasPrefix(trimmed, "#!") {
		out.Shell = trimmed
		return true
	}
	if m := atrunUIDRe.FindStringSubmatch(trimmed); len(m) == 3 {
		out.UID = m[1]
		out.GID = m[2]
		return true
	}
	if m := atrunMailRe.FindStringSubmatch(trimmed); len(m) == 3 {
		out.MailTo = m[1]
		out.MailOnEmpty = m[2] == "1"
		return true
	}
	if m := atUmaskRe.FindStringSubmatch(trimmed); len(m) == 2 {
		out.Umask = m[1]
		return true
	}
	if m := atExportAssignRe.FindStringSubmatch(trimmed); len(m) == 4 && m[1] == m[3] {
		recordAtEnvExport(out, m[1], m[2])
		return true
	}
	if m := atExportShellRe.FindStringSubmatch(trimmed); len(m) == 3 {
		recordAtEnvExport(out, m[1], m[2])
		return true
	}
	return false
}

func parseAtJobBody(content []byte) (atBody, error) {
	out := atBody{
		ContentRaw: string(content),
	}
	var commands []string
	phase := atBodyPhasePreamble
	sawCdBlock := false
	for _, line := range mergeAppleAtJobBodyLines(content) {
		if len(line) > maxAtJobFileBytes {
			return out, fmt.Errorf("scanning at job body: line exceeds %d bytes", maxAtJobFileBytes)
		}
		trimmed := strings.TrimSpace(line)

		switch phase {
		case atBodyPhasePreamble:
			if trimmed == "" {
				continue
			}
			if parseAtJobBodyPreambleLine(&out, trimmed) {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if isAtCdWrapperStart(trimmed) {
				phase = atBodyPhaseWrapper
				sawCdBlock = true
				continue
			}
			phase = atBodyPhaseCommand
			commands = append(commands, line)

		case atBodyPhaseWrapper:
			if trimmed == "}" && sawCdBlock {
				phase = atBodyPhaseOldpwd
				sawCdBlock = false
				continue
			}
			if isAtWrapperBoilerplateLine(trimmed) {
				continue
			}
			if trimmed != "" {
				commands = append(commands, line)
			}
			continue

		case atBodyPhaseOldpwd:
			if isAtOldpwdBoilerplate(trimmed) {
				continue
			}
			phase = atBodyPhaseCommand
			if trimmed != "" {
				commands = append(commands, line)
			}

		case atBodyPhaseCommand:
			if trimmed != "" {
				commands = append(commands, line)
			}
		}
	}
	if len(commands) > 0 {
		out.Commands = commands
		out.Command = strings.TrimSpace(commands[len(commands)-1])
	}
	return out, nil
}

// mergeAppleAtJobBodyLines joins Apple at.c physical-line continuations (" newline ")
// before phased parsing so multiline export values and cd wrappers stay in preamble/wrapper.
func mergeAppleAtJobBodyLines(content []byte) []string {
	raw := strings.Split(string(content), "\n")
	if len(raw) == 0 {
		return nil
	}
	merged := make([]string, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		line := strings.TrimRight(raw[i], "\r")
		for i+1 < len(raw) && appleAtJobBodyLineContinues(line) {
			line = joinAppleAtJobBodyContinuation(line, strings.TrimRight(raw[i+1], "\r"))
			i++
		}
		merged = append(merged, line)
	}
	return merged
}

func appleAtJobBodyLineContinues(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "export ") {
		val := trimmed[strings.Index(trimmed, "=")+1:]
		return strings.Count(val, `"`)%2 == 1
	}
	if strings.HasPrefix(trimmed, "cd ") && !strings.Contains(trimmed, "||") {
		return strings.HasSuffix(trimmed, `"`)
	}
	return false
}

func joinAppleAtJobBodyContinuation(prev, next string) string {
	prev = strings.TrimRight(prev, " \t\r")
	prev = strings.TrimSuffix(prev, `"`)
	next = strings.TrimPrefix(strings.TrimSpace(next), `"`)
	return prev + "\n" + next
}

// atqApplePOSIXLineRe matches Apple at.c POSIX/Unix2003 atq output: job number and run time only.
var atqApplePOSIXLineRe = regexp.MustCompile(`^\s*(\d+)\s+((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\S+\s+\S+\s+\S+\s+\d{4})\s*$`)

func parseAtqOutput(stdout string) []atqLine {
	var out []atqLine
	for raw := range strings.Lines(stdout) {
		line := strings.TrimRight(raw, "\r\n")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if isAtqHeaderLine(trimmed) || strings.HasPrefix(trimmed, "Rank") || strings.HasPrefix(trimmed, "----") {
			continue
		}
		parsed := atqLine{RawLine: line}
		if ln, ok := parseAtqMacOSLine(trimmed); ok {
			ln.RawLine = line
			out = append(out, ln)
			continue
		}
		if m := atqApplePOSIXLineRe.FindStringSubmatch(trimmed); len(m) == 3 {
			jobID, err := strconv.ParseInt(m[1], 10, 64)
			if err != nil || jobID <= 0 {
				parsed.Err = "invalid Apple POSIX atq job number"
				out = append(out, parsed)
				continue
			}
			parsed.JobID = m[1]
			parsed.JobIDDecimal = jobID
			parsed.RunAt = m[2]
			out = append(out, parsed)
			continue
		}
		parsed.Err = "unrecognized atq line"
		out = append(out, parsed)
	}
	return out
}

func isAtqHeaderLine(trimmed string) bool {
	return strings.Contains(trimmed, "Date") && strings.Contains(trimmed, "Job#")
}

// parseAtqMacOSLine parses Apple atq rows: Date Owner Queue Job#.
// Apple at.c prints Job# as the full spool filename and may suffix Queue with "(done)".
func parseAtqMacOSLine(trimmed string) (atqLine, bool) {
	fields := strings.Fields(trimmed)
	if len(fields) < 6 {
		return atqLine{}, false
	}
	jobField := fields[len(fields)-1]
	queueField := fields[len(fields)-2]
	user := fields[len(fields)-3]
	runAt := strings.Join(fields[:len(fields)-3], " ")

	m := atqQueueFieldRe.FindStringSubmatch(queueField)
	if m == nil {
		return atqLine{}, false
	}
	queue := m[1]
	ln := atqLine{
		RunAt:    runAt,
		Queue:    queue,
		AtqQueue: queueField,
		User:     user,
		JobID:    jobField,
	}
	if strings.HasSuffix(queueField, "(done)") {
		ln.Status = "done"
	}

	if parsed := parseAtJobFilename(jobField); parsed.Err == "" {
		ln.SpoolFilename = jobField
		ln.JobIDDecimal = parsed.JobID
		if ln.Queue == "" {
			ln.Queue = parsed.Queue
		}
		return ln, true
	}
	if isAllDigits(jobField) {
		jobID, err := strconv.ParseInt(jobField, 10, 64)
		if err != nil || jobID <= 0 {
			return atqLine{}, false
		}
		ln.JobIDDecimal = jobID
		return ln, true
	}
	return atqLine{}, false
}

type atqResult struct {
	Raw           string
	Invocation    string
	Attempted     bool
	Err           string
	InvokedAt     time.Time
	Jobs          map[string]atqLine
	UnparsedLines []atqLine
}

func (m atJobsModule) collectAtq(ctx context.Context) atqResult {
	invokedAt := time.Now().UTC()
	out, inv, err := m.runAtqCommand(ctx)
	result := atqResult{
		Raw:        out,
		Invocation: inv,
		Attempted:  true,
		InvokedAt:  invokedAt,
		Jobs:       map[string]atqLine{},
	}
	if err != nil {
		result.Err = err.Error()
		log.Debug().Err(err).Str("invocation", inv).Msg("at_jobs: atq failed")
	}
	if strings.TrimSpace(out) != "" {
		ingestParsedAtqLines(&result, out)
	}
	log.Debug().
		Str("invocation", inv).
		Int("jobs", len(result.Jobs)).
		Int("unparsed_lines", len(result.UnparsedLines)).
		Msg("at_jobs: atq completed")
	return result
}

func ingestParsedAtqLines(result *atqResult, stdout string) {
	for _, line := range parseAtqOutput(stdout) {
		if line.Err != "" {
			result.UnparsedLines = append(result.UnparsedLines, line)
			continue
		}
		fp := atqFingerprint(line)
		if fp == "" {
			line.Err = "missing queue or job id for reconciliation fingerprint"
			result.UnparsedLines = append(result.UnparsedLines, line)
			continue
		}
		if _, exists := result.Jobs[fp]; exists {
			dup := line
			dup.Err = "duplicate atq fingerprint"
			result.UnparsedLines = append(result.UnparsedLines, dup)
			continue
		}
		result.Jobs[fp] = line
	}
}

func atJobFingerprint(entry *atFileEntry) string {
	return entry.Filename.Queue + "|" + strconv.FormatInt(entry.Filename.JobID, 10)
}

func atqJobIDFingerprint(jobID int64) string {
	return "job_id|" + strconv.FormatInt(jobID, 10)
}

func atqFingerprint(line atqLine) string {
	if line.Queue != "" && line.JobIDDecimal > 0 {
		return line.Queue + "|" + strconv.FormatInt(line.JobIDDecimal, 10)
	}
	if line.JobIDDecimal > 0 && line.Queue == "" {
		return atqJobIDFingerprint(line.JobIDDecimal)
	}
	if line.Queue != "" && line.JobID != "" {
		return line.Queue + "|" + line.JobID
	}
	return ""
}

func matchAtqForEntry(entry *atFileEntry, atqRes atqResult, filesByJobID map[int64]int) (atqLine, bool) {
	if entry.Filename.Err != "" || entry.Filename.JobID <= 0 {
		return atqLine{}, false
	}
	if ln, ok := atqRes.Jobs[atJobFingerprint(entry)]; ok {
		return ln, true
	}
	jobKey := atqJobIDFingerprint(entry.Filename.JobID)
	ln, ok := atqRes.Jobs[jobKey]
	if !ok {
		return atqLine{}, false
	}
	if filesByJobID[entry.Filename.JobID] == 1 {
		return ln, true
	}
	return atqLine{}, false
}

func markAtqLineMatched(matched map[string]struct{}, line atqLine, entry *atFileEntry) {
	if fp := atqFingerprint(line); fp != "" {
		matched[fp] = struct{}{}
	}
	if entry != nil {
		matched[atJobFingerprint(entry)] = struct{}{}
	}
	if line.JobIDDecimal > 0 {
		matched[atqJobIDFingerprint(line.JobIDDecimal)] = struct{}{}
	}
}

func atqLineWasMatched(matched map[string]struct{}, line atqLine) bool {
	if fp := atqFingerprint(line); fp != "" {
		if _, ok := matched[fp]; ok {
			return true
		}
	}
	if line.JobIDDecimal > 0 {
		if _, ok := matched[atqJobIDFingerprint(line.JobIDDecimal)]; ok {
			return true
		}
	}
	return false
}

func atCRefForFileEntry(entry *atFileEntry) (string, int64) {
	if entry == nil {
		return "", 0
	}
	jobID := entry.Filename.JobID
	if entry.Filename.Err == "" {
		return filepath.Base(entry.SourcePath), jobID
	}
	if jobID > 0 {
		return strconv.FormatInt(jobID, 10), jobID
	}
	return "", 0
}

func annotatePOSIXAtqCommandOnlyLine(line atqLine, filesByJobID map[int64]int) atqLine {
	if line.Err != "" || line.Queue != "" || line.JobIDDecimal <= 0 {
		return line
	}
	count := filesByJobID[line.JobIDDecimal]
	line.CandidateFileCount = count
	if count > 1 {
		line.MatchIssue = "ambiguous matching at job files for POSIX atq job id"
	}
	return line
}

func atCRefForLine(line atqLine) (string, int64) {
	if line.SpoolFilename != "" {
		return line.SpoolFilename, line.JobIDDecimal
	}
	if line.JobIDDecimal > 0 {
		return strconv.FormatInt(line.JobIDDecimal, 10), line.JobIDDecimal
	}
	ref := strings.TrimSpace(line.JobID)
	if ref != "" {
		if jobID, err := strconv.ParseInt(ref, 10, 64); err == nil {
			return ref, jobID
		}
		return ref, 0
	}
	return "", 0
}

func eventTimeForAtJob(entry *atFileEntry) (time.Time, string) {
	if !entry.Filename.ScheduledTime.IsZero() {
		return entry.Filename.ScheduledTime, "decoded scheduled run time from job filename"
	}
	return entry.Meta.eventTime()
}

var atqRunAtLayouts = []string{
	"Mon Jan 2 15:04:05 2006",  // space-padded day (macOS atq default)
	"Mon Jan 02 15:04:05 2006", // zero-padded day variant
	"Jan 2 15:04:05 2006",
	time.ANSIC,
}

func parseAtqRunAt(runAt string) (time.Time, bool) {
	runAt = strings.TrimSpace(runAt)
	for _, layout := range atqRunAtLayouts {
		if t, err := time.ParseInLocation(layout, runAt, time.Local); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func eventTimeForAtqLine(line atqLine, fallback time.Time) (time.Time, string) {
	if t, ok := parseAtqRunAt(line.RunAt); ok {
		return t, "scheduled run time from atq output"
	}
	return fallback, "atq invocation time (scheduled time not parsed)"
}

type atDaemonStatus struct {
	PlistReadEvidence map[string]any
	statusInfo
	PlistDisabled    *bool
	RuntimeDisabled  *bool
	Disabled         *bool
	OverridePlist    string
	OverridePlistErr string
	// printDisabledErr is the error of `launchctl print-disabled system`.
	// The status record reports it; the at_daemon map does not.
	printDisabledErr string
}

// plistLost reports whether the atrun plist failed in a way that loses
// evidence: the read failed, or the record keeps only a prefix of the bytes.
// A plist that does not decode but whose bytes the record keeps loses no
// evidence.
func (d *atDaemonStatus) plistLost() bool {
	ev := d.PlistReadEvidence
	if ev == nil {
		return false
	}
	_, kept := ev["plist_raw_base64"]
	return !kept || ev["plist_raw_truncated"] == true
}

func (d *atDaemonStatus) toMap() map[string]any {
	if d == nil {
		return nil
	}
	out := d.statusInfo.toMap()
	if d.PlistReadEvidence != nil {
		out["plist_read_evidence"] = d.PlistReadEvidence
	}
	if d.PlistDisabled != nil {
		out["plist_disabled"] = *d.PlistDisabled
	}
	if d.RuntimeDisabled != nil {
		out["runtime_disabled"] = *d.RuntimeDisabled
	}
	if d.Disabled != nil {
		out["disabled"] = *d.Disabled
	}
	if d.OverridePlist != "" {
		out["override_plist_path"] = d.OverridePlist
	}
	if d.OverridePlistErr != "" {
		out["override_plist_error"] = d.OverridePlistErr
	}
	return out
}

func (m atJobsModule) resolveAtrunDaemonStatus(ctx context.Context) *atDaemonStatus {
	callCtx, cancel := context.WithTimeout(ctx, atCommandTimeout)
	defer cancel()

	out, err := runLaunchctl(callCtx, "print", atAtrunLabel)
	info, ok := parseLaunchctlOutput(string(out))
	if !ok {
		info = statusInfo{}
	}
	info.Source = "launchctl print " + atAtrunLabel
	if err != nil {
		info.Error = err.Error()
	}
	daemon := &atDaemonStatus{statusInfo: info}
	if disabled, found := parseLaunchctlDisabled(string(out)); found {
		daemon.Disabled = &disabled
	}

	runtimeDisabled, found, printDisabledErr := m.resolveAtrunRuntimeDisabled(ctx)
	if found {
		daemon.RuntimeDisabled = &runtimeDisabled
		daemon.Disabled = &runtimeDisabled
	}
	if printDisabledErr != nil {
		daemon.printDisabledErr = printDisabledErr.Error()
	}

	m.applyAtrunPlistFallback(daemon)

	if _, err := os.Stat(atOverridePlistPath); err == nil {
		daemon.OverridePlist = atOverridePlistPath
	} else if !os.IsNotExist(err) {
		daemon.OverridePlistErr = err.Error()
	}

	return daemon
}

func (m atJobsModule) resolveAtrunRuntimeDisabled(ctx context.Context) (bool, bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, atCommandTimeout)
	defer cancel()
	out, err := runLaunchctl(callCtx, "print-disabled", "system")
	if err != nil {
		log.Debug().Err(err).Msg("at_jobs: launchctl print-disabled system failed")
		return false, false, err
	}
	disabled, found := parseLaunchctlPrintDisabled(string(out), atAtrunLabel)
	return disabled, found, nil
}

func (m atJobsModule) effectiveAtrunPlistPath() string {
	if m.atrunPlistPath != "" {
		return m.atrunPlistPath
	}
	return atAtrunPlistPath
}

func (m atJobsModule) applyAtrunPlistFallback(daemon *atDaemonStatus) {
	if daemon == nil {
		return
	}
	plistPath := m.effectiveAtrunPlistPath()
	pl, raw, err := decodePlist(plistPath)
	if err != nil {
		daemon.PlistReadEvidence = map[string]any{"path": plistPath, "parse_error": err.Error(), "evidence_partial": true}
		addPlistReadEvidence(daemon.PlistReadEvidence, "plist_raw", raw, err)
		return
	}
	value, found := pl["Disabled"]
	disabled := boolFromAny(value)
	if !found {
		return
	}
	daemon.PlistDisabled = &disabled
	if daemon.Disabled == nil {
		daemon.Disabled = &disabled
	}
	if daemon.Error != "" {
		daemon.Source = daemon.Source + "; plist fallback " + plistPath
	} else if daemon.Source == "" {
		daemon.Source = "plist " + plistPath
	}
}

// launchctlPrintDisabledLineRe matches launchctl print-disabled entries such as:
// "com.apple.atrun" => disabled
var launchctlPrintDisabledLineRe = regexp.MustCompile(`^"?([^"\s]+)"?\s*=>\s*(\S+)\s*$`)

func parseLaunchctlPrintDisabled(out, label string) (bool, bool) {
	short := label
	if i := strings.LastIndex(label, "/"); i >= 0 {
		short = label[i+1:]
	}
	for raw := range strings.Lines(out) {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if m := launchctlPrintDisabledLineRe.FindStringSubmatch(line); len(m) == 3 {
			name := strings.TrimSpace(m[1])
			if name != label && name != short {
				continue
			}
			disabled, ok := launchctlDisabledValue(m[2])
			if ok {
				return disabled, true
			}
			continue
		}
		name, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.Trim(strings.TrimSpace(name), `"`)
		if name != label && name != short {
			continue
		}
		disabled, ok := launchctlDisabledValue(strings.TrimSpace(val))
		if ok {
			return disabled, true
		}
	}
	return false, false
}

func launchctlDisabledValue(val string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "disabled", "true", "1":
		return true, true
	case "enabled", "false", "0":
		return false, true
	default:
		return false, false
	}
}

func parseLaunchctlDisabled(out string) (bool, bool) {
	for raw := range strings.Lines(out) {
		key, val, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "disabled") {
			continue
		}
		val = strings.TrimSpace(val)
		return val == "1" || strings.EqualFold(val, "true"), true
	}
	return false, false
}

func addAtDaemonStatus(data map[string]any, daemon *atDaemonStatus) {
	if daemon == nil {
		return
	}
	data["at_daemon"] = daemon.toMap()
	if daemon.plistLost() {
		data["evidence_partial"] = true
	}
}

func addAtqCommandStatusFields(data map[string]any, commandDisabled bool, atqRes *atqResult) {
	if commandDisabled {
		data["atq_command_attempted"] = false
		return
	}
	if atqRes == nil {
		data["atq_command_attempted"] = false
		return
	}
	data["atq_command_attempted"] = atqRes.Attempted
	if atqRes.Invocation != "" {
		data["atq_command_invocation"] = atqRes.Invocation
	}
	if atqRes.Err != "" {
		data["atq_command_error"] = atqRes.Err
	}
	if !atqRes.InvokedAt.IsZero() {
		data["atq_invoked_at"] = atqRes.InvokedAt.UTC().Format(time.RFC3339Nano)
	}
	if len(atqRes.Jobs) > 0 {
		data["atq_jobs_parsed"] = len(atqRes.Jobs)
	}
	if len(atqRes.UnparsedLines) > 0 {
		data["atq_unparsed_lines"] = len(atqRes.UnparsedLines)
	}
	if strings.TrimSpace(atqRes.Raw) != "" {
		capped, truncated := capCommandOutput(atqRes.Raw, atCommandStdoutCap)
		data["atq_output_raw"] = capped
		if truncated {
			data["atq_output_truncated"] = true
		}
	}
}

// buildAtDaemonRecord returns the atrun_daemon evidence record: the
// at_daemon map and the atq command fields.
func buildAtDaemonRecord(daemon *atDaemonStatus, collectedAt time.Time, plistPath string, commandDisabled bool, atqRes *atqResult) types.Record {
	data := map[string]any{
		"source_type": string(atSourceAtrunDaemon),
		"record_kind": atKindAtrunDaemon,
	}
	addAtDaemonStatus(data, daemon)
	addAtqCommandStatusFields(data, commandDisabled, atqRes)
	if data["atq_output_truncated"] == true {
		data["evidence_partial"] = true
	}

	return types.Record{
		Module:        atModuleName,
		Category:      atCategory,
		Hostname:      cachedHostname(),
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: "atrun daemon state at collection time",
		SourcePath:    plistPath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func buildAtJobRecord(entry *atFileEntry, daemon *atDaemonStatus, collectedAt time.Time, seenInAtq, atqRanOK bool, atqRes *atqResult, line atqLine) *types.Record {
	eventTime, eventDesc := eventTimeForAtJob(entry)

	data := map[string]any{
		"source_type":           string(atSourceJobFile),
		"record_kind":           atKindJob,
		"path":                  entry.SourcePath,
		"canonical_source_path": atCanonicalSourcePath(entry.SourcePath, entry.FileInfo),
		"job_filename":          filepath.Base(entry.SourcePath),
		"file":                  atJobFileMetadataMap(entry),
		"seen_in_file":          true,
		"seen_in_atq":           seenInAtq,
		"execution_eligible":    entry.ExecutionEligible,
	}
	if entry.Filename.Err == "" {
		data["match_fingerprint"] = atJobFingerprint(entry)
	}
	addAtDaemonStatus(data, daemon)
	atFilenameFields(data, entry.Filename)
	atExecutionStateFields(data, entry, collectedAt)
	if len(entry.IntegrityIssues) > 0 {
		data["integrity_issues"] = append([]string(nil), entry.IntegrityIssues...)
	}

	if entry.ReadError != "" {
		data["read_error"] = entry.ReadError
		if entry.ReadFailed {
			data["evidence_partial"] = true
		}
	} else {
		data["content_raw"] = entry.Body.ContentRaw
		data["sha1"] = sha1Sum(entry.Content)
		if entry.ContentMatchesStat {
			setFileObjectSHA1(data, "file", data["sha1"].(string))
		}
		atBodyFields(data, entry.Body)
	}

	if seenInAtq {
		atqFields(data, line)
	} else if atqRanOK {
		data["source_mismatch_reason"] = "no matching atq entry for on-disk job file"
	}
	if atqRes != nil {
		if atqRes.Invocation != "" {
			data["atq_command_invocation"] = atqRes.Invocation
		}
		if atqRes.Err != "" {
			data["atq_command_error"] = atqRes.Err
		}
	}

	username := entry.Meta.OwnerUser
	if entry.Body.UID != "" {
		if u, err := user.LookupId(entry.Body.UID); err == nil && u.Username != "" {
			username = u.Username
		}
	}
	if seenInAtq && line.User != "" {
		username = line.User
	}

	return &types.Record{
		Module:        atModuleName,
		Category:      atCategory,
		Hostname:      entry.Meta.Hostname,
		Username:      username,
		Collected:     collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    entry.SourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func buildAtCommandOnlyRecord(line atqLine, daemon *atDaemonStatus, atqRes atqResult, collectedAt time.Time) *types.Record {
	eventTime, eventDesc := eventTimeForAtqLine(line, atqRes.InvokedAt)

	data := map[string]any{
		"source_type":  string(atSourceCommandOnly),
		"record_kind":  atKindJob,
		"seen_in_file": false,
		"seen_in_atq":  true,
	}
	if fp := atqFingerprint(line); fp != "" {
		data["match_fingerprint"] = fp
	}
	addAtDaemonStatus(data, daemon)
	atqFields(data, line)
	if line.SpoolFilename != "" {
		parsed := parseAtJobFilename(line.SpoolFilename)
		if parsed.Err == "" {
			atFilenameFields(data, parsed)
		}
	}
	if atqRes.Invocation != "" {
		data["atq_command_invocation"] = atqRes.Invocation
	}
	switch {
	case line.MatchIssue != "":
		data["source_mismatch_reason"] = line.MatchIssue
	case line.Err == "":
		data["source_mismatch_reason"] = "no matching at job file on disk"
	case line.Err == "duplicate atq fingerprint":
		data["source_mismatch_reason"] = line.Err
	default:
		data["source_mismatch_reason"] = "unrecognized atq line"
	}
	if line.CandidateFileCount > 1 {
		data["atq_candidate_file_count"] = line.CandidateFileCount
	}

	return &types.Record{
		Module:        atModuleName,
		Category:      atCategory,
		Hostname:      cachedHostname(),
		Username:      line.User,
		Collected:     collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    "",
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func atFilenameFields(data map[string]any, fn atFilename) {
	data["queue"] = fn.Queue
	if fn.JobIDHex != "" {
		data["job_id_hex"] = fn.JobIDHex
	}
	if fn.JobID != 0 || fn.JobIDHex != "" {
		data["job_id"] = fn.JobID
	}
	if fn.ScheduledMinutesHex != "" {
		data["scheduled_minutes_hex"] = fn.ScheduledMinutesHex
		data["scheduled_minutes"] = fn.ScheduledMinutes
	}
	if !fn.ScheduledTime.IsZero() {
		data["scheduled_time"] = fn.ScheduledTime.Format(time.RFC3339Nano)
	}
	if fn.ParseMode != "" {
		data["filename_parse_mode"] = fn.ParseMode
	}
	data["filename_canonical"] = fn.Canonical
	if fn.TrailingSuffix != "" {
		data["filename_trailing_suffix"] = fn.TrailingSuffix
	}
	if fn.Err != "" {
		data["filename_parse_error"] = fn.Err
	}
}

func atBodyFields(data map[string]any, body atBody) {
	if body.UID != "" {
		data["uid"] = body.UID
	}
	if body.GID != "" {
		data["gid"] = body.GID
	}
	if body.MailTo != "" {
		data["mail_to"] = body.MailTo
		data["mail_on_empty_output"] = body.MailOnEmpty
	}
	if body.Umask != "" {
		data["umask"] = body.Umask
	}
	if body.Shell != "" {
		data["shell"] = body.Shell
	}
	if len(body.EnvExports) > 0 {
		data["env_exports"] = body.EnvExports
	}
	if body.Command != "" {
		data["command"] = body.Command
	}
	if len(body.Commands) > 0 {
		data["commands"] = body.Commands
	}
	if body.Err != "" {
		data["body_parse_error"] = body.Err
	}
}

func atqFields(data map[string]any, line atqLine) {
	if line.JobID != "" {
		data["atq_job_id"] = line.JobID
	}
	if line.SpoolFilename != "" {
		data["atq_spool_filename"] = line.SpoolFilename
	}
	if line.JobIDDecimal > 0 {
		data["atq_job_id_decimal"] = line.JobIDDecimal
	}
	if line.RunAt != "" {
		data["atq_run_at"] = line.RunAt
	}
	if line.AtqQueue != "" {
		data["atq_queue"] = line.AtqQueue
	} else if line.Queue != "" {
		data["atq_queue"] = line.Queue
	}
	if line.Queue != "" {
		data["queue"] = line.Queue
	}
	if line.User != "" {
		data["atq_user"] = line.User
	}
	if line.Status != "" {
		data["atq_status"] = line.Status
	}
	if line.RawLine != "" {
		data["atq_raw_line"] = line.RawLine
	}
	if line.Err != "" {
		data["atq_parse_error"] = line.Err
	}
}

// atCEnrichmentIssueKind is the issue kind of an at -c problem on a job
// whose spool file the module read directly. The record keeps the spool file
// content, so the issue loses no evidence (R8).
const atCEnrichmentIssueKind = "enrichment"

// enrichWithAtC adds the at -c output to a job record. spoolRead is true
// when the record keeps the content of the spool file. Then a failed or cut
// at -c output loses no evidence: it is an enrichment issue. Otherwise the
// at -c output is the only job content, and the record gets evidence_partial.
func (m atJobsModule) enrichWithAtC(ctx context.Context, st *collection.Status, rec *types.Record, jobRef string, jobID int64, recordIneligible, spoolRead bool) {
	jobRef = strings.TrimSpace(jobRef)
	if rec == nil || rec.Data == nil || jobRef == "" {
		return
	}
	rec.Data["at_c_source"] = "live_at_command_by_job_ref"
	rec.Data["at_c_job_ref"] = jobRef
	if jobID > 0 {
		rec.Data["at_c_job_id"] = jobID
	}
	if recordIneligible {
		rec.Data["at_c_record_ineligible"] = true
	}
	atcOut, inv, err := m.runAtCCommand(ctx, jobRef)
	if inv != "" {
		rec.Data["at_c_command_invocation"] = inv
	}
	path := cmp.Or(inv, "at -c "+jobRef)
	if atcOut != "" {
		capped, truncated := capCommandOutput(atcOut, atCommandStdoutCap)
		rec.Data["at_c_output"] = capped
		if truncated {
			rec.Data["at_c_output_truncated"] = true
			text := fmt.Sprintf("at -c output is larger than %d bytes; the record keeps the first %d bytes", atCommandStdoutCap, atCommandStdoutCap)
			if spoolRead {
				st.Issue(collection.Issue{Kind: atCEnrichmentIssueKind, Path: path, Error: text})
			} else {
				rec.Data["evidence_partial"] = true
				st.Issue(collection.Issue{Kind: "output_truncated", Path: path, Error: text})
			}
		}
	}
	if err != nil {
		rec.Data["at_c_command_error"] = err.Error()
		if collection.CancelledFailure(ctx, err) {
			// A run that the cancellation stopped is not a failure of the
			// source (R12): no issue and no count. The record keeps the
			// error text.
			if !spoolRead {
				rec.Data["evidence_partial"] = true
			}
			return
		}
		if spoolRead {
			st.Issue(collection.Issue{Kind: atCEnrichmentIssueKind, Path: path, Error: err.Error()})
			return
		}
		rec.Data["evidence_partial"] = true
		st.Add("at_c_command_errors", 1)
		st.Issue(collection.Issue{Kind: "at_c", Path: path, Error: err.Error()})
	}
}

func capCommandOutput(output string, max int) (string, bool) {
	if max <= 0 || len(output) <= max {
		return output, false
	}
	return output[:max], true
}

// unescapeAppleAtShellValue reverses Apple at.c's export-value escaping.
// at.c writes a backslash before every non-alphanumeric byte in the value;
// this strips the backslash and keeps the following byte literal.
func unescapeAppleAtShellValue(val string) string {
	if val == "" || !strings.Contains(val, `\`) {
		return val
	}
	var b strings.Builder
	b.Grow(len(val))
	for i := 0; i < len(val); i++ {
		if val[i] == '\\' && i+1 < len(val) {
			b.WriteByte(val[i+1])
			i++
			continue
		}
		b.WriteByte(val[i])
	}
	return b.String()
}

func recordAtEnvExport(out *atBody, name, rawValue string) {
	val, _ := unquoteShellValue(rawValue)
	val = unescapeAppleAtShellValue(val)
	if out.EnvExports == nil {
		out.EnvExports = map[string]string{}
	}
	out.EnvExports[name] = val
}

type atFileStatSnapshot struct {
	Dev  uint64
	Ino  uint64
	UID  uint64
	GID  uint64
	Size int64
}

func atFileStatSnapshotFrom(fi os.FileInfo) (atFileStatSnapshot, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return atFileStatSnapshot{}, false
	}
	return atFileStatSnapshot{
		Dev:  uint64(st.Dev),
		Ino:  st.Ino,
		UID:  uint64(st.Uid),
		GID:  uint64(st.Gid),
		Size: st.Size,
	}, true
}

// atOpenedFileIntegrityIssues mirrors Apple atrun.c lstat vs post-open fstat checks.
func atOpenedFileIntegrityIssues(lstat, opened atFileStatSnapshot) []string {
	var issues []string
	if lstat.Dev != opened.Dev {
		issues = append(issues, "opened_file_dev_mismatch")
	}
	if lstat.Ino != opened.Ino {
		issues = append(issues, "opened_file_ino_mismatch")
	}
	if lstat.UID != opened.UID {
		issues = append(issues, "opened_file_uid_mismatch")
	}
	if lstat.GID != opened.GID {
		issues = append(issues, "opened_file_gid_mismatch")
	}
	if lstat.Size != opened.Size {
		issues = append(issues, "opened_file_size_mismatch")
	}
	if len(issues) > 0 {
		return issues
	}
	return nil
}

func atCanonicalSourcePath(path string, fi os.FileInfo) string {
	if fi != nil && fi.Mode()&os.ModeSymlink != 0 {
		return filepath.Clean(path)
	}
	return canonicalPath(path)
}

func atJobSpoolDedupeKey(path string, fi os.FileInfo) string {
	if fi.Mode()&os.ModeSymlink != 0 {
		return filepath.Clean(path)
	}
	return canonicalPath(path)
}

var errFileTooLarge = errors.New("file exceeds size cap")

func readAtJobFileNoFollow(path string, lstatInfo os.FileInfo, maxBytes int) ([]byte, []string, error) {
	lstatSnap, ok := atFileStatSnapshotFrom(lstatInfo)
	if !ok {
		return nil, nil, fmt.Errorf("missing lstat metadata for %s", path)
	}

	fd, err := sysretry.Open(context.Background(), path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s (O_NOFOLLOW): %w", path, err)
	}

	f := os.NewFile(uintptr(fd), path)
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg("at_jobs: close of job file failed")
		}
	}()

	fstatInfo, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	openedSnap, ok := atFileStatSnapshotFrom(fstatInfo)
	if !ok {
		return nil, nil, fmt.Errorf("missing fstat metadata for %s", path)
	}
	openIssues := atOpenedFileIntegrityIssues(lstatSnap, openedSnap)

	content, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, openIssues, fmt.Errorf("read %s: %w", path, err)
	}
	if len(content) > maxBytes {
		return nil, openIssues, fmt.Errorf("%w (cap: %d bytes)", errFileTooLarge, maxBytes)
	}
	return content, openIssues, nil
}

func readAtOutputSpoolFileNoFollow(path string, lstatInfo os.FileInfo, maxBytes int) (content []byte, truncated bool, openIssues []string, err error) {
	content, openIssues, err = readAtJobFileNoFollow(path, lstatInfo, maxBytes)
	if err == nil {
		return content, false, openIssues, nil
	}
	if !errors.Is(err, errFileTooLarge) {
		return nil, false, openIssues, err
	}
	lstatSnap, ok := atFileStatSnapshotFrom(lstatInfo)
	if !ok {
		return nil, false, openIssues, fmt.Errorf("missing lstat metadata for %s", path)
	}
	fd, openErr := sysretry.Open(context.Background(), path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if openErr != nil {
		return nil, false, openIssues, openErr
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fstatInfo, statErr := f.Stat()
	if statErr != nil {
		return nil, false, openIssues, statErr
	}
	openedSnap, ok := atFileStatSnapshotFrom(fstatInfo)
	if !ok {
		return nil, false, openIssues, fmt.Errorf("missing fstat metadata for %s", path)
	}
	openIssues = atOpenedFileIntegrityIssues(lstatSnap, openedSnap)
	content, readErr := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if readErr != nil {
		return nil, false, openIssues, readErr
	}
	return content, true, openIssues, nil
}

func atAppendIntegrityIssues(data map[string]any, issues []string) {
	if len(issues) > 0 {
		data["integrity_issues"] = issues
	}
}

func atBodyIntegrityIssues(body atBody, fi os.FileInfo) []string {
	var issues []string
	if body.UID == "" || body.GID == "" {
		return issues
	}
	fileUID, fileGID, ok := fileOwnerIDs(fi)
	if !ok {
		return issues
	}
	if bodyUID, err := strconv.ParseUint(body.UID, 10, 64); err == nil && bodyUID != fileUID {
		issues = append(issues, "body_uid_mismatch")
	}
	if bodyGID, err := strconv.ParseUint(body.GID, 10, 64); err == nil && bodyGID != fileGID {
		issues = append(issues, "body_gid_mismatch")
	}
	return issues
}

func fileOwnerIDs(fi os.FileInfo) (uint64, uint64, bool) {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(stat.Uid), uint64(stat.Gid), true
}

// atJobFileMetadataMap returns the file metadata object of entry. Its
// link_count and symlink_target come from the same Lstat.
func atJobFileMetadataMap(entry *atFileEntry) map[string]any {
	return entry.Meta.toMap()
}

func atExecutionStateFields(data map[string]any, entry *atFileEntry, collectedAt time.Time) {
	if entry == nil || entry.FileInfo == nil {
		return
	}
	perm := entry.FileInfo.Mode().Perm()
	executable := perm&0o100 != 0
	readable := perm&0o400 != 0
	when := collectedAt.UTC()
	if when.IsZero() {
		when = time.Now().UTC()
	}
	scheduledDue := !entry.Filename.ScheduledTime.IsZero() && !entry.Filename.ScheduledTime.After(when)

	data["spool_executable"] = executable
	data["spool_processed"] = readable && !executable
	switch {
	case executable && scheduledDue:
		data["execution_state"] = "queued_due"
	case executable:
		data["execution_state"] = "queued"
	case readable && !executable && scheduledDue:
		data["execution_state"] = "processed_pending_unlink"
	case readable && !executable:
		data["execution_state"] = "processed"
	default:
		data["execution_state"] = "not_executable"
	}
}

func streamAtOutputSpool(ctx context.Context, st *collection.Status, dirs []string, collectedAt time.Time) (int, error) {
	seen := map[string]struct{}{}
	emitted := 0
	st.Add("output_spool_files_emitted", 0)
	for _, dir := range atUniqueDirs(dirs) {
		if ctx.Err() != nil {
			return emitted, ctx.Err()
		}
		ents, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			st.Add("artifacts_excluded", 1)
			log.Debug().Str("dir", dir).Msg("at_jobs: output spool directory absent; skipping")
			continue
		}
		if err != nil {
			log.Debug().Err(err).Str("dir", dir).Msg("at_jobs: cannot read output spool directory; skipping")
			if err := st.SourceFailure(dir, dir, "read_dir", err); err != nil {
				return emitted, err
			}
			continue
		}
		for _, ent := range ents {
			if ctx.Err() != nil {
				return emitted, ctx.Err()
			}
			if ent.IsDir() {
				continue
			}
			path := filepath.Join(dir, ent.Name())
			fi, err := os.Lstat(path)
			if err != nil {
				log.Debug().Err(err).Str("path", path).Msg("at_jobs: output spool file unreadable; skipping")
				if err := st.SourceFailure(path, path, "lstat", err); err != nil {
					return emitted, err
				}
				continue
			}
			dedupeKey := atJobSpoolDedupeKey(path, fi)
			if _, ok := seen[dedupeKey]; ok {
				continue
			}
			seen[dedupeKey] = struct{}{}

			meta := buildFileMetadata(path, fi)
			eventTime, eventDesc := meta.eventTime()

			data := map[string]any{
				"source_type":           string(atSourceOutputSpool),
				"record_kind":           atKindFile,
				"path":                  path,
				"canonical_source_path": atCanonicalSourcePath(path, fi),
				"file":                  atJobFileMetadataMap(&atFileEntry{Meta: meta, FileInfo: fi, LinkCount: fileNlink(fi), IsSymlink: fi.Mode()&os.ModeSymlink != 0}),
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				data["read_error"] = "output spool entry is a symbolic link; content not read"
				atAppendIntegrityIssues(data, []string{"symbolic_link"})
			} else {
				content, truncated, openIssues, readErr := readAtOutputSpoolFileNoFollow(path, fi, maxAtOutputSpoolBytes)
				atAppendIntegrityIssues(data, openIssues)
				if readErr != nil {
					data["read_error"] = readErr.Error()
					data["evidence_partial"] = true
					atAddReadError(st, path, readErr)
				} else {
					data["content_raw"] = string(content)
					if truncated {
						data["content_truncated"] = true
						data["evidence_partial"] = true
						st.Issue(collection.Issue{Kind: "file_truncated", Path: path, Error: fmt.Sprintf("output spool file is larger than %d bytes; the record keeps the first %d bytes", maxAtOutputSpoolBytes, maxAtOutputSpoolBytes)})
						data["sha1_truncated_content"] = sha1Sum(content)
					} else {
						data["sha1"] = sha1Sum(content)
						if len(openIssues) == 0 {
							setFileObjectSHA1(data, "file", data["sha1"].(string))
						}
					}
				}
			}

			rec := types.Record{
				Module:        atModuleName,
				Category:      atCategory,
				Hostname:      meta.Hostname,
				Username:      meta.OwnerUser,
				Collected:     collectedAt,
				EventTime:     eventTime,
				EventTimeDesc: eventDesc,
				SourcePath:    path,
				Tool:          "kangal",
				ToolVersion:   types.Version,
				Data:          data,
			}
			if err := st.Emit(rec); err != nil {
				return emitted, err
			}
			st.Add("output_spool_files_emitted", 1)
			emitted++
		}
	}
	return emitted, nil
}

// atUniqueDirs returns dirs without the aliases of an earlier directory. Two
// paths are aliases when they resolve to the same path, for example
// /var/at/jobs and /private/var/at/jobs. An absent directory resolves
// through its nearest parent that exists.
func atUniqueDirs(dirs []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		key := atResolvedPath(dir)
		if _, ok := seen[key]; ok {
			log.Debug().Str("dir", dir).Str("resolved", key).Msg("at_jobs: directory is an alias of an earlier directory; skipping")
			continue
		}
		seen[key] = struct{}{}
		out = append(out, dir)
	}
	return out
}

// atResolvedPath resolves the symbolic links in path. When path does not
// exist, it resolves the parent and keeps the last element.
func atResolvedPath(path string) string {
	clean := filepath.Clean(path)
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		return real
	}
	parent := filepath.Dir(clean)
	if parent == clean {
		return clean
	}
	return filepath.Join(atResolvedPath(parent), filepath.Base(clean))
}

func fileNlink(fi os.FileInfo) uint64 {
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Nlink)
	}
	return 0
}

func (m atJobsModule) runAtCCommand(ctx context.Context, jobRef string) (string, string, error) {
	jobRef = strings.TrimSpace(jobRef)
	if jobRef == "" {
		return "", "", fmt.Errorf("invalid job ref for at -c")
	}
	runner := m.atcRunner
	if runner == nil {
		runner = defaultAtcRunner
	}
	return runner(ctx, jobRef)
}

func (m atJobsModule) runAtqCommand(ctx context.Context) (string, string, error) {
	runner := m.atqRunner
	if runner == nil {
		runner = defaultAtqRunner
	}
	return runner(ctx)
}

func defaultAtqRunner(ctx context.Context) (string, string, error) {
	callCtx, cancel := context.WithTimeout(ctx, atCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(callCtx, "atq", "-v")
	stdout, err := cmd.Output()
	invocation := "atq -v"
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr := string(ee.Stderr)
			if len(stderr) > atCommandStderrCap {
				stderr = stderr[:atCommandStderrCap]
			}
			return string(stdout), invocation, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr))
		}
		return string(stdout), invocation, err
	}
	return string(stdout), invocation, nil
}

func defaultAtcRunner(ctx context.Context, jobID string) (string, string, error) {
	callCtx, cancel := context.WithTimeout(ctx, atCommandTimeout)
	defer cancel()
	invocation := "at -c " + jobID
	cmd := exec.CommandContext(callCtx, "at", "-c", jobID)
	stdout, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr := string(ee.Stderr)
			if len(stderr) > atCommandStderrCap {
				stderr = stderr[:atCommandStderrCap]
			}
			return string(stdout), invocation, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr))
		}
		return string(stdout), invocation, err
	}
	return string(stdout), invocation, nil
}
