// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package codex collects artifacts written by the OpenAI Codex CLI.
//
// The codex_transcripts module reads the fixed ~/.codex directory of each
// user. It emits one record for each line of every session rollout file, of
// the prompt history file and of the session index file, one record for each
// row of the threads table of the state database, and one record for each
// state database. Codex documents none of these formats as stable, so the
// module keeps each source line and row whole and adds no schema.
package codex

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	transcriptsName     = "codex_transcripts"
	transcriptsCategory = "ai"

	// Layout of the artifact tree, relative to a user home.
	codexDirName     = ".codex"
	sessionsDirName  = "sessions"
	archivedDirName  = "archived_sessions"
	historyFileName  = "history.jsonl"
	sessionIndexName = "session_index.jsonl"
	rolloutExtension = ".jsonl"
	zstdExtension    = ".jsonl.zst"

	// record_kind values.
	transcriptEntryKind = "transcript_entry"
	historyEntryKind    = "history_entry"
	sessionIndexKind    = "session_index_entry"
	jsonlFileKind       = "jsonl_file"
	threadKind          = "thread"
	stateDatabaseKind   = "state_database"

	// source_type values.
	sessionRolloutType  = "session_rollout"
	archivedRolloutType = "archived_rollout"
	promptHistoryType   = "prompt_history"
	sessionIndexType    = "session_index"
	stateDatabaseType   = "state_database"

	// maxTranscriptsWalkDepth is the number of directory levels below
	// sessions/ and archived_sessions/ that the walk reads (BOUNDS).
	maxTranscriptsWalkDepth = 16

	// transcriptsReaderBytes is the initial read buffer of one file.
	// bufio.Reader grows it to hold a whole line. bufio.Scanner is not used:
	// its line limit is smaller than a rollout line can be.
	transcriptsReaderBytes = 1 << 20

	// Unix seconds of 0000-01-01T00:00:00Z and 9999-12-31T23:59:59Z: the
	// range that encoding/json can write (OUT-2).
	minTranscriptsUnixSeconds = -62167219200
	maxTranscriptsUnixSeconds = 253402300799

	outOfRangeText = "out of range"
)

// rolloutNamePattern matches rollout-<local time>-<thread uuid>[_<rollout id>].jsonl.
var rolloutNamePattern = regexp.MustCompile(`^rollout-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:_(.+))?\.jsonl$`)

// stateDatabasePattern matches the state database, whose name carries a schema
// version. stateSidecarPattern matches its SQLite sidecar files.
var (
	stateDatabasePattern = regexp.MustCompile(`^state_[0-9]+\.sqlite$`)
	stateSidecarPattern  = regexp.MustCompile(`^state_[0-9]+\.sqlite-(wal|shm|journal)$`)
)

type transcriptsModule struct{}

var _ registry.Module = transcriptsModule{}

func (m transcriptsModule) Name() string { return transcriptsName }

func (m transcriptsModule) Description() string {
	return "Codex CLI session transcripts under ~/.codex: every line of each rollout file, the prompt history and the session index, every row of the threads table, and one record for each state database. Kangal keeps each line and row whole, with no cap on size."
}

func (m transcriptsModule) Category() string { return transcriptsCategory }

func (m transcriptsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(transcriptsModule{}) }

// transcriptsEnvelope holds the run-level values that every record shares
// (OUT-1).
type transcriptsEnvelope struct {
	hostname    string
	collectedAt time.Time
}

func newTranscriptsEnvelope(run *collection.Run) transcriptsEnvelope {
	snapshot := run.Snapshot()
	return transcriptsEnvelope{hostname: snapshot.Hostname(), collectedAt: snapshot.StartedAt().UTC()}
}

// newTranscriptsRecord builds every record of the module. username is the
// directory-service account name of the home, or "".
func newTranscriptsRecord(env transcriptsEnvelope, username, sourcePath string, eventTime time.Time, eventTimeDesc string, data map[string]any) types.Record {
	return types.Record{
		Module:        transcriptsName,
		Category:      transcriptsCategory,
		Hostname:      env.hostname,
		Username:      username,
		Collected:     env.collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventTimeDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// newTranscriptsStatus makes the one status of a run (OUT-4). It adds every
// counter of the module at 0, so that a clean run shows its zeros.
func newTranscriptsStatus(env transcriptsEnvelope, fn func(types.Record) error) *collection.Status {
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:   transcriptsName,
		Category: transcriptsCategory,
		Hostname: env.hostname,
	}, fn)
	for _, counter := range []string{
		"accounts_excluded", "homes_excluded", // ACQ-6; not partial
		"homes_count", "codex_homes_count", // neutral counts
		"artifacts_excluded",        // absent artifacts; not partial
		"entries_excluded",          // out-of-scope paths; not partial
		"symlinks_excluded",         // links that Kangal does not follow; not partial
		collection.DataVaultCounter, // macOS data-vault homes; not partial
		"transcript_entries_emitted", "history_entries_emitted", "session_index_entries_emitted",
		"threads_emitted", "state_databases_emitted", "jsonl_files_emitted",
		"state_databases_count", "lines_read_count", "blank_lines_count",
		"unparsed_count",              // lines kept as raw bytes; not partial
		"timestamp_missing_count",     // rollout lines with no timestamp or a null one; not partial
		"read_errors",                 // files that were not read in full; partial
		"depth_skipped",               // directories below the depth limit; partial
		"compressed_rollouts_skipped", // zstd rollouts; partial
	} {
		st.Add(counter, 0)
	}
	return st
}

func (m transcriptsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	env := newTranscriptsEnvelope(run)
	st := newTranscriptsStatus(env, fn)
	err := m.collect(ctx, env, st)
	return st.Finish(ctx, err)
}

func (m transcriptsModule) collect(ctx context.Context, env transcriptsEnvelope, st *collection.Status) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	homes, issues := transcriptsHomes(ctx)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	log.Debug().Int("candidate_homes", len(homes)).Int("home_issues", len(issues)).Msg(transcriptsName + ": built home list")
	addHomeDiscovery(st, issues)
	if err := emitHomeDiscoveryFailures(ctx, st, issues); err != nil {
		return err
	}
	for _, home := range homes {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if collection.IsDataVaultHome(home.path) {
			if err := st.Exclude(collection.Exclusion{Counter: collection.DataVaultCounter, Path: home.path, Reason: collection.DataVaultReason, Username: home.username}); err != nil {
				return err
			}
			continue
		}
		st.Add("homes_count", 1)
		s := &transcriptsScan{ctx: ctx, env: env, st: st, username: home.username, uid: home.uid}
		if err := s.collectHome(home.path); err != nil {
			return err
		}
	}
	return nil
}

// transcriptsScan holds what the walk of one home needs.
type transcriptsScan struct {
	ctx      context.Context
	env      transcriptsEnvelope
	st       *collection.Status
	username string
	uid      uint64
}

func (s *transcriptsScan) collectHome(home string) error {
	fi, err := os.Lstat(home)
	if err != nil {
		return s.failHome(home, "lstat", err)
	}
	homeDir, err := transcriptsOpenHome(home, fi)
	if err != nil {
		return s.failHome(home, "open", err)
	}
	defer homeDir.Close()

	codexPath := filepath.Join(home, codexDirName)
	codexInfo, err := safefile.LstatAt(homeDir, codexDirName)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.st.Add("artifacts_excluded", 1)
		return nil
	case err != nil:
		return s.fail(codexPath, "lstat", err)
	case codexInfo.Mode()&os.ModeSymlink != 0:
		return s.excludeSymlink(homeDir, codexDirName, codexPath, codexInfo)
	case !codexInfo.IsDir():
		return s.exclude(codexPath, "not a directory")
	}
	codexDir, err := safefile.OpenDirAt(homeDir, codexDirName, codexInfo)
	if err != nil {
		return s.fail(codexPath, "open", err)
	}
	defer codexDir.Close()
	s.st.Add("codex_homes_count", 1)
	return s.collectCodexDir(codexDir, codexPath)
}

// failHome records a home that Kangal could not inspect or open. With Full
// Disk Access, EPERM on a service-account home comes from a macOS data vault:
// the home is excluded and does not set partial.
func (s *transcriptsScan) failHome(home, stage string, err error) error {
	if collection.IsDataVaultDenial(err, func() bool { return s.serviceHome(home) }, transcriptsFullDiskAccess) {
		return s.st.Exclude(collection.Exclusion{
			Counter: collection.DataVaultCounter, Path: home, Reason: collection.DataVaultReason,
			Username: s.username, Fields: map[string]any{"read_error": err.Error()},
		})
	}
	return s.fail(home, stage, err)
}

// serviceHome tells if a home belongs to a service account: the home is
// outside the users directory, or its owner UID is below 500, the first UID
// of a macOS user account.
func (s *transcriptsScan) serviceHome(home string) bool {
	return !strings.HasPrefix(filepath.Clean(home)+string(filepath.Separator), filepath.Clean(transcriptsUsersDir)+string(filepath.Separator)) ||
		s.uid < 500
}

// fail records a failed source: a directory or a file that Kangal cannot
// read as a whole (OUT-7).
func (s *transcriptsScan) fail(path, stage string, err error) error {
	return s.st.Fail(collection.Failure{Source: path, Path: path, Stage: stage, Err: err, Username: s.username})
}

func (s *transcriptsScan) exclude(path, reason string) error {
	return s.st.Exclude(collection.Exclusion{Counter: "entries_excluded", Path: path, Reason: reason, Username: s.username})
}

// excludeSymlink records a symbolic link that Kangal does not follow. It is
// excluded by design and does not set partial. A link that changed after the
// Lstat is a failed source.
func (s *transcriptsScan) excludeSymlink(dir *os.File, name, path string, link fs.FileInfo) error {
	target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, name, link)
	if changed != nil {
		return s.fail(path, "readlink", changed)
	}
	fields := map[string]any{"symlink_target": target}
	if readlinkErr != nil {
		fields = map[string]any{"symlink_target_error": readlinkErr.Error()}
	}
	log.Debug().Str("path", path).Msg(transcriptsName + ": path is a symbolic link; not followed")
	return s.st.Exclude(collection.Exclusion{
		Counter: "symlinks_excluded", Path: path, Reason: "symbolic link; Kangal does not follow it",
		Username: s.username, Fields: fields,
	})
}

// lstat returns the Lstat of one entry. ok is false when the entry is
// handled: a symbolic link is excluded and a failed Lstat is a failed source.
func (s *transcriptsScan) lstat(dir *os.File, name, path string) (fi fs.FileInfo, ok bool, err error) {
	fi, lerr := safefile.LstatAt(dir, name)
	switch {
	case lerr != nil:
		return nil, false, s.fail(path, "lstat", lerr)
	case fi.Mode()&os.ModeSymlink != 0:
		return nil, false, s.excludeSymlink(dir, name, path, fi)
	}
	return fi, true, nil
}

// listDir lists a directory sorted by name. A failed listing is a failed
// source, and the entries read before the failure are still returned.
func (s *transcriptsScan) listDir(dir *os.File, path string) ([]os.DirEntry, error) {
	entries, err := dir.ReadDir(-1)
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	if err != nil {
		return entries, s.fail(path, "list", err)
	}
	return entries, nil
}

func (s *transcriptsScan) collectCodexDir(codexDir *os.File, codexPath string) error {
	entries, err := s.listDir(codexDir, codexPath)
	if err != nil {
		return err
	}
	var sessions, archived, history, index, database bool
	present := map[string]bool{}
	for _, e := range entries {
		present[e.Name()] = true
	}
	// staged holds the state databases that Kangal copied with their
	// sidecars. The sorted list gives a database before its sidecars.
	staged := map[string]bool{}
	for _, e := range entries {
		if s.ctx.Err() != nil {
			return context.Cause(s.ctx)
		}
		name := e.Name()
		path := filepath.Join(codexPath, name)
		switch {
		case stateSidecarPattern.MatchString(name):
			// A sidecar belongs to the state database that it follows. A
			// sidecar of a database that Kangal did not copy is recorded as
			// excluded.
			db := name[:strings.Index(name, ".sqlite")+len(".sqlite")]
			switch {
			case !present[db]:
				err = s.excludeEntry(codexDir, name, path, "state database sidecar without a state database")
			case !staged[db]:
				err = s.excludeEntry(codexDir, name, path, "state database sidecar; Kangal did not collect its state database")
			}
		case name == sessionsDirName:
			sessions = true
			err = s.collectRoot(codexDir, name, path, lineSources[sessionRolloutType])
		case name == archivedDirName:
			archived = true
			err = s.collectRoot(codexDir, name, path, lineSources[archivedRolloutType])
		case name == historyFileName:
			history = true
			err = s.collectFileEntry(codexDir, name, path, lineSources[promptHistoryType])
		case name == sessionIndexName:
			index = true
			err = s.collectFileEntry(codexDir, name, path, lineSources[sessionIndexType])
		case stateDatabasePattern.MatchString(name):
			database = true
			staged[name], err = s.collectDatabase(codexDir, name, path)
		default:
			err = s.excludeEntry(codexDir, name, path, "not collected by this module")
		}
		if err != nil {
			return err
		}
	}
	for _, found := range []bool{sessions, archived, history, index, database} {
		if !found {
			s.st.Add("artifacts_excluded", 1)
		}
	}
	return nil
}

// excludeEntry records an entry outside the scope of the module. It does not
// read the entry.
func (s *transcriptsScan) excludeEntry(dir *os.File, name, path, reason string) error {
	_, ok, err := s.lstat(dir, name, path)
	if err != nil || !ok {
		return err
	}
	return s.exclude(path, reason)
}

// collectRoot walks sessions/ or archived_sessions/.
func (s *transcriptsScan) collectRoot(codexDir *os.File, name, path string, src lineSource) error {
	fi, ok, err := s.lstat(codexDir, name, path)
	if err != nil || !ok {
		return err
	}
	if !fi.IsDir() {
		return s.exclude(path, "not a directory")
	}
	dir, err := safefile.OpenDirAt(codexDir, name, fi)
	if err != nil {
		return s.fail(path, "open", err)
	}
	defer dir.Close()
	return s.walkDir(dir, path, 0, src)
}

func (s *transcriptsScan) walkDir(dir *os.File, dirPath string, depth int, src lineSource) error {
	entries, err := s.listDir(dir, dirPath)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if s.ctx.Err() != nil {
			return context.Cause(s.ctx)
		}
		name := e.Name()
		path := filepath.Join(dirPath, name)
		fi, ok, err := s.lstat(dir, name, path)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		switch {
		case fi.IsDir():
			err = s.walkSubdir(dir, name, path, fi, depth, src)
		case fi.Mode().IsRegular() && strings.HasSuffix(name, rolloutExtension):
			err = s.readJSONL(dir, name, path, fi, src)
		case fi.Mode().IsRegular() && strings.HasSuffix(name, zstdExtension):
			s.st.Add("compressed_rollouts_skipped", 1)
			s.st.Issue(collection.Issue{Kind: "compressed_rollout", Path: path, Error: "the rollout is zstd compressed; Kangal does not decode it", Account: s.username})
		case fi.Mode().IsRegular():
			err = s.exclude(path, "not a JSONL file")
		default:
			err = s.exclude(path, "not a regular file or directory")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *transcriptsScan) walkSubdir(dir *os.File, name, path string, fi fs.FileInfo, depth int, src lineSource) error {
	if depth >= maxTranscriptsWalkDepth {
		s.st.Add("depth_skipped", 1)
		s.st.Issue(collection.Issue{Kind: "max_depth", Path: path, Error: "the directory is more than 16 levels below the session directory; Kangal did not read it", Account: s.username})
		return nil
	}
	sub, err := safefile.OpenDirAt(dir, name, fi)
	if err != nil {
		return s.fail(path, "open", err)
	}
	defer sub.Close()
	return s.walkDir(sub, path, depth+1, src)
}

// collectFileEntry reads one JSONL file at the top of ~/.codex.
func (s *transcriptsScan) collectFileEntry(dir *os.File, name, path string, src lineSource) error {
	fi, ok, err := s.lstat(dir, name, path)
	if err != nil || !ok {
		return err
	}
	if !fi.Mode().IsRegular() {
		return s.exclude(path, "not a regular file")
	}
	return s.readJSONL(dir, name, path, fi, src)
}

// lineSource describes one kind of JSONL file.
type lineSource struct {
	kind       string // record_kind of a line record
	sourceType string
	emitted    string // counter of the line records
	rollout    bool   // the file name carries a thread id
	// fields gives the keys and the event time of a decoded line. missing is
	// true when the line has no usable time.
	fields func(entry any, collectedAt time.Time) (extra map[string]any, eventTime time.Time, desc string, missing bool)
	// unparsedDesc is the event_time_desc of a line that did not decode.
	unparsedDesc string
}

var lineSources = map[string]lineSource{
	sessionRolloutType: {
		kind: transcriptEntryKind, sourceType: sessionRolloutType, emitted: "transcript_entries_emitted", rollout: true,
		fields: rolloutLineTime, unparsedDesc: "collection_time (rollout line not parseable)",
	},
	archivedRolloutType: {
		kind: transcriptEntryKind, sourceType: archivedRolloutType, emitted: "transcript_entries_emitted", rollout: true,
		fields: rolloutLineTime, unparsedDesc: "collection_time (rollout line not parseable)",
	},
	promptHistoryType: {
		kind: historyEntryKind, sourceType: promptHistoryType, emitted: "history_entries_emitted",
		fields: historyLineTime, unparsedDesc: "collection_time (history line not parseable)",
	},
	sessionIndexType: {
		kind: sessionIndexKind, sourceType: sessionIndexType, emitted: "session_index_entries_emitted",
		fields: sessionIndexLineTime, unparsedDesc: "collection_time (session index line not parseable)",
	},
}

// rolloutLineTime reads the timestamp that Codex writes in a rollout line:
// an RFC 3339 string in UTC. A legacy line has none. missing is true only
// for a line with no timestamp or a null one.
func rolloutLineTime(entry any, collectedAt time.Time) (map[string]any, time.Time, string, bool) {
	return rfc3339LineTime(entry, collectedAt, "timestamp", "rollout line", "rollout line timestamp (UTC time Codex wrote the line)")
}

// sessionIndexLineTime reads updated_at, the RFC 3339 time when Codex wrote
// the thread name.
func sessionIndexLineTime(entry any, collectedAt time.Time) (map[string]any, time.Time, string, bool) {
	return rfc3339LineTime(entry, collectedAt, "updated_at", "session index line", "session index updated_at (time Codex wrote the thread name)")
}

// rfc3339LineTime reads the RFC 3339 string at key of a decoded line. line
// names the line in a collection_time description, and desc describes a
// usable time. missing is true for a line with no key or a null one.
func rfc3339LineTime(entry any, collectedAt time.Time, key, line, desc string) (map[string]any, time.Time, string, bool) {
	obj, _ := entry.(map[string]any)
	raw, present := obj[key]
	if !present || raw == nil {
		return nil, collectedAt, "collection_time (" + line + " has no " + key + ")", true
	}
	notParseable := "collection_time (" + line + " " + key + " not parseable)"
	text, isString := raw.(string)
	if !isString {
		return map[string]any{key + "_raw": raw, key + "_error": "the " + key + " is not a string"}, collectedAt, notParseable, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return map[string]any{key + "_raw": text, key + "_error": err.Error()}, collectedAt, notParseable, false
	}
	// A time with an offset can be in range as written and out of range in
	// UTC, which encoding/json cannot write (OUT-2).
	if seconds := parsed.Unix(); seconds < minTranscriptsUnixSeconds || seconds > maxTranscriptsUnixSeconds {
		return map[string]any{key + "_raw": text, key + "_error": outOfRangeText}, collectedAt, notParseable, false
	}
	return map[string]any{key + "_time": formatUTC(parsed), key + "_raw": text}, parsed, desc, false
}

// historyLineTime reads ts, the Unix seconds when Codex saved the prompt.
func historyLineTime(entry any, collectedAt time.Time) (map[string]any, time.Time, string, bool) {
	obj, _ := entry.(map[string]any)
	raw, present := obj["ts"]
	if !present {
		return nil, collectedAt, "collection_time (history line has no ts)", true
	}
	const notUsable = "collection_time (history line ts not usable)"
	number, isNumber := raw.(json.Number)
	if !isNumber {
		return map[string]any{"ts_raw": raw, "ts_error": "ts is not a number"}, collectedAt, notUsable, false
	}
	seconds, err := number.Int64()
	if err != nil {
		return map[string]any{"ts_raw": number, "ts_error": err.Error()}, collectedAt, notUsable, false
	}
	if seconds < minTranscriptsUnixSeconds || seconds > maxTranscriptsUnixSeconds {
		return map[string]any{"ts_raw": number, "ts_error": outOfRangeText}, collectedAt, notUsable, false
	}
	parsed := time.Unix(seconds, 0).UTC()
	return map[string]any{"ts_time": formatUTC(parsed), "ts_raw": number}, parsed, "prompt history ts (Unix seconds when Codex saved the prompt)", false
}

func formatUTC(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// lineCounts are the counts of one file.
type lineCounts struct{ lines, blank, entries, unparsed int }

// readJSONL reads one JSONL file and emits one record for each non-blank
// line, then one jsonl_file record. It reads the bytes that the file had when
// Kangal opened it, so the SHA-1 and the length describe the same bytes.
func (s *transcriptsScan) readJSONL(dir *os.File, name, path string, baseline fs.FileInfo, src lineSource) error {
	ids := map[string]any{}
	if src.rollout {
		if m := rolloutNamePattern.FindStringSubmatch(name); m != nil {
			ids["thread_id_from_path"] = m[1]
			if m[2] != "" {
				ids["rollout_id_from_path"] = m[2]
			}
		}
	}
	f, opened, err := safefile.OpenRegularAt(dir, name, baseline)
	if err != nil {
		return s.emitFileRecord(path, src, ids, baseline, lineCounts{}, "", err)
	}
	defer f.Close()

	// SHA-1 identifies the bytes read, as for every module. no-dd-sa:datadog/go-weakhash
	hash := sha1.New()
	limited := &io.LimitedReader{R: f, N: opened.Size()}
	reader := bufio.NewReaderSize(io.TeeReader(limited, hash), transcriptsReaderBytes)
	var counts lineCounts
	var readErr error
	for {
		if s.ctx.Err() != nil {
			return context.Cause(s.ctx)
		}
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			counts.lines++
			line = bytes.TrimSuffix(line, []byte("\n"))
			if len(bytes.TrimSpace(line)) == 0 {
				counts.blank++
			} else if emitErr := s.emitLine(path, src, ids, line, counts.lines, &counts); emitErr != nil {
				return emitErr
			}
		}
		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			break
		}
	}
	if readErr == nil && limited.N != 0 {
		// The file got shorter during the read.
		readErr = io.ErrUnexpectedEOF
	}
	s.st.Add("lines_read_count", counts.lines)
	s.st.Add("blank_lines_count", counts.blank)
	checksum := ""
	if readErr == nil {
		checksum = hex.EncodeToString(hash.Sum(nil))
	}
	return s.emitFileRecord(path, src, ids, opened, counts, checksum, readErr)
}

// emitLine emits the record of one non-blank line.
func (s *transcriptsScan) emitLine(path string, src lineSource, ids map[string]any, line []byte, lineNumber int, counts *lineCounts) error {
	data := map[string]any{"record_kind": src.kind, "source_type": src.sourceType, "line_number": lineNumber}
	for k, v := range ids {
		data[k] = v
	}
	eventTime, desc := s.env.collectedAt, src.unparsedDesc
	entry, decodeErr := decodeLine(line)
	if decodeErr != nil {
		counts.unparsed++
		s.st.Add("unparsed_count", 1)
		safefile.AddUnparsedBytes(data, "raw_line", line, decodeErr)
		if utf8.Valid(line) {
			data["raw_line"] = string(line)
		}
	} else {
		counts.entries++
		data["entry"] = entry
		extra, t, d, missing := src.fields(entry, s.env.collectedAt)
		for k, v := range extra {
			data[k] = v
		}
		eventTime, desc = t, d
		if missing && src.rollout {
			s.st.Add("timestamp_missing_count", 1)
		}
	}
	s.st.Add(src.emitted, 1)
	return s.st.Emit(newTranscriptsRecord(s.env, s.username, path, eventTime, desc, data))
}

var errNotUTF8 = errors.New("the line is not valid UTF-8")

// decodeLine decodes one line as one JSON value (ACQ-4). A value after the
// first one, or a line that is not valid UTF-8, is an error: the decoder
// would replace invalid bytes, and the record keeps the raw bytes instead.
func decodeLine(line []byte) (any, error) {
	if !utf8.Valid(line) {
		return nil, errNotUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the first JSON value")
	}
	return value, nil
}

// emitFileRecord emits the jsonl_file record of one file. A failure to open
// or to read makes the record partial (OUT-7). The file has no content_sha1
// then: the bytes read are not the whole file.
func (s *transcriptsScan) emitFileRecord(path string, src lineSource, ids map[string]any, fi fs.FileInfo, counts lineCounts, checksum string, readErr error) error {
	data := map[string]any{"record_kind": jsonlFileKind, "source_type": src.sourceType}
	for k, v := range ids {
		data[k] = v
	}
	meta, mtime := fileMetadata(fi)
	for k, v := range meta {
		data[k] = v
	}
	data["line_count"], data["blank_line_count"] = counts.lines, counts.blank
	data["entry_count"], data["unparsed_count"] = counts.entries, counts.unparsed
	if readErr == nil {
		data["content_sha1"] = checksum
	} else {
		data["read_error"] = readErr.Error()
		data["evidence_partial"] = true
		s.st.Add("read_errors", 1)
		s.st.Issue(collection.Issue{Kind: "read", Path: path, Error: readErr.Error(), Account: s.username})
	}
	s.st.Add("jsonl_files_emitted", 1)
	return s.st.Emit(newTranscriptsRecord(s.env, s.username, path, mtime,
		"file modification time; last write to the file, not session start", data))
}

// fileMetadata returns the FIELD keys of the stat data and the modification
// time. They come from the open file, so they describe the bytes that were
// read.
func fileMetadata(fi fs.FileInfo) (map[string]any, time.Time) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return map[string]any{"file_original_length": int(fi.Size())}, fi.ModTime().UTC()
	}
	data := map[string]any{
		"file_mode":            int(st.Mode & 0o7777),
		"file_uid":             int(st.Uid),
		"file_gid":             int(st.Gid),
		"file_inode":           st.Ino,
		"file_device":          int(st.Dev),
		"file_original_length": int(st.Size),
	}
	for prefix, ts := range map[string]syscall.Timespec{
		"file_modified": st.Mtimespec, "file_changed": st.Ctimespec, "file_birth": st.Birthtimespec,
	} {
		data[prefix+"_time"] = formatUTC(time.Unix(ts.Sec, ts.Nsec))
		data[prefix+"_raw"] = ts.Sec*1_000_000_000 + ts.Nsec
	}
	return data, time.Unix(st.Mtimespec.Sec, st.Mtimespec.Nsec).UTC()
}
