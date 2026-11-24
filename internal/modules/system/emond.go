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
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	emondModuleName = "emond"
	emondCategory   = "system"

	// maxEmondFileBytes caps how much of a rule/marker file we read. emond rule
	// files are tiny in practice; anything larger is captured up to the cap and
	// flagged truncated so evidence is never silently dropped.
	maxEmondFileBytes = 4 * 1024 * 1024
	// maxEmondDataFieldBytes caps base64 emission of an individual decoded plist
	// <data> blob. The whole-blob SHA1 and length are always preserved.
	maxEmondDataFieldBytes = 256 * 1024
	// maxEmondWalkDepth bounds directory recursion to defend against deep or
	// looping layouts; emond directories are flat in practice.
	maxEmondWalkDepth = 16
)

type emondSourceType string

const (
	emondSourceRuleFile     emondSourceType = "rule_file"
	emondSourceClientMarker emondSourceType = "client_marker"
)

const emondKindFile = "file"

type emondModule struct{}

func (emondModule) Name() string { return emondModuleName }

func (emondModule) Description() string {
	return "Enumerate macOS emond (Event Monitor) persistence: rule files under /etc/emond.d/rules and client markers under /private/var/db/emondClients, with full rule content."
}

func (emondModule) Category() string { return emondCategory }

func (emondModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(emondModule{}) }

// Compile-time verification that emondModule satisfies registry.Module.
var _ registry.Module = emondModule{}

// emondTargets holds the directories to enumerate.
type emondTargets struct {
	RulesDirs   []string
	ClientsDirs []string
}

// emondTargetsResolver returns the real system paths. It is a test injection
// point: tests swap it for fixture directories and restore it with t.Cleanup,
// so those tests must not call t.Parallel().
var emondTargetsResolver = func() emondTargets {
	return emondTargets{
		RulesDirs:   []string{"/etc/emond.d/rules"},
		ClientsDirs: []string{"/private/var/db/emondClients"},
	}
}

// emondStats holds the provenance counters of the status record. They show
// that a run checked each source, so an empty result (the common case for
// emond) is a clean result and not a gap.
type emondStats struct {
	dirsScanned     int
	dirsAbsent      int
	ruleFiles       int
	clientMarkers   int
	subdirsRecursed int
	unreadableFiles int
	plistUnparsed   int
	symlinks        int
	dirErrors       int
	depthSkipped    int
}

// addTo writes the counters to the status. A read error or a directory left
// out by the depth limit sets partial (U6). An unparsed rule plist keeps its
// raw content, so it does not set partial (R4).
func (s *emondStats) addTo(st *collection.Status) {
	st.Add("dirs_scanned_count", s.dirsScanned)
	st.Add("dirs_excluded", s.dirsAbsent)
	st.Add("subdirs_recursed_count", s.subdirsRecursed)
	st.Add("rule_files_emitted", s.ruleFiles)
	st.Add("client_markers_emitted", s.clientMarkers)
	st.Add("symlinks_count", s.symlinks)
	st.Add("read_errors", s.unreadableFiles)
	st.Add("error_records_emitted", s.dirErrors)
	st.Add("plist_unparsed_count", s.plistUnparsed)
	st.Add("depth_limit_skipped", s.depthSkipped)
	st.Add("symlink_dirs_excluded", 0)
}

// emondWalk carries the state that is invariant across a single collection run.
// Bundling it keeps walkDir/processFile signatures small and ensures every
// record emitted by one Stream call shares the same collectedAt timestamp.
type emondWalk struct {
	collectedAt time.Time
	seen        map[string]struct{}
	stats       *emondStats
	st          *collection.Status
}

func (m emondModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	w := &emondWalk{
		collectedAt: collectedAt,
		seen:        map[string]struct{}{},
		stats:       &emondStats{},
		st: collection.NewStatus(collection.StatusEnvelope{
			Module:      emondModuleName,
			Category:    emondCategory,
			Hostname:    cachedHostname(),
			CollectedAt: collectedAt,
		}, fn),
	}
	log.Debug().Msg("emond: starting collection")

	targets := emondTargetsResolver()
	log.Debug().Msg("emond: resolved sources")
	w.st.Set("rules_dirs", targets.RulesDirs)
	w.st.Set("clients_dirs", targets.ClientsDirs)

	err := w.walkTargets(ctx, targets)
	w.stats.addTo(w.st)
	log.Debug().Int("dirs_scanned", w.stats.dirsScanned).Int("dirs_absent", w.stats.dirsAbsent).Int("rule_files", w.stats.ruleFiles).Int("client_markers", w.stats.clientMarkers).Int("unreadable_files", w.stats.unreadableFiles).Int("plist_unparsed", w.stats.plistUnparsed).Int("symlinks", w.stats.symlinks).Msg("emond: finished collection")
	return w.st.Finish(ctx, err)
}

// walkTargets walks every configured directory. It stops on cancellation or
// a sink failure.
func (w *emondWalk) walkTargets(ctx context.Context, targets emondTargets) error {
	for _, dir := range targets.RulesDirs {
		if err := w.walkDir(ctx, dir, emondSourceRuleFile, 0); err != nil {
			return err
		}
	}
	for _, dir := range targets.ClientsDirs {
		if err := w.walkDir(ctx, dir, emondSourceClientMarker, 0); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// dirFailure records a directory that the walk cannot read. The directory
// is a whole source, so st.SourceFailure writes source_errors[dir] and one
// collection_error record (R1, R2).
func (w *emondWalk) dirFailure(ctx context.Context, dir, stage string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if emitErr := w.st.SourceFailure(dir, dir, stage, err); emitErr != nil {
		return emitErr
	}
	w.stats.dirErrors++
	return nil
}

// walkDir enumerates dir, emitting one record per regular file (and per symlink,
// with content unread). Real subdirectories are recursed into so every file is
// captured. Symlinked directory entries are recorded but not followed.
func (w *emondWalk) walkDir(ctx context.Context, dir string, sourceType emondSourceType, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxEmondWalkDepth {
		log.Debug().Str("path", dir).Int("depth", depth).Msg("emond: max directory recursion depth reached; not descending further")
		// A limit leaves the directory out (U5): partial, no collection_error.
		// The directory has its own item record with skip_reason (R11).
		w.stats.depthSkipped++
		msg := fmt.Sprintf("max recursion depth %d reached; directory not read", maxEmondWalkDepth)
		w.st.Issue(collection.Issue{Kind: "max_depth", Path: dir, Error: msg})
		return w.emitUncollected(dir, sourceType, "skip_reason", msg)
	}

	// Lstat (no-follow) before reading so a symlinked directory is never
	// traversed: os.ReadDir follows symlinks, so an attacker-planted symlink at a
	// configured root would redirect collection to an unrelated location and
	// mislabel its contents as emond artifacts. This also closes a TOCTOU window
	// where a subdirectory entry is swapped for a symlink between its entry-Lstat
	// and the recursive read.
	di, err := os.Lstat(dir)
	if err != nil {
		// A configured root (depth 0) that is absent is the expected clean-system
		// case. A *subdirectory* that is absent here was just Lstat'd as a directory
		// during this walk, so its disappearance is a TOCTOU anomaly — surface it
		// rather than counting it as a clean absent root.
		if os.IsNotExist(err) && depth == 0 {
			w.stats.dirsAbsent++
			log.Debug().Str("path", dir).Err(err).Msg("emond: directory not present; skipping")
			return nil
		}
		log.Debug().Int("depth", depth).Str("path", dir).Err(err).Msg("emond: directory unreadable; surfacing in status and skipping")
		return w.dirFailure(ctx, dir, "lstat", err)
	}
	if di.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(dir)
		log.Debug().Str("path", dir).Int("depth", depth).Msg("emond: directory is a symbolic link; not followed")
		// By design, the walk does not follow a symbolic link (R6).
		return w.st.Excluded("symlink_dirs_excluded", dir, fmt.Sprintf("directory is a symbolic link to %q; not followed", target))
	}
	if !di.IsDir() {
		log.Debug().Str("path", dir).Int("depth", depth).Msg("emond: configured path is not a directory; skipping")
		return w.dirFailure(ctx, dir, "lstat", errors.New("configured path is not a directory"))
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		// Path exists and is a real directory, so a read failure here is a surfaced
		// error (e.g. permissions, or a TOCTOU removal between lstat and read).
		log.Debug().Int("depth", depth).Str("path", dir).Err(err).Msg("emond: directory unreadable; surfacing in status and skipping")
		return w.dirFailure(ctx, dir, "read_dir", err)
	}
	// dirs_scanned counts configured target roots only, so it stays consistent with
	// dirs_absent; descent into subdirectories is tracked by subdirs_recursed.
	if depth == 0 {
		w.stats.dirsScanned++
	}
	log.Debug().Str("path", dir).Int("entries", len(entries)).Int("depth", depth).Msg("emond: read directory")

	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir, ent.Name())
		fi, err := os.Lstat(path)
		if err != nil {
			// A directory entry we just listed but cannot lstat is a surfaced
			// failure; emit a partial record so the path is never lost.
			w.stats.unreadableFiles++
			w.st.Issue(collection.Issue{Kind: "read", Path: path, Error: err.Error()})
			log.Debug().Str("path", path).Err(err).Msg("emond: entry unreadable; emitting partial record")
			if emitErr := w.emitUnreadable(path, sourceType, err.Error()); emitErr != nil {
				return emitErr
			}
			continue
		}

		if fi.IsDir() {
			w.stats.subdirsRecursed++
			log.Debug().Str("path", path).Msg("emond: descending into subdirectory")
			if err := w.walkDir(ctx, path, sourceType, depth+1); err != nil {
				return err
			}
			continue
		}

		if err := w.processFile(ctx, path, fi, sourceType); err != nil {
			return err
		}
	}
	return nil
}

func (w *emondWalk) processFile(ctx context.Context, path string, fi os.FileInfo, sourceType emondSourceType) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dedupeKey := emondDedupeKey(path, fi)
	if _, ok := w.seen[dedupeKey]; ok {
		log.Debug().Str("path", path).Msg("emond: path already collected; skipping duplicate")
		return nil
	}
	w.seen[dedupeKey] = struct{}{}

	meta := buildFileMetadata(path, fi)
	eventTime, eventDesc := meta.eventTime()

	data := make(map[string]any, 12)
	data["source_type"] = string(sourceType)
	data["record_kind"] = emondKindFile
	data["path"] = path
	data["canonical_source_path"] = dedupeKey
	data["file"] = meta.toMap()
	switch sourceType {
	case emondSourceRuleFile:
		w.stats.ruleFiles++
		data["rule_name"] = filepath.Base(path)
	case emondSourceClientMarker:
		w.stats.clientMarkers++
		// Client markers are typically empty files whose presence (and name)
		// arms emond; the name is the primary evidence.
		data["client_name"] = filepath.Base(path)
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		w.stats.symlinks++
		data["integrity_issues"] = []string{"symbolic_link"}
		data["read_error"] = "entry is a symbolic link; content not read"
		log.Debug().Str("path", path).Msg("emond: entry is a symlink; emitting metadata-only record")
		return w.st.Emit(w.record(meta, eventTime, eventDesc, path, data))
	}

	if !fi.Mode().IsRegular() {
		data["read_error"] = "entry is not a regular file; content not read"
		data["integrity_issues"] = []string{"non_regular_file"}
		log.Debug().Str("path", path).Msg("emond: entry is not a regular file; emitting metadata-only record")
		return w.st.Emit(w.record(meta, eventTime, eventDesc, path, data))
	}

	content, truncated, openIssues, readErr := readAtOutputSpoolFileNoFollow(path, fi, maxEmondFileBytes)
	if len(openIssues) > 0 {
		data["integrity_issues"] = openIssues
	}
	if readErr != nil {
		w.stats.unreadableFiles++
		data["read_error"] = readErr.Error()
		data["evidence_partial"] = true
		w.st.Issue(collection.Issue{Kind: "read", Path: path, Error: readErr.Error()})
		log.Debug().Str("path", path).Err(readErr).Msg("emond: file content unreadable; emitting partial record")
		return w.st.Emit(w.record(meta, eventTime, eventDesc, path, data))
	}

	setEmondContent(data, content, truncated)
	if !truncated && len(openIssues) == 0 {
		// The whole content of the file that the object describes.
		setFileObjectSHA1(data, "file", data["content_sha1"].(string))
	}
	if truncated {
		// The record keeps only a prefix of the file (R5).
		data["evidence_partial"] = true
		w.st.Issue(collection.Issue{Kind: "file_truncated", Path: path, Error: fmt.Sprintf("file is larger than the read limit of %d bytes; content is a prefix", maxEmondFileBytes)})
		log.Debug().Str("path", path).Int("cap", maxEmondFileBytes).Int64("file_size", fi.Size()).Msg("emond: file exceeded read cap; captured truncated content")
	}

	// Rule files are plists (XML or binary); parse the full structure dynamically.
	if sourceType == emondSourceRuleFile {
		decoded, decErr := decodeEmondPlist(content)
		if decErr != nil {
			w.stats.plistUnparsed++
			data["plist_error"] = decErr.Error()
			log.Debug().Str("path", path).Msg("emond: rule plist decode failed; raw content captured, parsed structure unavailable")
		} else {
			data["plist"] = normalizeEmondValue(decoded)
			setEmondRuleCount(data, decoded, path)
		}
	}

	return w.st.Emit(w.record(meta, eventTime, eventDesc, path, data))
}

// setEmondRuleCount records how many rules a decoded rule plist holds. emond
// rule files are conventionally a top-level array of rule dicts, but a single
// rule may appear as a top-level dict; both forms are counted. An unexpected
// top-level type is surfaced at Warn rather than left silently uncounted.
func setEmondRuleCount(data map[string]any, decoded any, path string) {
	switch rv := decoded.(type) {
	case []any:
		data["rule_count"] = len(rv)
		log.Debug().Str("path", path).Int("rule_count", len(rv)).Msg("emond: rule plist parsed")
	case []map[string]any:
		data["rule_count"] = len(rv)
		log.Debug().Str("path", path).Int("rule_count", len(rv)).Msg("emond: rule plist parsed")
	case map[string]any:
		data["rule_count"] = 1
		log.Debug().Str("path", path).Int("rule_count", 1).Msg("emond: rule plist parsed (single top-level dict)")
	default:
		log.Debug().Str("path", path).Msg("emond: rule plist top-level type unexpected; rule_count not set")
	}
}

// emondDedupeKey resolves symlinks to a canonical path so the same artifact is
// not emitted twice, but keeps symlink paths distinct from their targets.
func emondDedupeKey(path string, fi os.FileInfo) string {
	if fi.Mode()&os.ModeSymlink != 0 {
		return filepath.Clean(path)
	}
	return canonicalPath(path)
}

// setEmondContent records file content faithfully: SHA1 and size always, the
// raw text when the bytes are valid UTF-8 (rule plists are XML), or base64 for
// binary content (binary plists) so nothing is lost. When truncated, the hash
// and content cover only the captured prefix.
func setEmondContent(data map[string]any, content []byte, truncated bool) {
	data["content_size"] = len(content)
	data["content_sha1"] = sha1Sum(content)
	if truncated {
		data["content_truncated"] = true
	}
	if utf8.Valid(content) {
		data["content_raw"] = string(content)
		return
	}
	data["content_binary"] = true
	data["content_base64"] = base64.StdEncoding.EncodeToString(content)
}

func decodeEmondPlist(content []byte) (any, error) {
	var v any
	if err := plist.NewDecoder(bytes.NewReader(content)).Decode(&v); err != nil {
		return nil, fmt.Errorf("plist decode failed: %w", err)
	}
	return v, nil
}

// normalizeEmondValue walks a decoded plist tree and converts it into a
// JSON-faithful structure: every key/element is preserved (dynamic complete
// parsing), <data> blobs become {sha1,length,base64}, and <date> values become
// RFC3339Nano UTC strings. No field is cherry-picked or dropped.
func normalizeEmondValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			out[k] = normalizeEmondValue(vv)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = normalizeEmondValue(t[i])
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = normalizeEmondValue(t[i])
		}
		return out
	case []byte:
		return emondBinaryField(t)
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano)
	default:
		return v
	}
}

// emondBinaryField renders a decoded <data> blob with its full-blob SHA1 and
// length preserved, and base64 capped at maxEmondDataFieldBytes.
func emondBinaryField(b []byte) map[string]any {
	out := map[string]any{
		"length": len(b),
		"sha1":   sha1Sum(b),
	}
	content := b
	if len(b) > maxEmondDataFieldBytes {
		content = b[:maxEmondDataFieldBytes]
		out["truncated"] = true
	}
	out["base64"] = base64.StdEncoding.EncodeToString(content)
	return out
}

// record builds a file/marker record stamped with the run's shared collectedAt
// so all records from one Stream call correlate on the Collected timestamp.
func (w *emondWalk) record(meta fileMetadata, eventTime time.Time, eventDesc, sourcePath string, data map[string]any) types.Record {
	return types.Record{
		Module:        emondModuleName,
		Category:      emondCategory,
		Hostname:      meta.Hostname,
		Username:      meta.OwnerUser,
		Collected:     w.collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// emitUnreadable emits a partial record for a listed entry that could not be
// lstat'd, so the path is preserved even without metadata. The path is audit
// evidence that must not be lost.
func (w *emondWalk) emitUnreadable(path string, sourceType emondSourceType, errMsg string) error {
	return w.emitUncollected(path, sourceType, "read_error", errMsg)
}

// emitUncollected emits a partial record for one path that the run does not
// collect: field (read_error or skip_reason) holds the cause, and
// evidence_partial is true (R2, R11).
func (w *emondWalk) emitUncollected(path string, sourceType emondSourceType, field, msg string) error {
	data := map[string]any{
		"source_type":      string(sourceType),
		"record_kind":      emondKindFile,
		"path":             path,
		field:              msg,
		"evidence_partial": true,
	}
	return w.st.Emit(types.Record{
		Module:        emondModuleName,
		Category:      emondCategory,
		Hostname:      cachedHostname(),
		Collected:     w.collectedAt,
		EventTime:     w.collectedAt,
		EventTimeDesc: "collection time (entry metadata unavailable)",
		SourcePath:    path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	})
}
