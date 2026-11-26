// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

// extensionHomes returns the user home directories to search. Tests replace
// it.
var extensionHomes = CandidateHomes

// Test seams of the macOS protected-path rule. extensionStat and
// extensionReadDir read an extensions root, and extensionLoadIndex reads
// extensions.json. extensionEntryFlags and extensionRootWithFullDiskAccess
// run only after an EPERM (collection.MacOSProtectionAt).
var (
	extensionStat                   = os.Stat
	extensionReadDir                = os.ReadDir
	extensionLoadIndex              = loadExtensionsIndex
	extensionEntryFlags             = collection.EntryFlags
	extensionRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// extensionEditor describes one editor whose extensions the module reads.
type extensionEditor struct {
	module string // module name, e.g. "vscode_extensions"
	dir    string // directory under the home, e.g. ".vscode"
	prefix string // metadata key prefix, e.g. "vscode"
}

// extensionRun holds the state of one extension module run. All records go
// through st.Emit.
type extensionRun struct {
	editor   extensionEditor
	hostname string
	st       *collection.Status
}

// streamEditorExtensions emits one record for each extension directory of
// the editor, then one collection_status record. A failed source (home
// discovery, an extensions root or extensions.json) goes to source_errors
// and a collection_error record, and the run continues. An extension whose
// package.json fails still gets an extension record.
func streamEditorExtensions(ctx context.Context, run *collection.Run, editor extensionEditor, fn func(types.Record) error) error {
	log.Debug().Msg(editor.module + ": starting collection")

	hostname, _ := os.Hostname()
	env := collection.StatusEnvelope{
		Module:   editor.module,
		Category: "apps",
		Hostname: hostname,
	}
	if run != nil {
		env.CollectionID = run.Snapshot().CollectionID()
	}
	r := &extensionRun{editor: editor, hostname: hostname, st: collection.NewStatus(env, fn)}
	r.st.Add("extensions_emitted", 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add("manifest_errors", 0)
	r.st.Add("manifest_unparsed_count", 0)
	r.st.Add("manifest_not_regular_skipped", 0)
	r.st.Add("manifest_truncated_skipped", 0)
	r.st.Add(collection.DataVaultCounter, 0)
	r.st.Add(collection.ProtectedByMacOSCounter, 0)
	return r.st.Finish(ctx, r.collect(ctx))
}

// collect visits every extensions root. It returns only context and sink
// errors.
func (r *extensionRun) collect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	homes, err := extensionHomes()
	if err != nil {
		if err := r.sourceFailed("home_discovery", "", "discover", err); err != nil {
			return err
		}
	}
	r.st.Add("homes_count", len(homes))

	seen := make(map[string]bool, len(homes))
	for _, home := range homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		root := filepath.Join(home, r.editor.dir, "extensions")
		if seen[root] {
			continue
		}
		seen[root] = true
		if err := r.collectRoot(ctx, home, root); err != nil {
			return err
		}
	}
	return nil
}

// collectRoot emits the extensions of one root. An absent root, a root that
// is not a directory and an absent extensions.json add 1 to
// artifacts_excluded. A root or an extensions.json that macOS protects is
// an excluded_entry (protectedFailure). It returns only sink errors.
func (r *extensionRun) collectRoot(ctx context.Context, home, root string) error {
	fi, err := extensionStat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.st.Add("artifacts_excluded", 1)
		return nil
	case err != nil:
		return r.protectedFailure(ctx, home, root, "stat", err, nil)
	case !fi.IsDir():
		r.st.Add("artifacts_excluded", 1)
		return nil
	}

	// Load the index from extensions.json if present for this root.
	indexPath := filepath.Join(root, "extensions.json")
	index, indexRaw, indexInfo, err := extensionLoadIndex(indexPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.st.Add("artifacts_excluded", 1)
	case err != nil:
		if err := r.indexFailed(ctx, home, indexPath, indexRaw, indexInfo, err); err != nil {
			return err
		}
	}

	entries, err := extensionReadDir(root)
	if err != nil {
		if err := r.protectedFailure(ctx, home, root, "read_dir", err, nil); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if !e.IsDir() && (e.Type()&os.ModeSymlink) == 0 {
			// Skip non-directories (extensions.json is handled separately).
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "extensions.json" {
			continue
		}

		extDir := filepath.Join(root, name)
		// A symbolic link to a file is not an extension directory.
		if fi, err := os.Stat(extDir); err == nil && !fi.IsDir() {
			continue
		}

		// Read package.json once. The failure record uses the same bytes.
		raw, manifestInfo, err := readExtensionJSON(filepath.Join(extDir, "package.json"))
		var rec types.Record
		if err == nil {
			rec, err = buildExtensionRecord(r.editor.module, extDir, r.hostname, raw, index, r.editor.prefix)
		}
		if err != nil {
			rec = r.manifestFailureRecord(extDir, raw, manifestInfo, err)
		}
		if err := r.st.Emit(rec); err != nil {
			return err
		}
		r.st.Add("extensions_emitted", 1)
	}
	return nil
}

// indexFailed records an extensions.json that the module cannot read or
// parse as a failed source (R1, R10). The collection_error record keeps the
// bytes that the module read (R16): content_base64, content_sha1 and
// content_original_length. For a file above the read limit, it also has
// content_file_size and content_truncated. It has file, the file object of
// extensions.json: the fstat of the opened file, or the Lstat of a symbolic
// link or another entry that is not a regular file (with the link target).
// The module does not read such an entry. An open that macOS denies, with
// no byte read, is an excluded_entry with the same fields
// (protectedFailure). It returns only a sink error.
func (r *extensionRun) indexFailed(ctx context.Context, home, indexPath string, raw []byte, fi os.FileInfo, err error) error {
	stage, cause := "read", err
	fields := map[string]any{"file": extensionFileObject(indexPath, fi, err)}
	var pathErr *fs.PathError
	if len(raw) == 0 && !(errors.As(err, &pathErr) && pathErr.Op == "read") {
		// An open or a stat failed: a read error after the open stays a
		// failure, because the module can lose bytes.
		return r.protectedFailure(ctx, home, indexPath, stage, err, fields)
	}
	var truncated *safefile.TruncatedError
	switch {
	case isJSONError(err):
		// The error text already starts with "parse: ".
		stage, cause = "parse", errors.Unwrap(err)
		safefile.AddUnparsedBytes(fields, "content", raw, nil)
	case errors.As(err, &truncated):
		safefile.AddUnparsedBytes(fields, "content", truncated.Raw, nil)
		fields["content_file_size"] = truncated.Size
		fields["content_truncated"] = true
	}
	log.Debug().Err(cause).Str("source", indexPath).Str("stage", stage).Msg(r.editor.module + ": source failed")
	return r.st.Fail(collection.Failure{Source: indexPath, Path: indexPath, Stage: stage, Err: cause, Fields: fields})
}

// manifestFailureRecord returns the extension record for an extension
// whose package.json the module cannot read or parse (R2). raw holds the
// bytes that the module read and fi the file information that the read
// returned. The record has the directory data, manifest_error and
// manifest_file, the file object of package.json.
//
//   - A file that does not parse: the record keeps the raw bytes
//     (manifest_raw, or manifest_raw_base64 for bytes that are not UTF-8),
//     and manifest_unparsed_count adds 1 (R4).
//   - A file above the read limit: the record keeps the first bytes
//     (R11, R16) and has evidence_partial. manifest_truncated_skipped adds 1,
//     with an issue of kind manifest_truncated.
//   - A symbolic link or another entry that is not a regular file: the module
//     does not read it (R18). manifest_file is the Lstat of the entry, with
//     the link target for a link. The record has evidence_partial.
//     manifest_not_regular_skipped adds 1, with an issue of kind
//     manifest_not_regular.
//   - Another read failure: the record has evidence_partial.
//     manifest_errors adds 1, with an issue of kind manifest.
func (r *extensionRun) manifestFailureRecord(extDir string, raw []byte, manifestInfo os.FileInfo, manifestErr error) types.Record {
	collectedAt := time.Now().UTC()
	manifest := filepath.Join(extDir, "package.json")
	dirInfo, dirErr := os.Stat(extDir)
	createTime, modTime := directoryTimes(dirInfo, dirErr)
	eventTime, eventDesc := createTime.UTC(), "directory creation time"
	if createTime.IsZero() {
		eventTime, eventDesc = modTime.UTC(), "directory modification time"
	}
	if eventTime.IsZero() {
		eventTime, eventDesc = collectedAt, "collection_time (directory timestamps unavailable)"
	}
	data := map[string]any{
		"path_installed": extDir,
		"extension_id":   computeExtensionID(extDir, "", ""),
		"file":           directoryFileObject(extDir, dirInfo, dirErr),
		"manifest_file":  extensionFileObject(manifest, manifestInfo, manifestErr),
	}

	var truncated *safefile.TruncatedError
	var notRegular *safefile.NotRegularError
	switch {
	case isJSONError(manifestErr):
		data["manifest_error"] = manifestErr.Error()
		if utf8.Valid(raw) {
			data["manifest_raw"] = string(raw)
		} else {
			data["manifest_raw_base64"] = base64.StdEncoding.EncodeToString(raw)
		}
		r.st.Add("manifest_unparsed_count", 1)
		log.Debug().Err(manifestErr).Str("path", manifest).Msg(r.editor.module + ": package.json does not parse; raw bytes kept")
	case errors.As(manifestErr, &truncated):
		text := "read: " + manifestErr.Error()
		data["manifest_error"] = text
		safefile.AddTruncatedBytes(data, "manifest", truncated)
		r.st.Add("manifest_truncated_skipped", 1)
		r.st.Issue(collection.Issue{Kind: "manifest_truncated", Path: manifest, Error: text})
		log.Debug().Err(manifestErr).Str("path", manifest).Msg(r.editor.module + ": package.json is larger than the read limit; first bytes kept")
	case errors.As(manifestErr, &notRegular):
		text := "read: " + manifestErr.Error()
		data["manifest_error"] = text
		data["evidence_partial"] = true
		r.st.Add("manifest_not_regular_skipped", 1)
		r.st.Issue(collection.Issue{Kind: "manifest_not_regular", Path: manifest, Error: text})
		log.Debug().Err(manifestErr).Str("path", manifest).Msg(r.editor.module + ": package.json is not a regular file; not read")
	default:
		text := "read: " + manifestErr.Error()
		data["manifest_error"] = text
		data["evidence_partial"] = true
		r.st.Add("manifest_errors", 1)
		r.st.Issue(collection.Issue{Kind: "manifest", Path: manifest, Error: text})
		log.Debug().Err(manifestErr).Str("path", manifest).Msg(r.editor.module + ": package.json read failed")
	}

	return types.Record{
		Module:        r.editor.module,
		Category:      "apps",
		Hostname:      r.hostname,
		Username:      UsernameFromPath(extDir),
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    extDir,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// isJSONError reports whether err comes from the JSON decoder.
func isJSONError(err error) bool {
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	return errors.As(err, &syntaxErr) || errors.As(err, &typeErr)
}

// protectedFailure records err, the error of a read of path below home at
// stage. A path that macOS protects (collection.MacOSProtectionAt) is an
// excluded_entry with fields: not partial, no collection_error. Any other
// error is a failed source with fields and uf_datavault_error, when Kangal
// could not read the flags. It returns only a sink error.
func (r *extensionRun) protectedFailure(ctx context.Context, home, path, stage string, err error, fields map[string]any) error {
	protection, denied, ok := collection.MacOSProtectionAt(ctx, err, path, home, extensionEntryFlags, extensionRootWithFullDiskAccess)
	if ok {
		read := collection.ProtectedRead{Path: denied, Stage: stage, Error: err.Error()}
		if file, isFile := fields["file"].(map[string]any); isFile && denied == path {
			read.File = file
		}
		exclusion := protection.Exclusion(read)
		for k, v := range fields {
			if k != "file" {
				exclusion.Fields[k] = v
			}
		}
		return r.st.Exclude(exclusion)
	}
	for k, v := range protection.FailureFields() {
		if fields == nil {
			fields = map[string]any{}
		}
		fields[k] = v
	}
	log.Debug().Err(err).Str("source", path).Str("stage", stage).Msg(r.editor.module + ": source failed")
	return r.st.SourceFailureWith(path, path, stage, err, fields)
}

// sourceFailed records a failed source (R1). st.SourceFailure writes
// "<stage>: <err>" to source_errors under the source and emits a
// collection_error record. path is the source path, or empty when the
// source is not a path. It returns only a sink error.
func (r *extensionRun) sourceFailed(source, path, stage string, err error) error {
	log.Debug().Err(err).Str("source", source).Str("stage", stage).Msg(r.editor.module + ": source failed")
	return r.st.SourceFailure(source, path, stage, err)
}
