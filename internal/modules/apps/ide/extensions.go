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
	"github.com/DataDog/kangal/internal/types"
)

// extensionHomes returns the user home directories to search. Tests replace
// it.
var extensionHomes = CandidateHomes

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
		if err := r.collectRoot(root); err != nil {
			return err
		}
	}
	return nil
}

// collectRoot emits the extensions of one root. An absent root, a root that
// is not a directory and an absent extensions.json add 1 to
// artifacts_excluded. It returns only sink errors.
func (r *extensionRun) collectRoot(root string) error {
	fi, err := os.Stat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.st.Add("artifacts_excluded", 1)
		return nil
	case err != nil:
		return r.sourceFailed(root, root, "stat", err)
	case !fi.IsDir():
		r.st.Add("artifacts_excluded", 1)
		return nil
	}

	// Load the index from extensions.json if present for this root.
	indexPath := filepath.Join(root, "extensions.json")
	index, err := loadExtensionsIndex(indexPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.st.Add("artifacts_excluded", 1)
	case err != nil:
		stage, cause := "read", err
		if isJSONError(err) {
			// The error text already starts with "parse: ".
			stage, cause = "parse", errors.Unwrap(err)
		}
		if err := r.sourceFailed(indexPath, indexPath, stage, cause); err != nil {
			return err
		}
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		if err := r.sourceFailed(root, root, "read_dir", err); err != nil {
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

		rec, err := buildExtensionRecord(r.editor.module, extDir, r.hostname, index, r.editor.prefix)
		if err != nil {
			rec = r.manifestFailureRecord(extDir, err)
		}
		if err := r.st.Emit(rec); err != nil {
			return err
		}
		r.st.Add("extensions_emitted", 1)
	}
	return nil
}

// manifestFailureRecord returns the extension record for an extension
// whose package.json the module cannot read or parse (R2). The record has
// the directory data and manifest_error. When the file does not parse, the
// record keeps the raw bytes (manifest_raw, or manifest_raw_base64 for bytes
// that are not UTF-8) and adds 1 to manifest_unparsed_count (R4). When the
// module cannot read the file, the record has evidence_partial, and the
// failure adds 1 to manifest_errors and an issue of kind manifest.
func (r *extensionRun) manifestFailureRecord(extDir string, manifestErr error) types.Record {
	manifest := filepath.Join(extDir, "package.json")
	createTime, modTime := FileTimes(extDir)
	eventTime, eventDesc := createTime.UTC(), "directory creation time"
	if createTime.IsZero() {
		eventTime, eventDesc = modTime.UTC(), "directory modification time"
	}
	data := map[string]any{
		"path_installed": extDir,
		"dir_created":    createTime.UTC().Format(time.RFC3339Nano),
		"dir_modified":   modTime.UTC().Format(time.RFC3339Nano),
		"extension_id":   computeExtensionID(extDir, "", ""),
	}

	var raw []byte
	readErr := manifestErr
	if isJSONError(manifestErr) {
		raw, readErr = os.ReadFile(manifest)
	}
	switch {
	case readErr == nil:
		data["manifest_error"] = manifestErr.Error()
		if utf8.Valid(raw) {
			data["manifest_raw"] = string(raw)
		} else {
			data["manifest_raw_base64"] = base64.StdEncoding.EncodeToString(raw)
		}
		r.st.Add("manifest_unparsed_count", 1)
		log.Debug().Err(manifestErr).Str("path", manifest).Msg(r.editor.module + ": package.json does not parse; raw bytes kept")
	default:
		text := "read: " + readErr.Error()
		data["manifest_error"] = text
		data["evidence_partial"] = true
		r.st.Add("manifest_errors", 1)
		r.st.Issue(collection.Issue{Kind: "manifest", Path: manifest, Error: text})
		log.Debug().Err(readErr).Str("path", manifest).Msg(r.editor.module + ": package.json read failed")
	}

	return types.Record{
		Module:        r.editor.module,
		Category:      "apps",
		Hostname:      r.hostname,
		Username:      UsernameFromPath(extDir),
		Collected:     time.Now().UTC(),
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

// sourceFailed records a failed source (R1). st.SourceFailure writes
// "<stage>: <err>" to source_errors under the source and emits a
// collection_error record. path is the source path, or empty when the
// source is not a path. It returns only a sink error.
func (r *extensionRun) sourceFailed(source, path, stage string, err error) error {
	log.Debug().Err(err).Str("source", source).Str("stage", stage).Msg(r.editor.module + ": source failed")
	return r.st.SourceFailure(source, path, stage, err)
}
