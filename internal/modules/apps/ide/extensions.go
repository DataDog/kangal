// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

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
	editor       extensionEditor
	hostname     string
	collectionID string
	st           *collection.Status
}

// streamEditorExtensions emits one record for each extension directory of
// the editor, then one collection_status record. A failed source (home
// discovery, an extensions root, extensions.json or a package.json) goes to
// source_errors and a collection_error record, and the run continues.
func streamEditorExtensions(ctx context.Context, run *collection.Run, editor extensionEditor, fn func(types.Record) error) error {
	log.Debug().Msg(editor.module + ": starting collection")

	hostname, _ := os.Hostname()
	env := collection.StatusEnvelope{
		Module:      editor.module,
		Category:    "apps",
		Hostname:    hostname,
		CollectedAt: time.Now().UTC(),
	}
	if run != nil {
		env.CollectionID = run.Snapshot().CollectionID()
	}
	r := &extensionRun{editor: editor, hostname: hostname, collectionID: env.CollectionID, st: collection.NewStatus(env, fn)}
	r.st.Add("extensions_emitted", 0)
	r.st.Add("artifacts_excluded", 0)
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
		if err := r.sourceFailed(indexPath, indexPath, "read", err); err != nil {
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
			manifest := filepath.Join(extDir, "package.json")
			if err := r.sourceFailed(manifest, extDir, "read", err); err != nil {
				return err
			}
			continue
		}
		if err := r.st.Emit(rec); err != nil {
			return err
		}
		r.st.Add("extensions_emitted", 1)
	}
	return nil
}

// sourceFailed records a failed source (OUT-7). It writes the error to
// source_errors under the source and emits a collection_error record. The
// owner path gives the record username. It returns only a sink error.
func (r *extensionRun) sourceFailed(source, ownerPath, stage string, err error) error {
	log.Debug().Err(err).Str("source", source).Str("stage", stage).Msg(r.editor.module + ": source failed")
	r.st.SourceError(source, stage+": "+err.Error())
	data := map[string]any{
		"record_kind": collection.ErrorRecordKind,
		"source":      source,
		"stage":       stage,
		"error":       err.Error(),
	}
	path := ""
	if filepath.IsAbs(source) {
		path = source
		data["path"] = source
	}
	username := ""
	if ownerPath != "" {
		username = UsernameFromPath(ownerPath)
	}
	now := time.Now().UTC()
	return r.st.Emit(types.Record{
		Module:        r.editor.module,
		Category:      "apps",
		CollectionID:  r.collectionID,
		Hostname:      r.hostname,
		Username:      username,
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection time",
		SourcePath:    path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	})
}
