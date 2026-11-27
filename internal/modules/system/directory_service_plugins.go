// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
	"github.com/DataDog/kangal/internal/workpool"
)

const directoryPluginsName = "directory_service_plugins"

type directoryPluginRoot struct{ Path, Scope string }

// Private seams supply fixture sources without host commands.
type directoryPluginsModule struct {
	roots   []directoryPluginRoot
	report  func(context.Context) map[string]any
	readDir func(*os.File, int) ([]os.DirEntry, error)
}

func directoryPluginRoots() []directoryPluginRoot {
	return []directoryPluginRoot{{"/System/Library/OpenDirectory/Modules", "builtin_modern"}, {"/Library/OpenDirectory/Modules", "system_modern"}, {"/Library/DirectoryServices/PlugIns", "legacy"}}
}

func (directoryPluginsModule) Name() string     { return directoryPluginsName }
func (directoryPluginsModule) Category() string { return "system" }
func (directoryPluginsModule) Description() string {
	return "Collect native OpenDirectory and legacy plug-ins plus the current reported loaded-module snapshot."
}
func (directoryPluginsModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign}}
}
func init() { registry.Register(directoryPluginsModule{}) }

var _ registry.Module = directoryPluginsModule{}

func (m directoryPluginsModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) (retErr error) {
	log.Debug().Str("module", m.Name()).Msg(m.Name() + ": collection started")
	roots := m.roots
	if roots == nil {
		roots = directoryPluginRoots()
	}
	env := collection.StatusEnvelope{Module: m.Name(), Category: m.Category()}
	if run != nil {
		env.Hostname, env.CollectionID = run.Snapshot().Hostname(), run.Snapshot().CollectionID()
	}
	st := collection.NewStatus(env, emit)
	st.Add("roots_count", len(roots))
	for _, counter := range []string{"roots_scanned_count", "roots_excluded", "entries_count", "bundles_emitted", "source_read_errors", "chunks_emitted", "loaded_reports_emitted", "command_errors", "enrichment_failed_count", "symlinks_excluded"} {
		st.Add(counter, 0)
	}
	defer func() {
		log.Debug().Str("module", m.Name()).Msg(m.Name() + ": plugin collection finished")
		retErr = st.Finish(ctx, retErr)
	}()
	rootOwner := ""
	record := func(root directoryPluginRoot, path, kind string, data map[string]any, event time.Time, desc string) error {
		data["record_kind"], data["scope"] = kind, root.Scope
		rec := types.Record{Module: env.Module, Category: env.Category, Hostname: env.Hostname, CollectionID: env.CollectionID, Collected: time.Now().UTC(), EventTime: event, EventTimeDesc: desc, Username: rootOwner, SourcePath: path, Tool: "kangal", ToolVersion: types.Version, Data: data}
		if observation, ok := data["source_entry"].(map[string]any); ok {
			if file, ok := observation["file"].(map[string]any); ok && file["uid"] != nil {
				// The owner name of the entry; "" when the lookup failed.
				rec.Username, _ = file["owner_user"].(string)
			}
		}
		return emitPluginRecord(ctx, st, rec)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sha, err := run.SHA1(m.Name())
	if err != nil {
		return err
	}
	signing, err := run.CodeSign(m.Name())
	if err != nil {
		return err
	}
	for _, root := range roots {
		rootOwner = "root"
		log.Debug().Str("module", m.Name()).Str("source_path", root.Path).Msg(m.Name() + ": collecting fixed plugin root")
		if err := collectDirectoryRoot(ctx, root, sha, signing, st, record, m.readDir); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	report := m.report
	if report == nil {
		report = readDirectoryReport
	}
	data := report(ctx)
	reportFailed := data["evidence_partial"] == true
	reportErrors, _ := data["errors"].([]string)
	rootOwner = ""
	if err := record(directoryPluginRoot{Scope: "loaded_snapshot"}, "/usr/bin/odutil", "loaded_modules_report", data, time.Now().UTC(), "current diagnostic report collection time; not module execution time"); err != nil {
		return err
	}
	st.Add("loaded_reports_emitted", 1)
	// An error that the cancellation caused is not a source failure (R12):
	// the report record keeps it, and Finish records the cancel cause.
	failures := make([]string, 0, len(reportErrors))
	for _, text := range reportErrors {
		if !collection.CancelledFailure(ctx, errors.New(text)) {
			failures = append(failures, text)
		}
	}
	if reportFailed && (len(failures) > 0 || len(reportErrors) == 0) {
		text := strings.Join(failures, "; ")
		if text == "" {
			text = "the loaded module report is partial"
		}
		st.Add("command_errors", 1)
		// The report record keeps the output. When odutil gave output, the
		// failure is a source error only. When it gave no output, the whole
		// source failed.
		if directoryReportHasOutput(data) {
			st.SourceError("odutil", "run: "+text)
		} else if err := st.SourceFailure("odutil", "/usr/bin/odutil", "run", errors.New(text)); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// directoryReportHasOutput tells if the loaded module report kept output
// bytes from odutil.
func directoryReportHasOutput(data map[string]any) bool {
	for _, key := range []string{"stdout", "stderr"} {
		if stream, ok := data[key].(map[string]any); ok {
			if length, ok := stream["retained_length"].(int); ok && length > 0 {
				return true
			}
		}
	}
	return false
}

// directoryPluginBundle is the bundle record of one plugin root entry.
type directoryPluginBundle struct {
	path  string
	data  map[string]any
	event time.Time
	desc  string
}

// observeDirectoryPlugin builds the bundle record of one entry of dir. It
// returns an error only for a cancellation.
func observeDirectoryPlugin(ctx context.Context, root string, dir *os.File, entry os.DirEntry, sha collection.SHA1Handle, signing collection.CodeSignHandle, st *collection.Status) (directoryPluginBundle, error) {
	path := filepath.Join(root, entry.Name())
	var stat unix.Stat_t
	observationErr := sysretry.Fstatat(ctx, int(dir.Fd()), entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW)
	data := map[string]any{"bundle_path": path, "evidence_partial": false, "errors": []string{}}
	observation := pluginEntryObservation(path, entry.Name())
	data["source_entry"] = observation
	if observationErr != nil {
		observation["observation_error"] = observationErr.Error()
		pluginEvidenceError(directoryPluginsName, data, observationErr)
	} else {
		identity := pluginIdentity(stat)
		observation["file"] = pluginFileObject(path, collection.FileSourceFstatat, identity, "", nil)
		switch identity.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			target, linkErr := pluginReadlinkAt(int(dir.Fd()), entry.Name())
			observation["file"] = pluginFileObject(path, collection.FileSourceFstatat, identity, target, linkErr)
			// Kangal does not follow a bundle symlink, by design: the
			// record keeps the link, and the status counts it (R20).
			st.Add("symlinks_excluded", 1)
			if linkErr != nil {
				observation["observation_error"] = linkErr.Error()
				pluginEvidenceError(directoryPluginsName, data, linkErr)
			}
		case unix.S_IFDIR:
			parsed, enrichmentFailed := inspectPluginBundle(ctx, directoryPluginsName, path, identity, sha, signing, nil)
			if enrichmentFailed {
				st.Add("enrichment_failed_count", 1)
			}
			for key, value := range parsed {
				data[key] = value
			}
		default:
			pluginEvidenceError(directoryPluginsName, data, fmt.Errorf("unexpected non-directory plugin entry: %s", pluginEntryType(identity.Mode)))
		}
	}
	if err := ctx.Err(); err != nil {
		return directoryPluginBundle{}, err
	}
	event := time.Now().UTC()
	desc := "collection time; source modification time unavailable"
	if observationErr == nil {
		event = time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC()
		desc = "bundle entry modification time; not installation or execution time"
	}
	return directoryPluginBundle{path: path, data: data, event: event, desc: desc}, nil
}

type directoryPluginEmitter func(directoryPluginRoot, string, string, map[string]any, time.Time, string) error

func collectDirectoryRoot(ctx context.Context, source directoryPluginRoot, sha collection.SHA1Handle, signing collection.CodeSignHandle, st *collection.Status, emit directoryPluginEmitter, readDir func(*os.File, int) ([]os.DirEntry, error)) (retErr error) {
	root := source.Path
	record := func(path, kind string, data map[string]any, event time.Time, desc string) error {
		return emit(source, path, kind, data, event, desc)
	}
	// failed records one failed root: the status counter, a source_status
	// record, and st.SourceFailure (the source error and a collection_error
	// record).
	failed := func(state, stage string, err error, extra map[string]any) error {
		if ctx.Err() != nil {
			return ctx.Err() // A cancellation is not a source failure.
		}
		st.Add("source_read_errors", 1)
		data := map[string]any{"status": state, "error": err.Error()}
		maps.Copy(data, extra)
		if emitErr := record(root, "source_status", data, time.Now().UTC(), "collection time"); emitErr != nil {
			return emitErr
		}
		return st.SourceFailure(root, root, stage, err)
	}
	log.Debug().Str("module", directoryPluginsName).Str("source_path", root).Msg(directoryPluginsName + ": collecting fixed plugin root")
	dir, err := openPluginPath(ctx, root, true)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			st.Add("roots_excluded", 1)
			return record(root, "source_status", map[string]any{"status": "absent"}, time.Now().UTC(), "collection time")
		}
		log.Debug().Err(err).Str("source_path", root).Msg(directoryPluginsName + ": plugin root unavailable")
		return failed("unavailable", "open", err, map[string]any{"source_entry": pluginSourceObservation(ctx, root, err)})
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil {
			if retErr == nil {
				retErr = failed("partial", "close", closeErr, nil)
			} else {
				st.Add("source_read_errors", 1)
				st.SourceError(root, "close: "+closeErr.Error())
				retErr = errors.Join(retErr, closeErr)
			}
		}
	}()
	rootIdentity, err := pluginDescriptorIdentity(dir)
	if err != nil {
		return failed("unavailable", "stat", err, nil)
	}
	st.Add("roots_scanned_count", 1)
	rootEntries := 0
	sourceFailed := false
	if readDir == nil {
		readDir = func(file *os.File, limit int) ([]os.DirEntry, error) { return file.ReadDir(limit) }
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, readErr := readDir(dir, 64)
		rootEntries += len(entries)
		st.Add("entries_count", len(entries))
		// The codesign runs of one directory batch run workpool.Workers at a
		// time. The records keep the directory order.
		err := workpool.Ordered(ctx, workpool.Workers, entries, func(ctx context.Context, entry os.DirEntry) (directoryPluginBundle, error) {
			return observeDirectoryPlugin(ctx, root, dir, entry, sha, signing, st)
		}, func(_ os.DirEntry, bundle directoryPluginBundle) error {
			if err := record(bundle.path, "bundle", bundle.data, bundle.event, bundle.desc); err != nil {
				return err
			}
			st.Add("bundles_emitted", 1)
			return nil
		})
		if err != nil {
			return err
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			sourceFailed = true
			log.Debug().Err(readErr).Str("source_path", root).Msg(directoryPluginsName + ": plugin directory enumeration failed")
			if err := failed("partial", "read", readErr, nil); err != nil {
				return err
			}
			break
		}
	}
	if err := verifyPluginPath(ctx, root, rootIdentity, true); err != nil {
		sourceFailed = true
		if err := failed("partial", "verify", err, nil); err != nil {
			return err
		}
	}
	if rootEntries == 0 && !sourceFailed {
		return record(root, "source_status", map[string]any{"status": "empty", "scope": source.Scope}, time.Now().UTC(), "collection time")
	}
	return nil
}
