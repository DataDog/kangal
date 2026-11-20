// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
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
	counts := map[string]any{"source_roots": len(roots), "source_directories": 0, "roots_absent": 0, "loaded_reports": 0, "command_errors": 0, "evidence_chunk_records": 0, "source_entries": 0, "bundle_records": 0, "partial_records": 0, "source_errors": 0}
	callbackFailed := false
	rootOwner := ""
	record := func(root directoryPluginRoot, path, kind string, data map[string]any, event time.Time, desc string) error {
		data["record_kind"], data["scope"] = kind, root.Scope
		rec := types.Record{Module: m.Name(), Category: m.Category(), Collected: time.Now().UTC(), EventTime: event, EventTimeDesc: desc, Username: rootOwner, SourcePath: path, Tool: "kangal", ToolVersion: types.Version, Data: data}
		if observation, ok := data["source_entry"].(map[string]any); ok {
			if metadata, ok := observation["metadata"].(map[string]any); ok {
				if uid, ok := metadata["uid"].(uint32); ok {
					rec.Username = pluginOwnerName(uid)
				}
			}
		}
		if run != nil {
			rec.Hostname = run.Snapshot().Hostname()
			rec.CollectionID = run.Snapshot().CollectionID()
		}
		emitCtx := ctx
		if kind == "collection_status" {
			emitCtx = context.WithoutCancel(ctx)
		}
		chunks, failed, err := emitPluginRecordLegacy(emitCtx, rec, emit)
		counts["evidence_chunk_records"] = counts["evidence_chunk_records"].(int) + chunks
		callbackFailed = callbackFailed || failed
		if err != nil {
			return err
		}

		return nil
	}
	defer func() {
		if callbackFailed {
			return
		}
		status := "complete"
		if counts["partial_records"].(int) > 0 || counts["source_errors"].(int) > 0 || counts["command_errors"].(int) > 0 || retErr != nil {
			status = "partial"
		}
		counts["status"] = status

		if retErr != nil {
			counts["error"] = retErr.Error()
		}
		log.Debug().Str("module", m.Name()).Int("bundle_records", counts["bundle_records"].(int)).Int("source_errors", counts["source_errors"].(int)).Int("partial_records", counts["partial_records"].(int)).Msg(m.Name() + ": plugin collection finished")
		rootOwner = ""
		err := record(directoryPluginRoot{Scope: "collection"}, "", "collection_status", counts, time.Now().UTC(), "collection time")
		if err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()
	sha, err := run.SHA1(m.Name())
	if err != nil {
		return err
	}
	signing, err := run.CodeSign(m.Name())
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, root := range roots {
		rootOwner = "root"
		log.Debug().Str("module", m.Name()).Str("source_path", root.Path).Msg(m.Name() + ": collecting fixed plugin root")
		if err := collectDirectoryRoot(ctx, root, sha, signing, counts, record, m.readDir); err != nil {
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
	counts["loaded_reports"] = 1
	if data["partial"] == true {
		counts["command_errors"] = 1
	}
	rootOwner = ""
	if err := record(directoryPluginRoot{Scope: "loaded_snapshot"}, "/usr/bin/odutil", "loaded_modules_report", data, time.Now().UTC(), "current diagnostic report collection time; not module execution time"); err != nil {
		return err
	}
	return ctx.Err()
}

type directoryPluginEmitter func(directoryPluginRoot, string, string, map[string]any, time.Time, string) error

func collectDirectoryRoot(ctx context.Context, source directoryPluginRoot, sha collection.SHA1Handle, signing collection.CodeSignHandle, counts map[string]any, emit directoryPluginEmitter, readDir func(*os.File, int) ([]os.DirEntry, error)) (retErr error) {
	root := source.Path
	record := func(path, kind string, data map[string]any, event time.Time, desc string) error {
		return emit(source, path, kind, data, event, desc)
	}
	log.Debug().Str("module", directoryPluginsName).Str("source_path", root).Msg(directoryPluginsName + ": collecting fixed plugin root")
	dir, err := openPluginPath(ctx, root, true)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			counts["roots_absent"] = counts["roots_absent"].(int) + 1
			return record(root, "source_status", map[string]any{"status": "absent"}, time.Now().UTC(), "collection time")
		}
		counts["source_errors"] = counts["source_errors"].(int) + 1
		log.Debug().Err(err).Str("source_path", root).Msg(directoryPluginsName + ": plugin root unavailable")
		return record(root, "source_status", map[string]any{"status": "unavailable", "error": err.Error(), "source_entry": pluginSourceObservation(ctx, root, err)}, time.Now().UTC(), "collection time")
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil {
			counts["source_errors"] = counts["source_errors"].(int) + 1
			if retErr == nil {
				retErr = record(root, "source_status", map[string]any{"status": "partial", "error": closeErr.Error()}, time.Now().UTC(), "collection time")
			} else {
				retErr = errors.Join(retErr, closeErr)
			}
		}
	}()
	rootIdentity, err := pluginDescriptorIdentity(dir)
	if err != nil {
		counts["source_errors"] = counts["source_errors"].(int) + 1
		return record(root, "source_status", map[string]any{"status": "unavailable", "error": err.Error()}, time.Now().UTC(), "collection time")
	}
	counts["source_directories"] = counts["source_directories"].(int) + 1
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
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			rootEntries++
			counts["source_entries"] = counts["source_entries"].(int) + 1
			path := filepath.Join(root, entry.Name())
			var stat unix.Stat_t
			observationErr := unix.Fstatat(int(dir.Fd()), entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW)
			data := map[string]any{"bundle_path": path, "partial": false, "errors": []string{}}
			observation := map[string]any{"path": path, "name": entry.Name(), "entry_type": "unknown", "symlink_target": nil, "observation_error": nil, "metadata": pluginUnavailableMetadata()}
			data["source_entry"] = observation
			if observationErr != nil {
				observation["observation_error"] = observationErr.Error()
				pluginEvidenceError(directoryPluginsName, data, observationErr)
			} else {
				identity := pluginIdentity(stat)
				metadata := pluginMetadata(identity)
				metadata["source"] = "fstatat"
				observation["metadata"] = metadata
				observation["entry_type"] = pluginEntryType(identity.Mode)
				switch identity.Mode & unix.S_IFMT {
				case unix.S_IFLNK:
					target, linkErr := pluginReadlinkAt(int(dir.Fd()), entry.Name())
					observation["symlink_target"] = target
					pluginEvidenceError(directoryPluginsName, data, errors.New("bundle symlink not followed"))
					if linkErr != nil {
						observation["observation_error"] = linkErr.Error()
						pluginEvidenceError(directoryPluginsName, data, linkErr)
					}
				case unix.S_IFDIR:
					parsed := inspectPluginBundle(ctx, directoryPluginsName, path, identity, sha, signing, nil)
					for key, value := range parsed {
						data[key] = value
					}
				default:
					pluginEvidenceError(directoryPluginsName, data, fmt.Errorf("unexpected non-directory plugin entry: %s", pluginEntryType(identity.Mode)))
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if data["partial"] == true {
				counts["partial_records"] = counts["partial_records"].(int) + 1
			}
			event := time.Now().UTC()
			desc := "collection time; source modification time unavailable"
			if observationErr == nil {
				event = time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC()
				desc = "bundle entry modification time; not installation or execution time"
			}
			if err := record(path, "bundle", data, event, desc); err != nil {
				return err
			}
			counts["bundle_records"] = counts["bundle_records"].(int) + 1
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			sourceFailed = true
			counts["source_errors"] = counts["source_errors"].(int) + 1
			log.Debug().Err(readErr).Str("source_path", root).Msg(directoryPluginsName + ": plugin directory enumeration failed")
			if err := record(root, "source_status", map[string]any{"status": "partial", "error": readErr.Error(), "scope": source.Scope}, time.Now().UTC(), "collection time"); err != nil {
				return err
			}
			break
		}
	}
	if err := verifyPluginPath(ctx, root, rootIdentity, true); err != nil {
		sourceFailed = true
		counts["source_errors"] = counts["source_errors"].(int) + 1
		if err := record(root, "source_status", map[string]any{"status": "partial", "error": err.Error(), "scope": source.Scope}, time.Now().UTC(), "collection time"); err != nil {
			return err
		}
	}
	if rootEntries == 0 && !sourceFailed {
		return record(root, "source_status", map[string]any{"status": "empty", "scope": source.Scope}, time.Now().UTC(), "collection time")
	}
	return nil
}
