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

const preferencePanesName = "preference_panes"

type preferencePaneRoot struct {
	Path     string
	Scope    string
	Username string
	Home     string // the account home of a user root, otherwise ""
}

// Private fixture seams leave production account discovery and descriptor reads unchanged.
type preferencePanesModule struct {
	roots    func(context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue)
	readDir  func(*os.File, int) ([]os.DirEntry, error)
	openPath func(context.Context, string, bool) (*os.File, error)
}

func (preferencePanesModule) Name() string     { return preferencePanesName }
func (preferencePanesModule) Category() string { return "system" }
func (preferencePanesModule) Description() string {
	return "Collect installed preference panes, complete plist data, and reported signing and Gatekeeper results."
}
func (preferencePanesModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1, collection.LazyServiceCodeSign, collection.LazyServiceNotarization,
	}}
}

func init() { registry.Register(preferencePanesModule{}) }

var _ registry.Module = preferencePanesModule{}

func preferencePaneRoots(ctx context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue) {
	roots := []preferencePaneRoot{{Path: "/System/Library/PreferencePanes", Scope: "builtin", Username: "root"}, {Path: "/Library/PreferencePanes", Scope: "system", Username: "root"}}
	homes, issues := discoverPluginHomes(ctx)
	for _, home := range homes {
		roots = append(roots, preferencePaneRoot{Path: filepath.Join(home.Path, "Library", "PreferencePanes"), Scope: "user", Username: home.Username, Home: home.Path})
	}
	return roots, issues
}

func (m preferencePanesModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) (returnErr error) {
	log.Debug().Str("module", m.Name()).Msg(m.Name() + ": plugin collection started")
	snapshot := collection.Snapshot{}
	if run != nil {
		snapshot = run.Snapshot()
	}
	st := collection.NewStatus(collection.StatusEnvelope{Module: m.Name(), Category: m.Category(), Hostname: snapshot.Hostname(), CollectionID: snapshot.CollectionID()}, emit)
	for _, counter := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "matched_entries_count", "bundles_emitted", "source_read_errors", "home_discovery_errors", "chunks_emitted", "enrichment_failed_count", "symlinks_excluded", collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		st.Add(counter, 0)
	}
	defer func() {
		log.Debug().Str("module", m.Name()).Msg(m.Name() + ": plugin collection finished")
		returnErr = st.Finish(ctx, returnErr)
	}()
	record := func(root preferencePaneRoot, path, kind string, data map[string]any, event time.Time, description string) error {
		delete(data, "bundle_path") // The record envelope owns the source path.
		data["record_kind"], data["scope"] = kind, root.Scope
		r := types.Record{Module: m.Name(), Category: m.Category(), CollectionID: snapshot.CollectionID(), Hostname: snapshot.Hostname(), Username: root.Username, Collected: time.Now().UTC(), EventTime: event, EventTimeDesc: description, SourcePath: path, Tool: "kangal", ToolVersion: types.Version, Data: data}
		return emitPluginRecord(ctx, st, r)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sha, signing, policy, err := acquireSHA1CodeSignNotarization(run, m.Name())
	if err != nil {
		return err
	}
	resolve := m.roots
	if resolve == nil {
		resolve = preferencePaneRoots
	}
	roots, discoveryIssues := resolve(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	st.Add("roots_count", len(roots))
	discovery := preferencePaneRoot{Scope: "home_discovery"}
	// A whole-source failure (dscl, /Users) is a failed source. An issue
	// with one account or home is a status issue only.
	for _, issue := range discoveryIssues {
		if issue.Excluded != nil {
			// A home that macOS protects is not partial.
			if err := st.Exclude(*issue.Excluded); err != nil {
				return err
			}
			continue
		}
		st.Add("home_discovery_errors", 1)
		if issue.Stage == "" {
			st.Issue(collection.Issue{Kind: "home_discovery", Path: issue.Path, Error: issue.Error})
		}
		if err := record(discovery, issue.Path, "source_status", map[string]any{"status": "partial", "error": issue.Error}, snapshot.StartedAt(), "collection start time"); err != nil {
			return err
		}
		if issue.Stage != "" {
			if err := st.SourceFailure("home_discovery", issue.Path, issue.Stage, errors.New(issue.Error)); err != nil {
				return err
			}
		}
	}
	for _, root := range roots {
		if err := ctx.Err(); err != nil {
			return err
		}
		log.Debug().Str("source_path", root.Path).Msg("preference_panes: scan source root")
		scan := preferencePaneScan{sha: sha, signing: signing, policy: policy, st: st, record: record, readDir: m.readDir, openPath: m.openPath}
		if err := collectPreferencePaneRoot(ctx, root, scan); err != nil {
			return err
		}
	}
	return nil
}

type preferencePaneEmitter func(preferencePaneRoot, string, string, map[string]any, time.Time, string) error

// preferencePaneScan groups the handles, counters, and emitter that travel
// together from one collection run into every root and entry observation.
type preferencePaneScan struct {
	sha      collection.SHA1Handle
	signing  collection.CodeSignHandle
	policy   collection.NotarizationHandle
	st       *collection.Status
	record   preferencePaneEmitter
	readDir  func(*os.File, int) ([]os.DirEntry, error)
	openPath func(context.Context, string, bool) (*os.File, error)
}

func collectPreferencePaneRoot(ctx context.Context, root preferencePaneRoot, scan preferencePaneScan) (retErr error) {
	statusRecord := func(status string, err error) error {
		data := map[string]any{"status": status}
		if err != nil {
			data["error"] = err.Error()
			data["source_entry"] = pluginSourceObservation(ctx, root.Path, err)
			log.Debug().Err(err).Str("source_path", root.Path).Msg("preference_panes: source coverage")
		}
		return scan.record(root, root.Path, "source_status", data, time.Now().UTC(), "collection time")
	}
	// failedWith records one failed root: the status counter, a
	// source_status record, and st.SourceFailureWith (the source error and a
	// collection_error record with fields). failed has no fields.
	failedWith := func(status, stage string, err error, fields map[string]any) error {
		if ctx.Err() != nil {
			return ctx.Err() // A cancellation is not a source failure.
		}
		scan.st.Add("source_read_errors", 1)
		if emitErr := statusRecord(status, err); emitErr != nil {
			return emitErr
		}
		return scan.st.SourceFailureWith(root.Path, root.Path, stage, err, fields)
	}
	failed := func(status, stage string, err error) error { return failedWith(status, stage, err, nil) }
	if scan.openPath == nil {
		scan.openPath = openPluginPath
	}
	dir, err := scan.openPath(ctx, root.Path, true)
	if err != nil {
		var link *collection.FileSymlinkError
		if !errors.As(err, &link) && errors.Is(err, unix.ENOENT) {
			scan.st.Add("roots_excluded", 1)
			return statusRecord("absent", nil)
		}
		// A root that macOS protects is not partial: its source_status
		// record and an excluded_entry.
		excluded, fields := pluginProtectedRead(ctx, root.Path, root.Home, root.Username, "open", err)
		if excluded != nil {
			if emitErr := statusRecord(pluginProtectedStatus, err); emitErr != nil {
				return emitErr
			}
			return scan.st.Exclude(*excluded)
		}
		return failedWith("unavailable", "open", err, fields)
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil {
			if retErr == nil {
				retErr = failed("partial", "close", closeErr)
			} else {
				scan.st.Add("source_read_errors", 1)
				scan.st.SourceError(root.Path, "close: "+closeErr.Error())
				retErr = errors.Join(retErr, closeErr)
			}
		}
	}()
	identity, err := pluginDescriptorIdentity(dir)
	if err != nil {
		return failed("unavailable", "stat", err)
	}
	if root.Scope == "system" || root.Scope == "builtin" {
		root.Username = pluginOwnerName(identity.UID)
	}
	scan.st.Add("roots_scanned_count", 1)
	matched := 0
	readFailed := false
	if scan.readDir == nil {
		scan.readDir = func(file *os.File, limit int) ([]os.DirEntry, error) { return file.ReadDir(limit) }
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, readErr := scan.readDir(dir, 64)
		var names []string
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			scan.st.Add("entries_count", 1)
			if !strings.EqualFold(filepath.Ext(entry.Name()), ".prefPane") {
				continue
			}
			matched++
			scan.st.Add("matched_entries_count", 1)
			names = append(names, entry.Name())
		}
		// The spctl runs of one directory batch run workpool.Workers at a
		// time. The records keep the directory order.
		err := workpool.Ordered(ctx, workpool.Workers, names, func(ctx context.Context, name string) (preferencePaneBundle, error) {
			var bundle preferencePaneBundle
			bundle.data, bundle.event, bundle.description = observePreferencePaneEntry(ctx, scan, filepath.Join(root.Path, name), name, int(dir.Fd()))
			return bundle, ctx.Err()
		}, func(name string, bundle preferencePaneBundle) error {
			if err := scan.record(root, filepath.Join(root.Path, name), "bundle", bundle.data, bundle.event, bundle.description); err != nil {
				return err
			}
			scan.st.Add("bundles_emitted", 1)
			return nil
		})
		if err != nil {
			return err
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				readFailed = true
				if err := failed("partial", "read", readErr); err != nil {
					return err
				}
			}
			break
		}
	}
	if err := verifyPluginPath(ctx, root.Path, identity, true); err != nil {
		return failed("partial", "verify", err)
	}
	if matched == 0 && !readFailed {
		return statusRecord("empty", nil)
	}
	return nil
}

// preferencePaneBundle is the bundle record payload of one matched entry.
type preferencePaneBundle struct {
	data        map[string]any
	event       time.Time
	description string
}

// observePreferencePaneEntry captures one matched entry without following its
// own symlink and returns the bundle record payload with its event time.
func observePreferencePaneEntry(ctx context.Context, scan preferencePaneScan, path, name string, dirFd int) (map[string]any, time.Time, string) {
	var stat unix.Stat_t
	observeErr := sysretry.Fstatat(ctx, dirFd, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	data := map[string]any{"bundle_path": path, "evidence_partial": false, "errors": []string{}, "notarization": nil}
	observation := pluginEntryObservation(path, name)
	data["source_entry"] = observation
	event, description := time.Now().UTC(), "collection time; source modification time unavailable"
	if observeErr != nil {
		observation["observation_error"] = observeErr.Error()
		pluginEvidenceError(preferencePanesName, data, observeErr)
		return data, event, description
	}
	entryIdentity := pluginIdentity(stat)
	observation["file"] = pluginFileObject(path, collection.FileSourceFstatat, entryIdentity, "", nil)
	event, description = time.Unix(entryIdentity.MTimeSec, entryIdentity.MTimeNsec).UTC(), "bundle entry modification time; not installation or execution time"
	switch entryIdentity.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		parsed, enrichmentFailed := inspectPluginBundle(ctx, preferencePanesName, path, entryIdentity, scan.sha, scan.signing, func(ctx context.Context, path string, fields map[string]any) error {
			result, err := scan.policy.AssessBundle(ctx, path, collection.NotarizationAssessmentExecute)
			fields["notarization"] = notarizationInfoFromResult(result, err).toMap()
			fields["notarization"].(map[string]any)["assessment_kind"] = "execute"
			delete(fields["notarization"].(map[string]any), "error")
			if result.Error != "" && (err == nil || result.Error != err.Error()) {
				err = errors.Join(err, errors.New(result.Error))
			}
			return err
		})
		if enrichmentFailed {
			scan.st.Add("enrichment_failed_count", 1)
		}
		maps.Copy(data, parsed)
	case unix.S_IFLNK:
		target, linkErr := pluginReadlinkAt(dirFd, name)
		observation["file"] = pluginFileObject(path, collection.FileSourceFstatat, entryIdentity, target, linkErr)
		// Kangal does not follow a bundle symlink, by design: the record
		// keeps the link, and the status counts it (R20).
		scan.st.Add("symlinks_excluded", 1)
		pluginEvidenceError(preferencePanesName, data, linkErr)
	default:
		pluginEvidenceError(preferencePanesName, data, fmt.Errorf("preference pane entry is %s, not a bundle directory", pluginEntryType(entryIdentity.Mode)))
	}
	return data, event, description
}
