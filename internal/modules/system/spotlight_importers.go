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

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
	"github.com/DataDog/kangal/internal/workpool"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// documentPluginRoot identifies one narrow root; owner labels user scope rather
// than attributing source installation to the collector's current user.
// documentPluginRoot is one root; home is the account home of a user root.
type documentPluginRoot struct{ path, scope, username, home string }

type documentPluginModule struct {
	name, subsystem, suffix string
	fixtureRoots            []documentPluginRoot
	fixtureIssues           []pluginDiscoveryIssue
	readDirectory           func(*os.File, int) ([]os.DirEntry, error)
	openPath                func(context.Context, string, bool) (*os.File, error)
}

func newSpotlightImportersModule() documentPluginModule {
	return documentPluginModule{name: "spotlight_importers", subsystem: "Spotlight", suffix: ".mdimporter"}
}
func (m documentPluginModule) Name() string   { return m.name }
func (documentPluginModule) Category() string { return "system" }
func (m documentPluginModule) Description() string {
	return "Collect installed " + m.subsystem + " bundles, declared document types, and verified Apple signing origin."
}
func (documentPluginModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign, collection.LazyServiceNotarization}}
}
func init() { registry.Register(newSpotlightImportersModule()) }

func (m documentPluginModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) (retErr error) {
	log.Debug().Str("module", m.Name()).Msg(m.Name() + ": document plugin collection started")
	env := collection.StatusEnvelope{Module: m.Name(), Category: m.Category()}
	if run != nil {
		env.Hostname, env.CollectionID = run.Snapshot().Hostname(), run.Snapshot().CollectionID()
	}
	st := collection.NewStatus(env, emit)
	st.Set("scope", "installed_bundles_in_declared_roots")
	st.Set("home_scope", "discovered_local_accounts")
	for _, counter := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "candidate_entries_count", "bundles_emitted", "source_read_errors", "home_discovery_errors", "chunks_emitted", "event_time_fallback_count", "enrichment_failed_count", "symlinks_excluded", collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		st.Add(counter, 0)
	}
	defer func() {
		log.Debug().Str("module", m.Name()).Msg(m.Name() + ": document plugin collection complete")
		retErr = st.Finish(ctx, retErr)
	}()
	record := func(root documentPluginRoot, path, kind string, data map[string]any, event time.Time, desc string) error {
		data["record_kind"] = kind
		rec := types.Record{Module: env.Module, Category: env.Category, Hostname: env.Hostname, CollectionID: env.CollectionID, Collected: time.Now().UTC(), EventTime: event, EventTimeDesc: desc, SourcePath: path, Username: root.username, Tool: "kangal", ToolVersion: types.Version, Data: data}
		return emitPluginRecord(ctx, st, rec)
	}
	// failedWith records one failed root: the status counter, a
	// source_status record, and st.SourceFailureWith (the source error and a
	// collection_error record with fields). failed has no fields.
	failedWith := func(root documentPluginRoot, status, stage string, err error, extra, fields map[string]any) error {
		if ctx.Err() != nil {
			return ctx.Err() // A cancellation is not a source failure.
		}
		st.Add("source_read_errors", 1)
		data := map[string]any{"status": status, "error": err.Error(), "scope": root.scope}
		maps.Copy(data, extra)
		if emitErr := record(root, root.path, "source_status", data, time.Now().UTC(), "collection time"); emitErr != nil {
			return emitErr
		}
		return st.SourceFailureWith(root.path, root.path, stage, err, fields)
	}
	failed := func(root documentPluginRoot, status, stage string, err error, extra map[string]any) error {
		return failedWith(root, status, stage, err, extra, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sha, signing, policy, err := acquireSHA1CodeSignNotarization(run, m.Name())
	if err != nil {
		return err
	}
	roots, issues := m.roots(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	st.Add("roots_count", len(roots))
	// A whole-source failure (dscl, /Users) is a failed source. An issue
	// with one account or home is a status issue only.
	for _, issue := range issues {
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
		if err := record(documentPluginRoot{}, issue.Path, "source_status", map[string]any{"status": "partial", "source_path": issue.Path, "error": issue.Error, "scope": "home_discovery"}, time.Now().UTC(), "collection time"); err != nil {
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
		log.Debug().Str("module", m.Name()).Str("source_path", root.path).Msg(m.Name() + ": enumerating document plugin root")
		openPath := m.openPath
		if openPath == nil {
			openPath = openPluginPath
		}
		dir, err := openPath(ctx, root.path, true)
		if err != nil {
			extra := map[string]any{"source_entry": pluginSourceObservation(ctx, root.path, err)}
			if errors.Is(err, os.ErrNotExist) {
				st.Add("roots_excluded", 1)
				extra["status"], extra["error"], extra["scope"] = "missing", err.Error(), root.scope
				if err := record(root, root.path, "source_status", extra, time.Now().UTC(), "collection time"); err != nil {
					return err
				}
				continue
			}
			// A root that macOS protects is not partial: its source_status
			// record and an excluded_entry.
			excluded, fields := pluginProtectedRead(ctx, root.path, root.home, root.username, "open", err)
			if excluded != nil {
				extra["status"], extra["error"], extra["scope"] = pluginProtectedStatus, err.Error(), root.scope
				if err := record(root, root.path, "source_status", extra, time.Now().UTC(), "collection time"); err != nil {
					return err
				}
				if err := st.Exclude(*excluded); err != nil {
					return err
				}
				continue
			}
			if err := failedWith(root, "unavailable", "open", err, extra, fields); err != nil {
				return err
			}
			continue
		}
		err = m.streamRoot(ctx, root, dir, sha, signing, policy, st, record, failed)
		closeErr := dir.Close()
		if err != nil {
			if closeErr != nil {
				st.Add("source_read_errors", 1)
				st.SourceError(root.path, "close: "+closeErr.Error())
			}
			return err
		}
		if closeErr != nil {
			if err := failed(root, "partial", "close", closeErr, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

type documentPluginEmitter func(documentPluginRoot, string, string, map[string]any, time.Time, string) error

// documentPluginFailure records one failed root with its state, stage, and
// error.
type documentPluginFailure func(documentPluginRoot, string, string, error, map[string]any) error

func (m documentPluginModule) streamRoot(ctx context.Context, root documentPluginRoot, dir *os.File, sha collection.SHA1Handle, signing collection.CodeSignHandle, policy collection.NotarizationHandle, st *collection.Status, record documentPluginEmitter, failed documentPluginFailure) error {
	rootIdentity, err := pluginDescriptorIdentity(dir)
	if err != nil {
		return failed(root, "unavailable", "stat", err, nil)
	}
	st.Add("roots_scanned_count", 1)
	found := 0
	scanFailed := false
	readDirectory := m.readDirectory
	if readDirectory == nil {
		readDirectory = (*os.File).ReadDir
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, readErr := readDirectory(dir, 64)
		var candidates []os.DirEntry
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			st.Add("entries_count", 1)
			if !strings.EqualFold(filepath.Ext(entry.Name()), m.suffix) {
				continue
			}
			st.Add("candidate_entries_count", 1)
			found++
			candidates = append(candidates, entry)
		}
		// The codesign and spctl runs of one directory batch run
		// workpool.Workers at a time. The records keep the directory order.
		err := workpool.Ordered(ctx, workpool.Workers, candidates, func(ctx context.Context, entry os.DirEntry) (documentPluginBundle, error) {
			return m.observeBundle(ctx, root, dir, entry, sha, signing, policy, st)
		}, func(entry os.DirEntry, bundle documentPluginBundle) error {
			if err := record(bundle.root, bundle.path, "bundle", bundle.data, bundle.event, bundle.desc); err != nil {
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
			scanFailed = true
			if err := failed(root, "partial", "read", readErr, nil); err != nil {
				return err
			}
			break
		}
	}
	if err := verifyPluginPath(ctx, root.path, rootIdentity, true); err != nil {
		return failed(root, "partial", "verify", err, nil)
	}
	if found == 0 && !scanFailed {
		return record(root, root.path, "source_status", map[string]any{"status": "empty", "scope": root.scope}, time.Now().UTC(), "collection time")
	}
	return nil
}

// documentPluginBundle is the bundle record of one matched entry.
type documentPluginBundle struct {
	root  documentPluginRoot
	path  string
	data  map[string]any
	event time.Time
	desc  string
}

// observeBundle builds the bundle record of one matched entry of dir. It
// returns an error only for a cancellation.
func (m documentPluginModule) observeBundle(ctx context.Context, root documentPluginRoot, dir *os.File, entry os.DirEntry, sha collection.SHA1Handle, signing collection.CodeSignHandle, policy collection.NotarizationHandle, st *collection.Status) (documentPluginBundle, error) {
	path := filepath.Join(root.path, entry.Name())
	log.Debug().Str("module", m.Name()).Str("source_path", path).Msg(m.Name() + ": processing document plugin entry")
	var stat unix.Stat_t
	statErr := sysretry.Fstatat(ctx, int(dir.Fd()), entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW)
	data := map[string]any{"scope": root.scope, "bundle_path": path, "evidence_partial": false, "errors": []string{}, "apple_signature": nil, "notarization": nil, "system_location_anomaly": nil}
	observation := pluginEntryObservation(path, entry.Name())
	data["source_entry"] = observation
	recordRoot := root
	if statErr != nil {
		// With no stat, the directory listing type is the only
		// type evidence of the entry.
		observation["entry_type"] = entry.Type().String()
		observation["observation_error"] = statErr.Error()
		pluginEvidenceError(m.Name(), data, statErr)
	} else {
		identity := pluginIdentity(stat)
		observation["file"] = pluginFileObject(path, collection.FileSourceFstatat, identity, "", nil)
		if recordRoot.username == "" {
			recordRoot.username = pluginOwnerName(identity.UID)
		}
		switch identity.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			target, linkErr := pluginReadlinkAt(int(dir.Fd()), entry.Name())
			observation["file"] = pluginFileObject(path, collection.FileSourceFstatat, identity, target, linkErr)
			// Kangal does not follow a bundle symlink, by design: the
			// record keeps the link, and the status counts it (R20).
			st.Add("symlinks_excluded", 1)
			pluginEvidenceError(m.Name(), data, linkErr)
		case unix.S_IFDIR:
			parsed, enrichmentFailed := inspectPluginBundle(ctx, m.Name(), path, identity, sha, signing, func(ctx context.Context, path string, fields map[string]any) error {
				result, verifyErr := signing.VerifyAppleBundle(ctx, path)
				fields["apple_signature"] = map[string]any{"status": result.Status, "diagnostic": result.Diagnostic, "signature_valid": result.SignatureValid, "apple_anchor": result.AppleAnchor, "source": result.Source, "error": result.Error}
				assessment, assessmentErr := policy.AssessBundle(ctx, path, collection.NotarizationAssessmentExecute)
				fields["notarization"] = notarizationInfoFromResult(assessment, assessmentErr).toMap()
				// Both checks are enrichment (R20): inspectPluginBundle
				// keeps each error text without evidence_partial.
				return errors.Join(serviceResultError(verifyErr, result.Error), serviceResultError(assessmentErr, assessment.Error))
			})
			if enrichmentFailed {
				st.Add("enrichment_failed_count", 1)
			}
			for key, value := range parsed {
				data[key] = value
			}
			if values, ok := data["info_plist"].(map[string]any); ok {
				utis, typeErr := documentPluginTypes(values)
				data["supported_utis"] = utis
				pluginEvidenceError(m.Name(), data, typeErr)
			}
			if data["enrichment_integrity_valid"] == true {
				if verification, ok := data["apple_signature"].(map[string]any); ok {
					verification["association_valid"] = true
				}
				if verification, ok := data["apple_signature"].(map[string]any); ok && root.scope == "system" {
					switch verification["status"] {
					case "apple":
						data["system_location_anomaly"] = false
					case "non_apple":
						data["system_location_anomaly"] = true
					}
				}
			} else {
				observedVerification := data["apple_signature"]
				data["apple_signature"] = map[string]any{"status": "unknown", "signature_valid": nil, "apple_anchor": nil, "association_valid": false, "observed_verification": observedVerification, "source": "bundle/plist/executable integrity check", "error": "bundle/plist/executable generation association could not be verified"}
			}
		default:
			pluginEvidenceError(m.Name(), data, fmt.Errorf("unexpected non-directory bundle: %s", pluginEntryType(identity.Mode)))
		}
	}
	if err := ctx.Err(); err != nil {
		return documentPluginBundle{}, err
	}
	event, desc := time.Now().UTC(), "collection time; source modification time unavailable"
	if statErr == nil {
		event = time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC()
		desc = "bundle entry modification time; not installation or execution time"
	} else {
		st.Add("event_time_fallback_count", 1)
	}
	return documentPluginBundle{root: recordRoot, path: path, data: data, event: event, desc: desc}, nil
}

func documentPluginTypes(values map[string]any) ([]string, error) {
	raw, present := values["CFBundleDocumentTypes"]
	if !present {
		return []string{}, nil
	}
	entries, err := anySlice(raw)
	if err != nil {
		return []string{}, err
	}
	utis := []string{}
	var parseErr error
	for _, entry := range entries {
		object, ok := entry.(map[string]any)
		if !ok {
			parseErr = errors.Join(parseErr, errors.New("document type entry is not a dictionary"))
			continue
		}
		rawUTIs, present := object["LSItemContentTypes"]
		if !present {
			continue
		}
		var stringsList []any
		switch list := rawUTIs.(type) {
		case []string:
			for _, value := range list {
				stringsList = append(stringsList, value)
			}
		case []any:
			stringsList = list
		default:
			parseErr = errors.Join(parseErr, errors.New("LSItemContentTypes is not an array"))
			continue
		}
		for _, value := range stringsList {
			if text, ok := value.(string); ok {
				utis = append(utis, text)
			} else {
				parseErr = errors.Join(parseErr, errors.New("LSItemContentTypes contains a non-string value"))
			}
		}
	}
	return utis, parseErr
}

func (m documentPluginModule) roots(ctx context.Context) ([]documentPluginRoot, []pluginDiscoveryIssue) {
	if m.fixtureRoots != nil {
		return m.fixtureRoots, m.fixtureIssues
	}
	roots := []documentPluginRoot{{path: "/System/Library/" + m.subsystem, scope: "system"}, {path: "/Library/" + m.subsystem, scope: "local"}}
	homes, issues := discoverPluginHomes(ctx)
	for _, home := range homes {
		roots = append(roots, documentPluginRoot{path: filepath.Join(home.Path, "Library", m.subsystem), scope: "user", username: home.Username, home: home.Path})
	}
	return roots, issues
}
