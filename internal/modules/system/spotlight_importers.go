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
	"strings"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// documentPluginRoot identifies one narrow root; owner labels user scope rather
// than attributing source installation to the collector's current user.
type documentPluginRoot struct{ path, scope, username string }

type documentPluginModule struct {
	name, subsystem, suffix string
	fixtureRoots            []documentPluginRoot
	fixtureIssues           []pluginDiscoveryIssue
	readDirectory           func(*os.File, int) ([]os.DirEntry, error)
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
	counts := map[string]any{"evidence_chunk_records": 0, "source_directories": 0, "source_entries": 0, "candidate_entries": 0, "bundle_records": 0, "partial_records": 0, "source_errors": 0, "missing_roots": 0, "event_time_fallbacks": 0}
	callbackFailed := false
	record := func(root documentPluginRoot, path, kind string, data map[string]any, event time.Time, desc string) error {
		data["record_kind"] = kind
		rec := types.Record{Module: m.Name(), Category: m.Category(), Collected: time.Now().UTC(), EventTime: event, EventTimeDesc: desc, SourcePath: path, Username: root.username, Tool: "kangal", ToolVersion: types.Version, Data: data}
		if run != nil {
			rec.Hostname = run.Snapshot().Hostname()
			rec.CollectionID = run.Snapshot().CollectionID()
		}
		chunks, failed, err := emitPluginRecordLegacy(ctx, rec, emit)
		if chunks != 0 {
			counts["evidence_chunk_records"] = counts["evidence_chunk_records"].(int) + chunks
		}
		callbackFailed = callbackFailed || failed
		return err
	}
	defer func() {
		if callbackFailed {
			return
		}
		counts["status"] = "complete"
		if counts["partial_records"].(int) > 0 || counts["source_errors"].(int) > 0 || retErr != nil {
			counts["status"] = "partial"
		}
		log.Debug().Str("module", m.Name()).Fields(counts).Msg(m.Name() + ": document plugin collection complete")
		counts["scope"] = "installed_bundles_in_declared_roots"
		counts["home_scope"] = "discovered_local_accounts"
		if retErr != nil {
			counts["error"] = retErr.Error()
		}
		retErr = errors.Join(retErr, record(documentPluginRoot{}, "", "collection_status", counts, time.Now().UTC(), "collection time"))
	}()
	sha, signing, policy, err := acquireSHA1CodeSignNotarization(run, m.Name())
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	roots, issues := m.roots(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, issue := range issues {
		counts["source_errors"] = counts["source_errors"].(int) + 1
		if err := record(documentPluginRoot{}, issue.Path, "source_status", map[string]any{"status": "partial", "source_path": issue.Path, "error": issue.Error, "scope": "home_discovery"}, time.Now().UTC(), "collection time"); err != nil {
			return err
		}
	}
	for _, root := range roots {
		if err := ctx.Err(); err != nil {
			return err
		}
		log.Debug().Str("module", m.Name()).Str("source_path", root.path).Msg(m.Name() + ": enumerating document plugin root")
		dir, err := openPluginPath(ctx, root.path, true)
		if err != nil {
			status := "unavailable"
			if errors.Is(err, os.ErrNotExist) {
				status = "missing"
				counts["missing_roots"] = counts["missing_roots"].(int) + 1
			} else {
				counts["source_errors"] = counts["source_errors"].(int) + 1
			}
			if err := record(root, root.path, "source_status", map[string]any{"status": status, "error": err.Error(), "scope": root.scope, "source_entry": pluginSourceObservation(ctx, root.path, err)}, time.Now().UTC(), "collection time"); err != nil {
				return err
			}
			continue
		}
		err = m.streamRoot(ctx, root, dir, sha, signing, policy, counts, record)
		closeErr := dir.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			counts["source_errors"] = counts["source_errors"].(int) + 1
			if err := record(root, root.path, "source_status", map[string]any{"status": "partial", "error": closeErr.Error(), "scope": root.scope}, time.Now().UTC(), "collection time"); err != nil {
				return err
			}
		}
	}
	return nil
}

type documentPluginEmitter func(documentPluginRoot, string, string, map[string]any, time.Time, string) error

func (m documentPluginModule) streamRoot(ctx context.Context, root documentPluginRoot, dir *os.File, sha collection.SHA1Handle, signing collection.CodeSignHandle, policy collection.NotarizationHandle, counts map[string]any, record documentPluginEmitter) error {
	rootIdentity, err := pluginDescriptorIdentity(dir)
	if err != nil {
		return err
	}
	counts["source_directories"] = counts["source_directories"].(int) + 1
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
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			counts["source_entries"] = counts["source_entries"].(int) + 1
			if !strings.EqualFold(filepath.Ext(entry.Name()), m.suffix) {
				continue
			}
			counts["candidate_entries"] = counts["candidate_entries"].(int) + 1
			found++
			path := filepath.Join(root.path, entry.Name())
			log.Debug().Str("module", m.Name()).Str("source_path", path).Msg(m.Name() + ": processing document plugin entry")
			var stat unix.Stat_t
			statErr := unix.Fstatat(int(dir.Fd()), entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW)
			data := map[string]any{"scope": root.scope, "bundle_path": path, "partial": false, "errors": []string{}, "apple_signature": nil, "notarization": nil, "system_location_anomaly": nil}
			observation := map[string]any{"path": path, "name": entry.Name(), "entry_type": entry.Type().String(), "symlink_target": nil, "observation_error": nil, "metadata": pluginUnavailableMetadata()}
			data["source_entry"] = observation
			recordRoot := root
			if statErr != nil {
				observation["observation_error"] = statErr.Error()
				pluginEvidenceError(m.Name(), data, statErr)
			} else {
				identity := pluginIdentity(stat)
				observedMetadata := pluginMetadata(identity)
				observedMetadata["source"] = "fstatat"
				observation["metadata"] = observedMetadata
				observation["entry_type"] = pluginEntryType(identity.Mode)
				if recordRoot.username == "" {
					recordRoot.username = pluginOwnerName(identity.UID)
				}
				switch identity.Mode & unix.S_IFMT {
				case unix.S_IFLNK:
					target, linkErr := pluginReadlinkAt(int(dir.Fd()), entry.Name())
					observation["symlink_target"] = target
					pluginEvidenceError(m.Name(), data, errors.New("bundle symlink not followed"))
					pluginEvidenceError(m.Name(), data, linkErr)
				case unix.S_IFDIR:
					parsed := inspectPluginBundle(ctx, m.Name(), path, identity, sha, signing, func(ctx context.Context, path string, fields map[string]any) error {
						result, verifyErr := signing.VerifyAppleBundle(ctx, path)
						fields["apple_signature"] = map[string]any{"status": result.Status, "diagnostic": result.Diagnostic, "signature_valid": result.SignatureValid, "apple_anchor": result.AppleAnchor, "source": result.Source, "error": result.Error}
						pluginEvidenceError(m.Name(), fields, serviceResultError(verifyErr, result.Error))
						assessment, assessmentErr := policy.AssessBundle(ctx, path, collection.NotarizationAssessmentExecute)
						fields["notarization"] = notarizationInfoFromResult(assessment, assessmentErr).toMap()
						pluginEvidenceError(m.Name(), fields, serviceResultError(assessmentErr, assessment.Error))
						return nil
					})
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
				return err
			}
			if data["partial"] == true {
				counts["partial_records"] = counts["partial_records"].(int) + 1
			}
			event, desc := time.Now().UTC(), "collection time; source modification time unavailable"
			if statErr == nil {
				event = time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC()
				desc = "bundle entry modification time; not installation or execution time"
			} else {
				counts["event_time_fallbacks"] = counts["event_time_fallbacks"].(int) + 1
			}
			if err := record(recordRoot, path, "bundle", data, event, desc); err != nil {
				return err
			}
			counts["bundle_records"] = counts["bundle_records"].(int) + 1
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			scanFailed = true
			counts["source_errors"] = counts["source_errors"].(int) + 1
			if err := record(root, root.path, "source_status", map[string]any{"status": "partial", "error": readErr.Error(), "scope": root.scope}, time.Now().UTC(), "collection time"); err != nil {
				return err
			}
			break
		}
	}
	if err := verifyPluginPath(ctx, root.path, rootIdentity, true); err != nil {
		counts["source_errors"] = counts["source_errors"].(int) + 1
		return record(root, root.path, "source_status", map[string]any{"status": "partial", "error": err.Error(), "scope": root.scope}, time.Now().UTC(), "collection time")
	}
	if found == 0 && !scanFailed {
		return record(root, root.path, "source_status", map[string]any{"status": "empty", "scope": root.scope}, time.Now().UTC(), "collection time")
	}
	return nil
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
		roots = append(roots, documentPluginRoot{path: filepath.Join(home.Path, "Library", m.subsystem), scope: "user", username: home.Username})
	}
	return roots, issues
}
