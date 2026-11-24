// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

type extensionsModule struct{}

func (extensionsModule) Name() string { return extensionsModuleName }
func (extensionsModule) Description() string {
	return "Chrome extensions (manifest.json metadata + install time, state, and origin from Preferences)"
}
func (extensionsModule) Category() string { return "browser" }

func (extensionsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(extensionsModule{}) }

const extensionsModuleName = "chrome_extensions"

// Stream implements the registry.Module streaming contract by calling fn for each record.
// If fn returns an error, collection stops. An absent Extensions directory or
// Preferences file counts in artifacts_excluded. An Extensions directory or a
// Preferences file that cannot be read becomes a collection_error record and
// a source_errors entry. An extension directory or a manifest that cannot be
// read becomes an extension record with an error field and evidence_partial
// true. A symbolic link at the Preferences file, at the Extensions
// directory, at an extension or version directory, at a manifest.json or at
// _metadata or _metadata/verified_contents.json is not followed, by design: it becomes an excluded_entry record and counts in
// symlinks_excluded, which does not set partial. Collection continues after
// each failure (forensic fail-open). The last record is the
// collection_status record.
func (extensionsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("chrome_extensions: starting collection")
	st := newModuleStatus(extensionsModuleName, run, fn)
	st.Add("profiles_count", 0)
	st.Add("extensions_emitted", 0)
	st.Add("artifacts_excluded", 0)
	st.Add(profilesExcludedCounter, 0)
	st.Add("extension_directory_errors", 0)
	st.Add("manifest_errors", 0)
	st.Add("manifest_unparsed_count", 0)
	st.Add("preferences_unparsed_count", 0)
	st.Add(browser.SymlinksExcludedCounter, 0)

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("chrome_extensions: built home list")

	report := profileFailureReporter(st)
	err := forEachProfileReport(ctx, iter, report, func(info profileInfo) error {
		st.Add("profiles_count", 1)
		// streamExtensions only returns ctx.Err() or a sink error. Both
		// stop collection rather than continuing to the next profile.
		extDir := filepath.Join(info.profilePath, "Extensions")
		if err := streamExtensions(ctx, st, extDir, info); err != nil {
			log.Debug().Str("path", extDir).Msg("chrome_extensions: profile collection failed")
			return err
		}
		return nil
	})
	return st.Finish(ctx, err)
}

// locationNames maps Chrome's ManifestLocation enum values to readable names.
// Source: extensions/common/mojom/manifest.mojom in the Chromium source.
var locationNames = map[int]string{
	0:  "INVALID_LOCATION",
	1:  "INTERNAL",
	2:  "EXTERNAL_PREF",
	3:  "EXTERNAL_REGISTRY",
	4:  "UNPACKED",
	5:  "COMPONENT",
	6:  "EXTERNAL_PREF_DOWNLOAD",
	7:  "EXTERNAL_POLICY_DOWNLOAD",
	8:  "COMMAND_LINE",
	9:  "EXTERNAL_POLICY",
	10: "EXTERNAL_COMPONENT",
}

// disableReasonNames maps Chrome's disable_reasons bitmask values to readable names.
// Source: extensions/browser/disable_reason.h in the Chromium source.
//
// NOTE: The enum has non-consecutive bit positions — several bits were removed
// and are now gaps. Entries with a "_removed" suffix are commented out in the
// current source but may appear in artifacts from older Chrome versions.
// Entries marked "deprecated" carry the DEPRECATED_ prefix in the source and
// may still appear in synced prefs from older devices.
var disableReasonNames = map[int]string{
	// Current values.
	1 << 0:  "user_action",
	1 << 1:  "permissions_increase",
	1 << 2:  "reload",
	1 << 3:  "unsupported_requirement",
	1 << 4:  "sideload_wipeout",
	1 << 5:  "unknown_from_sync", // deprecated in source; still appears in synced prefs
	1 << 8:  "not_verified",
	1 << 9:  "greylist",
	1 << 10: "corrupted",
	1 << 11: "remote_install",
	1 << 13: "external_extension",
	1 << 14: "update_required_by_policy",
	1 << 15: "custodian_approval_required",
	1 << 16: "blocked_by_policy",
	1 << 19: "reinstall",
	1 << 20: "not_allowlisted",
	1 << 21: "not_ash_keeplisted", // deprecated in source; Chrome OS only
	1 << 22: "published_in_store_required_by_policy",
	1 << 23: "unsupported_manifest_version",
	1 << 24: "unsupported_developer_extension",
	1 << 25: "unknown",
	1 << 26: "blocked_by_cloud_policy_check",
	// Removed values — bits reused by no replacement; decoded by former name so
	// older artifacts produce human-readable output rather than "bitN".
	1 << 6:  "permissions_consent_removed",
	1 << 7:  "known_disabled_removed",
	1 << 12: "inactive_ephemeral_app_removed",
	1 << 17: "blocked_mature_removed",
	1 << 18: "remotely_for_malware_removed",
}

// decodeDisableReasons expands a Chrome disable_reasons bitmask into named flags.
// Unknown bits are reported by position (e.g., "bit14").
func decodeDisableReasons(n int) []string {
	if n == 0 {
		return []string{}
	}
	var out []string
	for pos := 0; pos < 32; pos++ {
		bit := 1 << pos
		if n&bit == 0 {
			continue
		}
		if name, ok := disableReasonNames[bit]; ok {
			out = append(out, name)
		} else {
			out = append(out, fmt.Sprintf("bit%d", pos))
		}
	}
	return out
}

// classifyMissingVerifiedContents assigns a verified_contents_note for an extension
// whose verified_contents.json file is absent, based on install origin signals.
func classifyMissingVerifiedContents(data map[string]any) string {
	loc, _ := data["location"].(int)
	fw, _ := data["from_webstore"].(bool)
	switch {
	// from_webstore=true or INTERNAL: Chrome metadata claims Web Store origin.
	// verified_contents should be present; its absence is suspicious.
	case fw || loc == 1:
		return "absent_suspicious"
	// All other known locations (2–10): absence is expected.
	// Non-Web-Store CRXes never embed verified_contents in the CRX header.
	case loc >= 2 && loc <= 10:
		return "absent_expected"
	// loc=0 (INVALID) or no Preferences data — cannot assess.
	default:
		return "absent"
	}
}

// addVerifiedContentsInfo checks the _metadata/verified_contents.json file
// of the open on-disk extension version directory versionDir. It does not
// follow a symbolic link (R18): it runs Lstat on _metadata relative to
// versionDir, opens _metadata relative to versionDir without following a
// link, and runs Lstat on verified_contents.json relative to that open
// directory. It sets has_verified_contents, verified_contents_note, and (on
// a stat error) verified_contents_stat_error in data.
//
// A symbolic link at _metadata or at verified_contents.json is excluded by
// design: it becomes an excluded_entry record that counts in
// symlinks_excluded, and the note is "symbolic_link". A link that changes
// during the Readlink, or a _metadata directory that changes after its
// Lstat, is a failed source (opened_file_mismatch). It returns only a sink
// error.
func addVerifiedContentsInfo(st *collection.Status, info profileInfo, versionDir *os.File, data map[string]any) error {
	data["has_verified_contents"] = false
	setStatError := func(err error) {
		// The note stays a closed enum value, and the raw error is in a
		// separate field, so a filter on verified_contents_note is reliable.
		data["verified_contents_note"] = "stat_error"
		data["verified_contents_stat_error"] = err.Error()
	}
	// check runs Lstat on the entry name of dir. It returns the metadata
	// when the entry exists and is not a symbolic link, and nil when it
	// set the fields of data.
	check := func(dir *os.File, name string) (os.FileInfo, error) {
		fi, err := safefile.LstatAt(dir, name)
		switch {
		case os.IsNotExist(err):
			data["verified_contents_note"] = classifyMissingVerifiedContents(data)
			return nil, nil
		case err != nil:
			setStatError(err)
			return nil, nil
		case fi.Mode()&os.ModeSymlink != 0:
			data["verified_contents_note"] = "symbolic_link"
			path := filepath.Join(dir.Name(), name)
			return nil, browser.ExcludeSymlinkAt(st, dir, name, info.username, fi, chromeProfileFields(info), func(err error) error {
				setStatError(err)
				return sourceFailure(st, path, "read", err)
			})
		}
		return fi, nil
	}

	metaInfo, err := check(versionDir, "_metadata")
	metaPath := filepath.Join(versionDir.Name(), "_metadata")
	if testAfterDirLstat != nil {
		testAfterDirLstat(metaPath)
	}
	if metaInfo == nil {
		return err
	}
	if !metaInfo.IsDir() {
		setStatError(&os.PathError{Op: "stat", Path: metaPath, Err: unix.ENOTDIR})
		return nil
	}
	metaDir, err := safefile.OpenDirAt(versionDir, "_metadata", metaInfo)
	if err != nil {
		err = browser.ChangedAfterLstat(err)
		setStatError(err)
		if errors.Is(err, safefile.ErrFileChanged) {
			// _metadata changed after its Lstat: a failed source, as for
			// a changed link.
			return sourceFailure(st, metaPath, "read", err)
		}
		return nil
	}
	defer func() { _ = metaDir.Close() }()
	fi, err := check(metaDir, "verified_contents.json")
	if fi == nil {
		return err
	}
	data["has_verified_contents"] = true
	return nil
}

// populateFromSettings fills data with all forensically relevant fields extracted from
// a single extension's Preferences settings entry. It updates eventTime and
// eventTimeDesc when a more reliable timestamp is found.
//
// onDiskManifest may be nil (for phantom records); in that case manifest_prefs_match
// is not computed.
func populateFromSettings(
	prefsPath string,
	s map[string]any,
	onDiskManifest map[string]any,
	data map[string]any,
	eventTime *time.Time,
	eventTimeDesc *string,
) {
	// install_time — Chrome-epoch microseconds stored as a decimal string.
	// Preserve the original raw value alongside the formatted timestamp per forensic conventions.
	if raw, ok := s["install_time"].(string); ok {
		if micros, err := strconv.ParseInt(raw, 10, 64); err == nil {
			installTime := chromeTimeToUTC(micros)
			data["install_time"] = map[string]any{
				"value":     raw,
				"formatted": installTime.Format(time.RFC3339Nano),
			}
			*eventTime = installTime
			*eventTimeDesc = "extension install_time from Preferences"
		} else {
			// L3: log instead of silently swallowing a corrupt timestamp.
			log.Debug().Str("path", prefsPath).Msg("chrome_extensions: failed to parse install_time; falling back to mtime")
		}
	}

	// last_update_time — H2: timestamps the most recent CRX swap (distinct from install).
	if raw, ok := s["last_update_time"].(string); ok {
		if micros, err := strconv.ParseInt(raw, 10, 64); err == nil {
			data["last_update_time"] = map[string]any{
				"value":     raw,
				"formatted": chromeTimeToUTC(micros).Format(time.RFC3339Nano),
			}
		} else {
			log.Debug().Str("path", prefsPath).Msg("chrome_extensions: failed to parse last_update_time")
		}
	}

	if state, ok := s["state"].(float64); ok {
		data["state"] = int(state)
	}
	if fw, ok := s["from_webstore"].(bool); ok {
		data["from_webstore"] = fw
	}

	// location — H3/M3: decode integer to enum name for readability.
	if loc, ok := s["location"].(float64); ok {
		locInt := int(loc)
		data["location"] = locInt
		if name, ok := locationNames[locInt]; ok {
			data["location_name"] = name
		}
	}

	// disable_reasons — H3: expand bitmask to named flags.
	if dr, ok := s["disable_reasons"].(float64); ok {
		drInt := int(dr)
		data["disable_reasons"] = drInt
		data["disable_reasons_decoded"] = decodeDisableReasons(drInt)
	}

	if p, ok := s["path"].(string); ok {
		data["pref_path"] = p
	}

	// active_permissions / granted_permissions — H4: permissions held at runtime.
	if ap, ok := s["active_permissions"].(map[string]any); ok {
		data["active_permissions"] = ap
	}
	if gp, ok := s["granted_permissions"].(map[string]any); ok {
		data["granted_permissions"] = gp
	}

	// prefs_manifest / manifest_prefs_match — C4: detect on-disk manifest tampering.
	// Chrome caches a copy of the manifest in Preferences when it installs the extension.
	// A mismatch between this copy and the on-disk manifest.json can indicate post-install
	// modification. Note: Chrome may normalise some fields on ingestion, so false positives
	// are possible; treat mismatches as a signal for further investigation.
	if pm, ok := s["manifest"].(map[string]any); ok {
		data["prefs_manifest"] = pm
		if onDiskManifest != nil {
			// encoding/json marshals map keys in sorted order (since Go 1.12), giving a
			// canonical representation suitable for equality comparison.
			onDiskJSON, err1 := json.Marshal(onDiskManifest)
			prefsJSON, err2 := json.Marshal(pm)
			if err1 == nil && err2 == nil {
				data["manifest_prefs_match"] = bytes.Equal(onDiskJSON, prefsJSON)
			}
		}
	}
}

// streamExtensions emits one record per extension version found under extDir,
// plus one phantom record per extension present only in Preferences (on-disk files deleted).
// It returns only a context error or a sink error.
func streamExtensions(ctx context.Context, st *collection.Status, extDir string, info profileInfo) error {
	fn := st.Emit
	// readFailure records a failed read of a whole source. An absent file or
	// directory counts in artifacts_excluded.
	readFailure := func(path string, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			st.Add("artifacts_excluded", 1)
			return nil
		}
		return sourceFailure(st, path, "read", browser.ChangedAfterLstat(err))
	}
	// excludeLink records a symbolic link at path, which Kangal does not
	// follow by design (R6, R18). A link that changes after the Lstat is a
	// failed source marked opened_file_mismatch.
	excludeLink := func(path string, link os.FileInfo) error {
		return browser.ExcludeSymlinkPath(st, path, info.username, link, chromeProfileFields(info), func(err error) error {
			return sourceFailure(st, path, "read", err)
		})
	}

	// M1: read Preferences once; share parsed result across settings extraction and
	// prefs_manifest comparison to avoid a second parse later.
	prefs, prefsInfo, err := readPreferences(info.profilePath)
	if err != nil {
		prefsPath := filepath.Join(info.profilePath, "Preferences")
		var unparsed *browser.UnparsedError
		var truncated *browser.TruncatedError
		switch {
		case browser.LinkAtLstat(err) != nil:
			err = browser.ExcludeLinkError(st, prefsPath, info.username, prefsInfo, collection.FileSourceLstat, browser.LinkAtLstat(err), chromeProfileFields(info))
		case errors.As(err, &unparsed):
			err = emitUnparsedPreferences(st, info, prefsPath, unparsed)
		case errors.As(err, &truncated):
			log.Debug().Str("path", prefsPath).Msg("chrome_extensions: Preferences is larger than the read limit; keeping the bytes read")
			err = emitTruncatedPreferences(st, info, prefsPath, truncated)
		default:
			err = readFailure(prefsPath, err)
		}
		if err != nil {
			return err
		}
	}
	settings := extractExtensionSettings(prefs)

	// Kangal opens the Extensions directory once, checks it against the
	// Lstat, and lists and opens every entry below it relative to the open
	// directory (R18). A directory that changes after its Lstat is not
	// followed: it is an opened_file_mismatch failure.
	var extIDs []os.DirEntry
	var extD *os.File
	// extDirLinked and linkedIDs show the extensions whose on-disk files
	// are behind a symbolic link that Kangal excluded. Their Preferences
	// records do not claim that the extension has no on-disk files.
	extDirLinked := false
	linkedIDs := make(map[string]struct{})
	fi, err := os.Lstat(extDir)
	if testAfterDirLstat != nil {
		testAfterDirLstat(extDir)
	}
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		// The Extensions directory is a symbolic link: Kangal does not
		// read it. The phantom pass still uses Preferences.
		extDirLinked = true
		if err := excludeLink(extDir, fi); err != nil {
			return err
		}
	} else {
		if err == nil {
			extD, err = safefile.OpenDirSame(extDir, fi)
		}
		if err == nil {
			defer func() { _ = extD.Close() }()
			extIDs, err = extD.ReadDir(-1)
		}
		if err != nil {
			// Extensions directory may not exist (new profile, or intentionally deleted).
			// Still run the phantom pass so Preferences-only entries are emitted.
			log.Debug().Str("path", extDir).Err(err).Msg("chrome_extensions: cannot read Extensions dir; continuing to Preferences-only pass")
			if err := readFailure(extDir, err); err != nil {
				return err
			}
			extIDs = nil
		}
	}
	// excludeLinkAt records the symbolic link name of the open directory
	// dir. It reads the link relative to dir.
	excludeLinkAt := func(dir *os.File, name string, link os.FileInfo) error {
		path := filepath.Join(dir.Name(), name)
		return browser.ExcludeSymlinkAt(st, dir, name, info.username, link, chromeProfileFields(info), func(err error) error {
			return sourceFailure(st, path, "read", err)
		})
	}

	rb := newRecordBuilder(extensionsModuleName)
	count := 0
	defer func() { st.Add("extensions_emitted", count) }()
	// Track extension IDs with on-disk records to identify phantom entries afterwards (C1).
	emittedIDs := make(map[string]struct{})

	for _, extEntry := range extIDs {
		extID := extEntry.Name()
		if extEntry.Type()&os.ModeSymlink != 0 {
			// Every symbolic link in Extensions is recorded, also one whose
			// name is not an extension ID.
			linkedIDs[extID] = struct{}{}
			if err := excludeDirEntryLink(st, extD, extEntry, excludeLinkAt); err != nil {
				return err
			}
			continue
		}
		if !extEntry.IsDir() {
			continue
		}
		if !isExtensionID(extID) {
			log.Debug().Str("path", extDir).Msg("chrome_extensions: skipping non-extension directory")
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		extPath := filepath.Join(extDir, extID)
		extIDDir, err := openListedDir(extD, extID)
		var versions []os.DirEntry
		if err == nil {
			versions, err = extIDDir.ReadDir(-1)
			if err != nil {
				_ = extIDDir.Close()
			}
		}
		if err != nil {
			// H1: an unreadable extension dir is a potential tamper indicator.
			// The extension is one item: its record keeps the error.
			log.Debug().Str("path", extPath).Err(err).Msg("chrome_extensions: cannot read extension dir")
			data := map[string]any{"extension_id": extID, "has_on_disk_files": true}
			if err := emitExtensionItemError(st, rb, info, settings[extID], extPath, "extension_directory", data, err); err != nil {
				return err
			}
			emittedIDs[extID] = struct{}{}
			count++
			continue
		}
		excludeVersionLink := func(dir *os.File, name string, link os.FileInfo) error {
			linkedIDs[extID] = struct{}{}
			return excludeLinkAt(dir, name, link)
		}
		n, err := streamExtensionVersions(st, rb, info, settings[extID], extIDDir, extID, versions, excludeVersionLink)
		_ = extIDDir.Close()
		count += n
		if n > 0 {
			emittedIDs[extID] = struct{}{}
		}
		if err != nil {
			return err
		}
	}

	// C1: second pass — emit phantom records for extensions that exist in Preferences
	// but have no on-disk directory. This covers extensions whose files were deleted
	// after installation (e.g., manual removal while Chrome was closed, forensic wiping).
	for settingID, s := range settings {
		if _, seen := emittedIDs[settingID]; seen {
			continue
		}
		if !isExtensionID(settingID) {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		eventTime := time.Time{}
		eventTimeDesc := "unknown (no on-disk files)"
		data := map[string]any{
			"extension_id":      settingID,
			"has_on_disk_files": false,
		}
		_, linked := linkedIDs[settingID]
		linked = linked || extDirLinked
		if linked {
			// The on-disk files are behind an excluded symbolic link:
			// Kangal did not read them, so it does not know if they exist.
			delete(data, "has_on_disk_files")
			data["manifest_excluded_reason"] = browser.SymlinkExcludedReason
			eventTimeDesc = "unknown (manifest.json not read)"
		}
		// Pass nil for onDiskManifest — no on-disk file to compare against.
		populateFromSettings(filepath.Join(info.profilePath, "Preferences"), s, nil, data, &eventTime, &eventTimeDesc)
		data["event_time_reliable"] = eventTimeDesc == "extension install_time from Preferences"

		// Verified contents is trivially absent (no directory); classify by origin signals.
		data["has_verified_contents"] = false
		data["verified_contents_note"] = classifyMissingVerifiedContents(data)
		if linked {
			data["verified_contents_note"] = "symbolic_link"
		}

		// Source path points to the expected (now-absent) extension directory.
		phantomPath := filepath.Join(extDir, settingID)
		rec := rb.buildRecord(phantomPath, info.hostname, info.username, info, eventTime, eventTimeDesc, data)
		if err := fn(rec); err != nil {
			return err
		}
		count++
	}

	log.Debug().Int("records_emitted", count).Msg("chrome_extensions: finished processing profile")
	return nil
}

// streamExtensionVersions emits one record for each version directory in
// versions, the listing of the open extension directory extIDDir. It opens
// each version directory relative to extIDDir and reads its manifest.json
// relative to the open version directory (R18). It returns the number of
// extension records and only a sink error.
func streamExtensionVersions(st *collection.Status, rb recordBuilder, info profileInfo, settings map[string]any, extIDDir *os.File, extID string, versions []os.DirEntry, excludeLinkAt func(*os.File, string, os.FileInfo) error) (int, error) {
	extPath := extIDDir.Name()
	count := 0
	for _, versionEntry := range versions {
		if versionEntry.Type()&os.ModeSymlink != 0 {
			if err := excludeDirEntryLink(st, extIDDir, versionEntry, excludeLinkAt); err != nil {
				return count, err
			}
			continue
		}
		if !versionEntry.IsDir() {
			continue
		}
		versionPath := filepath.Join(extPath, versionEntry.Name())
		manifestPath := filepath.Join(versionPath, "manifest.json")
		versionDir, err := openListedDir(extIDDir, versionEntry.Name())
		if err != nil {
			// The version directory is part of the extension directory:
			// the record keeps the error as extension_directory_error.
			log.Debug().Str("path", versionPath).Err(err).Msg("chrome_extensions: cannot open version dir")
			data := map[string]any{"extension_id": extID, "version_dir": versionEntry.Name(), "has_on_disk_files": true}
			if err := emitExtensionItemError(st, rb, info, settings, versionPath, "extension_directory", data, err); err != nil {
				return count, err
			}
			count++
			continue
		}
		err = emitExtensionVersion(st, rb, info, settings, versionDir, extID, manifestPath)
		_ = versionDir.Close()
		if err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// emitExtensionVersion emits the record of the open version directory
// versionDir of the extension extID. It returns only a sink error.
func emitExtensionVersion(st *collection.Status, rb recordBuilder, info profileInfo, settings map[string]any, versionDir *os.File, extID, manifestPath string) error {
	versionName := filepath.Base(versionDir.Name())
	manifest, manifestInfo, err := readExtManifest(versionDir)
	var mtime time.Time
	if manifestInfo != nil {
		mtime = manifestInfo.ModTime().UTC()
	}
	data := map[string]any{"extension_id": extID, "version_dir": versionName, "has_on_disk_files": true}
	var unparsed *browser.UnparsedError
	var truncated *browser.TruncatedError
	switch notRegular := browser.LinkAtLstat(err); {
	case notRegular != nil:
		// The manifest is a symbolic link: Kangal does not follow it, by
		// design (R6, R18). The extension record keeps the Preferences
		// fields, without the manifest, and the excluded_entry record names
		// the link and its target. The link metadata is the Lstat of the
		// read. The mtime of the link is not the mtime of a manifest, so the
		// record does not use it as event_time.
		if err := browser.ExcludeLinkError(st, manifestPath, info.username, manifestInfo, collection.FileSourceFstatat, notRegular, chromeProfileFields(info)); err != nil {
			return err
		}
		data["manifest_excluded_reason"] = browser.SymlinkExcludedReason
		return emitExtensionItem(st, rb, info, settings, versionDir, manifestPath, time.Time{}, data)
	case errors.As(err, &truncated):
		// The record keeps the bytes read (R16). The rest of the file is
		// not read, so the record is evidence_partial (R11).
		log.Debug().Str("path", manifestPath).Msg("chrome_extensions: manifest is larger than the read limit; keeping the bytes read")
		browser.AddTruncatedBytes(data, "manifest", truncated)
		return emitExtensionItem(st, rb, info, settings, versionDir, manifestPath, mtime, data)
	case errors.As(err, &unparsed):
		// The record keeps the bytes of the manifest (R16), so it is not
		// partial (R4).
		log.Debug().Str("path", manifestPath).Msg("chrome_extensions: manifest did not decode; keeping the bytes")
		st.Add("manifest_unparsed_count", 1)
		browser.AddUnparsedBytes(data, "manifest", unparsed.Raw, unparsed.Err)
		return emitExtensionItem(st, rb, info, settings, versionDir, manifestPath, mtime, data)
	case err != nil:
		// H1: an unreadable or unparseable manifest is a potential tamper
		// indicator. An absent manifest is one too, because the version
		// directory exists.
		log.Debug().Str("path", manifestPath).Msg("chrome_extensions: failed to read manifest")
		return emitExtensionItemError(st, rb, info, settings, manifestPath, "manifest", data, browser.ChangedAfterLstat(err))
	}
	data["manifest"] = manifest
	return emitExtensionItem(st, rb, info, settings, versionDir, manifestPath, mtime, data)
}

// openListedDir opens the entry name of the open directory dir, which the
// listing showed as a directory. It runs Lstat relative to dir and opens
// the entry relative to dir without following a symbolic link. The open
// directory must be the directory of that Lstat. An entry that is not a
// directory now, or that changes between the Lstat and the open, gives an
// opened_file_mismatch error.
func openListedDir(dir *os.File, name string) (*os.File, error) {
	path := filepath.Join(dir.Name(), name)
	fi, err := safefile.LstatAt(dir, name)
	if testAfterDirLstat != nil {
		testAfterDirLstat(path)
	}
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, browser.ChangedAfterLstat(&os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w: the listed directory is now mode %s", safefile.ErrFileChanged, fi.Mode())})
	}
	d, err := safefile.OpenDirAt(dir, name, fi)
	if err != nil {
		return nil, browser.ChangedAfterLstat(err)
	}
	return d, nil
}

// emitExtensionItem emits the record of one on-disk extension version. It
// adds the Preferences fields of the extension and the verified_contents
// fields. data["manifest"] is the decoded manifest, or absent when the
// manifest did not decode. It returns only a sink error.
func emitExtensionItem(st *collection.Status, rb recordBuilder, info profileInfo, settings map[string]any, versionDir *os.File, manifestPath string, mtime time.Time, data map[string]any) error {
	// M2: clarify that mtime may reflect a Chrome update, not the original install.
	eventTime := mtime
	eventTimeDesc := "manifest.json mtime (may reflect last Chrome update, not install)"
	if mtime.IsZero() {
		// Kangal did not read the manifest (a symbolic link is not
		// followed), so it has no manifest mtime.
		eventTimeDesc = "unknown (manifest.json not read)"
	}
	prefsPath := filepath.Join(info.profilePath, "Preferences")
	if settings != nil {
		manifest, _ := data["manifest"].(map[string]any)
		populateFromSettings(prefsPath, settings, manifest, data, &eventTime, &eventTimeDesc)
	} else {
		log.Debug().Str("path", prefsPath).Msg("chrome_extensions: extension absent from Preferences settings; state/install_time/from_webstore/location unavailable")
	}
	data["event_time_reliable"] = eventTimeDesc == "extension install_time from Preferences"
	if err := addVerifiedContentsInfo(st, info, versionDir, data); err != nil {
		return err
	}
	return st.Emit(rb.buildRecord(manifestPath, info.hostname, info.username, info, eventTime, eventTimeDesc, data))
}

// emitExtensionItemError emits the record of one extension item that
// failed (R2): an extension directory or a manifest that Kangal could not
// read. The record keeps the Preferences fields of the extension, the
// "<stage>_error" text and evidence_partial true. The failure also counts
// in "<stage>_errors" and becomes an issue of kind stage. It returns only a
// sink error.
func emitExtensionItemError(st *collection.Status, rb recordBuilder, info profileInfo, settings map[string]any, path, stage string, data map[string]any, err error) error {
	st.Add(stage+"_errors", 1)
	st.Issue(collection.Issue{Kind: stage, Path: path, Error: err.Error()})
	eventTime := time.Time{}
	eventTimeDesc := "unknown (" + stage + " not readable)"
	if settings != nil {
		populateFromSettings(filepath.Join(info.profilePath, "Preferences"), settings, nil, data, &eventTime, &eventTimeDesc)
	}
	data["event_time_reliable"] = eventTimeDesc == "extension install_time from Preferences"
	data[stage+"_error"] = err.Error()
	data["evidence_partial"] = true
	return st.Emit(rb.buildRecord(path, info.hostname, info.username, info, eventTime, eventTimeDesc, data))
}

// testAfterDirLstat is a test hook. When it is set, streamExtensions and
// openListedDir call it after the Lstat of the Extensions directory, of an
// extension directory and of a version directory, before the open.
// addVerifiedContentsInfo calls it after the Lstat of _metadata.
// Production leaves it nil.
var testAfterDirLstat func(path string)

// maxManifestFileBytes is the largest manifest.json that Kangal reads.
const maxManifestFileBytes = 8 << 20 // BOUNDS: bytes read from one manifest.json

// readExtManifest reads and parses the manifest.json of the open version
// directory versionDir, returning its contents and file info. It opens the
// file relative to versionDir without following a symbolic link, checks
// that it is a regular file, and reads at most maxManifestFileBytes (R18).
// A larger file is a *browser.TruncatedError that keeps the bytes read. A
// decode failure is a *browser.UnparsedError that keeps the bytes (R16). The
// file info comes from the open descriptor.
func readExtManifest(versionDir *os.File) (map[string]any, os.FileInfo, error) {
	raw, fi, err := safefile.ReadRegularAt(versionDir, "manifest.json", nil, maxManifestFileBytes)
	if err != nil {
		return nil, fi, err
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fi, &browser.UnparsedError{Raw: raw, Err: fmt.Errorf("failed to parse manifest.json: %w", err)}
	}
	return manifest, fi, nil
}

// readPreferences reads and parses the profile's Preferences JSON file.
// It opens the file without following a symbolic link, checks that it is a
// regular file, and reads at most maxPrefsFileSize (R18). It returns nil and
// the error when the file cannot be read or parsed. A larger file is a
// *browser.TruncatedError, and a decode failure is a *browser.UnparsedError.
// Both keep the bytes read (R16). The file info is the information of the
// read, or of the Lstat when the file is not a regular file, or nil.
func readPreferences(profilePath string) (map[string]any, os.FileInfo, error) {
	prefsPath := filepath.Join(profilePath, "Preferences")
	data, fi, err := browser.ReadRegularNoFollow(prefsPath, maxPrefsFileSize)
	if err != nil {
		log.Debug().Str("path", prefsPath).Err(err).Msg("chrome_extensions: cannot read Preferences")
		return nil, fi, err
	}
	var prefs map[string]any
	if err := json.Unmarshal(data, &prefs); err != nil {
		log.Debug().Str("path", prefsPath).Msg("chrome_extensions: cannot parse Preferences")
		return nil, fi, &browser.UnparsedError{Raw: data, Err: fmt.Errorf("failed to parse Preferences: %w", err)}
	}
	return prefs, fi, nil
}

// excludeDirEntryLink calls exclude for the entry entry of the open
// directory dir, which the listing showed as a symbolic link. The link
// metadata comes from an Lstat relative to dir, which does not follow the
// link. exclude checks that the entry is still the same link. A failed
// Lstat is a failed source: the listed entry changed after the listing. Its
// error text does not match os.ErrNotExist, so the entry does not count as
// absent.
func excludeDirEntryLink(st *collection.Status, dir *os.File, entry os.DirEntry, exclude func(dir *os.File, name string, link os.FileInfo) error) error {
	link, err := safefile.LstatAt(dir, entry.Name())
	if err != nil {
		path := filepath.Join(dir.Name(), entry.Name())
		log.Debug().Err(err).Str("path", path).Msg("chrome_extensions: cannot lstat a listed symbolic link; recording the failed source")
		return sourceFailure(st, path, "read", fmt.Errorf("opened_file_mismatch: the listed symbolic link changed after the listing: lstat: %v", err))
	}
	return exclude(dir, entry.Name(), link)
}

// emitUnparsedPreferences emits one preferences_file record that keeps the
// bytes of a Preferences file that did not decode (R16). The file counts in
// preferences_unparsed_count, which does not set partial (R4). It returns
// only a sink error.
func emitUnparsedPreferences(st *collection.Status, info profileInfo, prefsPath string, unparsed *browser.UnparsedError) error {
	st.Add("preferences_unparsed_count", 1)
	data := map[string]any{"record_kind": "preferences_file", "path": prefsPath}
	browser.AddUnparsedBytes(data, "preferences", unparsed.Raw, unparsed.Err)
	return emitPreferencesFile(st, info, prefsPath, data)
}

// emitTruncatedPreferences emits one preferences_file record that keeps the
// first maxPrefsFileSize bytes of a Preferences file that is larger than
// the read limit (R16, R11). The record has evidence_partial true, so the
// status is partial. It returns only a sink error.
func emitTruncatedPreferences(st *collection.Status, info profileInfo, prefsPath string, truncated *browser.TruncatedError) error {
	data := map[string]any{"record_kind": "preferences_file", "path": prefsPath}
	browser.AddTruncatedBytes(data, "preferences", truncated)
	return emitPreferencesFile(st, info, prefsPath, data)
}

// emitPreferencesFile emits one preferences_file record with data. It
// returns only a sink error.
func emitPreferencesFile(st *collection.Status, info profileInfo, prefsPath string, data map[string]any) error {
	rec := newRecordBuilder(extensionsModuleName).buildRecord(prefsPath, info.hostname, info.username, info, time.Now().UTC(), "collection time", data)
	return st.Emit(rec)
}

// extractExtensionSettings pulls the extensions.settings map out of an already-parsed
// Preferences document. Returns an empty map if the key path is absent.
func extractExtensionSettings(prefs map[string]any) map[string]map[string]any {
	exts, _ := prefs["extensions"].(map[string]any)
	raw, _ := exts["settings"].(map[string]any)
	out := make(map[string]map[string]any, len(raw))
	for id, v := range raw {
		if m, ok := v.(map[string]any); ok {
			out[id] = m
		}
	}
	return out
}

// isExtensionID reports whether s is a valid Chrome extension ID (32 chars, a–p).
func isExtensionID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if c < 'a' || c > 'p' {
			return false
		}
	}
	return true
}
