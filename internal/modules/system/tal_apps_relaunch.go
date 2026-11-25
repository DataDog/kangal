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
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	talModuleName = "tal_apps_relaunch"
	talCategory   = "system"
	talTool       = "kangal"

	talByHostDir     = "Library/Preferences/ByHost"
	talGlobPattern   = "com.apple.loginwindow.*.plist"
	talKey           = "TALAppsToRelaunchAtLogin"
	talSourceType    = "byhost_loginwindow_prefs"
	talKindFile      = "file"
	talKindEntry     = "entry"
	talMaxPlistBytes = 4 * 1024 * 1024

	// Entry dict keys inside the TALAppsToRelaunchAtLogin array. These are the
	// real key names macOS writes, as seen in raw `defaults -currentHost read
	// com.apple.loginwindow TALAppsToRelaunchAtLogin` dumps. They are NOT the
	// NSApplication* keys (which belong to the separate Saved Application State
	// artifact).
	talEntryBundleID        = "BundleID"
	talEntryPath            = "Path"
	talEntryHide            = "Hide"
	talEntryBackgroundState = "BackgroundState"
)

type talModule struct{}

var _ registry.Module = talModule{}

func (talModule) Name() string { return talModuleName }
func (talModule) Description() string {
	return "macOS session-restore app list: reboot-persistent execution without LaunchAgents or LaunchDaemons."
}
func (talModule) Category() string { return talCategory }

func (talModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(talModule{}) }

func (m talModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      talModuleName,
		Category:    talCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, fn)
	return st.Finish(ctx, talCollect(ctx, st, collectedAt))
}

// talCollect emits the records of every home through st and writes the
// counters to st.
func talCollect(ctx context.Context, st *collection.Status, collectedAt time.Time) error {
	for _, counter := range []string{"homes_count", "byhost_directories_excluded", "files_emitted", "entries_emitted", "malformed_entries_emitted", "plist_errors", "plist_unparsed_count", "symlinks_excluded", collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		st.Add(counter, 0)
	}
	log.Debug().
		Msg("tal_apps_relaunch: starting collection")

	if err := ctx.Err(); err != nil {
		return err
	}
	homes, homeIssues := resolveTALHomes(ctx)
	addHomeDiscovery(st, homeIssues)
	if err := emitHomeDiscoveryFailures(ctx, st, homeIssues); err != nil {
		return err
	}
	st.Add("homes_count", len(homes))
	log.Debug().Int("candidate_homes", len(homes)).Msg("tal_apps_relaunch: built home list")

	for _, uh := range homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := collectTALFromHome(ctx, st, uh, collectedAt); err != nil {
			return err
		}
	}

	log.Debug().Int("homes_processed", len(homes)).Msg("tal_apps_relaunch: collection complete")
	return nil
}

// testHomeDirs is a test-only seam: set only by tests to override the scanned
// homes; nil in production. When non-nil, resolveTALHomes scans exactly these
// home directories instead of enumerating every user via userHomes. There is no
// env knob: the shipped binary always uses userHomes. It is written without
// synchronization, so tests that set it must NOT call t.Parallel().
var testHomeDirs []string

// Test seams of the macOS protected-path rule. talReadDir lists one ByHost
// directory. talEntryFlags and talRootWithFullDiskAccess run only after an
// EPERM (collection.MacOSProtectionFor).
var (
	talReadDir                = os.ReadDir
	talEntryFlags             = collection.EntryFlags
	talRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

func resolveTALHomes(ctx context.Context) ([]userHome, []dsclDiscoveryIssue) {
	if testHomeDirs != nil {
		homes := make([]userHome, 0, len(testHomeDirs))
		for _, h := range testHomeDirs {
			// UID is left zero here; the owner uid/username is resolved downstream
			// from each plist's own stat in buildFileMetadata, exactly as the
			// production path does.
			homes = append(homes, userHome{Home: h})
		}
		return homes, nil
	}
	return userHomes(ctx)
}

func collectTALFromHome(ctx context.Context, st *collection.Status, uh userHome, collectedAt time.Time) error {
	byHostDir := filepath.Join(uh.Home, talByHostDir)
	entries, err := talReadDir(byHostDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug().Str("home", uh.Home).Msg("tal_apps_relaunch: no ByHost directory; skipping")
			return st.Excluded("byhost_directories_excluded", byHostDir, "absent")
		}
		// A directory that macOS protects is not partial (R6). Any other
		// error is a failed source (R2, OUT-7): source_errors and a
		// collection_error record.
		protection, denied, protected := macOSProtectionBelow(ctx, err, byHostDir, uh.Home, talEntryFlags, talRootWithFullDiskAccess)
		if protected {
			return st.Exclude(protection.Exclusion(collection.ProtectedRead{Path: denied, Username: uh.Username, Stage: "list", Error: err.Error()}))
		}
		log.Debug().Err(err).Str("home", uh.Home).Str("dir", byHostDir).Msg("tal_apps_relaunch: cannot list ByHost directory; skipping home")
		return st.SourceFailureWith(byHostDir, byHostDir, "list", err, protection.FailureFields())
	}
	var matches []string
	for _, entry := range entries {
		// talGlobPattern is a valid pattern, so Match returns no error.
		if ok, _ := filepath.Match(talGlobPattern, entry.Name()); ok {
			matches = append(matches, filepath.Join(byHostDir, entry.Name()))
		}
	}
	if len(matches) == 0 {
		log.Debug().Str("home", uh.Home).Msg("tal_apps_relaunch: no ByHost loginwindow plist; skipping")
		return nil
	}
	log.Debug().Str("home", uh.Home).Int("plists", len(matches)).Msg("tal_apps_relaunch: found ByHost plist files")
	for _, p := range matches {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := processTALPlist(ctx, st, p, uh.Username, collectedAt); err != nil {
			return err
		}
	}
	return nil
}

// processTALPlist emits the records of one ByHost plist in a home through
// st. username is the home's directory-service account, "" for a home with
// no account (ACQ-6): never an account from the file owner's UID.
func processTALPlist(ctx context.Context, st *collection.Status, plistPath, username string, collectedAt time.Time) error {
	log.Debug().Str("path", plistPath).Msg("tal_apps_relaunch: checking plist")

	fi, err := os.Lstat(plistPath)
	if err != nil {
		// The path was just returned by filepath.Glob, so it provably existed; an
		// lstat failure here is anomalous (TOCTOU race, permission change, or IO
		// error), not mere absence — and kangal runs elevated, so it should never be
		// a routine permission miss. Surface it as a file-record anomaly in the same
		// family as the symlink/non-regular/oversize/decode read-failure paths below,
		// rather than silently skipping. No stat is available, so event_time is zero
		// and the file object is not_observed.
		log.Debug().Err(err).Str("path", plistPath).Msg("tal_apps_relaunch: cannot stat plist; emitting placeholder record")
		uuid := talUUIDFromPath(plistPath)
		fileData := map[string]any{
			"source_type":      talSourceType,
			"record_kind":      talKindFile,
			"uuid":             uuid,
			"file":             collection.FileObjectNotObserved(plistPath),
			"entry_count":      0,
			"plist_error":      fmt.Sprintf("lstat %s: %v", plistPath, err),
			"evidence_partial": true,
		}
		return talEmitFile(st, newTALRecord(collectedAt, time.Time{}, "unknown (lstat failed)", plistPath, cachedHostname(), username, fileData), nil)
	}

	// For a symbolic link, the metadata keeps the link target or the
	// Readlink error. A link that is not the same link after the Readlink
	// is opened_file_mismatch below.
	meta, linkChanged := buildFileMetadataSame(plistPath, fi)
	// This artifact is rewritten by loginwindow at every logout, so mtime marks
	// the last time the relaunch list was captured — the forensically meaningful
	// event here. Birth time (when the domain file was first created) is
	// misleading for this artifact, so we use mtime locally rather than
	// meta.eventTime(). birth_time remains available in data.file.
	eventTime, eventDesc := meta.ModTime, "file modification time"

	uuid := talUUIDFromPath(plistPath)

	// Integrity gate (R18): TAL plists live under the user-writable
	// ~/Library/Preferences/ByHost, and Kangal reads them as root. The read
	// goes through safefile, as btm_login_items does: it does not follow a
	// symbolic link, it does not open a FIFO, a device or a socket, and it
	// reads at most one byte more than the limit. safefile checks that the
	// entry is the entry of the Lstat above before it reads a byte, so the
	// metadata and the content come from one file. A symbolic link or another file type gives integrity_issues
	// and plist_error on the file record, and no entry records.
	read := talPlistRead{integrityIssues: []string{"opened_file_mismatch"}, err: fmt.Errorf("plist %s changed after lstat; content not read: %w", plistPath, linkChanged)}
	if linkChanged == nil {
		read = classifyTALRead(plistPath, fi, safefile.ReadRegularSame)
	}
	raw, truncated, integrityIssues, parseErr := read.raw, read.truncated, read.integrityIssues, read.err
	if parseErr != nil {
		log.Debug().Err(parseErr).Str("path", plistPath).Str("username", username).Msg("tal_apps_relaunch: plist content not read in full")
	}
	var parsed map[string]any
	if parseErr == nil {
		if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&parsed); err != nil {
			parsed = nil
			parseErr = fmt.Errorf("decode %s: %w", plistPath, err)
			log.Debug().Err(parseErr).Str("path", plistPath).Str("username", username).Msg("tal_apps_relaunch: failed to decode plist")
		}
	}

	// Hash the source plist when Kangal read all of its bytes. The
	// integrity-gated (symlink/non-regular) paths never read bytes, and an
	// oversize plist or a failed read keeps only a prefix, so sha1 is absent there; toMap
	// emits sha1 only when meta.SHA1 is set. A plist that does not decode
	// also returns its bytes.
	if raw != nil && truncated == nil && !read.readFailed {
		meta.SHA1 = sha1Sum(raw)
	}

	var entries []any
	var keyName string
	if parsed != nil {
		if v, ok := parsed[talKey]; ok {
			keyName = talKey
			parsedEntries, sliceErr := anySlice(v)
			if sliceErr != nil {
				// The TAL key exists but is not an array, so every entry is dropped:
				// this is an anomaly (corruption or tampering), not mere absence.
				log.Debug().Err(sliceErr).Str("path", plistPath).Str("username", username).Str("key", keyName).Msg("tal_apps_relaunch: TAL key is not an array; entries dropped")
				if parseErr == nil {
					parseErr = fmt.Errorf("parse entries key %q: %w", keyName, sliceErr)
				}
			} else {
				entries = parsedEntries
			}
		}
	}

	// Pre-compute file metadata map once; reused for both the file record and
	// each entry record to avoid redundant allocations.
	fileMeta := meta.toMap()

	// Emit the file-level record for the plist itself. Note: entry_count=0 can
	// mean either an empty/missing TAL key or a parse failure (plist_error set);
	// consumers should check plist_error to distinguish the two cases.
	fileData := map[string]any{
		"source_type": talSourceType,
		"record_kind": talKindFile,
		"uuid":        uuid,
		// Clone so the file record and each entry record own independent copies.
		"file":        maps.Clone(fileMeta),
		"entry_count": len(entries),
	}
	if keyName != "" {
		fileData["key_name"] = keyName
	}
	// Surface any other top-level keys in the ByHost loginwindow domain: the full
	// top-level dict minus the exploded TAL array, so no decoded key is silently
	// dropped. Only on the file record.
	if parsed != nil {
		var extras map[string]any
		for k, v := range parsed {
			if k == talKey {
				continue
			}
			if extras == nil {
				extras = make(map[string]any, len(parsed)-1)
			}
			extras[k] = v
		}
		if len(extras) > 0 {
			fileData["other_top_level"] = extras
		}
	}
	if len(integrityIssues) > 0 {
		fileData["integrity_issues"] = integrityIssues
	}
	if parseErr != nil {
		fileData["plist_error"] = parseErr.Error()
		switch {
		case truncated != nil:
			safefile.AddTruncatedBytes(fileData, "plist_raw", truncated)
		case read.readFailed:
			addTALReadFailurePrefix(fileData, raw)
		case parsed == nil && raw != nil:
			// The plist does not decode, but the record keeps all of its
			// bytes: no evidence is lost (R4).
			fileData["plist_raw_base64"] = base64.StdEncoding.EncodeToString(raw)
		case slices.Contains(integrityIssues, "symbolic_link"):
			// A symbolic link is not followed by design. Its metadata is the
			// evidence, so the record is complete.
		default:
			fileData["evidence_partial"] = true
		}
	}
	if err := talEmitFile(st, newTALRecord(collectedAt, eventTime, eventDesc, plistPath, meta.Hostname, username, fileData), integrityIssues); err != nil {
		return err
	}

	// Emit one record per session-restore entry.
	for i, rawEntry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		entryMap, ok := rawEntry.(map[string]any)
		if !ok {
			// A present array element that is not a dict is an anomaly. Surface it
			// rather than silently dropping: emit a placeholder entry record carrying
			// the parse error and the raw element so the data is captured.
			log.Debug().
				Str("path", plistPath).
				Str("username", username).
				Int("index", i).
				Str("type", fmt.Sprintf("%T", rawEntry)).
				Msg("tal_apps_relaunch: unexpected entry type; emitting placeholder record")
			data := map[string]any{
				"source_type": talSourceType,
				"record_kind": talKindEntry,
				"uuid":        uuid,
				"plist_path":  plistPath,
				"key_name":    keyName,
				"entry_index": i,
				// Clone so each record owns its file map; consumers may mutate Data.
				"file":              maps.Clone(fileMeta),
				"entry_parse_error": fmt.Sprintf("entry at index %d is %T, want map[string]any", i, rawEntry),
				"entry_raw":         rawEntry,
			}
			if err := st.Emit(newTALRecord(collectedAt, eventTime, eventDesc, plistPath, meta.Hostname, username, data)); err != nil {
				return err
			}
			st.Add("entries_emitted", 1)
			st.Add("malformed_entries_emitted", 1)
			continue
		}
		data := buildTALEntry(entryMap, uuid, plistPath, keyName, i, fileMeta)
		if err := st.Emit(newTALRecord(collectedAt, eventTime, eventDesc, plistPath, meta.Hostname, username, data)); err != nil {
			return err
		}
		st.Add("entries_emitted", 1)
	}

	log.Debug().
		Str("path", plistPath).
		Str("user", username).
		Int("entries", len(entries)).
		Msg("tal_apps_relaunch: collected records")

	return nil
}

// talEmitFile emits one file record through st and counts it. A file record
// with plist_error and plist_raw_base64 keeps all bytes of a plist that does
// not decode: it counts in plist_unparsed_count (R4). Any other file record
// with plist_error lost the entries of that plist (evidence_partial): it
// counts in plist_errors and adds an issue. Kangal does not follow a
// symbolic link, by design. The link counts in symlinks_excluded. It is not
// an issue and does not set partial.
func talEmitFile(st *collection.Status, rec types.Record, integrityIssues []string) error {
	if err := st.Emit(rec); err != nil {
		return err
	}
	st.Add("files_emitted", 1)
	plistErr, _ := rec.Data["plist_error"].(string)
	switch {
	case plistErr == "":
	case slices.Contains(integrityIssues, "symbolic_link"):
		st.Add("symlinks_excluded", 1)
	case rec.Data["plist_raw_base64"] != nil && rec.Data["plist_raw_truncated"] != true:
		st.Add("plist_unparsed_count", 1)
	default:
		st.Add("plist_errors", 1)
		st.Issue(collection.Issue{Kind: "plist", Path: rec.SourcePath, Error: plistErr, Account: rec.Username})
	}
	return nil
}

func buildTALEntry(entry map[string]any, uuid, plistPath, keyName string, index int, fileMeta map[string]any) map[string]any {
	data := map[string]any{
		"source_type": talSourceType,
		"record_kind": talKindEntry,
		"uuid":        uuid,
		"plist_path":  plistPath,
		"key_name":    keyName,
		"entry_index": index,
		// Shallow-copy so each record owns its file map; consumers may mutate Data.
		"file": maps.Clone(fileMeta),
		// The full decoded entry dict, preserving every key. KNOWN LIMITATION: a
		// nested plist <data> value decodes to []byte and a <date> to time.Time,
		// which the record encoder serializes as bare base64 / RFC3339 — NOT
		// kangal's {hex,base64,length} / {value,formatted} convention. Deferred:
		// these types are not observed in real TAL entry dicts (BundleID/Path are
		// strings, Hide is boolean, BackgroundState is integer) and the values are
		// reversible (lossless); detecting them would mean walking the decoded tree
		// on every record. Documented in docs/system/tal_apps_relaunch.md. Same
		// applies to other_top_level above.
		"entry": maps.Clone(entry),
	}
	// Promote the most forensically-relevant fields for easy querying. macOS
	// writes BundleID/Path/Hide/BackgroundState into each entry dict.
	if bundleID, ok := entry[talEntryBundleID].(string); ok && bundleID != "" {
		data["bundle_identifier"] = bundleID
	}
	if appPath, ok := entry[talEntryPath].(string); ok && appPath != "" {
		data["path"] = appPath
	}
	if v, ok := entry[talEntryHide]; ok {
		if hide, ok := v.(bool); ok {
			data["hide"] = hide
		} else {
			data["hide_parse_error"] = fmt.Sprintf("%s is %T, want bool", talEntryHide, v)
		}
	}
	if v, ok := entry[talEntryBackgroundState]; ok {
		if _, ok := talInt64(v); ok {
			data["background_state"] = v
		} else {
			data["background_state_parse_error"] = fmt.Sprintf("%s is %T, want integer", talEntryBackgroundState, v)
		}
	}
	return data
}

func talInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case uint64:
		return int64(t), true
	case uint32:
		return int64(t), true
	case uint:
		return int64(t), true
	default:
		return 0, false
	}
}

// talUUIDFromPath extracts the UUID suffix from a ByHost plist filename.
// e.g. "com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist" -> "AABBCCDD-1234-5678-ABCD-AABBCCDDEE00"
func talUUIDFromPath(path string) string {
	name := strings.TrimSuffix(filepath.Base(path), ".plist")
	if uuid, ok := strings.CutPrefix(name, "com.apple.loginwindow."); ok {
		return uuid
	}
	return ""
}

func newTALRecord(collectedAt, eventTime time.Time, eventDesc, sourcePath, hostname, username string, data map[string]any) types.Record {
	return newRecord(talModuleName, talCategory, talTool, collectedAt, eventTime, eventDesc, sourcePath, hostname, username, data)
}

// talPlistRead is the result of classifyTALRead. err is the plist_error of
// a plist that Kangal did not read in full, or nil. readFailed reports a
// read that failed after the open; raw then keeps the bytes read before the
// error (R16).
type talPlistRead struct {
	raw             []byte
	truncated       *safefile.TruncatedError
	integrityIssues []string
	err             error
	readFailed      bool
}

// talReadFunc reads at most limit bytes of the plist at path. baseline is
// the Lstat of the caller. Production uses safefile.ReadRegularSame.
type talReadFunc = func(path string, baseline os.FileInfo, limit int64) ([]byte, os.FileInfo, error)

// classifyTALRead reads the plist at path with read and applies the
// integrity gate (R18). fi is the Lstat baseline of the caller. read checks
// that the entry is the entry of fi before it reads a byte. A symbolic link
// is excluded by design only when fi is that symbolic link. A replacement
// is opened_file_mismatch: a symbolic link after a baseline that is not a
// link, another symbolic link, a link that changed during the Readlink
// (safefile.ErrLinkChanged), or a file that is not the file of fi, also
// after a failed read. Then no byte is kept.
func classifyTALRead(path string, fi os.FileInfo, read talReadFunc) talPlistRead {
	raw, opened, readErr := read(path, fi, talMaxPlistBytes)
	var notRegular *safefile.NotRegularError
	var truncated *safefile.TruncatedError
	errors.As(readErr, &truncated)
	isLink := errors.As(readErr, &notRegular) && notRegular.IsSymlink() || errors.Is(readErr, syscall.ELOOP)
	replaced := errors.Is(readErr, safefile.ErrFileChanged) || errors.Is(readErr, safefile.ErrLinkChanged) ||
		opened != nil && !safefile.SameFile(fi, opened) || readErr == nil && opened == nil
	switch {
	case replaced:
		return talPlistRead{integrityIssues: []string{"opened_file_mismatch"}, err: fmt.Errorf("plist %s changed between lstat and open; content not read", path)}
	case isLink && fi.Mode()&os.ModeSymlink != 0:
		return talPlistRead{integrityIssues: []string{"symbolic_link"}, err: fmt.Errorf("plist %s is a symbolic link; content not read", path)}
	case isLink:
		return talPlistRead{integrityIssues: []string{"opened_file_mismatch"}, err: fmt.Errorf("plist %s became a symbolic link after lstat; content not read", path)}
	case errors.As(readErr, &notRegular):
		return talPlistRead{integrityIssues: []string{"non_regular_file"}, err: fmt.Errorf("plist %s is not a regular file; content not read", path)}
	case truncated != nil:
		// The record keeps the bytes read up to the limit (never drop
		// data), and marks the missing tail (R11).
		return talPlistRead{raw: raw, truncated: truncated, err: truncated}
	case readErr != nil:
		return talPlistRead{raw: raw, err: fmt.Errorf("read %s: %w", path, readErr), readFailed: true}
	}
	return talPlistRead{raw: raw}
}

// addTALReadFailurePrefix keeps on fileData the bytes that Kangal read
// before a read error (R16). The content is not complete, so
// evidence_partial is true.
func addTALReadFailurePrefix(fileData map[string]any, raw []byte) {
	if len(raw) > 0 {
		safefile.AddUnparsedBytes(fileData, "plist_raw", raw, nil)
		fileData["plist_raw_truncated"] = true
	}
	fileData["evidence_partial"] = true
}
