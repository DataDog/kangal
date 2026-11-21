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
	"io"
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
	for _, counter := range []string{"homes_count", "byhost_directories_excluded", "files_emitted", "entries_emitted", "malformed_entries_emitted", "plist_errors", "plist_unparsed_count"} {
		st.Add(counter, 0)
	}
	log.Debug().
		Msg("tal_apps_relaunch: starting collection")

	if err := ctx.Err(); err != nil {
		return err
	}
	homes, homeIssues := resolveTALHomes(ctx)
	addHomeDiscovery(st, homeIssues)
	if err := emitHomeDiscoveryFailures(ctx, st, talModuleName, talCategory, collectedAt, homeIssues); err != nil {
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
	entries, err := os.ReadDir(byHostDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug().Str("home", uh.Home).Msg("tal_apps_relaunch: no ByHost directory; skipping")
			return st.Excluded("byhost_directories_excluded", byHostDir, "absent")
		}
		// A failed source (R2, OUT-7): source_errors and a collection_error
		// record.
		log.Debug().Err(err).Str("home", uh.Home).Str("dir", byHostDir).Msg("tal_apps_relaunch: cannot list ByHost directory; skipping home")
		return st.SourceFailure(byHostDir, byHostDir, "list", err)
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
		// and the file map carries only path + hostname.
		log.Debug().Err(err).Str("path", plistPath).Msg("tal_apps_relaunch: cannot stat plist; emitting placeholder record")
		uuid := talUUIDFromPath(plistPath)
		fileData := map[string]any{
			"source_type": talSourceType,
			"record_kind": talKindFile,
			"uuid":        uuid,
			"file": map[string]any{
				"path":     plistPath,
				"hostname": cachedHostname(),
			},
			"entry_count":      0,
			"plist_error":      fmt.Sprintf("lstat %s: %v", plistPath, err),
			"evidence_partial": true,
		}
		return talEmitFile(st, newTALRecord(collectedAt, time.Time{}, "unknown (lstat failed)", plistPath, cachedHostname(), username, fileData), nil)
	}

	meta := buildFileMetadata(plistPath, fi)
	// This artifact is rewritten by loginwindow at every logout, so mtime marks
	// the last time the relaunch list was captured — the forensically meaningful
	// event here. Birth time (when the domain file was first created) is
	// misleading for this artifact, so we use mtime locally rather than
	// meta.eventTime(). birth_time remains available in data.file.
	eventTime, eventDesc := meta.ModTime, "file modification time"

	uuid := talUUIDFromPath(plistPath)

	// Integrity gate: reject symlinks and non-regular files (FIFOs, devices,
	// sockets) before reading. A malicious or corrupted ByHost path could be a
	// symlink or FIFO/device, which would cause unintended reads or a hang. This
	// mirrors readPreferencePlist in login_hooks.go: surface the issue via
	// integrity_issues + plist_error on the file record and skip content read
	// (no entry records). readTALPlist's O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC open is
	// defense-in-depth against a swap in the lstat→open window (ByHost paths are
	// user-writable).
	var parsed map[string]any
	var raw []byte
	var parseErr error
	var integrityIssues []string
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		integrityIssues = []string{"symbolic_link"}
		parseErr = fmt.Errorf("plist %s is a symbolic link; content not read", plistPath)
		log.Debug().Str("path", plistPath).Str("username", username).Msg("tal_apps_relaunch: plist is a symbolic link; content not read")
	case !fi.Mode().IsRegular():
		integrityIssues = []string{"non_regular_file"}
		parseErr = fmt.Errorf("plist %s is not a regular file; content not read", plistPath)
		log.Debug().Str("path", plistPath).Str("username", username).Str("mode", fi.Mode().String()).Msg("tal_apps_relaunch: plist is not a regular file; content not read")
	case fi.Size() > talMaxPlistBytes:
		// Pre-check size using the already-available fi to avoid a wasted
		// allocation when the file exceeds the cap; readTALPlist re-checks after
		// reading as a safety net in case the file grew between stat and open.
		parseErr = fmt.Errorf("plist %s exceeds %d bytes", plistPath, talMaxPlistBytes)
		log.Debug().Str("path", plistPath).Str("username", username).Int64("size", fi.Size()).Int("limit", talMaxPlistBytes).Msg("tal_apps_relaunch: plist exceeds size cap; content not read")
	default:
		parsed, raw, parseErr = readTALPlist(plistPath, fi)
		if parseErr != nil {
			log.Debug().Err(parseErr).Str("path", plistPath).Str("username", username).Msg("tal_apps_relaunch: failed to read/decode plist")
		}
	}

	// Hash the source plist when its bytes were actually read. The integrity-gated
	// (symlink/non-regular) and oversize paths never read bytes, so sha1 is
	// correctly absent there; toMap emits sha1 only when meta.SHA1 is set. A
	// plist that does not decode also returns its bytes.
	if raw != nil {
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
// counts in plist_errors and adds an issue. A symbolic link is not followed
// by design, so it adds a symlink_not_followed issue, which does not set
// partial.
func talEmitFile(st *collection.Status, rec types.Record, integrityIssues []string) error {
	if err := st.Emit(rec); err != nil {
		return err
	}
	st.Add("files_emitted", 1)
	plistErr, _ := rec.Data["plist_error"].(string)
	switch {
	case plistErr == "":
	case slices.Contains(integrityIssues, "symbolic_link"):
		st.Issue(collection.Issue{Kind: "symlink_not_followed", Path: rec.SourcePath, Error: plistErr, Account: rec.Username})
	case rec.Data["plist_raw_base64"] != nil:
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

// testHookReadTALPlistFD is set only by tests; nil in production. When non-nil
// it is invoked with the raw fd that readTALPlist just opened, before os.NewFile
// wraps it, so a test can inspect the fd's flags (e.g. assert FD_CLOEXEC is set
// on the descriptor production code actually opened).
var testHookReadTALPlistFD func(fd int)

// readTALPlist decodes the plist at path into a map and returns the raw bytes
// alongside it (so the caller can hash the source artifact). It returns
// (map, raw, nil) on success, (nil, raw, err) when the bytes do not decode
// (the caller keeps them, R8), or (nil, nil, err) on any other failure; the
// map and err are never both non-nil.
//
// fi is the caller's lstat result. The caller's switch already gates symlinks,
// non-regular files, and oversize files using fi; the O_NOFOLLOW open below is
// defense-in-depth against a TOCTOU swap in the window between that lstat and
// this open. TAL plists live under user-writable ~/Library/Preferences/ByHost/
// (unlike login_hooks' root-owned paths), so a same-user attacker could swap the
// file for a symlink (read arbitrary file) or FIFO (hang) after the lstat:
//   - O_NOFOLLOW: the kernel rejects the open if path became a symlink.
//   - O_NONBLOCK: guards against blocking on a FIFO substituted in; it has no
//     effect on regular file reads once fstat confirms a regular file below.
//   - O_CLOEXEC: close-on-exec. os.OpenFile/os.Open automatically add this (Go
//     sets FD_CLOEXEC right after the open); raw syscall.Open just passes the
//     flags through, so when we bypass os.OpenFile we must request O_CLOEXEC
//     ourselves or the fd is left inheritable. Without it the fd could be
//     inherited by a child process spawned by another module running
//     concurrently (modules run in parallel goroutines, see
//     internal/cli/collect.go) in the window before the deferred close.
//     O_CLOEXEC closes that fd-inheritance leak.
//
// The len(raw) check is a safety net for the file growing past the cap between
// the caller's stat-based pre-check and this read.
func readTALPlist(path string, fi os.FileInfo) (map[string]any, []byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s (O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC): %w", path, err)
	}
	if h := testHookReadTALPlistFD; h != nil {
		h(fd)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg("tal_apps_relaunch: close of plist failed")
		}
	}()

	fst, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	if !fst.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("plist %s is not a regular file; content not read", path)
	}

	// Read one byte past the cap so an over-cap file is detectable.
	raw, err := io.ReadAll(io.LimitReader(f, talMaxPlistBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(raw) > talMaxPlistBytes {
		return nil, nil, fmt.Errorf("plist %s exceeds %d bytes", path, talMaxPlistBytes)
	}
	var parsed map[string]any
	if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&parsed); err != nil {
		return nil, raw, fmt.Errorf("decode %s: %w", path, err)
	}
	return parsed, raw, nil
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
