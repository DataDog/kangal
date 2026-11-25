// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	keychainRecordSearchList = "search_list"
	keychainPreferencesName  = "com.apple.security.plist"

	// Source keys of com.apple.security.plist, as Security.framework
	// (DLDbListCFPref) reads them.
	keychainSearchListKey      = "DLDBSearchList"
	keychainDefaultKeychainKey = "DefaultKeychain"
	keychainLoginEntrySource   = "login_keychain"
)

// keychainGUIDPattern is the canonical GUID text at the start of a GUID
// value. Security.framework ignores an entry whose GUID does not parse.
var keychainGUIDPattern = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)

// keychainSearchList is the user-domain keychain search list of one user,
// read from <home>/Library/Preferences/com.apple.security.plist. Data is the
// data of its search_list record. Paths are the resolved entry paths, for
// addKeychainCandidate. Error is the read or decode failure, which counts in
// search_list_errors.
type keychainSearchList struct {
	Owner         keychainUser
	Path          string
	Data          map[string]any
	EventTime     time.Time
	EventTimeDesc string
	Paths         []string
	Error         string
}

// readKeychainSearchList reads the search list of owner as Security.framework
// does for SecKeychainCopyDomainSearchList(kSecPreferencesDomainUser): it
// reads the preferences file directly (not through cfprefsd), uses the
// DLDBSearchList entries, and falls back to the default keychain or the
// login keychain. Kangal reads the file as root with the package's no-follow
// walk (ACQ-2), so no process runs as the user.
func readKeychainSearchList(ctx context.Context, owner keychainUser) keychainSearchList {
	path := filepath.Join(owner.Home, "Library", "Preferences", keychainPreferencesName)
	list := keychainSearchList{
		Owner: owner, Path: path,
		Data: map[string]any{"record_kind": keychainRecordSearchList, "source_user_uid": owner.UID},
	}
	fail := func(stage string, err error) keychainSearchList {
		list.Error = stage + ": " + err.Error()
		return list
	}

	file, err := openPluginPath(ctx, homeKey(path), false)
	var link *collection.FileSymlinkError
	isLink := errors.As(err, &link)
	if !isLink && errors.Is(err, unix.ENOENT) {
		list.Data["preferences_present"] = false
		list.resolve(nil, "preferences file absent")
		return list
	}
	list.Data["preferences_present"] = true
	if err != nil {
		list.Data["read_error"] = err.Error()
		list.Data["evidence_partial"] = true
		if isLink {
			list.Data["symlink_component_path"] = link.Component
			list.Data["symlink_target"] = link.Target
		}
		return fail("open", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		list.Data["read_error"] = err.Error()
		list.Data["evidence_partial"] = true
		return fail("stat", err)
	}
	list.EventTime = info.ModTime().UTC()
	list.EventTimeDesc = "com.apple.security.plist modification time; last write of the keychain preferences, not proven to be a search-list change"
	raw, digest, oversized, readErr := readPluginPlist(ctx, file)
	options := collection.FileObjectOptions{}
	if readErr == nil {
		// readPluginPlist hashes the whole stream, also past the limit.
		options.SHA1 = digest
	}
	list.Data["file"] = collection.FileObjectFromInfo(path, collection.FileSourceFstat, info, options)
	switch {
	case readErr != nil:
		safefile.AddUnparsedBytes(list.Data, "preferences", raw, nil)
		list.Data["read_error"] = readErr.Error()
		list.Data["evidence_partial"] = true
		return fail("read", readErr)
	case oversized:
		truncated := &safefile.TruncatedError{Path: path, Raw: raw, Size: info.Size(), Limit: pluginPlistLimit}
		safefile.AddTruncatedBytes(list.Data, "preferences", truncated)
		// The SHA-1 and length of the whole file, not of the kept prefix.
		list.Data["preferences_sha1"] = digest
		list.Data["preferences_original_length"] = info.Size()
		list.Data["read_error"] = truncated.Error()
		return fail("read", truncated)
	}

	object, decodeMode, decodeErr := decodePluginPlist(raw)
	prefs, isDict := object.(map[string]any)
	if decodeErr == nil && !isDict {
		decodeErr = fmt.Errorf("root is %T, not a dictionary", object)
	}
	switch {
	case decodeErr != nil:
		safefile.AddUnparsedBytes(list.Data, "preferences", raw, decodeErr)
		return fail("decode", decodeErr)
	case decodeMode != "":
		list.Data["plist_normalized"] = true
		safefile.AddUnparsedBytes(list.Data, "preferences", raw, nil)
	default:
		list.Data["preferences_sha1"] = sha1Sum(raw)
		list.Data["preferences_original_length"] = len(raw)
	}
	values := map[string]any{}
	list.Data["preferences"] = installHistoryStandIns(prefs, "", values)
	if len(values) > 0 {
		list.Data["preferences_values"] = values
	}
	list.resolve(prefs, "")
	return list
}

// resolve sets the search-list entries from prefs, the decoded preferences
// (nil when the file is absent), with the rules of DLDbListCFPref:
//   - a DLDBSearchList array gives its valid entries; an empty array gives
//     an empty list;
//   - otherwise, or when no entry is valid, a non-empty DefaultKeychain
//     array gives its first entry when it is valid; an empty DefaultKeychain
//     array gives an empty list;
//   - otherwise the login keychain, when login.keychain or
//     login.keychain-db exists.
//
// absentReason is the default reason when prefs is nil.
func (l *keychainSearchList) resolve(prefs map[string]any, absentReason string) {
	entries := []map[string]any{}
	invalid := []map[string]any{}
	add := func(source string, index int, name string) {
		resolved := resolveKeychainDbName(name, l.Owner.Home)
		entry := map[string]any{"entry_source": source, "db_name": name}
		if filepath.IsAbs(resolved) {
			entry["resolved_path"] = resolved
		}
		if index >= 0 {
			entry["entry_index"] = index
		}
		entries = append(entries, entry)
		// A relative name also goes to addKeychainCandidate, which records
		// it as a store_validation issue.
		l.Paths = append(l.Paths, resolved)
	}
	collect := func(source string, values []any, limit int) {
		for index, value := range values {
			if len(entries) == limit {
				return
			}
			name, reason := keychainSearchEntryName(value)
			if reason != "" {
				invalid = append(invalid, map[string]any{"entry_source": source, "entry_index": index, "reason": reason})
				continue
			}
			add(source, index, name)
		}
	}

	defaultReason := absentReason
	if prefs != nil {
		raw, present := prefs[keychainSearchListKey]
		values, isArray := raw.([]any)
		switch {
		case !present:
			defaultReason = "DLDBSearchList absent"
		case !isArray:
			defaultReason = fmt.Sprintf("DLDBSearchList is %T, not an array", raw)
		case len(values) == 0:
			defaultReason = ""
		default:
			collect(keychainSearchListKey, values, -1)
			defaultReason = ""
			if len(entries) == 0 {
				defaultReason = "no valid DLDBSearchList entry"
			}
		}
	}
	if defaultReason == "" {
		l.Data["search_list_source"] = "preferences"
	} else {
		l.Data["search_list_source"] = "default"
		l.Data["search_list_default_reason"] = defaultReason
		defaults, isArray := prefs[keychainDefaultKeychainKey].([]any)
		switch {
		case isArray && len(defaults) == 0:
		case isArray:
			collect(keychainDefaultKeychainKey, defaults[:1], 1)
		}
		if len(entries) == 0 && !(isArray && len(defaults) == 0) {
			login := filepath.Join(l.Owner.Home, "Library", "Keychains", "login.keychain")
			if keychainPathExists(login) || keychainPathExists(login+"-db") {
				add(keychainLoginEntrySource, -1, login)
			}
		}
	}
	l.Data["search_list_entries"] = entries
	if len(invalid) > 0 {
		l.Data["invalid_entries"] = invalid
	}
}

// keychainSearchEntryName returns the DbName of a search-list entry, or the
// reason why Security.framework ignores the entry.
func keychainSearchEntryName(value any) (string, string) {
	entry, isDict := value.(map[string]any)
	if !isDict {
		return "", fmt.Sprintf("entry is %T, not a dictionary", value)
	}
	name, isString := entry["DbName"].(string)
	if !isString {
		return "", "DbName is not a string"
	}
	guid, isString := entry["GUID"].(string)
	if !isString {
		return "", "GUID is not a string"
	}
	if !keychainGUIDPattern.MatchString(guid) {
		return "", "GUID is not a canonical GUID"
	}
	if subservice, present := entry["SubserviceType"]; present {
		switch subservice.(type) {
		case uint64, int64, float64, float32:
		default:
			return "", "SubserviceType is not a number"
		}
	}
	return name, ""
}

// resolveKeychainDbName returns the path that Security.framework uses for the
// DbName value name of a user with home home. "~/" is home. A path in a
// Library/Keychains folder other than /Library/Keychains and
// /System/Library/Keychains uses its "-db" name, unless only the name without
// "-db" exists (StorageManager::mungeDLDbIdentifier). A relative name is not
// changed. Security.framework also resolves symbolic links; Kangal keeps the
// configured path, and addKeychainCandidate records the resolved file.
func resolveKeychainDbName(name, home string) string {
	if strings.HasPrefix(name, "~/") {
		name = home + name[1:]
	}
	if !filepath.IsAbs(name) || !strings.Contains(name, "/Library/Keychains") ||
		strings.HasPrefix(name, "/Library/Keychains") || strings.HasPrefix(name, "/System/Library/Keychains") {
		return name
	}
	dbName := name
	if !strings.HasSuffix(name, "-db") {
		dbName = name + "-db"
	}
	if !keychainPathExists(name) || keychainPathExists(dbName) {
		return dbName
	}
	return name
}

// keychainPathExists reports whether stat(2) succeeds for path, as
// Security.framework checks it. It reads no content.
func keychainPathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (m keychainItemsModule) searchListRecord(list keychainSearchList, collectedAt time.Time) types.Record {
	eventTime, eventTimeDesc := list.EventTime, list.EventTimeDesc
	if eventTime.IsZero() {
		eventTime, eventTimeDesc = collectedAt, "collection_time (keychain preferences file modification time unavailable)"
	}
	return newRecord(keychainItemsModuleName, keychainItemsCategory, "kangal", collectedAt, eventTime, eventTimeDesc, list.Path, cachedHostname(), list.Owner.Username, list.Data)
}
