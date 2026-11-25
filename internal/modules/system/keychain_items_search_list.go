// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	Owner     keychainUser
	Path      string
	Data      map[string]any
	EventTime time.Time
	Paths     []string
	Error     string
}

// keychainSearchListReader is readKeychainSearchList; tests replace it to
// cancel a read. A test that replaces it must not call t.Parallel.
var keychainSearchListReader = readKeychainSearchList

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
	opened := homeKey(path)
	file, err := openPluginPath(ctx, opened, false)
	if err != nil {
		var link *collection.FileSymlinkError
		switch {
		case errors.As(err, &link):
			list.Data["symlink_component_path"] = link.Component
			list.Data["symlink_target"] = link.Target
			if link.Component == opened {
				list.Data["preferences_present"] = true
			}
		case errors.Is(err, unix.ENOENT):
			list.Data["preferences_present"] = false
			list.Data["missing_component_path"] = keychainMissingComponent(path)
			list.resolve(nil)
			return list
		default:
			// The no-follow walk found no symbolic link before the failure, so
			// an Lstat of the file follows none.
			var stat unix.Stat_t
			if filepath.IsAbs(opened) && unix.Lstat(opened, &stat) == nil {
				list.Data["preferences_present"] = true
			}
		}
		list.fail("open", err)
		return list
	}
	defer func() { _ = file.Close() }()
	list.Data["preferences_present"] = true
	info, err := file.Stat()
	if err != nil {
		list.fail("stat", err)
		return list
	}
	list.readPreferences(ctx, file, info)
	return list
}

// fail records a failure to open or read the preferences file.
func (l *keychainSearchList) fail(stage string, err error) {
	l.Data["read_error"] = err.Error()
	l.Data["evidence_partial"] = true
	l.Error = stage + ": " + err.Error()
}

// keychainMissingComponent returns the first component of path, an absolute
// path, that does not exist, in the spelling of path. It checks each prefix
// through homeKey, as the no-follow walk opened it. The walk found no
// symbolic link before the missing component, so the Lstat calls follow none.
func keychainMissingComponent(path string) string {
	prefix := ""
	for _, component := range strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/") {
		prefix += "/" + component
		var stat unix.Stat_t
		if errors.Is(unix.Lstat(homeKey(prefix), &stat), unix.ENOENT) {
			return prefix
		}
	}
	return path
}

// readPreferences reads, decodes and resolves the opened preferences file,
// source, whose fstat is info.
func (l *keychainSearchList) readPreferences(ctx context.Context, source io.Reader, info fs.FileInfo) {
	l.EventTime = info.ModTime().UTC()
	counted := &keychainCountingReader{reader: source}
	raw, digest, oversized, readErr := readPluginPlist(ctx, counted)
	options := collection.FileObjectOptions{}
	if readErr == nil {
		// readPluginPlist hashes the whole stream, also past the limit.
		options.SHA1 = digest
	}
	l.Data["file"] = collection.FileObjectFromInfo(l.Path, collection.FileSourceFstat, info, options)
	switch {
	case readErr != nil:
		// raw is only the bytes that Kangal kept before the failure: its
		// SHA-1 is a prefix SHA-1 (OUT-5).
		if oversized {
			truncated := &safefile.TruncatedError{Path: l.Path, Raw: raw, Size: info.Size(), Limit: pluginPlistLimit}
			safefile.AddTruncatedBytes(l.Data, "preferences", truncated)
			delete(l.Data, "preferences_sha1")
			delete(l.Data, "preferences_original_length")
		}
		l.Data["preferences_base64"] = base64.StdEncoding.EncodeToString(raw)
		l.Data["preferences_prefix_sha1"] = sha1Sum(raw)
		l.Data["preferences_truncated"] = true
		l.fail("read", readErr)
		return
	case oversized:
		// The read was complete, but Kangal does not decode a file above
		// the read limit (BOUNDS), so the list is not resolved.
		truncated := &safefile.TruncatedError{Path: l.Path, Raw: raw, Size: info.Size(), Limit: pluginPlistLimit}
		safefile.AddTruncatedBytes(l.Data, "preferences", truncated)
		// The SHA-1 and length of the whole stream, not of the kept prefix.
		l.Data["preferences_sha1"] = digest
		l.Data["preferences_original_length"] = counted.count
		l.Error = "read limit: " + truncated.Error()
		return
	}

	object, decodeMode, decodeErr := decodePluginPlist(raw)
	prefs, isDict := object.(map[string]any)
	if decodeErr == nil && !isDict {
		decodeErr = fmt.Errorf("root is %T, not a dictionary", object)
	}
	switch {
	case decodeErr != nil:
		// A decode failure keeps the whole file and its parse_error; it is
		// not a read failure.
		safefile.AddUnparsedBytes(l.Data, "preferences", raw, decodeErr)
		l.Error = "decode: " + decodeErr.Error()
		return
	case decodeMode != "":
		l.Data["plist_normalized"] = true
		safefile.AddUnparsedBytes(l.Data, "preferences", raw, nil)
	default:
		// The read was complete and not oversized, so raw is the whole file
		// and digest is its SHA-1.
		l.Data["preferences_sha1"] = digest
		l.Data["preferences_original_length"] = len(raw)
	}
	values := map[string]any{}
	l.Data["preferences"] = installHistoryStandIns(prefs, "", values)
	if len(values) > 0 {
		l.Data["preferences_values"] = values
	}
	l.resolve(prefs)
}

// keychainCountingReader counts the bytes read from reader.
type keychainCountingReader struct {
	reader io.Reader
	count  int
}

func (c *keychainCountingReader) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.count += n
	return n, err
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
func (l *keychainSearchList) resolve(prefs map[string]any) {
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
	collect := func(source string, values []any) {
		for index, value := range values {
			name, reason := keychainSearchEntryName(value)
			if reason != "" {
				invalid = append(invalid, map[string]any{"entry_source": source, "entry_index": index, "reason": reason})
				continue
			}
			add(source, index, name)
		}
	}

	defaultReason := "preferences file absent"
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
			collect(keychainSearchListKey, values)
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
		emptyDefault := isArray && len(defaults) == 0
		if isArray && !emptyDefault {
			collect(keychainDefaultKeychainKey, defaults[:1])
		}
		if len(entries) == 0 && !emptyDefault {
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
	eventTime, eventTimeDesc := list.EventTime, "com.apple.security.plist modification time; last write of the keychain preferences, not proven to be a search-list change"
	if eventTime.IsZero() {
		eventTime, eventTimeDesc = collectedAt, "collection_time (keychain preferences file modification time unavailable)"
	}
	return newRecord(keychainItemsModuleName, keychainItemsCategory, "kangal", collectedAt, eventTime, eventTimeDesc, list.Path, cachedHostname(), list.Owner.Username, list.Data)
}
