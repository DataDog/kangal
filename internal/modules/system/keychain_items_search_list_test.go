// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

const keychainTestGUID = "{87191ca3-0fc9-11d4-849a-000502b52122}"

// keychainTestHome returns a temporary home with a Library/Keychains folder
// that holds the named empty files.
func keychainTestHome(t *testing.T, keychains ...string) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	for _, dir := range []string{"Keychains", "Preferences"} {
		if err := os.MkdirAll(filepath.Join(home, "Library", dir), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	for _, name := range keychains {
		if err := os.WriteFile(filepath.Join(home, "Library", "Keychains", name), []byte("synthetic"), 0o600); err != nil {
			t.Fatalf("write keychain: %v", err)
		}
	}
	return home
}

func keychainTestEntry(name string) string {
	return "<dict><key>DbName</key><string>" + name + "</string><key>GUID</key><string>" + keychainTestGUID +
		"</string><key>SubserviceType</key><integer>6</integer></dict>"
}

// writeKeychainPreferences writes body, the content of the root dictionary,
// as the home's com.apple.security.plist.
func writeKeychainPreferences(t *testing.T, home, body string) string {
	t.Helper()
	path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
	text := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` + body + `</dict></plist>`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write preferences: %v", err)
	}
	return path
}

func keychainTestOwner(home string) keychainUser {
	return keychainUser{Home: home, UID: uint64(os.Getuid()), Username: "analyst"}
}

// TestResolveKeychainDbNameMatchesSecurity checks the DbName resolution
// that `security list-keychains -d user` showed on macOS 26 with a
// temporary HOME.
func TestResolveKeychainDbNameMatchesSecurity(t *testing.T) {
	home := keychainTestHome(t, "login.keychain-db", "old.keychain", "both.keychain", "both.keychain-db")
	other := filepath.Join(home, "elsewhere")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for _, name := range []string{"both.keychain", "both.keychain-db", "dbonly.keychain-db"} {
		if err := os.WriteFile(filepath.Join(other, name), nil, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	keychains := filepath.Join(home, "Library", "Keychains")
	tests := []struct {
		name, dbName, want string
	}{
		{"old name with -db file", keychains + "/login.keychain", keychains + "/login.keychain-db"},
		{"old name only", keychains + "/old.keychain", keychains + "/old.keychain"},
		{"both names", keychains + "/both.keychain", keychains + "/both.keychain-db"},
		{"neither name", keychains + "/new.keychain", keychains + "/new.keychain-db"},
		{"already -db", keychains + "/login.keychain-db", keychains + "/login.keychain-db"},
		{"name without extension", keychains + "/plain", keychains + "/plain-db"},
		{"tilde", "~/Library/Keychains/login.keychain", keychains + "/login.keychain-db"},
		{"outside Library/Keychains keeps the name", other + "/both.keychain", other + "/both.keychain"},
		{"outside, -db only", other + "/dbonly.keychain", other + "/dbonly.keychain"},
		{"another Library/Keychains folder", other + "/Library/Keychains/x.keychain", other + "/Library/Keychains/x.keychain-db"},
		{"substring match, as Security.framework", home + "/Library/KeychainsOld/y.keychain", home + "/Library/KeychainsOld/y.keychain-db"},
		{"no slash before Library", other + "/fooLibrary/Keychains/z.keychain", other + "/fooLibrary/Keychains/z.keychain"},
		{"system folder", "/Library/Keychains/System.keychain", "/Library/Keychains/System.keychain"},
		{"System folder", "/System/Library/Keychains/x.keychain", "/System/Library/Keychains/x.keychain"},
		{"relative", "rel.keychain", "rel.keychain"},
		{"tilde of another user", "~nobody/x.keychain", "~nobody/x.keychain"},
		{"empty", "", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveKeychainDbName(test.dbName, home); got != test.want {
				t.Errorf("resolveKeychainDbName(%q) = %q, want %q", test.dbName, got, test.want)
			}
		})
	}
}

// TestReadKeychainSearchListSourcesAndDefaults checks which entries the
// preferences give, and the default list of Security.framework.
func TestReadKeychainSearchListSourcesAndDefaults(t *testing.T) {
	tests := []struct {
		name        string
		keychains   []string
		body        *string
		wantSource  string
		wantReason  string
		wantEntries []string // entry_source:resolved name relative to Library/Keychains, or absolute
		wantInvalid int
	}{
		{name: "no file, login-db", keychains: []string{"login.keychain-db"}, wantSource: "default", wantReason: "preferences file absent", wantEntries: []string{"login_keychain:login.keychain-db"}},
		{name: "no file, old login", keychains: []string{"login.keychain"}, wantSource: "default", wantReason: "preferences file absent", wantEntries: []string{"login_keychain:login.keychain"}},
		{name: "no file, no login", wantSource: "default", wantReason: "preferences file absent", wantEntries: []string{}},
		{name: "list", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DLDBSearchList</key><array>" + keychainTestEntry("/tmp/does-not-exist.keychain") + keychainTestEntry("~/Library/Keychains/login.keychain") + "</array>"), wantSource: "preferences", wantEntries: []string{"DLDBSearchList:/tmp/does-not-exist.keychain", "DLDBSearchList:login.keychain-db"}},
		{name: "empty list", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DLDBSearchList</key><array/>"), wantSource: "preferences", wantEntries: []string{}},
		{name: "invalid entries are ignored", body: keychainTestBody("<key>DLDBSearchList</key><array><string>/tmp/a</string><dict><key>DbName</key><string>/tmp/noguid.keychain</string></dict>" + keychainTestEntry("/tmp/v.keychain") + "</array>"), wantSource: "preferences", wantEntries: []string{"DLDBSearchList:/tmp/v.keychain"}, wantInvalid: 2},
		{name: "no valid entry", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DLDBSearchList</key><array><dict><key>DbName</key><string>/tmp/x</string><key>GUID</key><string>nope</string></dict></array>"), wantSource: "default", wantReason: "no valid DLDBSearchList entry", wantEntries: []string{"login_keychain:login.keychain-db"}, wantInvalid: 1},
		{name: "list not an array", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DLDBSearchList</key><string>x</string>"), wantSource: "default", wantReason: "DLDBSearchList is string, not an array", wantEntries: []string{"login_keychain:login.keychain-db"}},
		{name: "DefaultKeychain", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DefaultKeychain</key><array>" + keychainTestEntry("~/Library/Keychains/other.keychain") + keychainTestEntry("/tmp/second.keychain") + "</array>"), wantSource: "default", wantReason: "DLDBSearchList absent", wantEntries: []string{"DefaultKeychain:other.keychain-db"}},
		{name: "empty DefaultKeychain", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DefaultKeychain</key><array/>"), wantSource: "default", wantReason: "DLDBSearchList absent", wantEntries: []string{}},
		{name: "invalid DefaultKeychain", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DefaultKeychain</key><array><dict><key>DbName</key><string>/tmp/x</string></dict></array>"), wantSource: "default", wantReason: "DLDBSearchList absent", wantEntries: []string{"login_keychain:login.keychain-db"}, wantInvalid: 1},
		{name: "DefaultKeychain not an array", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DefaultKeychain</key><string>x</string>"), wantSource: "default", wantReason: "DLDBSearchList absent", wantEntries: []string{"login_keychain:login.keychain-db"}},
		{name: "only the first DefaultKeychain entry", keychains: []string{"login.keychain-db"}, body: keychainTestBody("<key>DefaultKeychain</key><array><dict><key>DbName</key><string>/tmp/x</string></dict>" + keychainTestEntry("/tmp/second.keychain") + "</array>"), wantSource: "default", wantReason: "DLDBSearchList absent", wantEntries: []string{"login_keychain:login.keychain-db"}, wantInvalid: 1},
		{name: "relative DbName has no resolved_path", body: keychainTestBody("<key>DLDBSearchList</key><array>" + keychainTestEntry("rel.keychain") + "</array>"), wantSource: "preferences", wantEntries: []string{"DLDBSearchList:"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			home := keychainTestHome(t, test.keychains...)
			if test.body != nil {
				writeKeychainPreferences(t, home, *test.body)
			}
			list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
			if list.Error != "" {
				t.Fatalf("Error = %q", list.Error)
			}
			if present := list.Data["preferences_present"]; present != (test.body != nil) {
				t.Errorf("preferences_present = %v, want %v", present, test.body != nil)
			}
			gotReason, _ := list.Data["search_list_default_reason"].(string)
			if list.Data["search_list_source"] != test.wantSource || gotReason != test.wantReason {
				t.Errorf("source = %v, reason = %v", list.Data["search_list_source"], list.Data["search_list_default_reason"])
			}
			entries, _ := list.Data["search_list_entries"].([]map[string]any)
			got := []string{}
			for _, entry := range entries {
				resolved, _ := entry["resolved_path"].(string)
				resolved = strings.TrimPrefix(resolved, filepath.Join(home, "Library", "Keychains")+"/")
				got = append(got, entry["entry_source"].(string)+":"+resolved)
			}
			if !reflect.DeepEqual(got, test.wantEntries) {
				t.Errorf("entries = %q, want %q", got, test.wantEntries)
			}
			if len(list.Paths) != len(test.wantEntries) {
				t.Errorf("Paths = %q, want %d paths", list.Paths, len(test.wantEntries))
			}
			invalid, _ := list.Data["invalid_entries"].([]map[string]any)
			if len(invalid) != test.wantInvalid {
				t.Errorf("invalid_entries = %#v, want %d", invalid, test.wantInvalid)
			}
		})
	}
}

func keychainTestBody(s string) *string { return &s }

// TestReadKeychainSearchListKeepsRawPreferences checks that every source key
// stays in the record, also unknown keys and data values.
func TestReadKeychainSearchListKeepsRawPreferences(t *testing.T) {
	home := keychainTestHome(t)
	path := writeKeychainPreferences(t, home, "<key>DLDBSearchList</key><array><dict><key>DbName</key><string>/tmp/a.keychain</string><key>GUID</key><string>"+
		keychainTestGUID+"</string><key>SubserviceType</key><integer>6</integer><key>Extra</key><data>AAE=</data></dict></array>"+
		"<key>DefaultKeychain</key><array/><key>UnknownKey</key><true/>")
	list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
	if list.Error != "" || list.Path != path {
		t.Fatalf("Error = %q, Path = %q", list.Error, list.Path)
	}
	prefs, _ := list.Data["preferences"].(map[string]any)
	if prefs["UnknownKey"] != true || !reflect.DeepEqual(prefs["DefaultKeychain"], []any{}) {
		t.Errorf("preferences = %#v", prefs)
	}
	entry := prefs["DLDBSearchList"].([]any)[0].(map[string]any)
	if entry["DbName"] != "/tmp/a.keychain" || entry["GUID"] != keychainTestGUID || entry["SubserviceType"] != uint64(6) || entry["Extra"] != "AAE=" {
		t.Errorf("entry = %#v", entry)
	}
	values, _ := list.Data["preferences_values"].(map[string]any)
	if _, ok := values["/DLDBSearchList/0/Extra"]; !ok {
		t.Errorf("preferences_values = %#v, want the data stand-in", values)
	}
	raw, _ := os.ReadFile(path)
	if list.Data["preferences_sha1"] != sha1Sum(raw) || list.Data["preferences_original_length"] != len(raw) {
		t.Errorf("sha1/length = %v/%v", list.Data["preferences_sha1"], list.Data["preferences_original_length"])
	}
	file, _ := list.Data["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "file", file, "sha1")
	if file["path"] != path || file["sha1"] != sha1Sum(raw) {
		t.Errorf("file = %#v", file)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	record := keychainItemsModule{}.searchListRecord(list, time.Now().UTC())
	if !record.EventTime.Equal(info.ModTime().UTC()) || !strings.HasPrefix(record.EventTimeDesc, "com.apple.security.plist modification time") {
		t.Errorf("event time = %v %q, want the file modification time %v", record.EventTime, record.EventTimeDesc, info.ModTime())
	}
	invalid, _ := list.Data["invalid_entries"].([]map[string]any)
	if len(invalid) != 0 {
		t.Errorf("invalid_entries = %#v", invalid)
	}
}

// TestReadKeychainSearchListDecodesBinaryPlist checks the binary form that
// Security.framework writes, and the reason of an ignored entry. The fixture
// is testdata/keychain_items/security-binary.plist, made with
// `plutil -convert binary1`.
func TestReadKeychainSearchListDecodesBinaryPlist(t *testing.T) {
	home := keychainTestHome(t, "login.keychain-db")
	raw, err := os.ReadFile(filepath.Join("testdata", "keychain_items", "security-binary.plist"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if !strings.HasPrefix(string(raw), "bplist00") {
		t.Fatalf("fixture is not a binary plist")
	}
	if err := os.WriteFile(filepath.Join(home, "Library", "Preferences", keychainPreferencesName), raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
	if list.Error != "" || len(list.Paths) != 1 || list.Paths[0] != filepath.Join(home, "Library", "Keychains", "login.keychain-db") {
		t.Fatalf("Error = %q, Paths = %q", list.Error, list.Paths)
	}
	want := []map[string]any{{"entry_source": "DLDBSearchList", "entry_index": 0, "reason": "SubserviceType is not a number"}}
	if got := list.Data["invalid_entries"]; !reflect.DeepEqual(got, want) {
		t.Errorf("invalid_entries = %#v, want %#v", got, want)
	}
	if list.Data["preferences_sha1"] != sha1Sum(raw) || list.Data["preferences_original_length"] != len(raw) {
		t.Errorf("sha1/length = %v/%v", list.Data["preferences_sha1"], list.Data["preferences_original_length"])
	}
}

// TestKeychainSearchEntryNameRules checks the entry rules of
// Security.framework, as `security list-keychains -d user` showed them.
func TestKeychainSearchEntryNameRules(t *testing.T) {
	entry := func(guid any, subservice any) map[string]any {
		value := map[string]any{"DbName": "/tmp/a.keychain", "GUID": guid}
		if subservice != nil {
			value["SubserviceType"] = subservice
		}
		return value
	}
	tests := []struct {
		name       string
		value      any
		wantReason string
	}{
		{"valid", entry(keychainTestGUID, uint64(6)), ""},
		{"no SubserviceType", entry(keychainTestGUID, nil), ""},
		{"float SubserviceType", entry(keychainTestGUID, 6.5), ""},
		{"float32 SubserviceType", entry(keychainTestGUID, float32(6)), ""},
		{"text after the GUID", entry(keychainTestGUID+"junk", nil), ""},
		{"upper case GUID", entry(strings.ToUpper(keychainTestGUID), nil), ""},
		{"not a dictionary", "/tmp/a.keychain", "entry is string, not a dictionary"},
		{"DbName not a string", map[string]any{"DbName": uint64(5), "GUID": keychainTestGUID}, "DbName is not a string"},
		{"GUID not a string", entry(uint64(5), nil), "GUID is not a string"},
		{"GUID without braces", entry(strings.Trim(keychainTestGUID, "{}"), nil), "GUID is not a canonical GUID"},
		{"GUID with a short group", entry("{87191ca3-0fc9-11d4-849a-000502b5212}", nil), "GUID is not a canonical GUID"},
		{"GUID with an extra group", entry("{87191ca3-0fc9-11d4-849a-000502b52122-0000}", nil), "GUID is not a canonical GUID"},
		// Security.framework accepts this text; Kangal does not (see the docs).
		{"GUID with a sign", entry("{+7191ca3-0fc9-11d4-849a-000502b52122}", nil), "GUID is not a canonical GUID"},
		{"string SubserviceType", entry(keychainTestGUID, "6"), "SubserviceType is not a number"},
		{"boolean SubserviceType", entry(keychainTestGUID, true), "SubserviceType is not a number"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, reason := keychainSearchEntryName(test.value)
			if reason != test.wantReason {
				t.Errorf("reason = %q, want %q", reason, test.wantReason)
			}
			if test.wantReason == "" && name != "/tmp/a.keychain" {
				t.Errorf("name = %q, want /tmp/a.keychain", name)
			}
		})
	}
}

// TestReadKeychainSearchListMapsVarHome checks a home under /var, which is a
// symbolic link to /private/var: homeKey maps the path, so the no-follow walk
// can open the file.
func TestReadKeychainSearchListMapsVarHome(t *testing.T) {
	home := t.TempDir()
	if !strings.HasPrefix(home, "/var/") && !strings.HasPrefix(home, "/tmp/") {
		t.Skipf("temp dir %q is not under /var or /tmp", home)
	}
	if err := os.MkdirAll(filepath.Join(home, "Library", "Preferences"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
	// The missing path has the spelling of source_path, not the /private one.
	if list.Error != "" || list.Data["preferences_present"] != false || list.Data["missing_component_path"] != list.Path {
		t.Fatalf("absent file: Error = %q, missing_component_path = %v, want %q", list.Error, list.Data["missing_component_path"], list.Path)
	}
	path := writeKeychainPreferences(t, home, "<key>DLDBSearchList</key><array>"+keychainTestEntry("/tmp/a.keychain")+"</array>")
	list = readKeychainSearchList(t.Context(), keychainTestOwner(home))
	if list.Error != "" || list.Path != path || list.Data["preferences_present"] != true || len(list.Paths) != 1 {
		t.Fatalf("Error = %q, Path = %q, Paths = %q", list.Error, list.Path, list.Paths)
	}
}

// TestReadKeychainSearchListFailuresKeepEvidence checks that an invalid or
// unsafe preferences file is a search-list error with its real cause.
func TestReadKeychainSearchListFailuresKeepEvidence(t *testing.T) {
	t.Run("invalid plist keeps the bytes", func(t *testing.T) {
		home := keychainTestHome(t, "login.keychain-db")
		path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
		if err := os.WriteFile(path, []byte("not a plist"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.HasPrefix(list.Error, "decode: ") || list.Data["parse_error"] == nil || list.Data["preferences_base64"] == nil || len(list.Paths) != 0 {
			t.Fatalf("list = %#v", list)
		}
		if _, ok := list.Data["read_error"]; ok {
			t.Errorf("read_error = %v, want none for a decode failure", list.Data["read_error"])
		}
		// The failed list gives no configured_search_list store.
		_, _, coverage := collectKeychainCandidates(t.Context(), []keychainUser{keychainTestOwner(home)}, nil, true)
		if len(coverage.SearchLists) != 1 || coverage.SearchLists[0].Error == "" || len(coverage.SearchLists[0].Paths) != 0 || coverage.SearchListInterrupted {
			t.Fatalf("coverage = %#v", coverage)
		}
	})
	t.Run("root is not a dictionary", func(t *testing.T) {
		home := keychainTestHome(t)
		path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
		if err := os.WriteFile(path, []byte(`<?xml version="1.0"?><plist version="1.0"><array/></plist>`), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.Contains(list.Error, "not a dictionary") || list.Data["preferences_base64"] == nil {
			t.Fatalf("list = %#v", list)
		}
	})
	t.Run("symlinked plist is not followed", func(t *testing.T) {
		home := keychainTestHome(t)
		target := filepath.Join(home, "real.plist")
		writeKeychainPreferences(t, home, "<key>DLDBSearchList</key><array>"+keychainTestEntry("/tmp/a.keychain")+"</array>")
		path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
		if err := os.Rename(path, target); err != nil {
			t.Fatalf("rename: %v", err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.HasPrefix(list.Error, "open: ") || !strings.Contains(list.Error, target) || list.Data["evidence_partial"] != true || len(list.Paths) != 0 {
			t.Fatalf("list = %#v", list)
		}
		if list.Data["symlink_target"] != target || list.Data["symlink_component_path"] != path || list.Data["preferences_present"] != true {
			t.Errorf("symlink fields = %v, %v, preferences_present = %v", list.Data["symlink_target"], list.Data["symlink_component_path"], list.Data["preferences_present"])
		}
	})
	t.Run("symlinked Preferences folder is not followed", func(t *testing.T) {
		home := keychainTestHome(t)
		prefs := filepath.Join(home, "Library", "Preferences")
		realPrefs := filepath.Join(home, "prefs")
		if err := os.Rename(prefs, realPrefs); err != nil {
			t.Fatalf("rename: %v", err)
		}
		if err := os.Symlink(realPrefs, prefs); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := os.WriteFile(filepath.Join(realPrefs, keychainPreferencesName), []byte("x"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.Contains(list.Error, "symlink") || list.Data["read_error"] == nil || list.Data["evidence_partial"] != true {
			t.Fatalf("list = %#v", list)
		}
		if list.Data["symlink_component_path"] != prefs || list.Data["symlink_target"] != realPrefs {
			t.Errorf("symlink fields = %v, %v", list.Data["symlink_component_path"], list.Data["symlink_target"])
		}
		// Kangal did not look past the link, so it does not know if the file exists.
		if present, ok := list.Data["preferences_present"]; ok {
			t.Errorf("preferences_present = %v, want no value", present)
		}
	})
	t.Run("file above the read limit keeps a prefix and the whole SHA-1", func(t *testing.T) {
		home := keychainTestHome(t)
		path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
		raw := []byte(strings.Repeat("a", pluginPlistLimit+1))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.HasPrefix(list.Error, "read limit: ") || list.Data["preferences_truncated"] != true || list.Data["evidence_partial"] != true || list.Data["skip_reason"] == nil {
			t.Fatalf("Error = %q, data keys = %v", list.Error, keychainTestKeys(list.Data))
		}
		// The read was complete: the limit is not a read failure.
		if _, ok := list.Data["read_error"]; ok {
			t.Errorf("read_error = %v, want none", list.Data["read_error"])
		}
		if list.Data["preferences_sha1"] != sha1Sum(raw) || list.Data["preferences_original_length"] != len(raw) || list.Data["preferences_file_size"] != int64(len(raw)) {
			t.Errorf("sha1/length/size = %v/%v/%v, want the whole file", list.Data["preferences_sha1"], list.Data["preferences_original_length"], list.Data["preferences_file_size"])
		}
		if list.Data["preferences_base64"] != base64.StdEncoding.EncodeToString(raw[:pluginPlistLimit]) {
			t.Errorf("preferences_base64 is not the first %d bytes", pluginPlistLimit)
		}
		file, _ := list.Data["file"].(map[string]any)
		if file["sha1"] != sha1Sum(raw) {
			t.Errorf("file sha1 = %v", file["sha1"])
		}
	})
	t.Run("file at the read limit is not truncated", func(t *testing.T) {
		home := keychainTestHome(t)
		path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
		raw := []byte(strings.Repeat("a", pluginPlistLimit))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.HasPrefix(list.Error, "decode: ") || list.Data["preferences_truncated"] != nil || list.Data["evidence_partial"] != nil {
			t.Fatalf("Error = %q, data keys = %v", list.Error, keychainTestKeys(list.Data))
		}
		if list.Data["preferences_base64"] != base64.StdEncoding.EncodeToString(raw) || list.Data["preferences_sha1"] != sha1Sum(raw) || list.Data["preferences_original_length"] != len(raw) {
			t.Errorf("bytes, sha1 or length differ from the whole file")
		}
	})
	t.Run("relaxed XML header keeps the bytes", func(t *testing.T) {
		home := keychainTestHome(t)
		path := filepath.Join(home, "Library", "Preferences", keychainPreferencesName)
		raw := []byte(`<?xml version=1.0 encoding=UTF-8?><plist version=1.0><dict><key>DLDBSearchList</key><array>` + keychainTestEntry("/tmp/a.keychain") + `</array></dict></plist>`)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if list.Error != "" || list.Data["plist_normalized"] != true || len(list.Paths) != 1 {
			t.Fatalf("Error = %q, data keys = %v", list.Error, keychainTestKeys(list.Data))
		}
		if list.Data["preferences_base64"] != base64.StdEncoding.EncodeToString(raw) || list.Data["preferences_sha1"] != sha1Sum(raw) || list.Data["preferences_original_length"] != len(raw) {
			t.Errorf("bytes, sha1 or length differ from the file")
		}
	})
	t.Run("missing Preferences folder", func(t *testing.T) {
		home := keychainTestHome(t)
		prefs := filepath.Join(home, "Library", "Preferences")
		if err := os.Remove(prefs); err != nil {
			t.Fatalf("remove: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if list.Error != "" || list.Data["preferences_present"] != false || list.Data["missing_component_path"] != prefs {
			t.Fatalf("Error = %q, present = %v, missing = %v", list.Error, list.Data["preferences_present"], list.Data["missing_component_path"])
		}
	})
	t.Run("missing file", func(t *testing.T) {
		home := keychainTestHome(t)
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if list.Error != "" || list.Data["preferences_present"] != false || list.Data["missing_component_path"] != list.Path {
			t.Fatalf("Error = %q, present = %v, missing = %v", list.Error, list.Data["preferences_present"], list.Data["missing_component_path"])
		}
	})
	t.Run("Preferences is a file", func(t *testing.T) {
		home := keychainTestHome(t)
		prefs := filepath.Join(home, "Library", "Preferences")
		if err := os.Remove(prefs); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if err := os.WriteFile(prefs, nil, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.HasPrefix(list.Error, "open: ") || list.Data["read_error"] == nil {
			t.Fatalf("list = %#v", list)
		}
		if present, ok := list.Data["preferences_present"]; ok {
			t.Errorf("preferences_present = %v, want no value", present)
		}
	})
	t.Run("relative home", func(t *testing.T) {
		// The file exists relative to the working directory, so an Lstat
		// without the absolute-path check would find it.
		t.Chdir(keychainTestHome(t))
		if err := os.MkdirAll(filepath.Join("relative", "home", "Library", "Preferences"), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join("relative", "home", "Library", "Preferences", keychainPreferencesName), nil, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainUser{Home: "relative/home", UID: 501, Username: "analyst"})
		if !strings.HasPrefix(list.Error, "open: ") || list.Data["read_error"] == nil {
			t.Fatalf("list = %#v", list)
		}
		if present, ok := list.Data["preferences_present"]; ok {
			t.Errorf("preferences_present = %v, want no value", present)
		}
	})
	t.Run("unreadable plist", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a mode 000 file")
		}
		home := keychainTestHome(t)
		path := writeKeychainPreferences(t, home, "")
		if err := os.Chmod(path, 0); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		list := readKeychainSearchList(t.Context(), keychainTestOwner(home))
		if !strings.Contains(list.Error, "permission denied") || list.Data["preferences_present"] != true {
			t.Fatalf("list = %#v", list)
		}
	})
}

// TestCollectKeychainCandidatesUsesConfiguredSearchList checks that a
// configured keychain outside Library/Keychains is a store, found from the
// preferences file with no helper process.
func TestCollectKeychainCandidatesUsesConfiguredSearchList(t *testing.T) {
	home := keychainTestHome(t, "login.keychain-db")
	custom := filepath.Join(home, "custom.keychain-db")
	if err := os.WriteFile(custom, []byte("synthetic"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	missing := filepath.Join(home, "missing.keychain-db")
	writeKeychainPreferences(t, home, "<key>DLDBSearchList</key><array>"+keychainTestEntry(custom)+keychainTestEntry("~/Library/Keychains/login.keychain")+keychainTestEntry(custom)+keychainTestEntry(missing)+keychainTestEntry(missing)+keychainTestEntry("rel.keychain")+"</array>")
	owner := keychainTestOwner(home)
	stores, issues, coverage := collectKeychainCandidates(t.Context(), []keychainUser{owner}, nil, true)
	if len(issues) != 2 || issues[0].Stage != "store_validation" || issues[0].Path != missing || issues[1].Stage != "store_validation" || issues[1].Path != "rel.keychain" {
		t.Fatalf("issues = %#v, want one store_validation issue for the repeated missing entry and one for the relative entry", issues)
	}
	if len(coverage.SearchLists) != 1 || coverage.SearchLists[0].Error != "" || coverage.SearchListInterrupted {
		t.Fatalf("coverage = %#v", coverage)
	}
	provenance := map[string][]string{}
	for _, store := range stores {
		provenance[store.Path] = store.Provenance
	}
	want := map[string][]string{
		custom: {"configured_search_list"},
		filepath.Join(home, "Library", "Keychains", "login.keychain-db"): {"configured_search_list", "filesystem_scan"},
	}
	if !reflect.DeepEqual(provenance, want) {
		t.Errorf("store provenance = %#v, want %#v", provenance, want)
	}
}

// TestKeychainItemsEmitsSearchListRecords checks the search_list record of
// each user, and that a failed search list sets partial.
func TestKeychainItemsEmitsSearchListRecords(t *testing.T) {
	home := keychainTestHome(t, "login.keychain-db")
	good := readKeychainSearchList(t.Context(), keychainTestOwner(home))
	badHome := keychainTestHome(t)
	if err := os.WriteFile(filepath.Join(badHome, "Library", "Preferences", keychainPreferencesName), []byte("garbage"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	bad := readKeychainSearchList(t.Context(), keychainUser{Home: badHome, UID: 0, Username: "root"})
	m := emptyKeychainModule(t)
	m.discover = func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
		return nil, nil, keychainDiscoveryCoverage{UserDiscoveryComplete: true, SearchLists: []keychainSearchList{good, bad}}
	}
	var records []types.Record
	if err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	lists := recordsOfKind(records, keychainRecordSearchList)
	if len(lists) != 2 || lists[0].Username != "analyst" || lists[0].SourcePath != good.Path || lists[1].Data["parse_error"] == nil {
		t.Fatalf("search_list records = %#v", lists)
	}
	if lists[0].EventTimeDesc != "collection_time (keychain preferences file modification time unavailable)" {
		t.Errorf("absent file event_time_desc = %q", lists[0].EventTimeDesc)
	}
	status := keychainStatus(t, records)
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "configured_search_list" || issues[0]["path"] != bad.Path || issues[0]["account"] != "root" {
		t.Errorf("source_issues = %#v", status.Data["source_issues"])
	}
	if status.Data["search_lists_attempted_count"] != 2 || status.Data["search_lists_succeeded_count"] != 1 ||
		status.Data["search_list_errors"] != 1 || status.Data["partial"] != true || status.Data["source_issue_count"] != 1 {
		t.Errorf("status = %#v", status.Data)
	}
}

// TestCollectKeychainCandidatesStopsOnInterruptedRead checks a cancellation
// during the search-list read of the first of two users: the read is
// attempted but not kept, and the second user is not read.
func TestCollectKeychainCandidatesStopsOnInterruptedRead(t *testing.T) {
	first := keychainTestOwner(keychainTestHome(t, "login.keychain-db"))
	second := keychainTestOwner(keychainTestHome(t, "login.keychain-db"))
	ctx, cancel := context.WithCancel(t.Context())
	reads := 0
	previous := keychainSearchListReader
	t.Cleanup(func() { keychainSearchListReader = previous })
	keychainSearchListReader = func(ctx context.Context, owner keychainUser) keychainSearchList {
		reads++
		cancel()
		return previous(ctx, owner)
	}
	stores, _, coverage := collectKeychainCandidates(ctx, []keychainUser{first, second}, nil, true)
	if reads != 1 || !coverage.SearchListInterrupted || len(coverage.SearchLists) != 0 || len(stores) != 0 {
		t.Fatalf("reads = %d, coverage = %#v, stores = %d", reads, coverage, len(stores))
	}
}

// TestReadKeychainPreferencesReadFailure checks a read failure after the
// open: the bytes read are kept with a prefix SHA-1, not as the whole file.
func TestReadKeychainPreferencesReadFailure(t *testing.T) {
	home := keychainTestHome(t)
	path := writeKeychainPreferences(t, home, "")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	readErr := errors.New("synthetic read failure")
	list := keychainSearchList{Owner: keychainTestOwner(home), Path: path, Data: map[string]any{}}
	list.readPreferences(t.Context(), io.MultiReader(strings.NewReader("<?xml"), iotest.ErrReader(readErr)), info)
	if !strings.HasPrefix(list.Error, "read: ") || list.Data["read_error"] != readErr.Error() || list.Data["evidence_partial"] != true {
		t.Fatalf("Error = %q, data keys = %v", list.Error, keychainTestKeys(list.Data))
	}
	if list.Data["preferences_base64"] != base64.StdEncoding.EncodeToString([]byte("<?xml")) || list.Data["preferences_prefix_sha1"] != sha1Sum([]byte("<?xml")) || list.Data["preferences_truncated"] != true {
		t.Errorf("kept bytes = %v, %v, %v", list.Data["preferences_base64"], list.Data["preferences_prefix_sha1"], list.Data["preferences_truncated"])
	}
	for _, key := range []string{"preferences_sha1", "preferences_original_length", "search_list_source"} {
		if _, ok := list.Data[key]; ok {
			t.Errorf("%s = %v, want no value after a read failure", key, list.Data[key])
		}
	}
	if file, _ := list.Data["file"].(map[string]any); file == nil || file["sha1"] != nil {
		t.Errorf("file = %#v, want the stat without sha1", file)
	}

	t.Run("over the read limit", func(t *testing.T) {
		kept := []byte(strings.Repeat("a", pluginPlistLimit))
		list := keychainSearchList{Owner: keychainTestOwner(home), Path: path, Data: map[string]any{}}
		list.readPreferences(t.Context(), io.MultiReader(strings.NewReader(string(kept)+"tail"), iotest.ErrReader(readErr)), info)
		if !strings.HasPrefix(list.Error, "read: ") || list.Data["skip_reason"] == nil || list.Data["preferences_file_size"] != info.Size() || list.Data["preferences_truncated"] != true {
			t.Fatalf("Error = %q, data keys = %v", list.Error, keychainTestKeys(list.Data))
		}
		if list.Data["preferences_base64"] != base64.StdEncoding.EncodeToString(kept) || list.Data["preferences_prefix_sha1"] != sha1Sum(kept) {
			t.Errorf("kept bytes or prefix SHA-1 differ from the first %d bytes", pluginPlistLimit)
		}
		for _, key := range []string{"preferences_sha1", "preferences_original_length"} {
			if _, ok := list.Data[key]; ok {
				t.Errorf("%s = %v, want no value after a read failure", key, list.Data[key])
			}
		}
	})
}

// TestReadKeychainPreferencesLengthIsTheHashedStream checks that, for a file
// over the read limit, preferences_original_length counts the bytes that
// Kangal hashed, also when they differ from the fstat size.
func TestReadKeychainPreferencesLengthIsTheHashedStream(t *testing.T) {
	home := keychainTestHome(t)
	path := writeKeychainPreferences(t, home, "")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	stream := []byte(strings.Repeat("a", pluginPlistLimit+10))
	list := keychainSearchList{Owner: keychainTestOwner(home), Path: path, Data: map[string]any{}}
	list.readPreferences(t.Context(), strings.NewReader(string(stream)), info)
	if list.Data["preferences_original_length"] != len(stream) || list.Data["preferences_sha1"] != sha1Sum(stream) || list.Data["preferences_file_size"] != info.Size() {
		t.Errorf("length/sha1/size = %v/%v/%v, want %d bytes hashed and the fstat size %d", list.Data["preferences_original_length"], list.Data["preferences_sha1"], list.Data["preferences_file_size"], len(stream), info.Size())
	}
}

// TestKeychainItemsSearchListEmitStops checks the search_list emit loop: a
// rejected record stops the run at once, and a cancellation leaves counters
// that agree with the issues written.
func TestKeychainItemsSearchListEmitStops(t *testing.T) {
	good := readKeychainSearchList(t.Context(), keychainTestOwner(keychainTestHome(t)))
	badHome := keychainTestHome(t)
	if err := os.WriteFile(filepath.Join(badHome, "Library", "Preferences", keychainPreferencesName), []byte("garbage"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	bad := readKeychainSearchList(t.Context(), keychainTestOwner(badHome))
	module := func() keychainItemsModule {
		m := emptyKeychainModule(t)
		m.discover = func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
			return nil, nil, keychainDiscoveryCoverage{UserDiscoveryComplete: true, SearchLists: []keychainSearchList{good, bad}, SearchListInterrupted: true}
		}
		return m
	}
	t.Run("sink rejection", func(t *testing.T) {
		sentinel := errors.New("stop")
		calls := 0
		err := module().Stream(t.Context(), newTestCollectionRun(module()), func(types.Record) error {
			calls++
			return sentinel
		})
		if !errors.Is(err, sentinel) || calls != 1 {
			t.Fatalf("Stream = %v after %d calls, want the sink error after 1 call", err, calls)
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		stopErr := errors.New("stop the keychain run")
		ctx, cancel := context.WithCancelCause(t.Context())
		var records []types.Record
		err := module().Stream(ctx, newTestCollectionRun(module()), func(record types.Record) error {
			records = append(records, record)
			cancel(stopErr)
			return nil
		})
		if !errors.Is(err, stopErr) {
			t.Errorf("Stream = %v, want the cancel cause", err)
		}
		if len(records) != 2 || records[0].Data["record_kind"] != keychainRecordSearchList {
			t.Fatalf("records = %#v, want one search_list record and the status", records)
		}
		status := keychainStatus(t, records)
		// The interrupted read and the emitted list are attempted; the
		// failed list was not reached, so it is neither an error nor an issue.
		if status.Data["search_lists_attempted_count"] != 2 || status.Data["search_lists_succeeded_count"] != 1 ||
			status.Data["search_list_errors"] != 0 || status.Data["source_issue_count"] != 0 || status.Data["termination"] != collection.TerminationCancelled {
			t.Errorf("status = %#v", status.Data)
		}
	})
	t.Run("cancellation with a sink that rejects after it", func(t *testing.T) {
		stopErr := errors.New("stop the keychain run")
		ctx, cancel := context.WithCancelCause(t.Context())
		calls := 0
		err := module().Stream(ctx, newTestCollectionRun(module()), func(types.Record) error {
			calls++
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			cancel(stopErr)
			return nil
		})
		if !errors.Is(err, stopErr) || calls != 2 {
			t.Errorf("Stream = %v after %d calls, want the cancel cause after the search_list record and the rejected status", err, calls)
		}
	})
}

func keychainTestKeys(data map[string]any) []string {
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	return keys
}
