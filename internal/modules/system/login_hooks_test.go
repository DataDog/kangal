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
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

var errLoginHooksStop = errors.New("stop collection")

func newProfilesOnlyModule(runner func(context.Context) profilesCommandResult) hooksModule {
	m := hooksModule{}
	m.targetsResolver = func(_ context.Context) hooksTargets {
		return hooksTargets{}
	}
	m.profilesRunner = runner
	return m
}

func testHooksModule(prefPaths, managedPaths []string, homes []userHome) hooksModule {
	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(_ context.Context) hooksTargets {
		prefs := make([]prefTarget, 0, len(prefPaths))
		for _, p := range prefPaths {
			prefs = append(prefs, prefTarget{
				Path:       p,
				Scope:      scopeSystemGlobal,
				SourceType: sourceLoginwindowPrefs,
			})
		}
		managed := make([]prefTarget, 0, len(managedPaths))
		for _, p := range managedPaths {
			managed = append(managed, prefTarget{
				Path:       p,
				Scope:      scopeManagedGlobal,
				SourceType: sourceManagedPrefs,
			})
		}
		return hooksTargets{
			PreferencePaths: prefs,
			ManagedPaths:    managed,
		}
	}
	if homes != nil {
		m.homesResolver = func(context.Context) []userHome { return homes }
	}
	return m
}

func collectLoginHooks(t *testing.T, m hooksModule) []types.Record {
	t.Helper()
	var recs []types.Record
	if err := m.Stream(t.Context(), newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return recs
}

func readLoginHooksFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "login_hooks", name))
	if err != nil {
		t.Fatalf("reading fixture %q: %v", name, err)
	}
	return b
}

func mcxEnablePlist(enabled bool) []byte {
	value := "<false/>"
	if enabled {
		value = "<true/>"
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>EnableMCXLoginScripts</key>` + value + `</dict></plist>`)
}

func buildLoginHookPlist(key, value string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>` + key + `</key><string>` + value + `</string></dict></plist>`)
}

func recordsByKind(recs []types.Record, kind loginHookKind) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == string(kind) {
			out = append(out, r)
		}
	}
	return out
}

func firstRecordByKind(t *testing.T, recs []types.Record, kind loginHookKind) types.Record {
	t.Helper()
	matches := recordsByKind(recs, kind)
	if len(matches) == 0 {
		t.Fatalf("no %s records", kind)
	}
	return matches[0]
}

func checkRecord(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != hooksModuleName {
		t.Errorf("module = %q, want %q", rec.Module, hooksModuleName)
	}
	if rec.Category != hooksCategory {
		t.Errorf("category = %q, want %q", rec.Category, hooksCategory)
	}
	if rec.Hostname == "" {
		t.Errorf("Hostname = %q, want non-empty", rec.Hostname)
	}
	if rec.Collected.IsZero() {
		t.Errorf("Collected = %v, want non-zero", rec.Collected)
	}
	if rec.EventTime.IsZero() {
		t.Errorf("EventTime = %v, want non-zero", rec.EventTime)
	}
	if rec.EventTimeDesc == "" {
		t.Errorf("EventTimeDesc = %q, want non-empty", rec.EventTimeDesc)
	}
	if rec.Tool != "kangal" {
		t.Errorf("tool = %q, want kangal", rec.Tool)
	}
	if rec.Data == nil {
		t.Fatal("data should not be nil")
	}
	if rec.Data["record_kind"] == nil {
		t.Error("data.record_kind should be set")
	}
}

func TestLoginHooksClassicPlistEmitsFileAndHookRecords(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "com.apple.loginwindow.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "classic_loginwindow.plist"))

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	files := recordsByKind(recs, kindFile)
	hooks := recordsByKind(recs, kindHook)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if len(hooks) != 2 {
		t.Fatalf("hook records = %d, want 2", len(hooks))
	}
	keys := map[string]struct{}{}
	for _, h := range hooks {
		key, ok := h.Data["hook_key"].(string)
		if !ok {
			t.Fatalf("hook_key missing or wrong type: %+v", h.Data)
		}
		keys[key] = struct{}{}
	}
	if _, ok := keys["LoginHook"]; !ok {
		t.Fatalf("hook keys = %v, want LoginHook", keys)
	}
	if _, ok := keys["LogoutHook"]; !ok {
		t.Fatalf("hook keys = %v, want LogoutHook", keys)
	}
	for _, r := range recs {
		checkRecord(t, r)
	}
	extracted, _ := files[0].Data["extracted"].(map[string]any)
	if extracted["LoginHook"] == nil || extracted["LogoutHook"] == nil {
		t.Fatalf("extracted = %#v, want LoginHook and LogoutHook", extracted)
	}
	assertRecordFileObject(t, "preference file", files[0].Data, "file", pref)
}

func TestLoginHooksMissingArtifacts(t *testing.T) {
	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{
				{Path: filepath.Join(t.TempDir(), "missing.plist"), Scope: scopeSystemGlobal, SourceType: sourceLoginwindowPrefs},
			},
		}
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(recordsByKind(recs, kindFile)) != 0 {
		t.Fatal("expected no file records for missing paths")
	}
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	if status[0].Data["files_count"] != 0 {
		t.Fatalf("files_count = %v, want 0", status[0].Data["files_count"])
	}
	if status[0].Data["paths_excluded"] != 1 {
		t.Fatalf("paths_excluded = %v, want 1", status[0].Data["paths_excluded"])
	}
}

func TestLoginHooksProfilesShowCommandArgsIncludesAllWhenRoot(t *testing.T) {
	nonRoot := profilesShowArgs(false)
	if slices.Contains(nonRoot, "-all") {
		t.Fatalf("non-root args = %v, want no -all", nonRoot)
	}
	root := profilesShowArgs(true)
	if !slices.Contains(root, "-all") {
		t.Fatalf("root args = %v, want -all", root)
	}
	inv := profilesInvocation(profilesShowArgs(true))
	if !strings.Contains(inv, "-all") {
		t.Fatalf("invocation = %q, want -all", inv)
	}
}

func TestLoginHooksProfilesStdoutLooksLikePlist(t *testing.T) {
	tests := []struct {
		name   string
		stdout string
		want   bool
	}{
		{name: "xml declaration", stdout: `<?xml version="1.0"?><plist version="1.0"><dict/></plist>`, want: true},
		{name: "plist root", stdout: `<plist version="1.0"><dict/></plist>`, want: true},
		{name: "plain text error", stdout: "profiles.GetConfigurationProfilesForUser user cannot be found\n", want: false},
		{name: "empty", stdout: "", want: false},
		{name: "whitespace only", stdout: "   \n\t  ", want: false},
		{name: "incomplete xml prefix", stdout: "<?xm", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := stdoutLooksPlist(tc.stdout); got != tc.want {
				t.Fatalf("stdoutLooksPlist() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLoginHooksProfilesOutputSkipReasonRejectsPlainText(t *testing.T) {
	reason := profilesSkipReason(profilesCommandResult{
		Stdout: "not plist output",
	})
	if reason == "" {
		t.Fatalf("profilesSkipReason() = %q, want non-empty", reason)
	}
	if !strings.Contains(reason, "not plist XML") {
		t.Fatalf("reason = %q, want substring %q", reason, "not plist XML")
	}
}

func TestLoginHooksProfilesPlainTextStdoutSetsSkipReasonOnStatus(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			Stdout:     "profiles.GetConfigurationProfilesForUser user cannot be found\n",
			err:        errors.New("exit status 1"),
		}
	})
	recs := collectLoginHooks(t, m)
	status := firstRecordByKind(t, recs, kindStatus)
	out := firstRecordByKind(t, recs, kindProfiles)
	errMsg, ok := out.Data["profiles_output_plist_error"].(string)
	if !ok || !strings.Contains(errMsg, "not plist XML") {
		t.Fatalf("profiles_output_plist_error = %v (%T), want string containing %q",
			out.Data["profiles_output_plist_error"], out.Data["profiles_output_plist_error"], "not plist XML")
	}
	if got := len(recordsByKind(recs, kindProfile)); got != 0 {
		t.Fatalf("profile payload records = %d, want 0", got)
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
}

func TestLoginHooksStreamInvokesCallback(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	m := testHooksModule([]string{pref}, nil, nil)
	var count int
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(types.Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if count == 0 {
		t.Fatalf("callback invoked %d times, want at least 1", count)
	}
}

func TestLoginHooksStreamStopsOnCallbackError(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	m := testHooksModule([]string{pref}, nil, nil)
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(types.Record) error {
		return errLoginHooksStop
	})
	if !errors.Is(err, errLoginHooksStop) {
		t.Fatalf("err = %v, want %v", err, errLoginHooksStop)
	}
}

func TestLoginHooksCollectUsesStream(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	recs, err := collectSystemTestModule(t.Context(), testHooksModule([]string{pref}, nil, nil), nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("Stream returned no records")
	}
}

func TestLoginHooksRootAliasesDedupeRegularFiles(t *testing.T) {
	dir := t.TempDir()
	privateVar := filepath.Join(dir, "private", "var")
	rootPrivate := filepath.Join(privateVar, "root", "Library", "Preferences", "com.apple.loginwindow.plist")
	content := readLoginHooksFixture(t, "classic_loginwindow.plist")
	writeBytes(t, rootPrivate, content)
	// Mirror macOS /var -> /private/var so canonical paths dedupe.
	if err := os.Symlink(privateVar, filepath.Join(dir, "var")); err != nil {
		t.Fatalf("symlink var: %v", err)
	}
	rootVar := filepath.Join(dir, "var", "root", "Library", "Preferences", "com.apple.loginwindow.plist")

	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(_ context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{
				{Path: rootPrivate, Scope: scopeRootUser, SourceType: sourceLoginwindowPrefs},
				{Path: rootVar, Scope: scopeRootUser, SourceType: sourceLoginwindowPrefs},
			},
		}
	}
	recs := collectLoginHooks(t, m)
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1 (deduped regular files)", len(files))
	}
}

func TestLoginHooksRootSymlinkPreservesSymlinkEvidence(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.plist")
	link := filepath.Join(dir, "link.plist")
	writeBytes(t, real, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(_ context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{
				{Path: real, Scope: scopeRootUser, SourceType: sourceLoginwindowPrefs},
				{Path: link, Scope: scopeRootUser, SourceType: sourceLoginwindowPrefs},
			},
		}
	}
	recs := collectLoginHooks(t, m)
	files := recordsByKind(recs, kindFile)
	if len(files) != 2 {
		t.Fatalf("file records = %d, want 2 (symlink not deduped with target)", len(files))
	}
}

func TestLoginHooksLibraryPreferencesCollected(t *testing.T) {
	dir := t.TempDir()
	libPref := filepath.Join(dir, "Library", "Preferences", "com.apple.loginwindow.plist")
	writeBytes(t, libPref, readLoginHooksFixture(t, "classic_loginwindow.plist"))

	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(_ context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{
				{Path: libPref, Scope: scopeSystemGlobal, SourceType: sourceLoginwindowPrefs},
			},
		}
	}
	recs := collectLoginHooks(t, m)
	if got := len(recordsByKind(recs, kindFile)); got != 1 {
		t.Fatalf("file records = %d, want 1", got)
	}
}

func TestLoginHooksPerUserPreferenceDiscovered(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "testuser")
	userPref := filepath.Join(home, "Library", "Preferences", "com.apple.loginwindow.plist")
	writeBytes(t, userPref, readLoginHooksFixture(t, "classic_loginwindow.plist"))

	m := hooksModule{}
	m.profilesDisabled = true
	m.homesResolver = func(context.Context) []userHome {
		return []userHome{{Home: home, UID: 501}}
	}
	m.targetsResolver = func(ctx context.Context) hooksTargets {
		return resolveHookTargets(m.homesResolver(ctx))
	}
	recs := collectLoginHooks(t, m)
	var found bool
	for _, r := range recordsByKind(recs, kindFile) {
		if r.SourcePath == userPref {
			found = true
			if r.Data["scope"] != string(scopeUserPreference) {
				t.Fatalf("scope = %v, want %s", r.Data["scope"], scopeUserPreference)
			}
		}
	}
	if !found {
		t.Fatalf("user preference not collected; records: %+v", recs)
	}
}

func TestLoginHooksPaddedPreferencePlistStillEmitsHooks(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	target := filepath.Join(dir, "hook.sh")
	writeBytes(t, target, readLoginHooksFixture(t, "hook_target.sh"))
	// Padding past the old 4 MiB read limit.
	padding := string(bytes.Repeat([]byte{'X'}, 4<<20+1024))
	plistBytes := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>LoginHook</key><string>` + target + `</string>
<key>Padding</key><string>` + padding + `</string>
</dict></plist>`)
	writeBytes(t, pref, plistBytes)

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hooks := recordsByKind(recs, kindHook)
	if len(hooks) != 1 {
		t.Fatalf("hook records = %d, want 1", len(hooks))
	}
	if hooks[0].Data["hook_key"] != "LoginHook" {
		t.Fatalf("hook_key = %v, want %q", hooks[0].Data["hook_key"], "LoginHook")
	}
}

func TestLoginHooksTargetReadUsesOpenedSizeOnStaleLstat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target.sh")
	writeBytes(t, path, []byte("small"))
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat %q: %v", path, err)
	}
	large := bytes.Repeat([]byte{'A'}, 256<<10+1024)
	writeBytes(t, path, large)

	content, opened, issues, err := readFileNoFollowInfo(path, fi)
	if err != nil {
		t.Fatalf("readFileNoFollowInfo(%q): %v", path, err)
	}
	if opened.Size() != int64(len(large)) {
		t.Fatalf("opened size = %d, want %d", opened.Size(), len(large))
	}
	if len(issues) == 0 {
		t.Fatalf("integrity issues = %v, want non-empty", issues)
	}
	if !bytes.Equal(content, large) {
		t.Fatalf("content len = %d, want all %d bytes", len(content), len(large))
	}
}

func TestLoginHooksMalformedPlistPartialFileRecord(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "bad.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "malformed.plist"))

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if files[0].Data["plist_error"] == nil {
		t.Fatal("plist_error = nil, want non-nil")
	}
	if files[0].Data["plist_raw_base64"] == nil {
		t.Fatal("plist_raw_base64 = nil, want non-nil")
	}
}

func TestLoginHooksSourcePlistSymlinkNotFollowed(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.plist")
	link := filepath.Join(dir, "link.plist")
	writeBytes(t, real, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	recs := collectLoginHooks(t, testHooksModule([]string{link}, nil, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if files[0].Data["plist"] != nil {
		t.Fatal("expected plist not decoded through symlink")
	}
	if files[0].Data["read_error"] == nil {
		t.Fatal("expected read_error for symlink source")
	}
}

func TestLoginHooksHookTargetSymlinkNotFollowed(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	targetDir := filepath.Join(dir, "targets")
	realHook := filepath.Join(targetDir, "real.sh")
	linkHook := filepath.Join(targetDir, "link.sh")
	writeBytes(t, realHook, readLoginHooksFixture(t, "hook_target.sh"))
	if err := os.Symlink(realHook, linkHook); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", linkHook))

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hooks := recordsByKind(recs, kindHook)
	if len(hooks) != 1 {
		t.Fatalf("hook records = %d, want 1", len(hooks))
	}
	issues, _ := hooks[0].Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v, want symbolic_link", issues)
	}
	if hooks[0].Data["target_content_base64"] != nil {
		t.Fatal("expected target content not read through symlink")
	}
}

func TestLoginHooksMissingHookTargetKeepsRecord(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	missing := filepath.Join(dir, "missing.sh")
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", missing))

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hooks := recordsByKind(recs, kindHook)
	if len(hooks) != 1 {
		t.Fatalf("hook records = %d, want 1", len(hooks))
	}
	if hooks[0].Data["target_read_error"] == nil {
		t.Fatal("expected target_read_error for missing hook target")
	}
}

func TestLoginHooksFileRecordSanitizesPlistFiledata(t *testing.T) {
	dir := t.TempDir()
	managed := filepath.Join(dir, "com.apple.mcxloginscripts.plist")
	writeBytes(t, managed, readLoginHooksFixture(t, "mcxloginscripts.plist"))

	recs := collectLoginHooks(t, testHooksModule(nil, []string{managed}, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	plist, ok := files[0].Data["plist"].(map[string]any)
	if !ok {
		t.Fatal("expected data.plist map")
	}
	scripts, ok := plist["loginscripts"].([]any)
	if !ok || len(scripts) == 0 {
		t.Fatalf("loginscripts = %#v", plist["loginscripts"])
	}
	item, ok := scripts[0].(map[string]any)
	if !ok {
		t.Fatalf("script item = %#v", scripts[0])
	}
	if item["filedata_base64"] == nil {
		t.Fatal("expected filedata_base64 in sanitized plist filedata")
	}
}

func TestLoginHooksFileRecordLargeFiledataInPlist(t *testing.T) {
	large := bytes.Repeat([]byte{'Z'}, 256<<10+100)
	parsed := map[string]any{
		"loginscripts": []any{
			map[string]any{
				"filename": "big.sh",
				"filedata": large,
			},
		},
	}
	sanitized := sanitizePrefPlist(parsed)
	scripts, _ := sanitized["loginscripts"].([]any)
	item, _ := scripts[0].(map[string]any)
	if _, ok := item["filedata_truncated"]; ok {
		t.Fatal("filedata_truncated present in sanitized plist")
	}
	if item["filedata_size"] != len(large) || item["filedata_base64"] != base64.StdEncoding.EncodeToString(large) {
		t.Fatalf("filedata_size = %v, want %d and the whole base64", item["filedata_size"], len(large))
	}
}

// A preference plist larger than the old 4 MiB limit decodes.
func TestLoginHooksLargePlistDecodes(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "large.plist")
	padding := string(bytes.Repeat([]byte{'X'}, 4<<20+1024))
	plistBytes := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Padding</key><string>` + padding + `</string></dict></plist>`)
	writeBytes(t, pref, plistBytes)

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if files[0].Data["read_error"] != nil || files[0].Data["plist_error"] != nil || files[0].Data["plist"] == nil {
		t.Fatalf("file record = read_error %v plist_error %v, want the decoded plist", files[0].Data["read_error"], files[0].Data["plist_error"])
	}
	if decoded, _ := files[0].Data["plist"].(map[string]any); decoded["Padding"] != padding {
		t.Fatalf("decoded Padding is not the whole %d-byte value", len(padding))
	}
	status := firstRecordByKind(t, recs, kindStatus)
	if status.Data["files_parsed_count"] != 1 {
		t.Fatalf("files_parsed_count = %v, want 1", status.Data["files_parsed_count"])
	}
}

func TestLoginHooksPrefPlistErrorChain(t *testing.T) {
	dir := t.TempDir()

	// I/O error: file removed after lstat; inner OS error must be reachable through the %w:%w chain.
	ioPath := filepath.Join(dir, "removed.plist")
	writeBytes(t, ioPath, []byte("x"))
	fi, err := os.Lstat(ioPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ioPath); err != nil {
		t.Fatal(err)
	}
	res := readPreferencePlist(ioPath, fi)
	if !errors.Is(res.err, errPrefPlistRead) {
		t.Fatalf("I/O error: errors.Is(err, errPrefPlistRead) = false, err = %v", res.err)
	}
	if !errors.Is(res.err, syscall.ENOENT) {
		t.Fatalf("I/O error: inner ENOENT not reachable through chain, err = %v", res.err)
	}

}

func TestLoginHooksManagedMCXScripts(t *testing.T) {
	dir := t.TempDir()
	managed := filepath.Join(dir, "com.apple.mcxloginscripts.plist")
	writeBytes(t, managed, readLoginHooksFixture(t, "mcxloginscripts.plist"))

	recs := collectLoginHooks(t, testHooksModule(nil, []string{managed}, nil))
	scripts := recordsByKind(recs, kindManagedScript)
	if len(scripts) != 2 {
		t.Fatalf("managed_script records = %d, want 2", len(scripts))
	}
	for i, s := range scripts {
		if s.Data["filedata_sha1"] == nil {
			t.Errorf("scripts[%d]: filedata_sha1 = nil, want non-nil", i)
		}
		if s.Data["filedata_base64"] == nil {
			t.Errorf("scripts[%d]: filedata_base64 = nil, want non-nil", i)
		}
	}
}

func TestLoginHooksManagedEnableMCXUsesSiblingLoginwindow(t *testing.T) {
	dir := t.TempDir()
	unrelated := filepath.Join(dir, "unrelated", "com.apple.loginwindow.plist")
	sibling := filepath.Join(dir, "managed", "com.apple.loginwindow.plist")
	managed := filepath.Join(dir, "managed", "com.apple.mcxloginscripts.plist")
	writeBytes(t, unrelated, mcxEnablePlist(false))
	writeBytes(t, sibling, mcxEnablePlist(true))
	writeBytes(t, managed, readLoginHooksFixture(t, "mcxloginscripts.plist"))

	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(_ context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{
				{Path: unrelated, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
				{Path: sibling, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
			},
			ManagedPaths: []prefTarget{
				{Path: managed, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
			},
		}
	}

	recs := collectLoginHooks(t, m)
	scripts := recordsByKind(recs, kindManagedScript)
	if len(scripts) != 2 {
		t.Fatalf("managed_script records = %d, want 2", len(scripts))
	}
	for _, script := range scripts {
		if script.Data["EnableMCXLoginScripts_observed"] != true {
			t.Fatalf("EnableMCXLoginScripts_observed = %v, want true", script.Data["EnableMCXLoginScripts_observed"])
		}
		if script.Data["EnableMCXLoginScripts_source_path"] != sibling {
			t.Fatalf("EnableMCXLoginScripts_source_path = %v, want %s", script.Data["EnableMCXLoginScripts_source_path"], sibling)
		}
	}
}

func TestLoginHooksManagedEnableMCXNotBorrowedFromUnrelatedPath(t *testing.T) {
	dir := t.TempDir()
	unrelated := filepath.Join(dir, "unrelated", "com.apple.loginwindow.plist")
	managed := filepath.Join(dir, "managed", "com.apple.mcxloginscripts.plist")
	writeBytes(t, unrelated, mcxEnablePlist(false))
	writeBytes(t, managed, readLoginHooksFixture(t, "mcxloginscripts.plist"))

	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(_ context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{
				{Path: unrelated, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
			},
			ManagedPaths: []prefTarget{
				{Path: managed, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
			},
		}
	}

	recs := collectLoginHooks(t, m)
	for _, script := range recordsByKind(recs, kindManagedScript) {
		if _, ok := script.Data["EnableMCXLoginScripts_observed"]; ok {
			t.Fatalf("unexpected borrowed EnableMCXLoginScripts_observed on %+v", script.Data)
		}
	}
}

func TestLoginHooksEnableMCXForTargetUsesRootPreference(t *testing.T) {
	state := &hooksState{
		enableMCXObserved: map[string]any{
			rootPrivatePrefs: true,
		},
	}
	target := prefTarget{
		Path:       "/Library/Managed Preferences/com.apple.mcxloginscripts.plist",
		Scope:      scopeManagedGlobal,
		SourceType: sourceManagedPrefs,
	}

	enable, sourcePath, ok := state.mcxEnableFor(target)
	if !ok {
		t.Fatal("expected root EnableMCXLoginScripts preference to match managed scripts target")
	}
	if v, ok := enable.(bool); !ok || !v {
		t.Fatalf("enable = %v (%T), want bool(true)", enable, enable)
	}
	if sourcePath != rootPrivatePrefs {
		t.Fatalf("sourcePath = %v, want %s", sourcePath, rootPrivatePrefs)
	}
}

func TestLoginHooksProfilesSuccessParsesPayload(t *testing.T) {
	invokedAt := time.Date(2020, 6, 15, 12, 0, 0, 0, time.UTC)
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			InvokedAt:  invokedAt,
			Stdout:     string(readLoginHooksFixture(t, "profiles_mcx.xml")),
		}
	})
	recs := collectLoginHooks(t, m)
	profiles := recordsByKind(recs, kindProfile)
	if len(profiles) != 1 {
		t.Fatalf("profile_payload records = %d, want 1", len(profiles))
	}
	if profiles[0].Data["PayloadType"] != mcxScriptsDomain {
		t.Fatalf("PayloadType = %v, want %q", profiles[0].Data["PayloadType"], mcxScriptsDomain)
	}
	wantInvoked := invokedAt.Format(time.RFC3339Nano)
	if profiles[0].Data["profiles_invoked_at"] != wantInvoked {
		t.Fatalf("profiles_invoked_at = %v, want %v", profiles[0].Data["profiles_invoked_at"], wantInvoked)
	}
}

func TestLoginHooksProfilesStderrDoesNotBlockPayloadParsing(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			Stdout:     string(readLoginHooksFixture(t, "profiles_mcx.xml")),
			Stderr:     "profiles warning\n",
		}
	})
	recs := collectLoginHooks(t, m)
	profiles := recordsByKind(recs, kindProfile)
	if len(profiles) != 1 {
		t.Fatalf("profile records = %d, want 1", len(profiles))
	}
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	out := firstRecordByKind(t, recs, kindProfiles)
	if out.Data["profiles_command_stderr"] == nil {
		t.Fatalf("profiles_command_stderr = %v, want non-nil", out.Data["profiles_command_stderr"])
	}
	// A5: stderr of a command that succeeded is an issue that keeps partial false.
	want := []map[string]any{{"kind": "stderr", "path": "profiles (test)", "error": "profiles warning"}}
	if got := status[0].Data["source_issues"]; !reflect.DeepEqual(got, want) {
		t.Errorf("source_issues = %v, want %v", got, want)
	}
	if status[0].Data["partial"] != false {
		t.Errorf("partial = %v, want false", status[0].Data["partial"])
	}
}

func TestLoginHooksProfilesEmitWithStatus(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			Stdout:     string(readLoginHooksFixture(t, "profiles_mcx.xml")),
		}
	})

	recs := collectLoginHooks(t, m)
	if got := len(recordsByKind(recs, kindProfile)); got == 0 {
		t.Fatal("expected profile payload records")
	}
	if got := len(recordsByKind(recs, kindStatus)); got != 1 {
		t.Fatalf("status records = %d, want 1", got)
	}
}

// partial is true when any item failure was surfaced (D7): a record
// carrying read_error or target_read_error, or a preference path whose
// Lstat failed for a reason other than absence (a placeholder record). A
// large hook target is read whole. A plist or a profiles output that does
// not decode, but whose bytes the record keeps, is a neutral count (R4). An
// absent path is a counter only.
func TestLoginHooksPartialFromItemFailures(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "regular")
	writeBytes(t, notDir, []byte("x"))
	bigTarget := filepath.Join(dir, "big-hook.sh")
	writeBytes(t, bigTarget, bytes.Repeat([]byte("A"), 256<<10+1))
	hookPlist := func(name, target string) string {
		path := filepath.Join(dir, name)
		writeBytes(t, path, buildLoginHookPlist("LoginHook", target))
		return path
	}
	undecodable := filepath.Join(dir, "undecodable.plist")
	writeBytes(t, undecodable, []byte("not a plist"))
	for _, tc := range []struct {
		name        string
		pref        string
		profiles    *profilesCommandResult
		wantPartial bool
		wantCounts  map[string]any
	}{
		{name: "absent path", pref: filepath.Join(dir, "missing.plist"), wantCounts: map[string]any{"paths_excluded": 1, "path_errors": 0}},
		{name: "path lstat failure", pref: filepath.Join(notDir, "child.plist"), wantPartial: true, wantCounts: map[string]any{"paths_excluded": 0, "path_errors": 1}},
		{name: "preference read error", pref: dir, wantPartial: true},
		{name: "preference plist error", pref: undecodable, wantCounts: map[string]any{"plist_unparsed_count": 1, "item_errors": 0}},
		{name: "hook target read error", pref: hookPlist("absent-target.plist", filepath.Join(dir, "absent-hook.sh")), wantPartial: true},
		{name: "large hook target", pref: hookPlist("big-target.plist", bigTarget)},
		{name: "readable hook", pref: hookPlist("readable.plist", notDir)},
		{name: "profiles output not plist", profiles: &profilesCommandResult{Attempted: true, Stdout: "plain text"}, wantCounts: map[string]any{"profiles_output_unparsed_count": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testHooksModule(nil, nil, nil)
			if tc.pref != "" {
				m = testHooksModule([]string{tc.pref}, nil, nil)
			}
			if tc.profiles != nil {
				m = newProfilesOnlyModule(func(context.Context) profilesCommandResult { return *tc.profiles })
			}
			recs := collectLoginHooks(t, m)
			status := firstRecordByKind(t, recs, kindStatus)
			if got := status.Data["partial"]; got != tc.wantPartial {
				t.Errorf("partial = %v, want %v", got, tc.wantPartial)
			}
			for key, want := range tc.wantCounts {
				if got := status.Data[key]; got != want {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
			files := recordsByKind(recs, kindFile)
			switch tc.name {
			case "absent path":
				if len(files) != 0 {
					t.Errorf("file records = %v, want none for an absent path", files)
				}
			case "path lstat failure":
				if len(files) != 1 {
					t.Fatalf("file records = %d, want one placeholder", len(files))
				}
				want := map[string]any{
					"source_type":      string(sourceLoginwindowPrefs),
					"record_kind":      string(kindFile),
					"scope":            string(scopeSystemGlobal),
					"source_path":      tc.pref,
					"stat_error":       "lstat " + tc.pref + ": not a directory",
					"evidence_partial": true,
				}
				if !reflect.DeepEqual(files[0].Data, want) {
					t.Errorf("placeholder = %v, want %v", files[0].Data, want)
				}
				if files[0].EventTime.IsZero() || !files[0].EventTime.Equal(files[0].Collected) || files[0].EventTimeDesc != "collection_time (lstat failed)" {
					t.Errorf("placeholder event_time = %v (%q), want collected time %v (%q)", files[0].EventTime, files[0].EventTimeDesc, files[0].Collected, "collection_time (lstat failed)")
				}
			}
		})
	}
	for _, tc := range []struct {
		name        string
		res         profilesCommandResult
		disabled    bool
		wantPartial bool
	}{
		{name: "profiles command error", res: profilesCommandResult{Attempted: true, err: errors.New("exit status 1")}, wantPartial: true},
		{name: "disabled profiles command error", res: profilesCommandResult{Attempted: true, err: errors.New("exit status 1")}, disabled: true},
	} {
		t.Run("status "+tc.name, func(t *testing.T) {
			m := newProfilesOnlyModule(func(context.Context) profilesCommandResult { return tc.res })
			m.profilesDisabled = tc.disabled
			status := firstRecordByKind(t, collectLoginHooks(t, m), kindStatus)
			if got := status.Data["partial"]; got != tc.wantPartial {
				t.Errorf("partial = %v, want %v", got, tc.wantPartial)
			}
		})
	}
}

func TestLoginHooksProfilesNonPlistStdoutSetsSkipReasonOnStatus(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			Stdout:     "not a plist",
		}
	})

	recs := collectLoginHooks(t, m)
	if got := len(recordsByKind(recs, kindProfile)); got != 0 {
		t.Fatalf("profile payload records = %d, want 0", got)
	}
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	out := firstRecordByKind(t, recs, kindProfiles)
	if out.Data["profiles_output_plist_error"] == nil {
		t.Fatalf("profiles_output_plist_error = %v, want non-nil", out.Data["profiles_output_plist_error"])
	}
}

func TestLoginHooksProfilesMalformedPlistSetsDecodeErrorOnStatus(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			Stdout:     `<?xml version="1.0"?><plist><broken>`,
		}
	})
	recs := collectLoginHooks(t, m)
	if got := len(recordsByKind(recs, kindProfile)); got != 0 {
		t.Fatalf("profile payload records = %d, want 0", got)
	}
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	out := firstRecordByKind(t, recs, kindProfiles)
	if out.Data["profiles_output_plist_error"] == nil {
		t.Fatalf("profiles_output_plist_error = %v, want non-nil", out.Data["profiles_output_plist_error"])
	}
}

func TestLoginHooksProfilesNonZeroWithStdoutStillParses(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			Stdout:     string(readLoginHooksFixture(t, "profiles_mcx.xml")),
			err:        errors.New("exit status 1"),
		}
	})
	recs := collectLoginHooks(t, m)
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	out := firstRecordByKind(t, recs, kindProfiles)
	if out.Data["profiles_command_error"] == nil {
		t.Fatalf("profiles_command_error = %v, want non-nil", out.Data["profiles_command_error"])
	}
	// A failed command that printed usable output (R2): source_errors and
	// partial, no collection_error record, and the output is parsed.
	if status[0].Data["partial"] != true {
		t.Errorf("partial = %v, want true with a failed profiles command", status[0].Data["partial"])
	}
	if got := status[0].Data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"profiles": "run: exit status 1"}) {
		t.Errorf("source_errors = %v, want the profiles entry", got)
	}
	if got := len(recordsByKind(recs, "collection_error")); got != 0 {
		t.Errorf("collection_error records = %d, want 0", got)
	}
	if got := len(recordsByKind(recs, kindProfile)); got != 1 {
		t.Fatalf("profile payload records = %d, want 1", got)
	}
}

// A profiles output larger than the old 256 KiB limit is parsed: its
// managed login script payload is emitted, and the output is kept whole
// only on the profiles_output record.
func TestLoginHooksLargeProfilesOutputParsed(t *testing.T) {
	padding := "\t<key>Padding</key><string>" + strings.Repeat("x", 256<<10+100) + "</string>\n"
	raw := strings.Replace(string(readLoginHooksFixture(t, "profiles_mcx.xml")), "<dict>\n", "<dict>\n"+padding, 1)
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{Attempted: true, Stdout: raw}
	})
	recs := collectLoginHooks(t, m)
	out := firstRecordByKind(t, recs, kindProfiles)
	if out.Data["profiles_output_raw"] != strings.TrimSpace(raw) {
		t.Fatal("profiles_output_raw is not the whole output")
	}
	for _, key := range []string{"profiles_output_truncated", "profiles_output_plist_error", "evidence_partial"} {
		if _, ok := out.Data[key]; ok {
			t.Errorf("%s = %v, want absent", key, out.Data[key])
		}
	}
	if got := len(recordsByKind(recs, kindProfile)); got != 1 {
		t.Fatalf("profile payload records = %d, want 1", got)
	}
	for _, r := range recs {
		if r.Data["record_kind"] != string(kindProfiles) && r.Data["profiles_output_raw"] != nil {
			t.Fatalf("profiles_output_raw duplicated on %s record", r.Data["record_kind"])
		}
	}
	if status := firstRecordByKind(t, recs, kindStatus); status.Data["partial"] != false {
		t.Errorf("partial = %v, want false", status.Data["partial"])
	}
}

func TestLoginHooksEventTimeDoesNotSuppressRecords(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "classic_loginwindow.plist"))

	mod := testHooksModule([]string{pref}, nil, nil)

	recs := collectLoginHooks(t, mod)
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if files[0].EventTime.IsZero() {
		t.Fatal("file event_time is zero")
	}
	if len(recordsByKind(recs, kindHook)) == 0 {
		t.Fatal("expected hook records")
	}
	if got := len(recordsByKind(recs, kindStatus)); got != 1 {
		t.Fatalf("status records = %d, want 1", got)
	}
}

func TestLoginHooksStatusWhenNoHooksConfigured(t *testing.T) {
	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(context.Context) hooksTargets {
		return hooksTargets{}
	}
	recs := collectLoginHooks(t, m)
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	if got := len(recordsByKind(recs, kindProfiles)); got != 1 {
		t.Fatalf("profiles_output records = %d, want 1", got)
	}
}

func TestLoginHooksHookTargetContentWhenPresent(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	target := filepath.Join(dir, "hook.sh")
	writeBytes(t, target, readLoginHooksFixture(t, "hook_target.sh"))
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", target))

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hooks := recordsByKind(recs, kindHook)
	if len(hooks) != 1 {
		t.Fatalf("hook records = %d, want 1", len(hooks))
	}
	if hooks[0].Data["target_content_base64"] == nil {
		t.Fatal("expected target_content_base64 for readable hook target")
	}
	if hooks[0].Data["target_sha1"] == nil && hooks[0].Data["target_content_sha1"] == nil {
		t.Fatalf("target_sha1 = %v, target_content_sha1 = %v; want at least one non-nil",
			hooks[0].Data["target_sha1"], hooks[0].Data["target_content_sha1"])
	}
	assertRecordFileObject(t, "hook", hooks[0].Data, "target_file", target, "sha1")
	wantSHA1 := sha1Sum(readLoginHooksFixture(t, "hook_target.sh"))
	if hooks[0].Data["target_sha1"] != wantSHA1 {
		t.Fatalf("target_sha1 = %v, want %s", hooks[0].Data["target_sha1"], wantSHA1)
	}
	if got := hooks[0].Data["target_file"].(map[string]any)["sha1"]; got != wantSHA1 {
		t.Fatalf("target_file.sha1 = %v, want the verified whole-file hash %s", got, wantSHA1)
	}
	if _, ok := hooks[0].Data["referenced_target"]; ok {
		t.Errorf("referenced_target = %#v, want absent (the role key is target_file)", hooks[0].Data["referenced_target"])
	}
}

func TestLoginHooksProfilesCommandDisabled(t *testing.T) {
	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(context.Context) hooksTargets {
		return hooksTargets{}
	}
	profilesCalled := false
	m.profilesRunner = func(context.Context) profilesCommandResult {
		profilesCalled = true
		return profilesCommandResult{Attempted: true, Stdout: "should not run"}
	}
	recs := collectLoginHooks(t, m)
	if profilesCalled {
		t.Fatal("profiles runner should not run when the profiles command is disabled")
	}
	status := firstRecordByKind(t, recs, kindProfiles)
	if status.Data["profiles_command_attempted"] != false {
		t.Fatalf("profiles_command_attempted = %v, want false", status.Data["profiles_command_attempted"])
	}
}

func TestLoginHooksContextCanceledBeforeProfiles(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cancel()
	m := hooksModule{}
	m.profilesDisabled = true
	m.targetsResolver = func(context.Context) hooksTargets {
		return hooksTargets{}
	}
	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(recs) != 1 || recs[0].Data["record_kind"] != string(kindStatus) || recs[0].Data["termination"] != "cancelled" {
		t.Fatalf("records = %+v, want only the cancelled status record", recs)
	}
}

func TestLoginHooksProfilesRunnerCanceledSkipsPayload(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	m := hooksModule{}
	m.targetsResolver = func(context.Context) hooksTargets {
		return hooksTargets{}
	}
	m.profilesRunner = func(context.Context) profilesCommandResult {
		cancel()
		return profilesCommandResult{
			Attempted: true,
			Stdout:    string(readLoginHooksFixture(t, "profiles_mcx.xml")),
		}
	}
	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(recordsByKind(recs, kindProfile)) != 0 {
		t.Fatal("expected no profile records after cancel")
	}
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 || status[0].Data["termination"] != "cancelled" {
		t.Fatalf("status records = %v, want one cancelled status record", status)
	}
}

func TestLoginHooksStreamCallbackErrorSkipsProfiles(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	m := hooksModule{}
	m.targetsResolver = func(context.Context) hooksTargets {
		return hooksTargets{
			PreferencePaths: []prefTarget{{Path: pref, Scope: scopeSystemGlobal, SourceType: sourceLoginwindowPrefs}},
		}
	}
	profilesCalled := false
	m.profilesRunner = func(context.Context) profilesCommandResult {
		profilesCalled = true
		return profilesCommandResult{Attempted: true}
	}
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(types.Record) error {
		return errLoginHooksStop
	})
	if !errors.Is(err, errLoginHooksStop) {
		t.Fatalf("err = %v, want %v", err, errLoginHooksStop)
	}
	if profilesCalled {
		t.Fatal("profiles runner should not run after callback error")
	}
}

func TestLoginHooksPreferenceFIFOEmitsReadError(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "prefs.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}

	recs := collectLoginHooks(t, testHooksModule([]string{fifo}, nil, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if files[0].Data["read_error"] == nil {
		t.Fatal("expected read_error for fifo preference source")
	}
	issues, _ := files[0].Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "non_regular_file") {
		t.Fatalf("integrity_issues = %v, want containing %q", issues, "non_regular_file")
	}
}

func TestLoginHooksSourceSymlinkIntegrityFields(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.plist")
	link := filepath.Join(dir, "link.plist")
	writeBytes(t, real, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("Symlink %q -> %q: %v", link, real, err)
	}
	recs := collectLoginHooks(t, testHooksModule([]string{link}, nil, nil))
	file := firstRecordByKind(t, recs, kindFile)
	if file.Data["canonical_source_path"] != filepath.Clean(link) {
		t.Fatalf("canonical_source_path = %v, want %q", file.Data["canonical_source_path"], filepath.Clean(link))
	}
	issues, _ := file.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v, want containing %q", issues, "symbolic_link")
	}
	fileMap, _ := file.Data["file"].(map[string]any)
	if fileMap["symlink_target"] == nil {
		t.Fatal("expected file.symlink_target")
	}
}

func TestLoginHooksRelativeHookPathNoTargetEvidence(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", "relative/hook.sh"))
	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hook := firstRecordByKind(t, recs, kindHook)
	if hook.Data["hook_path_is_absolute"] != false {
		t.Fatalf("hook_path_is_absolute = %v, want false", hook.Data["hook_path_is_absolute"])
	}
	if hook.Data["target_file"] != nil {
		t.Fatal("expected no target_file for relative hook path")
	}
	if hook.Data["target_read_error"] != nil {
		t.Fatal("expected no target_read_error for relative hook path")
	}
}

func TestLoginHooksManagedScriptMalformedStructures(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "mcx.plist")
	plistBytes := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>loginscripts</key><string>not-an-array</string>
<key>logoutscripts</key><array><string>bad-item</string><dict><key>filename</key><string>ok.sh</string></dict></array>
</dict></plist>`)
	writeBytes(t, pref, plistBytes)
	recs := collectLoginHooks(t, testHooksModule(nil, []string{pref}, nil))
	scripts := recordsByKind(recs, kindManagedScript)
	if len(scripts) < 2 {
		t.Fatalf("managed_script records = %d, want at least 2", len(scripts))
	}
	var keyErr, indexErr bool
	for _, s := range scripts {
		if s.Data["scripts_key"] == "loginscripts" && s.Data["scripts_parse_error"] != nil {
			keyErr = true
		}
		if s.Data["scripts_key"] == "logoutscripts" {
			if idx, ok := s.Data["script_index"].(int); ok && idx == 0 && s.Data["scripts_parse_error"] != nil {
				indexErr = true
			}
			if s.Data["filename"] == "ok.sh" {
				if s.Data["malformed"] == true {
					t.Fatal("valid script item should not be malformed")
				}
			}
		}
	}
	if !keyErr {
		t.Fatal("expected loginscripts key parse error record")
	}
	if !indexErr {
		t.Fatal("expected logoutscripts index parse error record")
	}
}

func TestLoginHooksProfilesTopLevelArray(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted: true,
			Stdout:    string(readLoginHooksFixture(t, "profiles_top_array.xml")),
		}
	})
	recs := collectLoginHooks(t, m)
	profiles := recordsByKind(recs, kindProfile)
	if len(profiles) != 2 {
		t.Fatalf("profile records = %d, want 2", len(profiles))
	}
}

func TestLoginHooksProfilesAnonymousPayloadsBothEmitted(t *testing.T) {
	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>items</key><array>
<dict><key>PayloadType</key><string>` + appleLoginwindowDomain + `</string></dict>
<dict><key>PayloadType</key><string>` + appleLoginwindowDomain + `</string></dict>
</array></dict></plist>`
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{Attempted: true, Stdout: plistXML}
	})
	recs := collectLoginHooks(t, m)
	profiles := recordsByKind(recs, kindProfile)
	if len(profiles) != 2 {
		t.Fatalf("profile records = %d, want 2", len(profiles))
	}
}

func TestLoginHooksProfilesIdentifiedPayloadsDedupedAcrossPaths(t *testing.T) {
	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>first</key><dict>
<key>PayloadType</key><string>` + appleLoginwindowDomain + `</string>
<key>PayloadIdentifier</key><string>com.example.loginwindow</string>
<key>PayloadUUID</key><string>11111111-1111-1111-1111-111111111111</string>
</dict>
<key>second</key><array><dict>
<key>PayloadType</key><string>` + appleLoginwindowDomain + `</string>
<key>PayloadIdentifier</key><string>com.example.loginwindow</string>
<key>PayloadUUID</key><string>11111111-1111-1111-1111-111111111111</string>
</dict></array>
</dict></plist>`
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{Attempted: true, Stdout: plistXML}
	})
	recs := collectLoginHooks(t, m)
	profiles := recordsByKind(recs, kindProfile)
	if len(profiles) != 1 {
		t.Fatalf("profile records = %d, want 1", len(profiles))
	}
}

// A hook target larger than the old 256 KiB limit is kept whole, with
// target_sha1 and the file object SHA-1.
func TestLoginHooksLargeHookTargetKeptWhole(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	target := filepath.Join(dir, "big.sh")
	large := bytes.Repeat([]byte{'A'}, 256<<10+1024)
	writeBytes(t, target, large)
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", target))
	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hook := firstRecordByKind(t, recs, kindHook)
	if _, ok := hook.Data["target_content_truncated"]; ok {
		t.Fatal("target_content_truncated present")
	}
	if hook.Data["target_content_size"] != int64(len(large)) || hook.Data["target_content_base64"] != base64.StdEncoding.EncodeToString(large) {
		t.Fatalf("target_content_size = %v, want %d and the whole base64", hook.Data["target_content_size"], len(large))
	}
	if hook.Data["target_read_error"] != nil || hook.Data["evidence_partial"] != nil {
		t.Fatalf("target_read_error = %v evidence_partial = %v, want neither", hook.Data["target_read_error"], hook.Data["evidence_partial"])
	}
	if want := sha1Sum(large); hook.Data["target_sha1"] != want || hook.Data["target_file"].(map[string]any)["sha1"] != want {
		t.Fatalf("target_sha1 = %v, want %s in the record and its file object", hook.Data["target_sha1"], want)
	}
}

func TestLoginHooksOldMalformedPlistEmitsFileRecord(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, readLoginHooksFixture(t, "malformed.plist"))
	past := time.Now().UTC().Add(-48 * time.Hour)
	if err := os.Chtimes(pref, past, past); err != nil {
		t.Fatalf("Chtimes %q: %v", pref, err)
	}
	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	if files[0].Data["plist_error"] == nil {
		t.Fatal("expected plist_error on malformed file record")
	}
	status := recordsByKind(recs, kindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
	if status[0].Data["files_parsed_count"] != 0 {
		t.Fatalf("files_parsed_count = %v, want 0", status[0].Data["files_parsed_count"])
	}
	if status[0].Data["files_count"] != 1 {
		t.Fatalf("files_count = %v, want 1", status[0].Data["files_count"])
	}
}

func TestLoginHooksBinaryPlistPreference(t *testing.T) {
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "classic.xml")
	binPath := filepath.Join(dir, "classic.bin")
	writeBytes(t, xmlPath, readLoginHooksFixture(t, "classic_loginwindow.plist"))
	if out, err := exec.Command("plutil", "-convert", "binary1", "-o", binPath, xmlPath).CombinedOutput(); err != nil {
		t.Skipf("plutil unavailable: %v (%s)", err, out)
	}
	recs := collectLoginHooks(t, testHooksModule([]string{binPath}, nil, nil))
	hooks := recordsByKind(recs, kindHook)
	if len(hooks) != 2 {
		t.Fatalf("hook records = %d, want 2", len(hooks))
	}
}

func TestLoginHooksNonRegularHookTarget(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	fifo := filepath.Join(dir, "hook.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", fifo))
	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	hook := firstRecordByKind(t, recs, kindHook)
	if hook.Data["target_read_error"] == nil {
		t.Fatal("target_read_error = nil, want non-nil for fifo hook target")
	}
}

func TestLoginHooksHookTargetRejectsNonRegularAfterOpen(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular.sh")
	fifo := filepath.Join(dir, "hook.fifo")
	writeBytes(t, regular, []byte("#!/bin/sh\n"))
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	regularFI, err := os.Lstat(regular)
	if err != nil {
		t.Fatalf("Lstat %q: %v", regular, err)
	}
	_, _, _, err = readFileNoFollowInfo(fifo, regularFI)
	if err == nil {
		t.Fatal("readFileNoFollowInfo = nil, want error for non-regular opened file")
	}
	if !errors.Is(err, errOpenedNotRegular) {
		t.Fatalf("error = %v, want %v", err, errOpenedNotRegular)
	}
}

func TestLoginHooksProfilePayloadKeepsLargeFiledata(t *testing.T) {
	large := bytes.Repeat([]byte{'Z'}, 256<<10+100)
	payload := sanitizeProfilePayload(map[string]any{
		"PayloadType":       "com.apple.mcxloginscripts",
		"PayloadIdentifier": "com.example.large",
		"loginscripts": []any{
			map[string]any{
				"filename": "x.sh",
				"filedata": large,
			},
		},
	})
	if payload["PayloadIdentifier"] != "com.example.large" {
		t.Fatalf("PayloadIdentifier = %v, want %q", payload["PayloadIdentifier"], "com.example.large")
	}
	scripts, _ := payload["loginscripts"].([]any)
	item, _ := scripts[0].(map[string]any)
	if _, ok := item["filedata_truncated"]; ok {
		t.Fatal("filedata_truncated present in profile payload")
	}
	if item["filedata_size"] != len(large) || item["filedata_base64"] != base64.StdEncoding.EncodeToString(large) {
		t.Fatalf("filedata_size = %v, want %d and the whole base64", item["filedata_size"], len(large))
	}
}

func TestLoginHooksSetBytesFieldKeepsAllBytes(t *testing.T) {
	large := bytes.Repeat([]byte{'Z'}, 256<<10+50)
	data := map[string]any{}
	setBytesField(data, "filedata", large)
	want := map[string]any{"filedata_size": len(large), "filedata_sha1": sha1Sum(large), "filedata_base64": base64.StdEncoding.EncodeToString(large)}
	if !reflect.DeepEqual(data, want) {
		t.Fatal("setBytesField did not keep all bytes")
	}
}

func TestLoginHooksManagedScriptWrongFiledataType(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "mcx.plist")
	plistBytes := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>loginscripts</key><array><dict><key>filename</key><string>x.sh</string><key>filedata</key><string>not-bytes</string></dict></array></dict></plist>`)
	writeBytes(t, pref, plistBytes)
	recs := collectLoginHooks(t, testHooksModule(nil, []string{pref}, nil))
	script := firstRecordByKind(t, recs, kindManagedScript)
	if script.Data["filedata_type_issue"] == nil {
		t.Fatal("expected filedata_type_issue")
	}
	// The record keeps the non-byte filedata, so nothing is lost: no item
	// failure, no evidence_partial and no partial run.
	if other, _ := script.Data["item_other_keys"].(map[string]any); other["filedata"] != "not-bytes" {
		t.Errorf("item_other_keys = %#v, want the non-byte filedata", script.Data["item_other_keys"])
	}
	if _, ok := script.Data["evidence_partial"]; ok {
		t.Errorf("evidence_partial = %v, want absent", script.Data["evidence_partial"])
	}
	status := firstRecordByKind(t, recs, kindStatus)
	if status.Data["partial"] != false || status.Data["item_errors"] != 0 {
		t.Errorf("status partial/item_errors = %v/%v, want false/0", status.Data["partial"], status.Data["item_errors"])
	}
}

func TestLoginHooksProfilesRunnerErrorCaptured(t *testing.T) {
	m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
		return profilesCommandResult{
			Attempted:  true,
			Invocation: "profiles (test)",
			err:        errors.New("failed"),
		}
	})
	recs := collectLoginHooks(t, m)
	status := firstRecordByKind(t, recs, kindProfiles)
	if status.Data["profiles_command_error"] == nil {
		t.Fatalf("profiles_command_error = %v, want non-nil", status.Data["profiles_command_error"])
	}
}

func TestLoginHooksAnySliceNormalizesMapSlice(t *testing.T) {
	items := []map[string]any{{"filename": "a.sh"}, {"filename": "b.sh"}}
	got, err := anySlice(items)
	if err != nil {
		t.Fatalf("anySlice() err = %v, want nil", err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	for i, item := range got {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("item[%d] = %T, want map[string]any", i, item)
		}
		if m["filename"] == nil {
			t.Fatalf("item[%d].filename = nil, want non-nil", i)
		}
	}
}

// Home discovery reaches the status record through the production route
// (resolveTargets, userHomes): each failed source is one collection_error
// record and a source_errors entry, and a home with no account is a
// home_without_account issue that does not set partial alone. A cancelled
// run returns its cause, never a dscl failure.
func TestLoginHooksSurfacesHomeDiscovery(t *testing.T) {
	departed := t.TempDir()
	for _, tc := range []struct {
		name             string
		issues           []dsclDiscoveryIssue
		usersDirErr      error
		fallback         []userHome
		wantErrors       []map[string]any
		wantSourceErrors any
		wantSourceIssues []map[string]any
		wantPartial      bool
	}{
		{
			name:             "dscl failure alone",
			issues:           []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "exit status 1"}},
			wantErrors:       []map[string]any{{"record_kind": "collection_error", "source": "dscl", "error": "exec: exit status 1"}},
			wantSourceErrors: map[string]string{"dscl": "exec: exit status 1"},
			wantPartial:      true,
		},
		{
			name:             "users directory failure alone",
			usersDirErr:      errors.New("permission denied"),
			wantErrors:       []map[string]any{{"record_kind": "collection_error", "source": "/Users", "path": "/Users", "error": "list: permission denied"}},
			wantSourceErrors: map[string]string{"/Users": "list: permission denied"},
			wantPartial:      true,
		},
		{
			name:             "home without account alone",
			fallback:         []userHome{{Home: departed, UID: 502}},
			wantSourceIssues: []map[string]any{{"kind": "home_without_account", "path": departed, "error": ""}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setHomeDiscoveryFixture(t, nil, tc.issues, func() []userHome { return tc.fallback })
			if tc.usersDirErr != nil {
				failUsersDirListing(t, tc.usersDirErr)
			}
			m := hooksModule{profilesDisabled: true}
			if tc.fallback != nil {
				targets := m.resolveTargets(t.Context())
				want := []dsclDiscoveryIssue{{Home: departed, UIDRaw: "502", Reason: "home_without_account"}}
				if !reflect.DeepEqual(targets.HomeIssues, want) {
					t.Errorf("hooksModule.resolveTargets() HomeIssues = %+v, want %+v", targets.HomeIssues, want)
				}
			}
			recs := collectLoginHooks(t, m)
			var errs []map[string]any
			wantPartial := tc.wantPartial
			for _, r := range recs {
				if r.Data["record_kind"] == "collection_error" {
					errs = append(errs, r.Data)
				}
				// The root targets are host paths: unreadable to a non-root
				// test run, they set partial themselves.
				if r.Data["scope"] == string(scopeRootUser) && r.Data["evidence_partial"] == true {
					wantPartial = true
				}
			}
			if !reflect.DeepEqual(errs, tc.wantErrors) {
				t.Errorf("collection_error records = %v, want %v", errs, tc.wantErrors)
			}
			status := firstRecordByKind(t, recs, kindStatus)
			if got := status.Data["partial"]; got != wantPartial {
				t.Errorf("partial = %v, want %v", got, wantPartial)
			}
			if got := status.Data["source_errors"]; !reflect.DeepEqual(got, tc.wantSourceErrors) {
				t.Errorf("source_errors = %v, want %v", got, tc.wantSourceErrors)
			}
			// The root targets are host paths: a non-root test run gets
			// their stat issues too. Compare only the home discovery issues.
			var issues []map[string]any
			all, _ := status.Data["source_issues"].([]map[string]any)
			for _, issue := range all {
				if issue["kind"] != "stat" {
					issues = append(issues, issue)
				}
			}
			if !reflect.DeepEqual(issues, tc.wantSourceIssues) {
				t.Errorf("source_issues = %v, want %v", issues, tc.wantSourceIssues)
			}
		})
	}
	t.Run("cancellation", func(t *testing.T) {
		setHomeDiscoveryFixture(t, nil, nil, nil)
		ctx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("fixture cancellation cause")
		homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
			cancel(cause) // cancelled while dscl runs
			return nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}}
		}
		m := hooksModule{profilesDisabled: true}
		var recs []types.Record
		err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
			recs = append(recs, r)
			return nil
		})
		if !errors.Is(err, cause) || len(recs) != 1 || recs[0].Data["termination"] != "cancelled" {
			t.Fatalf("Stream = %+v, %v; want only the cancelled status record and the cause", recs, err)
		}
	})
}

// A loginwindow plist in a home names the home's directory-service account,
// "" for a home with no account (ACQ-6): never the account that owns the
// file's UID today.
func TestLoginHooksHomeAttribution(t *testing.T) {
	base := t.TempDir()
	listed, departed := filepath.Join(base, "alice"), filepath.Join(base, "departed")
	paths := map[string]string{}
	for home, name := range map[string]string{listed: "alice", departed: ""} {
		path := filepath.Join(home, "Library", "Preferences", appleLoginwindowPlist)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>LoginHook</key><string>/tmp/hook.sh</string></dict></plist>`), 0o600); err != nil {
			t.Fatal(err)
		}
		paths[path] = name
	}
	setHomeDiscoveryFixture(t, []userHome{{Home: listed, UID: 501, Username: "alice"}}, nil, func() []userHome {
		return []userHome{{Home: departed, UID: 502}}
	})
	recs := collectLoginHooks(t, hooksModule{profilesDisabled: true})
	seen := 0
	for _, r := range recs {
		want, ok := paths[r.SourcePath]
		if !ok {
			continue
		}
		seen++
		if r.Username != want {
			t.Errorf("record %s %q Username = %q, want %q", r.Data["record_kind"], r.SourcePath, r.Username, want)
		}
	}
	if seen < 4 {
		t.Errorf("home records = %d, want a file and a hook record per home", seen)
	}
}

// The shortname is the directory service's account name, never a home
// basename: a home with no account record has none (ACQ-6).
func TestResolveHookTargetsShortNameFromAccount(t *testing.T) {
	targets := resolveHookTargets([]userHome{
		{Home: "/Users/departed", UID: 502},
		{Home: "/Users/bob", UID: 503, Username: "robert"},
	})
	got := map[string]string{}
	for _, target := range append(targets.PreferencePaths, targets.ManagedPaths...) {
		if target.Scope == scopeUserPreference || target.Scope == scopeManagedUser {
			got[target.Path] = target.ShortName
		}
	}
	want := map[string]string{
		"/Users/departed/Library/Preferences/com.apple.loginwindow.plist":       "",
		"/Users/bob/Library/Preferences/com.apple.loginwindow.plist":            "robert",
		"/Library/Managed Preferences/departed/com.apple.loginwindow.plist":     "",
		"/Library/Managed Preferences/departed/com.apple.mcxloginscripts.plist": "",
		"/Library/Managed Preferences/robert/com.apple.loginwindow.plist":       "robert",
		"/Library/Managed Preferences/robert/com.apple.mcxloginscripts.plist":   "robert",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("user targets = %v, want %v", got, want)
	}
}

// The root preference targets belong to root's discovered home, so their
// records name its account instead of falling back to the file owner.
func TestResolveHookTargetsRootTargetsInRootHome(t *testing.T) {
	for _, tc := range []struct {
		name  string
		homes []userHome
		want  prefTarget
	}{
		{name: "root home discovered", homes: []userHome{{Home: "/Users/bob", UID: 503, Username: "bob"}, {Home: "/var/root", UID: 0, Username: "root"}}, want: prefTarget{ShortName: "root", Home: "/var/root"}},
		{name: "root home not discovered", homes: []userHome{{Home: "/Users/bob", UID: 503, Username: "bob"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []prefTarget
			for _, target := range resolveHookTargets(tc.homes).PreferencePaths {
				if target.Scope == scopeRootUser {
					got = append(got, prefTarget{ShortName: target.ShortName, Home: target.Home})
				}
			}
			if want := []prefTarget{tc.want, tc.want}; !reflect.DeepEqual(got, want) {
				t.Errorf("root targets = %+v, want %+v", got, want)
			}
		})
	}
}

// itemFailed reports whether itemFailure finds a failure in data.
func itemFailed(data map[string]any) bool {
	_, _, ok := itemFailure(data)
	return ok
}

// D7: a failure key nested inside a decoded container (a script array of
// the wrong shape inside the payload) is a surfaced item failure. Large
// filedata is kept whole, and a non-byte filedata stays, so neither is a
// failure.
func TestItemFailedNestedPayloadFailure(t *testing.T) {
	large := bytes.Repeat([]byte{'Z'}, 256<<10+1)
	payload := map[string]any{
		"PayloadType":       mcxScriptsDomain,
		"PayloadIdentifier": "com.example.large",
		"loginscripts":      []any{map[string]any{"filename": "x.sh", "filedata": large}},
	}
	if rec := payloadProfileRecord(payload, mcxScriptsDomain, "root", &hooksState{}); itemFailed(rec.Data) {
		t.Error("profile payload with large loginscripts filedata = failure, want no failure")
	}
	if !itemFailed(map[string]any{"payload": map[string]any{"loginscripts": map[string]any{"scripts_parse_error": "x"}}}) {
		t.Error("nested scripts_parse_error = not a failure, want failure")
	}
	if itemFailed(map[string]any{"payload": map[string]any{"loginscripts": []any{map[string]any{"filedata": "x", "filedata_type_issue": "x"}}}}) {
		t.Error("nested filedata_type_issue = failure, want no failure")
	}
	if itemFailed(map[string]any{"other": map[string]any{"plist": map[string]any{"scripts_parse_error": "x"}}}) {
		t.Error("plist-shaped key outside the known containers = failure, want no failure")
	}
}

// These payload item failures reach Stream and set partial.
func TestLoginHooksProfilePayloadItemFailureSetsPartial(t *testing.T) {
	for name, scripts := range map[string]any{
		"scripts parse error": "not-an-array",
	} {
		t.Run(name, func(t *testing.T) {
			payload := map[string]any{"PayloadType": mcxScriptsDomain, "PayloadIdentifier": "com.example.bad", "loginscripts": scripts}
			stdout, err := plist.MarshalIndent(map[string]any{"_computerlevel": []any{payload}}, plist.XMLFormat, "\t")
			if err != nil {
				t.Fatal(err)
			}
			m := newProfilesOnlyModule(func(_ context.Context) profilesCommandResult {
				return profilesCommandResult{Attempted: true, Invocation: "profiles (test)", Stdout: string(stdout)}
			})
			recs := collectLoginHooks(t, m)
			if got := len(recordsByKind(recs, kindProfile)); got != 1 {
				t.Fatalf("profile_payload records = %d, want 1", got)
			}
			if status := firstRecordByKind(t, recs, kindStatus); status.Data["partial"] != true {
				t.Errorf("status partial = %v, want true", status.Data["partial"])
			}
		})
	}
}

func TestLoginHooksStatusContract(t *testing.T) {
	m := testHooksModule(nil, nil, nil)
	rec := statustest.Completed(t, "login_hooks", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false on an empty fixture", rec.Data["partial"])
	}
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}

// A login script item keeps every key: the file record plist keeps the whole
// item, and the managed_script record keeps the keys that it does not
// promote in item_other_keys.
func TestLoginHooksScriptItemKeepsEveryKey(t *testing.T) {
	dir := t.TempDir()
	managed := filepath.Join(dir, "com.apple.mcxloginscripts.plist")
	writeBytes(t, managed, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>loginscripts</key><array><dict>
<key>filename</key><string>a.sh</string>
<key>filedata</key><data>ZWNobyBoaQo=</data>
<key>ExtraKey</key><string>kept</string>
<key>Weight</key><real>nan</real>
</dict></array></dict></plist>`))

	recs := collectLoginHooks(t, testHooksModule(nil, []string{managed}, nil))
	scripts := recordsByKind(recs, kindManagedScript)
	if len(scripts) != 1 {
		t.Fatalf("managed_script records = %d, want 1", len(scripts))
	}
	other, _ := scripts[0].Data["item_other_keys"].(map[string]any)
	if scripts[0].Data["filename"] != "a.sh" || scripts[0].Data["filedata_sha1"] == nil || other["ExtraKey"] != "kept" || other["Weight"] != "NaN" {
		t.Fatalf("managed_script record = %v, want filename, filedata fields and item_other_keys", scripts[0].Data)
	}
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	plistValue, _ := files[0].Data["plist"].(map[string]any)
	items, _ := plistValue["loginscripts"].([]any)
	item, _ := items[0].(map[string]any)
	if item["ExtraKey"] != "kept" || item["Weight"] != "NaN" || item["filedata_base64"] == nil {
		t.Fatalf("file record plist item = %v, want every key", item)
	}
	for _, rec := range recs {
		if _, err := rec.JSONLine(); err != nil {
			t.Fatalf("record %v does not encode: %v", rec.Data["record_kind"], err)
		}
	}
}

// A preference plist read that fails after some bytes keeps them on the file
// record as a prefix, and the record and the status are partial.
func TestLoginHooksPlistReadFailureKeepsPrefix(t *testing.T) {
	dir := t.TempDir()
	pref := filepath.Join(dir, "prefs.plist")
	writeBytes(t, pref, buildLoginHookPlist("LoginHook", "/tmp/hook.sh"))
	prefix := []byte("<?xml version=")
	oldRead := loginHooksReadFile
	t.Cleanup(func() { loginHooksReadFile = oldRead })
	loginHooksReadFile = func(p string, _ os.FileInfo) ([]byte, []string, error) {
		return nil, nil, &partialFileReadError{cause: fmt.Errorf("read %s: %w", p, syscall.EIO), raw: prefix, originalLength: 512}
	}

	recs := collectLoginHooks(t, testHooksModule([]string{pref}, nil, nil))
	files := recordsByKind(recs, kindFile)
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	d := files[0].Data
	if d["read_error"] == nil || d["plist_raw_base64"] != base64.StdEncoding.EncodeToString(prefix) || d["plist_raw_prefix_sha1"] != sha1Sum(prefix) ||
		d["plist_raw_original_length"] != int64(512) || d["plist_raw_truncated"] != true || d["evidence_partial"] != true {
		t.Fatalf("file record = %v, want read_error and the plist_raw prefix fields with evidence_partial", d)
	}
	if status := firstRecordByKind(t, recs, kindStatus); status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
}

// profiles stderr larger than 1 MiB is kept whole on the profiles_output
// record.
func TestLoginHooksLargeProfilesStderrKeptWhole(t *testing.T) {
	stderr := strings.Repeat("warning: padding\n", (1<<20)/17+1)
	m := newProfilesOnlyModule(func(context.Context) profilesCommandResult {
		return profilesCommandResult{Attempted: true, Stderr: stderr}
	})
	out := firstRecordByKind(t, collectLoginHooks(t, m), kindProfiles)
	if out.Data["profiles_command_stderr"] != strings.TrimSpace(stderr) {
		t.Fatalf("profiles_command_stderr = %d bytes, want all %d bytes", len(fmt.Sprint(out.Data["profiles_command_stderr"])), len(strings.TrimSpace(stderr)))
	}
}

// profiles stdout and stderr that are not valid UTF-8 go to the _base64
// fields with every byte. trimValidText trims only valid UTF-8 text, so the
// white space around invalid bytes stays.
func TestLoginHooksProfilesNonUTF8KeepsExactBase64(t *testing.T) {
	const stdout = " <plist>\xff\xfe</plist>\n"
	const stderr = "\tprofiles: bad \xff\xfe\n"
	if got := trimValidText(stdout); got != stdout {
		t.Fatalf("trimValidText(invalid) = %q, want %q", got, stdout)
	}
	if got := trimValidText("  ok \n"); got != "ok" {
		t.Fatalf("trimValidText(valid) = %q, want %q", got, "ok")
	}
	data := map[string]any{}
	addProfilesStatus(data, false, profilesCommandResult{Attempted: true, Stdout: stdout, Stderr: stderr})
	for field, raw := range map[string]string{"profiles_output_raw": stdout, "profiles_command_stderr": stderr} {
		if want := base64.StdEncoding.EncodeToString([]byte(raw)); data[field+"_base64"] != want {
			t.Errorf("%s_base64 = %#v, want %q", field, data[field+"_base64"], want)
		}
		if _, ok := data[field]; ok {
			t.Errorf("%s = %#v, want absent", field, data[field])
		}
	}
}
