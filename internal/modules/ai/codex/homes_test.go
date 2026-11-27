// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package codex

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

type dsclAccount struct {
	names []string
	uid   string
	homes []string
}

func dsclPlist(accounts ...dsclAccount) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><array>`)
	for _, a := range accounts {
		b.WriteString("<dict>")
		if len(a.homes) > 0 {
			b.WriteString("<key>dsAttrTypeStandard:NFSHomeDirectory</key><array>")
			for _, h := range a.homes {
				fmt.Fprintf(&b, "<string>%s</string>", h)
			}
			b.WriteString("</array>")
		}
		b.WriteString("<key>dsAttrTypeStandard:RecordName</key><array>")
		for _, n := range a.names {
			fmt.Fprintf(&b, "<string>%s</string>", n)
		}
		b.WriteString("</array>")
		fmt.Fprintf(&b, "<key>dsAttrTypeStandard:UniqueID</key><array><string>%s</string></array>", a.uid)
		b.WriteString("</dict>")
	}
	b.WriteString("</array></plist>")
	return b.String()
}

// discoveryFixture points every discovery seam at fixtures. dscl prints
// dsclOutput, or the command in failWith runs instead.
type discoveryFixture struct {
	usersDir string
	current  *user.User
	rootHome string
}

func newDiscoveryFixture(t *testing.T, dsclOutput string) *discoveryFixture {
	t.Helper()
	fx := &discoveryFixture{usersDir: evalTempDir(t), rootHome: filepath.Join(evalTempDir(t), "absent-root")}
	fx.current = &user.User{Uid: "501", Username: "john.doe", HomeDir: filepath.Join(fx.usersDir, "current-not-present")}
	outputFile := filepath.Join(evalTempDir(t), "dscl.plist")
	writeFile(t, outputFile, []byte(dsclOutput))
	fx.setDscl(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", outputFile) })

	oldUsers, oldCurrent, oldRoot := transcriptsUsersDir, transcriptsCurrentUser, transcriptsRootHome
	transcriptsUsersDir = fx.usersDir
	transcriptsCurrentUser = func() (*user.User, error) { return fx.current, nil }
	transcriptsRootHome = fx.rootHome
	t.Cleanup(func() {
		transcriptsUsersDir, transcriptsCurrentUser, transcriptsRootHome = oldUsers, oldCurrent, oldRoot
	})
	return fx
}

func (fx *discoveryFixture) setDscl(t *testing.T, build func(ctx context.Context) *exec.Cmd) {
	t.Helper()
	old := transcriptsDsclCommand
	transcriptsDsclCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name != "/usr/bin/dscl" || !reflect.DeepEqual(args, []string{"-plist", ".", "-readall", "/Users", "RecordName", "UniqueID", "NFSHomeDirectory"}) {
			t.Errorf("dscl command = %s %v", name, args)
		}
		return build(ctx)
	}
	t.Cleanup(func() { transcriptsDsclCommand = old })
}

func (fx *discoveryFixture) mkHome(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(fx.usersDir, name)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func homeNames(homes []transcriptsHome) map[string]string {
	out := map[string]string{}
	for _, h := range homes {
		out[h.path] = h.username
	}
	return out
}

func issueReasons(issues []homeIssue) []string {
	var out []string
	for _, issue := range issues {
		out = append(out, issue.reason)
	}
	sort.Strings(out)
	return out
}

func findIssue(issues []homeIssue, reason string) (homeIssue, bool) {
	for _, issue := range issues {
		if issue.reason == reason {
			return issue, true
		}
	}
	return homeIssue{}, false
}

func TestTranscriptsHomesMergeDirectoryServiceAndUsersDir(t *testing.T) {
	fx := newDiscoveryFixture(t, "")
	alice := fx.mkHome(t, "alice-dir")
	orphan := fx.mkHome(t, "orphan")
	writeFile(t, filepath.Join(fx.usersDir, ".localized"), nil)
	fx.mkHome(t, "Shared")
	writeFile(t, fx.rootHome+"/marker", nil) // root home exists but dscl has no record
	outputFile := filepath.Join(evalTempDir(t), "dscl.plist")
	writeFile(t, outputFile, []byte(dsclPlist(
		dsclAccount{names: []string{"alice", "alias"}, uid: "501", homes: []string{alice}},
		dsclAccount{names: []string{"_nobody"}, uid: "-2", homes: []string{"/var/empty"}},
		dsclAccount{names: []string{"nohome"}, uid: "300"},
		dsclAccount{names: []string{"relative"}, uid: "301", homes: []string{"relative/path"}},
		dsclAccount{names: []string{"gone"}, uid: "302", homes: []string{filepath.Join(fx.usersDir, "gone")}},
	)))
	fx.setDscl(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", outputFile) })

	homes, issues := discoverTranscriptsHomes(t.Context())
	got := homeNames(homes)
	want := map[string]string{alice: "alice", orphan: "", fx.rootHome: ""}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("homes = %v, want %v", got, want)
	}
	wantReasons := []string{"home_absent", "home_without_account", "home_without_account", "missing_home", "relative_home", "users_entry_not_directory", "users_shared", "var_empty_home"}
	if got := issueReasons(issues); !reflect.DeepEqual(got, wantReasons) {
		t.Errorf("issue reasons = %v, want %v", got, wantReasons)
	}
	for _, h := range homes {
		if h.path == alice && h.uid != 501 {
			t.Errorf("alice uid = %d", h.uid)
		}
	}
}

func TestTranscriptsHomesSharedHomeIsCollectedOnceForLowestUID(t *testing.T) {
	fx := newDiscoveryFixture(t, "")
	shared := fx.mkHome(t, "shared-home")
	outputFile := filepath.Join(evalTempDir(t), "dscl.plist")
	writeFile(t, outputFile, []byte(dsclPlist(
		dsclAccount{names: []string{"bob"}, uid: "502", homes: []string{shared}},
		dsclAccount{names: []string{"alice"}, uid: "501", homes: []string{shared, shared}},
	)))
	fx.setDscl(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", outputFile) })

	homes, issues := discoverTranscriptsHomes(t.Context())
	if got := homeNames(homes); !reflect.DeepEqual(got, map[string]string{shared: "alice"}) {
		t.Errorf("homes = %v", got)
	}
	issue, ok := findIssue(issues, "shared_home")
	if !ok || issue.account != "bob" || issue.home != shared {
		t.Fatalf("shared_home issue = %+v, found %v; issues %v", issue, ok, issues)
	}
	count := 0
	for _, i := range issues {
		if i.reason == "shared_home" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("got %d shared_home issues, want 1 (one record listing a home twice is not shared)", count)
	}
}

func TestTranscriptsHomesPrivateAliasIsOneHome(t *testing.T) {
	for in, want := range map[string]string{
		"/var/root":          "/private/var/root",
		"/private/var/root":  "/private/var/root",
		"/Users/alice":       "/Users/alice",
		"/tmp/x":             "/private/tmp/x",
		"/etc":               "/private/etc",
		"/varnish/not-alias": "/varnish/not-alias",
	} {
		if got := transcriptsHomeKey(in); got != want {
			t.Errorf("transcriptsHomeKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTranscriptsHomesDirectoryServiceFailuresFallBackToUsersDir(t *testing.T) {
	cases := []struct {
		name       string
		build      func(ctx context.Context) *exec.Cmd
		timeout    time.Duration
		wantReason string
	}{
		{"exec failure", func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/usr/bin/false") }, 0, "dscl_exec_failed"},
		{"stderr kept", func(ctx context.Context) *exec.Cmd {
			return exec.CommandContext(ctx, "/bin/sh", "-c", "echo dscl-stderr-text >&2; exit 3")
		}, 0, "dscl_exec_failed"},
		{"timeout", func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/sleep", "30") }, 100 * time.Millisecond, "dscl_deadline_exceeded"},
		{"not a plist", func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/echo", "not a plist") }, 0, "dscl_decode_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newDiscoveryFixture(t, "")
			fx.setDscl(t, tc.build)
			if tc.timeout > 0 {
				old := transcriptsDsclTimeout
				transcriptsDsclTimeout = tc.timeout
				t.Cleanup(func() { transcriptsDsclTimeout = old })
			}
			other := fx.mkHome(t, "other")
			current := fx.mkHome(t, "me")
			fx.current.HomeDir = current

			homes, issues := discoverTranscriptsHomes(t.Context())
			// Homes of /Users stay. Only the current user keeps an account name.
			if got := homeNames(homes); !reflect.DeepEqual(got, map[string]string{other: "", current: "john.doe"}) {
				t.Errorf("homes = %v", got)
			}
			issue, ok := findIssue(issues, tc.wantReason)
			if !ok {
				t.Fatalf("no %s issue in %v", tc.wantReason, issues)
			}
			if issue.parseError == "" {
				t.Error("the failed source has no error text")
			}
			if tc.name == "stderr kept" && !strings.Contains(issue.parseError, "dscl-stderr-text") {
				t.Errorf("error text = %q, want the dscl stderr", issue.parseError)
			}
			if _, bad := findIssue(issues, "home_without_account"); bad {
				t.Error("a home_without_account issue after a dscl failure")
			}
		})
	}
}

func TestTranscriptsHomesLargeDirectoryServiceOutputIsParsedWhole(t *testing.T) {
	fx := newDiscoveryFixture(t, "")
	alice := fx.mkHome(t, "alice")
	// The second record name makes the output larger than the old 8 MiB
	// limit.
	outputFile := filepath.Join(evalTempDir(t), "dscl.plist")
	writeFile(t, outputFile, []byte(dsclPlist(dsclAccount{names: []string{"alice", strings.Repeat("x", 9<<20)}, uid: "501", homes: []string{alice}})))
	fx.setDscl(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", outputFile) })

	homes, issues := discoverTranscriptsHomes(t.Context())
	for _, issue := range issues {
		if strings.HasPrefix(issue.reason, "dscl_") {
			t.Fatalf("issues = %v, want no dscl failure", issues)
		}
	}
	if got := homeNames(homes); !reflect.DeepEqual(got, map[string]string{alice: "alice"}) {
		t.Errorf("homes = %v, want the dscl home of alice", got)
	}
}

func TestTranscriptsHomesUsersDirFailureKeepsDirectoryServiceHomes(t *testing.T) {
	fx := newDiscoveryFixture(t, "")
	alice := fx.mkHome(t, "alice")
	outputFile := filepath.Join(evalTempDir(t), "dscl.plist")
	writeFile(t, outputFile, []byte(dsclPlist(dsclAccount{names: []string{"alice"}, uid: "501", homes: []string{alice}})))
	fx.setDscl(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", outputFile) })
	transcriptsUsersDir = filepath.Join(fx.usersDir, "missing")

	homes, issues := discoverTranscriptsHomes(t.Context())
	if got := homeNames(homes); !reflect.DeepEqual(got, map[string]string{alice: "alice"}) {
		t.Errorf("homes = %v", got)
	}
	issue, ok := findIssue(issues, "users_dir_unreadable")
	if !ok || issue.home != transcriptsUsersDir || issue.parseError == "" {
		t.Errorf("users_dir_unreadable issue = %+v, found %v", issue, ok)
	}
}

func TestTranscriptsHomesSymlinksAreIssuesNotHomes(t *testing.T) {
	fx := newDiscoveryFixture(t, "")
	target := evalTempDir(t)
	unlisted := filepath.Join(fx.usersDir, "unlisted-link")
	if err := os.Symlink(target, unlisted); err != nil {
		t.Fatal(err)
	}
	listedLink := filepath.Join(fx.usersDir, "listed-link")
	if err := os.Symlink(target, listedLink); err != nil {
		t.Fatal(err)
	}
	outputFile := filepath.Join(evalTempDir(t), "dscl.plist")
	writeFile(t, outputFile, []byte(dsclPlist(dsclAccount{names: []string{"carol"}, uid: "503", homes: []string{listedLink}})))
	fx.setDscl(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", outputFile) })

	homes, issues := discoverTranscriptsHomes(t.Context())
	if len(homes) != 0 {
		t.Errorf("homes = %v, want none", homes)
	}
	if got := issueReasons(issues); !reflect.DeepEqual(got, []string{"home_symlink", "unlisted_home_symlink"}) {
		t.Errorf("issue reasons = %v", got)
	}
}

func TestTranscriptsHomesRootHomeIsKeptWhenItExists(t *testing.T) {
	fx := newDiscoveryFixture(t, dsclPlist())
	if err := os.MkdirAll(fx.rootHome, 0o755); err != nil {
		t.Fatal(err)
	}
	homes, issues := discoverTranscriptsHomes(t.Context())
	if got := homeNames(homes); !reflect.DeepEqual(got, map[string]string{fx.rootHome: ""}) {
		t.Errorf("homes = %v", got)
	}
	if got := issueReasons(issues); !reflect.DeepEqual(got, []string{"home_without_account"}) {
		t.Errorf("issue reasons = %v", got)
	}
}

func TestTranscriptsHomesCancelledRunReportsNothing(t *testing.T) {
	newDiscoveryFixture(t, dsclPlist())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, issues := discoverTranscriptsHomes(ctx); len(issues) != 0 {
		t.Errorf("issues = %v, want none after cancellation", issues)
	}
}

func TestTranscriptsStatusRecordsHomeDiscovery(t *testing.T) {
	home := evalTempDir(t)
	old := transcriptsHomes
	t.Cleanup(func() { transcriptsHomes = old })
	transcriptsHomes = func(context.Context) ([]transcriptsHome, []homeIssue) {
		return []transcriptsHome{{path: home, username: "alice", uid: 501}}, []homeIssue{
			{reason: "missing_home", uidRaw: "300"},
			{reason: "var_empty_home", home: "/var/empty"},
			{reason: "relative_home", home: "x"},
			{reason: "home_absent", home: "/Users/gone"},
			{reason: "users_shared", home: "/Users/Shared"},
			{reason: "users_entry_not_directory", home: "/Users/.localized"},
			{reason: "shared_home", home: home, account: "bob"},
			{reason: "home_without_account", home: "/Users/orphan"},
			{reason: "dscl_exec_failed", parseError: "exit status 1"},
			{reason: "users_dir_unreadable", home: "/Users", parseError: "permission denied"},
			{reason: "home_symlink", home: "/Users/link"},
		}
	}

	recs := collectAll(t)
	status := statusData(t, recs)
	wantCounter(t, status, "accounts_excluded", 4)
	wantCounter(t, status, "homes_excluded", 2)
	wantCounter(t, status, "homes_count", 1)
	errs := byKind(recs, collection.ErrorRecordKind)
	sources := map[string]types.Record{}
	for _, rec := range errs {
		sources[rec.Data["source"].(string)] = rec
	}
	if len(errs) != 2 || sources["dscl"].Data["error"] != "exec: exit status 1" || sources["/Users"].Data["path"] != "/Users" {
		t.Errorf("collection_error records = %v", errs)
	}
	var kinds []string
	for _, issue := range status["source_issues"].([]map[string]any) {
		kinds = append(kinds, issue["kind"].(string))
	}
	sort.Strings(kinds)
	if want := []string{"home_symlink", "home_without_account", "shared_home"}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("issue kinds = %v, want %v", kinds, want)
	}
	for _, issue := range status["source_issues"].([]map[string]any) {
		if issue["kind"] == "shared_home" && issue["account"] != "bob" {
			t.Errorf("shared_home issue = %v", issue)
		}
	}
	if !isPartial(status) {
		t.Error("a failed source and a lost home must make the run partial")
	}
}

func TestTranscriptsSharedHomeAndAccountlessHomeAreNotPartial(t *testing.T) {
	home := evalTempDir(t)
	old := transcriptsHomes
	t.Cleanup(func() { transcriptsHomes = old })
	transcriptsHomes = func(context.Context) ([]transcriptsHome, []homeIssue) {
		return []transcriptsHome{{path: home}}, []homeIssue{
			{reason: "shared_home", home: home, account: "bob"},
			{reason: "home_without_account", home: home},
		}
	}
	recs := collectAll(t)
	status := statusData(t, recs)
	if isPartial(status) {
		t.Errorf("shared_home and home_without_account make the run partial: %#v", status)
	}
	if recs[len(recs)-1].Username != "" {
		t.Errorf("status username = %q, want empty", recs[len(recs)-1].Username)
	}
	if got := status["source_issue_count"]; got != 2 {
		t.Errorf("source_issue_count = %v, want 2", got)
	}
}

func TestTranscriptsRecordForAccountlessHomeHasEmptyUsername(t *testing.T) {
	home := evalTempDir(t)
	useHomes(t, transcriptsHome{path: home})
	writeLines(t, rolloutPath(home), sessionMeta)
	recs := collectAll(t)
	entries := byKind(recs, "transcript_entry")
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	for _, rec := range recs {
		if rec.Username != "" {
			t.Errorf("%v username = %q, want empty", rec.Data["record_kind"], rec.Username)
		}
	}
}
