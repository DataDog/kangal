// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"howett.net/plist"
)

func TestEmitLaunchdRecordUsesSharedArtifactEnrichment(t *testing.T) {
	dir := t.TempDir()
	binaryRaw := []byte("launchd test binary")
	binaryPath := filepath.Join(dir, "custom-tool")
	if err := os.WriteFile(binaryPath, binaryRaw, 0o755); err != nil {
		t.Fatalf("write test binary: %v", err)
	}
	plistPath := filepath.Join(dir, "com.example.custom.plist")
	file, err := os.Create(plistPath) // #nosec G304 -- the test controls the temporary path.
	if err != nil {
		t.Fatalf("create test plist: %v", err)
	}
	if err := plist.NewEncoder(file).Encode(map[string]any{
		"Label":     "com.example.custom",
		"Program":   binaryPath,
		"RunAtLoad": false,
	}); err != nil {
		_ = file.Close()
		t.Fatalf("encode test plist: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close test plist: %v", err)
	}

	sha1Handle := &systemTestSHA1Handle{}
	signingErr := errors.New("partial signing evidence")
	codeSignHandle := &systemTestCodeSignHandle{
		FileResult: collection.CodeSignResult{
			Signed:     true,
			Identifier: "com.example.custom",
			TeamID:     "TEAM123456",
			Source:     "codesign",
		},
		FileErr: signingErr,
	}
	notarizationErr := errors.New("partial notarization evidence")
	notarizationHandle := &systemTestNotarizationHandle{
		FileResult: collection.NotarizationResult{
			Notarized: true,
			Source:    "Notarized Developer ID",
		},
		FileErr: notarizationErr,
	}

	var records []types.Record
	err = emitLaunchdRecord(
		t.Context(),
		plistPath,
		launchdTarget{Kind: launchdAgent, Domain: "system"},
		launchdOverrides{disabled: make(map[string]struct{})},
		sha1Handle,
		codeSignHandle,
		notarizationHandle,
		resolveStatusWithLaunchctl,
		func(record types.Record) error {
			records = append(records, record)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("emitLaunchdRecord() error = %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	canonicalBinaryPath := canonicalPath(binaryPath)
	if !reflect.DeepEqual(sha1Handle.ObserveCalls, []string{canonicalBinaryPath}) {
		t.Fatalf("SHA-1 observe calls = %#v, want [%q]", sha1Handle.ObserveCalls, canonicalBinaryPath)
	}
	if len(sha1Handle.DigestCalls) != 1 ||
		!reflect.DeepEqual(codeSignHandle.FileCalls, sha1Handle.DigestCalls) ||
		!reflect.DeepEqual(notarizationHandle.FileCalls, sha1Handle.DigestCalls) {
		t.Fatalf(
			"digest/code-sign/notarization references = %#v/%#v/%#v, want one shared observed reference",
			sha1Handle.DigestCalls,
			codeSignHandle.FileCalls,
			notarizationHandle.FileCalls,
		)
	}
	if !reflect.DeepEqual(notarizationHandle.FileKinds, []collection.NotarizationAssessment{collection.NotarizationAssessmentExecute}) {
		t.Fatalf("notarization kinds = %#v, want execute", notarizationHandle.FileKinds)
	}

	binary, ok := records[0].Data["binary"].(map[string]any)
	if !ok {
		t.Fatalf("binary = %#v, want map", records[0].Data["binary"])
	}
	for _, key := range []string{"size", "sha1"} {
		if value, ok := binary[key]; ok {
			t.Errorf("binary[%q] = %v, want the key only in binary_file", key, value)
		}
	}
	binaryFile, ok := records[0].Data["binary_file"].(map[string]any)
	if !ok {
		t.Fatalf("binary_file = %#v, want the file metadata object", records[0].Data["binary_file"])
	}
	assertSystemFileObjectKeys(t, "binary_file", binaryFile, "sha1")
	if binaryFile["sha1"] != sha1Sum(binaryRaw) || binaryFile["source"] != "fstat" || binaryFile["path"] != canonicalBinaryPath || binaryFile["logical_size"] != int64(len(binaryRaw)) {
		t.Errorf("binary_file = %#v, want the fstat object of %s with its SHA-1 and size", binaryFile, canonicalBinaryPath)
	}
	signing, ok := binary["signing"].(map[string]any)
	if !ok {
		t.Fatalf("signing = %#v, want map", binary["signing"])
	}
	if signing["signed"] != true || signing["identifier"] != "com.example.custom" || signing["team_id"] != "TEAM123456" || signing["error"] != signingErr.Error() {
		t.Errorf("signing = %#v, want partial signed evidence and visible error", signing)
	}
	notarization, ok := binary["notarization"].(map[string]any)
	if !ok {
		t.Fatalf("notarization = %#v, want map", binary["notarization"])
	}
	if notarization["notarized"] != true || notarization["source"] != "Notarized Developer ID" || notarization["error"] != notarizationErr.Error() {
		t.Errorf("notarization = %#v, want partial notarized evidence and visible error", notarization)
	}
}

func TestEmitLaunchdRecordReturnsCancellationFromEnrichment(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "custom-tool")
	if err := os.WriteFile(binaryPath, []byte("launchd test binary"), 0o755); err != nil {
		t.Fatalf("write test binary: %v", err)
	}
	plistPath := filepath.Join(dir, "com.example.custom.plist")
	file, err := os.Create(plistPath) // #nosec G304 -- the test controls the temporary path.
	if err != nil {
		t.Fatalf("create test plist: %v", err)
	}
	if err := plist.NewEncoder(file).Encode(map[string]any{
		"Label":   "com.example.custom",
		"Program": binaryPath,
	}); err != nil {
		_ = file.Close()
		t.Fatalf("encode test plist: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close test plist: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	emitted := false
	err = emitLaunchdRecord(
		ctx,
		plistPath,
		launchdTarget{Kind: launchdAgent, Domain: "system"},
		launchdOverrides{disabled: make(map[string]struct{})},
		&systemTestSHA1Handle{},
		&systemTestCodeSignHandle{},
		&systemTestNotarizationHandle{},
		resolveStatusWithLaunchctl,
		func(types.Record) error {
			emitted = true
			return nil
		},
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("emitLaunchdRecord() error = %v, want context cancellation", err)
	}
	if emitted {
		t.Fatal("emitLaunchdRecord() emitted a record after cancellation")
	}
}

func TestEmitLaunchdRecordAssessesContainingBundle(t *testing.T) {
	root := t.TempDir()
	bundlePath := filepath.Join(root, "Example.app")
	binaryPath := filepath.Join(bundlePath, "Contents", "MacOS", "example")
	if err := os.MkdirAll(filepath.Dir(binaryPath), 0o755); err != nil {
		t.Fatalf("create bundle executable directory: %v", err)
	}
	if err := os.WriteFile(binaryPath, []byte("launchd test binary"), 0o755); err != nil {
		t.Fatalf("write test binary: %v", err)
	}
	plistPath := filepath.Join(root, "com.example.bundle.plist")
	file, err := os.Create(plistPath) // #nosec G304 -- the test controls the temporary path.
	if err != nil {
		t.Fatalf("create test plist: %v", err)
	}
	if err := plist.NewEncoder(file).Encode(map[string]any{
		"Label":     "com.example.bundle",
		"Program":   binaryPath,
		"RunAtLoad": false,
	}); err != nil {
		_ = file.Close()
		t.Fatalf("encode test plist: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close test plist: %v", err)
	}

	notarizationHandle := &systemTestNotarizationHandle{
		BundleResult: collection.NotarizationResult{
			Notarized:        true,
			AssessmentStatus: "notarized",
			Source:           "Notarized Developer ID",
		},
	}
	var records []types.Record
	err = emitLaunchdRecord(
		t.Context(),
		plistPath,
		launchdTarget{Kind: launchdAgent, Domain: "gui/501", UID: 501},
		launchdOverrides{disabled: make(map[string]struct{})},
		&systemTestSHA1Handle{},
		&systemTestCodeSignHandle{},
		notarizationHandle,
		resolveStatusWithLaunchctl,
		func(record types.Record) error {
			records = append(records, record)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("emitLaunchdRecord() error = %v", err)
	}
	canonicalBundle := canonicalPath(bundlePath)
	if !reflect.DeepEqual(notarizationHandle.BundleCalls, []string{canonicalBundle}) || len(notarizationHandle.FileCalls) != 0 {
		t.Fatalf("notarization calls = bundle %#v, file %#v; want bundle %q only", notarizationHandle.BundleCalls, notarizationHandle.FileCalls, canonicalBundle)
	}
	binary := records[0].Data["binary"].(map[string]any)
	notarization := binary["notarization"].(map[string]any)
	if notarization["notarized"] != true || notarization["assessment_target"] != canonicalBundle {
		t.Fatalf("notarization = %#v, want determinate bundle assessment", notarization)
	}
}

func TestNotarizationInfoOmitsBooleanForIndeterminateResults(t *testing.T) {
	for _, status := range []string{"unsupported_target", "assessment_error", "indeterminate"} {
		t.Run(status, func(t *testing.T) {
			result := notarizationInfo{
				AssessmentStatus: status,
				AssessmentTarget: "/tmp/example",
				Error:            "diagnostic",
			}.toMap()
			if _, ok := result["notarized"]; ok {
				t.Fatalf("notarized = %v, want field absent for %s", result["notarized"], status)
			}
			if result["error"] != "diagnostic" {
				t.Fatalf("error = %v, want diagnostic", result["error"])
			}
		})
	}

	confirmed := notarizationInfo{AssessmentStatus: "not_notarized"}.toMap()
	if confirmed["notarized"] != false {
		t.Fatalf("confirmed rejection = %#v, want notarized false", confirmed)
	}
}

func TestBuildBinaryInfoObservationFailureDoesNotReportNotarizedFalse(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing-tool")
	info, err := buildBinaryInfo(
		t.Context(),
		missingPath,
		&systemTestSHA1Handle{},
		&systemTestCodeSignHandle{},
		&systemTestNotarizationHandle{},
		true,
	)
	if err != nil {
		t.Fatalf("buildBinaryInfo() error = %v", err)
	}
	notarization := info.toMap()["notarization"].(map[string]any)
	if notarization["assessment_status"] != "assessment_error" || notarization["error"] == "" {
		t.Fatalf("notarization = %#v, want assessment_error with diagnostic", notarization)
	}
	if _, ok := notarization["notarized"]; ok {
		t.Fatalf("notarization = %#v, notarized must be absent without an assessment", notarization)
	}
}

func TestResolveTargetsUsesLaunchItemDomains(t *testing.T) {
	oldGUIUID := activeGUIUserUID
	oldAgentDirs := launchdAgentDirs
	oldDaemonDirs := launchdDaemonDirs
	activeGUIUserUID = func() uint64 { return 501 }
	launchdAgentDirs = func() []string { return []string{"/Library/LaunchAgents"} }
	launchdDaemonDirs = func() []string { return []string{"/Library/LaunchDaemons"} }
	t.Cleanup(func() {
		activeGUIUserUID = oldGUIUID
		launchdAgentDirs = oldAgentDirs
		launchdDaemonDirs = oldDaemonDirs
	})

	targets := resolveTargets([]userHome{{Home: "/Users/alice", UID: 502}})
	want := map[string]string{
		"/Library/LaunchDaemons":            "system",
		"/Library/LaunchAgents":             "gui/501",
		"/Users/alice/Library/LaunchAgents": "gui/502",
	}
	if len(targets) != len(want) {
		t.Fatalf("targets = %#v, want %d entries", targets, len(want))
	}
	for _, target := range targets {
		if domain, ok := want[target.Dir]; !ok {
			t.Errorf("unexpected target: %#v", target)
		} else if target.Domain != domain {
			t.Errorf("target %q domain = %q, want %q", target.Dir, target.Domain, domain)
		}
	}
}

func TestResolveTargetsWithoutGUIUserDoesNotUseSystemForLaunchAgents(t *testing.T) {
	oldGUIUID := activeGUIUserUID
	oldAgentDirs := launchdAgentDirs
	oldDaemonDirs := launchdDaemonDirs
	activeGUIUserUID = func() uint64 { return 0 }
	launchdAgentDirs = func() []string { return []string{"/Library/LaunchAgents"} }
	launchdDaemonDirs = func() []string { return []string{"/Library/LaunchDaemons"} }
	t.Cleanup(func() {
		activeGUIUserUID = oldGUIUID
		launchdAgentDirs = oldAgentDirs
		launchdDaemonDirs = oldDaemonDirs
	})

	for _, target := range resolveTargets(nil) {
		if target.Kind == launchdAgent && target.Domain != "" {
			t.Errorf("LaunchAgent domain = %q, want no domain", target.Domain)
		}
	}
}

func TestResolveStatusWithoutGUIUserIsNotChecked(t *testing.T) {
	oldCommand := launchctlCommand
	called := false
	launchctlCommand = func(context.Context, ...string) *exec.Cmd {
		called = true
		return exec.Command("/usr/bin/true")
	}
	t.Cleanup(func() { launchctlCommand = oldCommand })

	status := resolveStatusWithLaunchctl(t.Context(), "com.example.agent", launchdAgent, 0, "").toMap()
	if called {
		t.Fatal("launchctl was called without a valid GUI/user domain")
	}
	if status["check_status"] != "not_checked" || status["checked"] != false {
		t.Fatalf("status = %#v, want explicit not_checked state", status)
	}
	if _, ok := status["loaded"]; ok {
		t.Fatalf("status = %#v, loaded must be absent when status was not checked", status)
	}
}

func TestResolveStatusUsesLaunchItemDomain(t *testing.T) {
	tests := []struct {
		name       string
		kind       launchdKind
		uid        uint64
		domain     string
		wantTarget string
	}{
		{name: "system LaunchDaemon", kind: launchdDaemon, domain: "system", wantTarget: "system/com.example.item"},
		{name: "global LaunchAgent", kind: launchdAgent, uid: 501, wantTarget: "gui/501/com.example.item"},
		{name: "user LaunchAgent", kind: launchdAgent, uid: 502, domain: "gui/502", wantTarget: "gui/502/com.example.item"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			oldCommand := launchctlCommand
			var args []string
			launchctlCommand = func(ctx context.Context, commandArgs ...string) *exec.Cmd {
				args = append([]string(nil), commandArgs...)
				return exec.CommandContext(ctx, "/usr/bin/printf", "state = running\n")
			}
			t.Cleanup(func() { launchctlCommand = oldCommand })

			status := resolveStatusWithLaunchctl(t.Context(), "com.example.item", test.kind, test.uid, test.domain).toMap()
			if len(args) != 2 || args[0] != "print" || args[1] != test.wantTarget {
				t.Fatalf("launchctl args = %q, want [print %s]", args, test.wantTarget)
			}
			if status["checked"] != true || status["loaded"] != true {
				t.Fatalf("status = %#v, want checked and loaded", status)
			}
		})
	}
}

func TestResolveStatusChecksDomainBeforeReportingNotLoaded(t *testing.T) {
	tests := []struct {
		name              string
		domainAvailable   bool
		wantCheckStatus   string
		wantLoadedPresent bool
	}{
		{name: "available domain", domainAvailable: true, wantCheckStatus: "checked", wantLoadedPresent: true},
		{name: "unavailable domain", domainAvailable: false, wantCheckStatus: "not_checked", wantLoadedPresent: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			oldCommand := launchctlCommand
			var calls [][]string
			launchctlCommand = func(ctx context.Context, args ...string) *exec.Cmd {
				calls = append(calls, append([]string(nil), args...))
				if len(args) == 2 && args[1] != "gui/501" {
					return exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'Could not find service'; exit 1")
				}
				if test.domainAvailable {
					return exec.CommandContext(ctx, "/usr/bin/printf", "domain = gui/501\n")
				}
				return exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'Could not find domain'; exit 1")
			}
			t.Cleanup(func() { launchctlCommand = oldCommand })

			status := resolveStatusWithLaunchctl(t.Context(), "com.example.agent", launchdAgent, 501, "gui/501").toMap()
			if len(calls) != 2 || len(calls[1]) != 2 || calls[1][0] != "print" || calls[1][1] != "gui/501" {
				t.Fatalf("launchctl calls = %#v, want service query followed by domain query", calls)
			}
			if status["check_status"] != test.wantCheckStatus {
				t.Fatalf("check_status = %v, want %s", status["check_status"], test.wantCheckStatus)
			}
			_, loadedPresent := status["loaded"]
			if loadedPresent != test.wantLoadedPresent {
				t.Fatalf("loaded present = %v, want %v; status = %#v", loadedPresent, test.wantLoadedPresent, status)
			}
			if loadedPresent && status["loaded"] != false {
				t.Fatalf("loaded = %v, want false", status["loaded"])
			}
		})
	}
}

func TestLaunchctlStatusResolverCachesDomainChecksPerRun(t *testing.T) {
	oldCommand := launchctlCommand
	domainChecks := 0
	systemDomainChecks := 0
	launchctlCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		if len(args) == 2 && args[1] == "gui/501" {
			domainChecks++
			return exec.CommandContext(ctx, "/usr/bin/printf", "domain = gui/501\n")
		}
		if len(args) == 2 && args[1] == "system" {
			systemDomainChecks++
			return exec.CommandContext(ctx, "/usr/bin/printf", "domain = system\n")
		}
		return exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'Could not find service'; exit 1")
	}
	t.Cleanup(func() { launchctlCommand = oldCommand })

	resolver := newLaunchctlStatusResolver()
	for _, label := range []string{"com.example.one", "com.example.two"} {
		status := resolver(t.Context(), label, launchdAgent, 501, "gui/501").toMap()
		if status["checked"] != true || status["loaded"] != false {
			t.Fatalf("status for %s = %#v, want checked and not loaded", label, status)
		}
	}
	if domainChecks != 1 {
		t.Fatalf("domain checks = %d, want 1 per collection resolver", domainChecks)
	}
	status := resolver(t.Context(), "com.example.daemon", launchdDaemon, 0, "system").toMap()
	if status["checked"] != true || status["loaded"] != false {
		t.Fatalf("daemon status = %#v, want checked and not loaded", status)
	}
	if domainChecks != 1 || systemDomainChecks != 0 {
		t.Fatalf("domain checks = gui:%d system:%d after daemon query, want gui:1 system:0", domainChecks, systemDomainChecks)
	}
}

func TestLaunchctlScopeUnavailableOutputIsNotChecked(t *testing.T) {
	oldCommand := launchctlCommand
	launchctlCommand = func(ctx context.Context, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'Could not find domain for user gui: 501'; exit 1")
	}
	t.Cleanup(func() { launchctlCommand = oldCommand })

	status := resolveStatusWithLaunchctl(t.Context(), "com.example.agent", launchdAgent, 501, "gui/501").toMap()
	if status["check_status"] != "not_checked" || !strings.Contains(status["error"].(string), "Could not find domain") {
		t.Fatalf("status = %#v, want not_checked with diagnostic", status)
	}
	if _, ok := status["loaded"]; ok {
		t.Fatalf("status = %#v, loaded must be absent", status)
	}
}

// stubHomeLstat makes every directory-service home look like a real
// directory, except the absent ones, so parse fixtures never stat host paths.
func stubHomeLstat(t *testing.T, absent ...string) {
	t.Helper()
	dir, err := os.Lstat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := homeDiscoveryLstat
	t.Cleanup(func() { homeDiscoveryLstat = old })
	homeDiscoveryLstat = func(path string) (os.FileInfo, error) {
		if slices.Contains(absent, path) {
			return nil, &fs.PathError{Op: "lstat", Path: path, Err: syscall.ENOENT}
		}
		return dir, nil
	}
}

func sortIssues(issues []dsclDiscoveryIssue) []dsclDiscoveryIssue {
	sort.Slice(issues, func(i, j int) bool { return issues[i].Home+issues[i].Reason < issues[j].Home+issues[j].Reason })
	return issues
}

func ownerUID(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(fi.Sys().(*syscall.Stat_t).Uid)
}

func TestDsclRecords(t *testing.T) {
	stubHomeLstat(t)
	// The plain `dscl -list` form omits NFSHomeDirectory for records that
	// do not publish it as a listable attribute. -readall -plist returns
	// complete records including aliased names and service accounts.
	out := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/Users/alice</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>alice</string><string>alice-alias</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>1001</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/var/virusmails</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>_amavisd</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>83</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>nohome</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>1002</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/var/root</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>root</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>0</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/Users/baduid</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>baduid</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>not-a-number</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/var/empty</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>nobody</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>-2</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/private/var/empty</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>_service</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>248</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/Users/mobile</string></array>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>mobile</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>-1234567</string></array>
	</dict>
</array>
</plist>`)
	homes, issues := parseDsclUsers(out)
	// A UID range is not an ACQ-6 non-home case: the service account with
	// a real home is a home. dscl prints Darwin's 32-bit uid_t signed, so a
	// negative UniqueID is a valid UID. The account name is the first
	// RecordName value.
	wantHomes := []userHome{
		{Home: "/Users/alice", UID: 1001, Username: "alice"},
		{Home: "/var/virusmails", UID: 83, Username: "_amavisd"},
		{Home: "/var/root", UID: 0, Username: "root"},
		{Home: "/Users/mobile", UID: 4293732729, Username: "mobile"},
	}
	if !reflect.DeepEqual(homes, wantHomes) {
		t.Errorf("homes = %+v, want %+v", homes, wantHomes)
	}
	// The account without a home and /var/empty in either spelling are
	// accounts_skipped cases; the known home with an unusable UID loses
	// evidence.
	wantIssues := []dsclDiscoveryIssue{
		{UIDRaw: "1002", Reason: "missing_home"},
		{Home: "/Users/baduid", UIDRaw: "not-a-number", Reason: "unusable_uid", ParseError: "invalid syntax"},
		{Home: "/var/empty", UIDRaw: "-2", Reason: "var_empty_home"},
		{Home: "/private/var/empty", UIDRaw: "248", Reason: "var_empty_home"},
	}
	if !reflect.DeepEqual(issues, wantIssues) {
		t.Errorf("issues = %+v, want %+v", issues, wantIssues)
	}
}

// The no-follow Lstat decides whether a plausibly-local published home is
// one (ACQ-6). A home that is not plausibly local is kept with no Lstat: a
// network home can block in it beyond cancellation (D3).
func TestParseDsclUsersHomeLstat(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "dir")
	link := filepath.Join(base, "link")
	file := filepath.Join(base, "file")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Local paths map onto the fixture entries; any other Lstat fails the test.
	fixture := map[string]string{"/Users/dir": dir, "/Users/link": link, "/var/root": file, "/Users/absent": filepath.Join(base, "absent")}
	old := homeDiscoveryLstat
	t.Cleanup(func() { homeDiscoveryLstat = old })
	homeDiscoveryLstat = func(path string) (os.FileInfo, error) {
		local, ok := fixture[path]
		if !ok {
			t.Errorf("Lstat(%q) on a home that is not plausibly local", path)
			return nil, fs.ErrPermission
		}
		return os.Lstat(local)
	}
	out, err := plist.Marshal([]map[string]any{{
		"dsAttrTypeStandard:RecordName":       []string{"alice"},
		"dsAttrTypeStandard:UniqueID":         []string{"501"},
		"dsAttrTypeStandard:NFSHomeDirectory": []string{"/Users/dir", "/Users/link", "/var/root", "/Users/absent", "/Network/Servers/srv/alice", dir},
	}}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	homes, issues := parseDsclUsers(out)
	if want := []userHome{
		{Home: "/Users/dir", UID: 501, Username: "alice"},
		{Home: "/Network/Servers/srv/alice", UID: 501, Username: "alice"},
		{Home: dir, UID: 501, Username: "alice"},
	}; !reflect.DeepEqual(homes, want) {
		t.Errorf("homes = %+v, want %+v", homes, want)
	}
	want := []dsclDiscoveryIssue{
		{Home: "/Users/link", UIDRaw: "501", Reason: "home_symlink"},
		{Home: "/var/root", UIDRaw: "501", Reason: "home_not_directory"},
		{Home: "/Users/absent", UIDRaw: "501", Reason: "home_absent"},
	}
	if !reflect.DeepEqual(issues, want) {
		t.Errorf("issues = %+v, want %+v", issues, want)
	}
}

func TestDsclDecodeOutcomes(t *testing.T) {
	empty, err := plist.Marshal([]map[string]any{}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		out        []byte
		wantReason string
	}{
		{"valid empty", empty, ""},
		{"malformed", []byte("not a directory-service plist"), "dscl_decode_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			homes, issues := parseDsclUsers(tc.out)
			if len(homes) != 0 {
				t.Fatalf("homes = %v, want none", homes)
			}
			if tc.wantReason == "" {
				if len(issues) != 0 {
					t.Errorf("successful empty enumeration has failure issues: %+v", issues)
				}
				return
			}
			if len(issues) != 1 || issues[0].Reason != tc.wantReason || issues[0].ParseError == "" {
				t.Fatalf("issues = %+v, want durable %s with decoder cause", issues, tc.wantReason)
			}
			var records []map[string]any
			_, decodeErr := plist.Unmarshal(tc.out, &records)
			if issues[0].ParseError != decodeErr.Error() {
				t.Errorf("decoder cause = %q, want %q", issues[0].ParseError, decodeErr)
			}
		})
	}
}

func TestDsclCommandOutcomes(t *testing.T) {
	oldCommand := homeDiscoveryCommand
	t.Cleanup(func() { homeDiscoveryCommand = oldCommand })
	empty, err := plist.Marshal([]map[string]any{}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := plist.Marshal([]map[string]any{{
		"dsAttrTypeStandard:UniqueID":         []string{"501"},
		"dsAttrTypeStandard:NFSHomeDirectory": []string{filepath.Join(t.TempDir(), "partial-account")},
	}}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, output, stderr, exit, reason, cause string
		deadline, parentDeadline, cancelled       bool
	}{
		{name: "valid empty", output: string(empty), exit: "0"},
		{name: "malformed plist", output: "not a plist", exit: "0", reason: "dscl_decode_failed", cause: "plist:"},
		{name: "execution failure", exit: "23", reason: "dscl_exec_failed", cause: "exit status 23"},
		{name: "execution failure with stderr", stderr: "DS Error: -14136 (eDSRecordNotFound)\n", exit: "23", reason: "dscl_exec_failed", cause: `exit status 23; stderr: "DS Error: -14136 (eDSRecordNotFound)"`},
		{name: "failed partial stdout", output: string(partial), exit: "23", reason: "dscl_exec_failed", cause: "exit status 23"},
		{name: "long stderr", stderr: strings.Repeat("E", 100000), exit: "23", reason: "dscl_exec_failed", cause: `exit status 23; stderr: "` + strings.Repeat("E", 100000) + `"`},
		{name: "non-UTF-8 stderr", stderr: "DS\xff\xfe", exit: "23", reason: "dscl_exec_failed", cause: "exit status 23; stderr_base64: RFP//g=="},
		{name: "dscl deadline", exit: "0", deadline: true, reason: "dscl_deadline_exceeded", cause: context.DeadlineExceeded.Error()},
		// A done run context is a cancellation, never a dscl failure.
		{name: "parent deadline", exit: "0", parentDeadline: true},
		{name: "parent cancellation cause", exit: "0", cancelled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			homeDiscoveryCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != "/usr/bin/dscl" || !reflect.DeepEqual(args, []string{"-plist", ".", "-readall", "/Users", "RecordName", "UniqueID", "NFSHomeDirectory"}) {
					t.Fatalf("unexpected command %q %v", name, args)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("command lacks a deadline")
				}
				// Only fixture bytes go to the shell, as positional arguments.
				return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1"; printf '%s' "$3" >&2; exit "$2"`, "dscl-fixture", tc.output, tc.exit, tc.stderr)
			}
			ctx := t.Context()
			switch {
			case tc.deadline:
				oldTimeout := homeDiscoveryTimeout
				t.Cleanup(func() { homeDiscoveryTimeout = oldTimeout })
				homeDiscoveryTimeout = time.Nanosecond
			case tc.parentDeadline:
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case tc.cancelled:
				var cancel context.CancelCauseFunc
				ctx, cancel = context.WithCancelCause(ctx)
				cancel(errors.New("fixture cancellation cause"))
			}
			homes, issues := dsclUsersDetailed(ctx)
			if len(homes) != 0 {
				t.Fatalf("incomplete/empty query supplied homes: %v", homes)
			}
			if tc.reason == "" {
				if len(issues) != 0 {
					t.Fatalf("issues = %+v, want none", issues)
				}
			} else if len(issues) != 1 || issues[0].Reason != tc.reason || !strings.Contains(issues[0].ParseError, tc.cause) {
				t.Fatalf("issues = %+v, want %s with cause %q", issues, tc.reason, tc.cause)
			}
			if tc.deadline && issues[0].ParseError != tc.cause {
				t.Errorf("deadline cause = %q, want exactly %q without duplication", issues[0].ParseError, tc.cause)
			}
			if tc.parentDeadline || tc.cancelled {
				// A cancelled union reports no home as home_without_account:
				// the directory service did not answer.
				setHomeDiscoveryFixture(t, nil, nil, func() []userHome { return []userHome{{Home: t.TempDir(), UID: 0}} })
				if _, got := userHomes(ctx); len(got) != 0 {
					t.Errorf("cancelled union issues = %+v, want none", got)
				}
				return
			}

			// The union keeps the failure and still returns the filesystem
			// homes, each with Username "". A failed directory service
			// leaves no home_without_account issue (ACQ-6).
			home := t.TempDir()
			setHomeDiscoveryFixture(t, homes, issues, func() []userHome {
				return []userHome{{Home: home, UID: 0}}
			})
			gotHomes, gotIssues := userHomes(t.Context())
			if want := []userHome{{Home: home, UID: 0}}; !reflect.DeepEqual(gotHomes, want) {
				t.Fatalf("union homes = %+v, want %+v", gotHomes, want)
			}
			wantIssues := slices.Clone(issues)
			if tc.reason == "" {
				wantIssues = []dsclDiscoveryIssue{{Home: home, UIDRaw: "0", Reason: "home_without_account"}}
			}
			if !reflect.DeepEqual(gotIssues, wantIssues) {
				t.Errorf("union issues = %+v, want %+v", gotIssues, wantIssues)
			}
			failures := homeDiscoveryFailures(gotIssues)
			if tc.reason == "" && len(failures) != 0 {
				t.Errorf("failures = %v, want none", failures)
			}
			if tc.reason != "" && !reflect.DeepEqual(failures, map[string]dsclDiscoveryIssue{"dscl": issues[0]}) {
				t.Errorf("failures = %v, want the dscl issue %+v", failures, issues[0])
			}
		})
	}
}

// Home discovery seams are process-wide: these tests must remain sequential.
func setHomeDiscoveryFixture(t *testing.T, homes []userHome, issues []dsclDiscoveryIssue, fallback func() []userHome) {
	t.Helper()
	oldDscl, oldFallback, oldUsersDir := homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir
	t.Cleanup(func() {
		homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir = oldDscl, oldFallback, oldUsersDir
	})
	homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return homes, issues }
	homeDiscoveryFallback = func() ([]userHome, []dsclDiscoveryIssue) {
		if fallback == nil {
			return nil, nil
		}
		return fallback(), nil
	}
	homeDiscoveryUsersDir = t.TempDir()
}

// failUsersDirListing makes the /Users listing fail with err through its
// real seam, as in production. Call it after setHomeDiscoveryFixture.
func failUsersDirListing(t *testing.T, err error) {
	t.Helper()
	oldDir, oldReadDir := homeDiscoveryUsersDir, homeDiscoveryReadDir
	t.Cleanup(func() { homeDiscoveryUsersDir, homeDiscoveryReadDir = oldDir, oldReadDir })
	homeDiscoveryUsersDir = "/Users"
	homeDiscoveryReadDir = func(string) ([]os.DirEntry, error) { return nil, err }
}

// The users directory listing is classified per ACQ-6, with no link
// followed and no home that the directory service published found again.
func TestUserHomesUsersDirEntries(t *testing.T) {
	t.Run("directory-service home with an unusable UID", func(t *testing.T) {
		setHomeDiscoveryFixture(t, nil, nil, nil)
		alice := filepath.Join(homeDiscoveryUsersDir, "alice")
		bad := filepath.Join(homeDiscoveryUsersDir, "bad")
		for _, dir := range []string{alice, bad} {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		published := []dsclDiscoveryIssue{{Home: bad, UIDRaw: "not-a-uid", Reason: "unusable_uid"}}
		homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
			return []userHome{{Home: alice, UID: 501, Username: "alice"}}, published
		}
		homes, issues := userHomes(t.Context())
		if want := []userHome{{Home: alice, UID: 501, Username: "alice"}}; !reflect.DeepEqual(homes, want) {
			t.Fatalf("homes = %+v, want %+v", homes, want)
		}
		if !reflect.DeepEqual(issues, published) {
			t.Fatalf("issues = %+v, want only the directory-service issue %+v", issues, published)
		}
	})
	t.Run("entries that are not homes", func(t *testing.T) {
		setHomeDiscoveryFixture(t, nil, nil, nil)
		dir := homeDiscoveryUsersDir
		alice := filepath.Join(dir, "alice")
		hidden := filepath.Join(dir, ".hidden")
		shared := filepath.Join(dir, "Shared")
		for _, d := range []string{alice, hidden, shared} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		localized := filepath.Join(dir, ".localized")
		if err := os.WriteFile(localized, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link")
		if err := os.Symlink(alice, link); err != nil {
			t.Fatal(err)
		}
		homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
			return []userHome{{Home: alice, UID: 501, Username: "alice"}}, nil
		}
		homes, issues := userHomes(t.Context())
		// A dot-prefixed directory is a home; it has no account record.
		wantHomes := []userHome{{Home: hidden, UID: ownerUID(t, hidden)}, {Home: alice, UID: 501, Username: "alice"}}
		if !reflect.DeepEqual(homes, wantHomes) {
			t.Fatalf("homes = %+v, want %+v (no Shared, no symlink, no file)", homes, wantHomes)
		}
		wantIssues := sortIssues([]dsclDiscoveryIssue{
			{Home: hidden, UIDRaw: strconv.FormatUint(ownerUID(t, hidden), 10), Reason: "home_without_account"},
			{Home: localized, Reason: "users_entry_not_directory"},
			{Home: shared, Reason: "users_shared"},
			{Home: link, Reason: "unlisted_home_symlink"},
		})
		if got := sortIssues(issues); !reflect.DeepEqual(got, wantIssues) {
			t.Fatalf("issues = %+v, want %+v", got, wantIssues)
		}
	})
	t.Run("unlisted home whose owner cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("permission bits do not constrain root")
		}
		setHomeDiscoveryFixture(t, nil, nil, nil)
		alice := filepath.Join(homeDiscoveryUsersDir, "alice")
		departed := filepath.Join(homeDiscoveryUsersDir, "departed")
		for _, dir := range []string{alice, departed} {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
			return []userHome{{Home: alice, UID: 501, Username: "alice"}}, nil
		}
		// Listable but not searchable: ReadDir names the entry, Lstat fails.
		if err := os.Chmod(homeDiscoveryUsersDir, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(homeDiscoveryUsersDir, 0o700) })
		homes, issues := userHomes(t.Context())
		if len(homes) != 1 || homes[0].Home != alice {
			t.Fatalf("homes = %+v, want only %q", homes, alice)
		}
		if len(issues) != 1 || issues[0].Home != departed || issues[0].Reason != "home_unreadable" ||
			!strings.Contains(issues[0].ParseError, "permission denied") {
			t.Fatalf("issues = %+v, want one home_unreadable for %q with the lstat permission error", issues, departed)
		}
	})
}

// One discovery call lists the users directory once.
func TestUserHomesListsUsersDirOnce(t *testing.T) {
	setHomeDiscoveryFixture(t, nil, nil, nil)
	alice := filepath.Join(homeDiscoveryUsersDir, "alice")
	departed := filepath.Join(homeDiscoveryUsersDir, "departed")
	for _, dir := range []string{alice, departed} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: alice, UID: 501, Username: "alice"}}, nil
	}
	reads := 0
	readDir := homeDiscoveryReadDir
	t.Cleanup(func() { homeDiscoveryReadDir = readDir })
	homeDiscoveryReadDir = func(dir string) ([]os.DirEntry, error) {
		reads++
		return readDir(dir)
	}

	got, _ := userHomes(t.Context())
	if reads != 1 {
		t.Errorf("users directory listed %d times, want 1", reads)
	}
	want := []userHome{{Home: alice, UID: 501, Username: "alice"}, {Home: departed, UID: ownerUID(t, departed)}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("homes = %+v, want %+v", got, want)
	}
}

// A listing that fails after returning entries keeps the homes it listed;
// the failed source is still reported.
func TestUsersDirHomesKeepsPartialListing(t *testing.T) {
	dir := t.TempDir()
	bob := filepath.Join(dir, "bob")
	if err := os.Mkdir(bob, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	homes, issues := usersDirHomes(usersDirListing{dir: dir, entries: entries, err: errors.New("readdirent: input/output error")}, nil)
	if want := []userHome{{Home: bob, UID: ownerUID(t, bob)}}; !reflect.DeepEqual(homes, want) {
		t.Errorf("homes = %+v, want %+v", homes, want)
	}
	if want := []dsclDiscoveryIssue{{Home: dir, Reason: "users_dir_unreadable", ParseError: "readdirent: input/output error"}}; !reflect.DeepEqual(issues, want) {
		t.Errorf("issues = %+v, want %+v", issues, want)
	}
}

// A fallback issue on a path discovery already reported is not reported
// twice: the current user's symlinked home that dscl published is one issue.
func TestUserHomesDedupsFallbackIssues(t *testing.T) {
	dscl := dsclDiscoveryIssue{Home: "/Users/cur", UIDRaw: "700", Reason: "home_symlink"}
	setHomeDiscoveryFixture(t, nil, []dsclDiscoveryIssue{dscl}, nil)
	other := dsclDiscoveryIssue{Home: "/Users/other", UIDRaw: "701", Reason: "home_symlink"}
	homeDiscoveryFallback = func() ([]userHome, []dsclDiscoveryIssue) {
		return nil, []dsclDiscoveryIssue{{Home: "/Users/cur/", UIDRaw: "700", Reason: "home_symlink"}, other}
	}
	if _, issues := userHomes(t.Context()); !reflect.DeepEqual(issues, []dsclDiscoveryIssue{dscl, other}) {
		t.Errorf("issues = %+v, want %+v", issues, []dsclDiscoveryIssue{dscl, other})
	}
}

// The union is the directory service's homes plus every filesystem home it
// does not list. A filesystem-only home has Username "" and a
// home_without_account issue; a directory-service entry wins a duplicate path.
func TestUserHomesUnion(t *testing.T) {
	base := t.TempDir()
	listed := filepath.Join(base, "listed")
	fallback := []userHome{
		{Home: filepath.Join(base, "current"), UID: 503},
		{Home: filepath.Join(base, "var", "root"), UID: 0},
		{Home: listed, UID: 999},
		{Home: listed + "/../listed", UID: 998},
		{Home: "", UID: 997},
	}
	setHomeDiscoveryFixture(t, []userHome{{Home: listed + "/.", UID: 501, Username: "listed"}}, nil, func() []userHome { return fallback })
	departed := filepath.Join(homeDiscoveryUsersDir, "departed")
	if err := os.Mkdir(departed, 0o700); err != nil {
		t.Fatal(err)
	}
	departedUID := ownerUID(t, departed)
	want := []userHome{
		{Home: listed, UID: 501, Username: "listed"},
		{Home: departed, UID: departedUID},
		{Home: filepath.Join(base, "current"), UID: 503},
		{Home: filepath.Join(base, "var", "root"), UID: 0},
	}
	sort.Slice(want, func(i, j int) bool { return want[i].Home < want[j].Home })
	homes, issues := userHomes(t.Context())
	if !reflect.DeepEqual(homes, want) {
		t.Fatalf("homes = %+v, want %+v", homes, want)
	}
	wantIssues := sortIssues([]dsclDiscoveryIssue{
		{Home: departed, UIDRaw: strconv.FormatUint(departedUID, 10), Reason: "home_without_account"},
		{Home: filepath.Join(base, "current"), UIDRaw: "503", Reason: "home_without_account"},
		{Home: filepath.Join(base, "var", "root"), UIDRaw: "0", Reason: "home_without_account"},
	})
	if got := sortIssues(issues); !reflect.DeepEqual(got, wantIssues) {
		t.Fatalf("issues = %+v, want %+v", got, wantIssues)
	}
}

// ACQ-6 has no UID range rule: an account below 500 with a real home is in
// the union, end to end from the dscl output.
func TestUserHomesKeepsLowUIDAccountHome(t *testing.T) {
	home := t.TempDir()
	out, err := plist.Marshal([]map[string]any{{
		"dsAttrTypeStandard:RecordName":       []string{"_svc"},
		"dsAttrTypeStandard:UniqueID":         []string{"401"},
		"dsAttrTypeStandard:NFSHomeDirectory": []string{home},
	}}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	setHomeDiscoveryFixture(t, nil, nil, nil)
	homeDiscoveryDscl = dsclUsersDetailed
	oldCommand := homeDiscoveryCommand
	t.Cleanup(func() { homeDiscoveryCommand = oldCommand })
	homeDiscoveryCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1"`, "dscl-fixture", string(out))
	}
	homes, issues := userHomes(t.Context())
	if want := []userHome{{Home: home, UID: 401, Username: "_svc"}}; !reflect.DeepEqual(homes, want) || len(issues) != 0 {
		t.Fatalf("homes = %+v issues = %+v, want %+v and no issue", homes, issues, want)
	}
}

func TestUserHomesFallbackOnly(t *testing.T) {
	home := t.TempDir()
	calls := 0
	setHomeDiscoveryFixture(t, nil, nil, func() []userHome {
		calls++
		return []userHome{{Home: home, UID: 502}, {Home: home + "/.", UID: 999}}
	})
	homes, issues := userHomes(t.Context())
	if want := []userHome{{Home: home, UID: 502}}; !reflect.DeepEqual(homes, want) {
		t.Fatalf("fallback homes = %+v, want %+v", homes, want)
	}
	if want := []dsclDiscoveryIssue{{Home: home, UIDRaw: "502", Reason: "home_without_account"}}; !reflect.DeepEqual(issues, want) {
		t.Fatalf("issues = %+v, want %+v", issues, want)
	}
	if calls != 1 {
		t.Fatalf("fallback enumerated %d times, want once", calls)
	}
}

// The filesystem fallback beyond the users directory is the current user's
// home, named by the account database, and root's home with Username "".
// Both get the no-follow check where the path is plausibly local (ACQ-6).
func TestFilesystemHomesFallbackEligibility(t *testing.T) {
	base := t.TempDir()
	rootHome := filepath.Join(base, "var", "root")
	current := "/Network/Servers/srv/cur" // not plausibly local: never Lstat'd
	if err := os.MkdirAll(rootHome, 0o700); err != nil {
		t.Fatal(err)
	}
	got, issues := filesystemHomesFallbackFrom(func() (*user.User, error) {
		return &user.User{HomeDir: current, Uid: "700", Username: "cur"}, nil
	}, rootHome)
	// The current home is not plausibly local, so it is kept unchecked.
	want := []userHome{{Home: current, UID: 700, Username: "cur"}, {Home: rootHome, UID: ownerUID(t, rootHome)}}
	if !reflect.DeepEqual(got, want) || len(issues) != 0 {
		t.Fatalf("fallback = %+v issues = %+v, want %+v and no issue", got, issues, want)
	}
	rootLink := filepath.Join(base, "root-link")
	if err := os.Symlink(rootHome, rootLink); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		cur        *user.User
		err        error
		root       string
		wantIssues []dsclDiscoveryIssue
	}{
		{name: "current lookup failed", err: errors.New("fixture current lookup failed"), root: filepath.Join(base, "absent-root"),
			wantIssues: []dsclDiscoveryIssue{{Reason: "current_user_unavailable", ParseError: "fixture current lookup failed"}}},
		{name: "invalid current UID", cur: &user.User{HomeDir: current, Uid: "invalid"}, root: filepath.Join(base, "absent-root"),
			wantIssues: []dsclDiscoveryIssue{{Home: current, UIDRaw: "invalid", Reason: "unusable_uid", ParseError: "invalid syntax"}}},
		{name: "empty current home", cur: &user.User{Uid: "700", Username: "cur"}, root: filepath.Join(base, "absent-root"),
			wantIssues: []dsclDiscoveryIssue{{UIDRaw: "700", Reason: "missing_home"}}},
		{name: "relative current home", cur: &user.User{HomeDir: "cur", Uid: "700", Username: "cur"}, root: filepath.Join(base, "absent-root"),
			wantIssues: []dsclDiscoveryIssue{{Home: "cur", UIDRaw: "700", Reason: "relative_home"}}},
		{name: "symlinked current home", cur: &user.User{HomeDir: "/Users/cur", Uid: "700", Username: "cur"}, root: filepath.Join(base, "absent-root"),
			wantIssues: []dsclDiscoveryIssue{{Home: "/Users/cur", UIDRaw: "700", Reason: "home_symlink"}}},
		{name: "symlinked root home", err: errors.New("fixture current lookup failed"), root: rootLink,
			wantIssues: []dsclDiscoveryIssue{{Reason: "current_user_unavailable", ParseError: "fixture current lookup failed"}, {Home: rootLink, Reason: "home_symlink"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lstatCurrentHomeAs(t, rootLink)
			got, issues := filesystemHomesFallbackFrom(func() (*user.User, error) { return tc.cur, tc.err }, tc.root)
			if len(got) != 0 || !reflect.DeepEqual(issues, tc.wantIssues) {
				t.Fatalf("ineligible fallback = %+v issues = %+v, want no home and %+v", got, issues, tc.wantIssues)
			}
		})
	}
	t.Run("local current home directory", func(t *testing.T) {
		lstatCurrentHomeAs(t, rootHome)
		got, issues := filesystemHomesFallbackFrom(func() (*user.User, error) {
			return &user.User{HomeDir: "/Users/cur", Uid: "700", Username: "cur"}, nil
		}, filepath.Join(base, "absent-root"))
		if want := []userHome{{Home: "/Users/cur", UID: 700, Username: "cur"}}; !reflect.DeepEqual(got, want) || len(issues) != 0 {
			t.Fatalf("fallback = %+v issues = %+v, want %+v and no issue", got, issues, want)
		}
	})
	// A directory-service entry wins over the observed owner UID.
	setHomeDiscoveryFixture(t, []userHome{{Home: current, UID: 701, Username: "cur"}}, nil, func() []userHome {
		return []userHome{{Home: current, UID: 700, Username: "cur"}}
	})
	if homes, issues := userHomes(t.Context()); !reflect.DeepEqual(homes, []userHome{{Home: current, UID: 701, Username: "cur"}}) || len(issues) != 0 {
		t.Fatalf("homes = %+v issues = %+v, want the directory-service entry only", homes, issues)
	}
	// The current user's fallback home keeps its account name and is no
	// home_without_account: the account database named it.
	setHomeDiscoveryFixture(t, nil, nil, func() []userHome {
		return []userHome{{Home: current, UID: 700, Username: "cur"}}
	})
	if homes, issues := userHomes(t.Context()); !reflect.DeepEqual(homes, []userHome{{Home: current, UID: 700, Username: "cur"}}) || len(issues) != 0 {
		t.Fatalf("homes = %+v issues = %+v, want the named current home and no issue", homes, issues)
	}
}

// lstatCurrentHomeAs makes the no-follow check see /Users/cur as the
// fixture path fixture, and every other path as it is.
func lstatCurrentHomeAs(t *testing.T, fixture string) {
	t.Helper()
	old := homeDiscoveryLstat
	t.Cleanup(func() { homeDiscoveryLstat = old })
	homeDiscoveryLstat = func(path string) (os.FileInfo, error) {
		if path == "/Users/cur" {
			return os.Lstat(fixture)
		}
		return os.Lstat(path)
	}
}

func TestParseDsclUsersEveryPublishedHome(t *testing.T) {
	stubHomeLstat(t)
	out := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/Users/alice</string><string>/Volumes/Users/alice</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>501</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/var/empty</string><string>/Library/svc</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>83</string></array>
	</dict>
</array></plist>`)
	homes, issues := parseDsclUsers(out)
	wantHomes := []userHome{{Home: "/Users/alice", UID: 501}, {Home: "/Volumes/Users/alice", UID: 501}, {Home: "/Library/svc", UID: 83}}
	if !reflect.DeepEqual(homes, wantHomes) {
		t.Errorf("homes = %+v, want %+v", homes, wantHomes)
	}
	wantIssues := []dsclDiscoveryIssue{{Home: "/var/empty", UIDRaw: "83", Reason: "var_empty_home"}}
	if !reflect.DeepEqual(issues, wantIssues) {
		t.Errorf("issues = %+v, want %+v", issues, wantIssues)
	}
}

func TestUserHomesFoldsFixedMacOSAliases(t *testing.T) {
	setHomeDiscoveryFixture(t, []userHome{{Home: "/private/var/root", UID: 0, Username: "root"}}, nil, func() []userHome {
		return []userHome{{Home: "/var/root", UID: 0}}
	})
	if got, issues := userHomes(t.Context()); !reflect.DeepEqual(got, []userHome{{Home: "/private/var/root", UID: 0, Username: "root"}}) || len(issues) != 0 {
		t.Fatalf("homes = %+v issues = %+v, want one root home and no issue", got, issues)
	}
	// Folding is lexical. homeKey does not rewrite a path that only contains
	// an alias segment, and it resolves no symlink.
	if got := homeKey("/Users/x/var"); got != "/Users/x/var" {
		t.Errorf("homeKey(/Users/x/var) = %q", got)
	}
	if got := homeKey("/variable"); got != "/variable" {
		t.Errorf("homeKey(/variable) = %q", got)
	}
}

func TestParseDsclUsersRejectsRelativeHome(t *testing.T) {
	stubHomeLstat(t)
	out := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>.</string><string>/Users/alice</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>501</string></array>
	</dict>
</array></plist>`)
	homes, issues := parseDsclUsers(out)
	if want := []userHome{{Home: "/Users/alice", UID: 501}}; !reflect.DeepEqual(homes, want) {
		t.Errorf("homes = %+v, want %+v", homes, want)
	}
	if want := []dsclDiscoveryIssue{{Home: ".", UIDRaw: "501", Reason: "relative_home"}}; !reflect.DeepEqual(issues, want) {
		t.Errorf("issues = %+v, want %+v", issues, want)
	}
}

func TestDiscoverHomesSharedHomeLowestUID(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "shared")
	setHomeDiscoveryFixture(t, []userHome{{Home: shared, UID: 502, Username: "bob"}, {Home: shared, UID: 501, Username: "alice"}}, nil, nil)
	homes, issues := userHomes(t.Context())
	if want := []userHome{{Home: shared, UID: 501, Username: "alice"}}; !reflect.DeepEqual(homes, want) {
		t.Fatalf("homes = %+v, want lowest UID %+v", homes, want)
	}
	// The issue names the other account (ACQ-6).
	want := []dsclDiscoveryIssue{{Home: shared, UIDRaw: "502", Reason: "shared_home", Account: "bob"}}
	if !reflect.DeepEqual(issues, want) {
		t.Fatalf("issues = %+v, want the other account as %+v", issues, want)
	}
	// The status entry carries it as account, and the error text is never
	// empty (one shared_home form for every module).
	if got := addHomeDiscoveryStatus(t, issues)["source_issues"]; !reflect.DeepEqual(got, []map[string]any{{"kind": "shared_home", "path": shared, "error": "another account uses this home, so Kangal collects it once, for that account, and not again for bob", "account": "bob"}}) {
		t.Errorf("source_issues = %v, want the account under account", got)
	}
}

func TestParseDsclUsersFoldsAliasesWithinRecord(t *testing.T) {
	stubHomeLstat(t)
	out := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
	<dict>
		<key>dsAttrTypeStandard:NFSHomeDirectory</key>
		<array><string>/var/root</string><string>/private/var/root</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>0</string></array>
	</dict>
</array></plist>`)
	homes, issues := parseDsclUsers(out)
	if want := []userHome{{Home: "/var/root", UID: 0}}; !reflect.DeepEqual(homes, want) || len(issues) != 0 {
		t.Fatalf("homes = %+v issues = %+v, want one root home and no issue", homes, issues)
	}
}

func TestDiscoverHomesFallbackKeepsUsersDirError(t *testing.T) {
	dsclIssue := dsclDiscoveryIssue{Reason: "dscl_exec_failed", ParseError: "exit status 1"}
	setHomeDiscoveryFixture(t, nil, []dsclDiscoveryIssue{dsclIssue}, nil)
	homeDiscoveryUsersDir = filepath.Join(t.TempDir(), "absent")
	_, issues := userHomes(t.Context())
	var sawDscl, sawUsersDir bool
	for _, issue := range issues {
		sawDscl = sawDscl || issue == dsclIssue
		if issue.Reason == "users_dir_unreadable" {
			sawUsersDir = issue.Home == homeDiscoveryUsersDir && strings.Contains(issue.ParseError, "no such file")
		}
	}
	if !sawDscl || !sawUsersDir {
		t.Fatalf("issues = %+v, want the dscl failure and users_dir_unreadable with its cause", issues)
	}
}

// addHomeDiscoveryStatus runs addHomeDiscovery on a new status and returns
// the data of the status record.
func addHomeDiscoveryStatus(t *testing.T, issues []dsclDiscoveryIssue) map[string]any {
	t.Helper()
	var recs []types.Record
	st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	addHomeDiscovery(st, issues)
	return finishTestStatus(t, st, &recs)
}

// Each discovery issue reaches the status record under its ACQ-6 class.
func TestHomeDiscoveryStatusClasses(t *testing.T) {
	var issues []dsclDiscoveryIssue
	for _, reason := range []string{
		"dscl_exec_failed",
		"missing_home", "var_empty_home", "relative_home", "home_absent",
		"users_shared", "users_entry_not_directory",
		"shared_home", "home_without_account",
		"unusable_uid", "home_symlink", "home_not_directory", "home_unreadable", "unlisted_home_symlink", "users_dir_unreadable",
	} {
		issues = append(issues, dsclDiscoveryIssue{Home: "/h/" + reason, Reason: reason, ParseError: reason + " error"})
	}
	data := addHomeDiscoveryStatus(t, issues)
	if data["accounts_excluded"] != 4 || data["homes_excluded"] != 2 || data["partial"] != true {
		t.Errorf("status = %#v, want accounts_excluded 4, homes_excluded 2, partial", data)
	}
	var kinds []string
	entries, _ := data["source_issues"].([]map[string]any)
	for _, entry := range entries {
		kinds = append(kinds, entry["kind"].(string))
		wantError := entry["kind"].(string) + " error"
		if entry["kind"] == "shared_home" {
			wantError = sharedHomeIssue(dsclDiscoveryIssue{ParseError: wantError}).Error
		}
		if entry["path"] != "/h/"+entry["kind"].(string) || entry["error"] != wantError {
			t.Errorf("source issue = %+v, want {kind, path, error}", entry)
		}
	}
	// Both failed sources (dscl, /Users) go to emitHomeDiscoveryFailures,
	// not to source_issues.
	if want := []string{"shared_home", "home_without_account", "unusable_uid", "home_symlink", "home_not_directory", "home_unreadable", "unlisted_home_symlink"}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("source issue kinds = %v, want %v", kinds, want)
	}
	if _, present := data["source_errors"]; present {
		t.Errorf("source_errors = %#v, want none from addHomeDiscovery", data["source_errors"])
	}
	byReason := func(reasons ...string) []dsclDiscoveryIssue {
		var out []dsclDiscoveryIssue
		for _, issue := range issues {
			if slices.Contains(reasons, issue.Reason) {
				out = append(out, issue)
			}
		}
		return out
	}
	// Issues that lose no evidence do not set partial (OUT-4).
	if data := addHomeDiscoveryStatus(t, byReason("missing_home", "var_empty_home", "relative_home", "home_absent", "users_shared", "users_entry_not_directory", "shared_home", "home_without_account")); data["partial"] != false {
		t.Errorf("status = %#v, want not partial", data)
	}
}

// Each failed discovery source (dscl, /Users) is one collection_error record
// (OUT-7) and one source_errors entry, and the run continues. A cancelled
// run reports its cause, never a dscl failure.
func TestLaunchdSurfacesDsclFailure(t *testing.T) {
	oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides := launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir
	t.Cleanup(func() {
		launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir = oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides
	})
	launchdOverridesDir = t.TempDir()
	activeGUIUserUID = func() uint64 { return 0 }
	agents := t.TempDir()
	if err := os.WriteFile(filepath.Join(agents, "com.example.agent.plist"), []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>com.example.agent</string></dict></plist>`), 0o600); err != nil {
		t.Fatal(err)
	}
	launchdAgentDirs = func() []string { return []string{agents} }
	launchdDaemonDirs = func() []string { return []string{t.TempDir()} }
	for _, tc := range []struct {
		name   string
		issue  dsclDiscoveryIssue
		want   map[string]any
		cancel bool
	}{
		{name: "dscl failure", issue: dsclDiscoveryIssue{Reason: "dscl_exec_failed", ParseError: "exit status 1"},
			want: map[string]any{"record_kind": "collection_error", "source": "dscl", "error": "exec: exit status 1"}},
		{name: "users directory failure", issue: dsclDiscoveryIssue{Home: "/Users", Reason: "users_dir_unreadable", ParseError: "permission denied"},
			want: map[string]any{"record_kind": "collection_error", "source": "/Users", "path": "/Users", "error": "list: permission denied"}},
		{name: "cancellation", issue: dsclDiscoveryIssue{Reason: "dscl_exec_failed", ParseError: "signal: killed"}, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cause := errors.New("fixture cancellation cause")
			if tc.cancel {
				var cancel context.CancelCauseFunc
				ctx, cancel = context.WithCancelCause(ctx)
				cancel(cause)
			}
			launchdUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
				return nil, []dsclDiscoveryIssue{tc.issue}
			}
			recs, status, err := collectLaunchd(t, ctx)
			if tc.cancel {
				if !errors.Is(err, cause) || len(recs) != 0 {
					t.Fatalf("collect = %+v, %v; want no record and the cancellation cause", recs, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			if len(recs) != 2 || recs[0].Module != launchdModuleName || !reflect.DeepEqual(recs[0].Data, tc.want) {
				t.Fatalf("records = %+v, want the collection_error %v, then the agent record", recs, tc.want)
			}
			if recs[1].Data["label"] != "com.example.agent" {
				t.Errorf("second record = %+v, want the agent record", recs[1])
			}
			source, _ := tc.want["source"].(string)
			if want := map[string]string{source: tc.want["error"].(string)}; !reflect.DeepEqual(status.Data["source_errors"], want) {
				t.Errorf("status source_errors = %v, want %v", status.Data["source_errors"], want)
			}
		})
	}
}

// A per-user LaunchAgent names the home's directory-service account, "" for
// a home with no account (ACQ-6): never the account that owns the file's UID
// today. A global agent outside any home falls back to the file owner.
func TestLaunchdHomeAttribution(t *testing.T) {
	oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides := launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir
	t.Cleanup(func() {
		launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir = oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides
	})
	launchdOverridesDir = t.TempDir()
	writeAgent := func(dir, label string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		body := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>` + label + `</string></dict></plist>`
		if err := os.WriteFile(filepath.Join(dir, label+".plist"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := t.TempDir()
	departed, alice, global := filepath.Join(base, "departed"), filepath.Join(base, "alice"), filepath.Join(base, "global")
	writeAgent(filepath.Join(departed, "Library", "LaunchAgents"), "com.example.departed")
	writeAgent(filepath.Join(alice, "Library", "LaunchAgents"), "com.example.alice")
	writeAgent(global, "com.example.global")
	activeGUIUserUID = func() uint64 { return 0 }
	launchdAgentDirs = func() []string { return []string{global} }
	launchdDaemonDirs = func() []string { return nil }
	launchdUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: departed, UID: ownerUID(t, departed)}, {Home: alice, UID: 501, Username: "alice"}}, nil
	}
	recs, _, err := collectLaunchd(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	owner, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"com.example.departed": "", "com.example.alice": "alice", "com.example.global": owner.Username}
	got := map[string]string{}
	for _, rec := range recs {
		got[rec.Data["label"].(string)] = rec.Username
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record usernames = %v, want %v", got, want)
	}
}

// D6: when the /Users listing adds the current user's home without a name,
// the named fallback entry upgrades it, and no home_without_account issue is
// emitted for it.
func TestUserHomesCurrentUserFallbackNameWins(t *testing.T) {
	dir := t.TempDir()
	oldDscl, oldFallback, oldUsersDir := homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir
	t.Cleanup(func() {
		homeDiscoveryDscl, homeDiscoveryFallback, homeDiscoveryUsersDir = oldDscl, oldFallback, oldUsersDir
	})
	homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return nil, nil }
	homeDiscoveryFallback = func() ([]userHome, []dsclDiscoveryIssue) {
		return []userHome{{Home: filepath.Join(dir, "cur"), UID: 700, Username: "cur"}}, nil
	}
	homeDiscoveryUsersDir = dir
	if err := os.MkdirAll(filepath.Join(dir, "cur"), 0o700); err != nil {
		t.Fatal(err)
	}
	homes, issues := userHomes(t.Context())
	// Name and UID both come from the account database (D6), not the owner UID.
	want := []userHome{{Home: filepath.Join(dir, "cur"), UID: 700, Username: "cur"}}
	if !reflect.DeepEqual(homes, want) {
		t.Fatalf("homes = %+v, want %+v", homes, want)
	}
	for _, issue := range issues {
		if issue.Reason == "home_without_account" {
			t.Errorf("home_without_account issue emitted for the named current-user home: %+v", issue)
		}
	}
}

func TestHomeDiscoveryStatusIssueLimit(t *testing.T) {
	for _, count := range []int{collection.MaxStatusIssues - 1, collection.MaxStatusIssues, collection.MaxStatusIssues + 1} {
		for _, lostAfterLimit := range []bool{false, true} {
			t.Run(fmt.Sprintf("count_%d_lost_%t", count, lostAfterLimit), func(t *testing.T) {
				issues := make([]dsclDiscoveryIssue, count)
				for i := range issues {
					issues[i] = dsclDiscoveryIssue{Home: fmt.Sprintf("/Users/home%d", i), Reason: "home_without_account"}
				}
				if lostAfterLimit {
					issues[len(issues)-1].Reason = "home_unreadable"
				}
				issues = append(issues, dsclDiscoveryIssue{Reason: "missing_home"}, dsclDiscoveryIssue{Reason: "users_shared"})
				data := addHomeDiscoveryStatus(t, issues)
				if got := len(data["source_issues"].([]map[string]any)); got != min(count, collection.MaxStatusIssues) {
					t.Errorf("source_issues length = %d, want %d", got, min(count, collection.MaxStatusIssues))
				}
				if got := data["source_issues_truncated"] == true; got != (count > collection.MaxStatusIssues) {
					t.Errorf("source_issues_truncated = %v, count = %d", got, count)
				}
				if data["source_issue_count"] != count {
					t.Errorf("source_issue_count = %v, want %d", data["source_issue_count"], count)
				}
				// An issue that loses evidence sets partial also when it is
				// not in the sample.
				if data["partial"] != lostAfterLimit || data["accounts_excluded"] != 1 || data["homes_excluded"] != 1 {
					t.Errorf("status = %#v; want partial %v and both excluded counts 1", data, lostAfterLimit)
				}
			})
		}
	}
}

// Home discovery is shared by several modules, so its dscl lines use the
// package prefix, not one module's name.
func TestLaunchdDsclDiscoveryLogsWithSharedPrefix(t *testing.T) {
	var logs bytes.Buffer
	original := log.Logger
	log.Logger = zerolog.New(&logs).Level(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = original })

	parseDsclUsers([]byte("not a plist"))

	if !strings.Contains(logs.String(), `"message":"system: cannot decode dscl plist output"`) {
		t.Errorf("log = %s, want the shared system prefix", logs.String())
	}
}

// setLaunchdFixture points launch_items at the given agent and daemon
// directories and homes, with no overrides directory. Tests that call it
// must not call t.Parallel().
func setLaunchdFixture(t *testing.T, agentDirs, daemonDirs []string, homes []userHome, issues []dsclDiscoveryIssue) {
	t.Helper()
	oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides := launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir
	t.Cleanup(func() {
		launchdUserHomes, activeGUIUserUID, launchdAgentDirs, launchdDaemonDirs, launchdOverridesDir = oldHomes, oldGUIUID, oldAgentDirs, oldDaemonDirs, oldOverrides
	})
	activeGUIUserUID = func() uint64 { return 0 }
	launchdAgentDirs = func() []string { return agentDirs }
	launchdDaemonDirs = func() []string { return daemonDirs }
	launchdUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) { return homes, issues }
	launchdOverridesDir = t.TempDir()
}

// Empty directories give one completed status record. A sink failure on the
// status record stops the run with that error.
func TestStatusContractLaunchItems(t *testing.T) {
	setLaunchdFixture(t, []string{t.TempDir()}, []string{t.TempDir()}, nil, nil)
	statustest.Completed(t, "launch_items", launchdModule{}, newSystemTestRun(launchdModule{}, nil))
	statustest.SinkFailure(t, launchdModule{}, newSystemTestRun(launchdModule{}, nil), 1)
}

// collectLaunchd runs the module, checks its status record and returns the
// records before the status record and the status record.
func collectLaunchd(t *testing.T, ctx context.Context) ([]types.Record, types.Record, error) {
	t.Helper()
	recs, err := collectSystemTestModule(ctx, launchdModule{}, nil)
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	return recs[:len(recs)-1], recs[len(recs)-1], err
}

// The status record counts the directories and the items. An absent
// directory is excluded (an excluded_entry record, R6). A plist that does
// not decode keeps its raw bytes, so it counts in plist_unparsed_count and
// does not set partial (R4). An override file that does not decode is a
// failed source (OUT-7): a source_errors entry and a collection_error
// record.
func TestLaunchItemsStatusCounters(t *testing.T) {
	agents := t.TempDir()
	good := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>com.example.good</string></dict></plist>`
	if err := os.WriteFile(filepath.Join(agents, "com.example.good.plist"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(agents, "com.example.bad.plist")
	if err := os.WriteFile(badPath, []byte("not a plist"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A NaN real decodes and gets a stand-in: it is neither unparsed nor an
	// error, and its record encodes.
	nan := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>com.example.nan</string><key>KeepAlive</key><real>nan</real></dict></plist>`
	if err := os.WriteFile(filepath.Join(agents, "com.example.nan.plist"), []byte(nan), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "absent")
	setLaunchdFixture(t, []string{agents}, []string{absent}, nil, nil)
	overridePath := filepath.Join(launchdOverridesDir, "com.apple.launchd", "overrides.plist")
	if err := os.MkdirAll(filepath.Dir(overridePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overridePath, []byte("not a plist"), 0o600); err != nil {
		t.Fatal(err)
	}

	recs, status, err := collectLaunchd(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	want := map[string]any{
		"directories_count": 2, "directories_excluded": 1, "items_emitted": 3,
		"plist_errors": 0, "plist_unparsed_count": 1,
		"partial": true, "termination": "completed",
	}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if len(sourceErrors) != 1 || !strings.HasPrefix(sourceErrors[overridePath], "decode: ") {
		t.Errorf("status source_errors = %v, want the decode error of %s", sourceErrors, overridePath)
	}
	if _, present := status.Data["source_issues"]; present {
		t.Errorf("source_issues = %v, want none", status.Data["source_issues"])
	}
	if len(recs) != 5 || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["source"] != overridePath ||
		recs[4].Data["record_kind"] != "excluded_entry" || recs[4].Data["path"] != absent {
		t.Fatalf("records = %v, want the override collection_error, three items, then the excluded_entry of %s", recs, absent)
	}
	for _, rec := range recs {
		if _, err := rec.JSONLine(); err != nil {
			t.Errorf("record %v does not encode: %v", rec.Data["path"], err)
		}
	}
	for _, rec := range recs[1:4] {
		if rec.SourcePath == badPath && (rec.Data["plist_raw_base64"] == nil || rec.Data["evidence_partial"] != nil) {
			t.Errorf("bad plist record = %v, want plist_raw_base64 and no evidence_partial", rec.Data)
		}
	}
}

// A plist that the directory listed but that lstat cannot read is a failed
// source (OUT-7): emitLaunchdRecord returns a *launchdPlistStatError and
// emits nothing, and collect records it with st.SourceFailure.
func TestEmitLaunchdRecordLstatFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gone.plist")
	var got []types.Record
	err := emitLaunchdRecord(t.Context(), path, launchdTarget{Kind: launchdAgent, Username: "alice"}, launchdOverrides{}, nil, nil, nil,
		resolveStatusWithLaunchctl, func(rec types.Record) error { got = append(got, rec); return nil })
	var statErr *launchdPlistStatError
	if !errors.As(err, &statErr) || !errors.Is(err, fs.ErrNotExist) || len(got) != 0 {
		t.Fatalf("emitLaunchdRecord = %v, records %v; want a *launchdPlistStatError and no record", err, got)
	}
}

// A custom plist that is a symbolic link has a symlink file object, and the
// SHA-1 of the target content is only in data.plist_raw_sha1: the sha1 of a
// file object is the hash of the file that the object describes.
func TestEmitLaunchdRecordSymlinkPlistHasNoLinkSHA1(t *testing.T) {
	root := t.TempDir()
	targetPath := filepath.Join(root, "target.plist")
	file, err := os.Create(targetPath) // #nosec G304 -- the test controls the temporary path.
	if err != nil {
		t.Fatalf("create test plist: %v", err)
	}
	if err := plist.NewEncoder(file).Encode(map[string]any{"Label": "com.example.linked", "RunAtLoad": false}); err != nil {
		_ = file.Close()
		t.Fatalf("encode test plist: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close test plist: %v", err)
	}
	raw, err := os.ReadFile(targetPath) // #nosec G304 -- the test controls the temporary path.
	if err != nil {
		t.Fatalf("read test plist: %v", err)
	}
	linkPath := filepath.Join(root, "com.example.linked.plist")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("create plist symlink: %v", err)
	}

	var records []types.Record
	err = emitLaunchdRecord(t.Context(), linkPath, launchdTarget{Kind: launchdAgent, Domain: "gui/501", UID: 501},
		launchdOverrides{disabled: make(map[string]struct{})}, nil, nil, nil, resolveStatusWithLaunchctl,
		func(record types.Record) error { records = append(records, record); return nil })
	if err != nil || len(records) != 1 {
		t.Fatalf("emitLaunchdRecord() = %v, %d records; want one record", err, len(records))
	}
	data := records[0].Data
	if data["tag"] != "custom" {
		t.Fatalf("tag = %v, want custom", data["tag"])
	}
	fileObject := data["file"].(map[string]any)
	if fileObject["object_type"] != "symlink" || fileObject["symlink_target"] != targetPath {
		t.Fatalf("file = %v, want a symlink object with the target text", fileObject)
	}
	if digest, ok := fileObject["sha1"]; ok {
		t.Fatalf("file.sha1 = %v, want no sha1 in the object of the link", digest)
	}
	if data["plist_raw_sha1"] != sha1Sum(raw) {
		t.Fatalf("plist_raw_sha1 = %v, want the SHA-1 of the target content", data["plist_raw_sha1"])
	}
}

// The sha1 of the file object of a custom plist is the hash of the inode that
// the lstat saw. A plist that is replaced between the lstat and the read
// keeps the SHA-1 of the bytes read only in data.plist_raw_sha1.
func TestEmitLaunchdRecordReplacedPlistHasNoObjectSHA1(t *testing.T) {
	writePlist := func(path, label string) []byte {
		t.Helper()
		var buf bytes.Buffer
		if err := plist.NewEncoder(&buf).Encode(map[string]any{"Label": label, "RunAtLoad": false}); err != nil {
			t.Fatalf("encode test plist: %v", err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write test plist: %v", err)
		}
		return buf.Bytes()
	}
	emit := func(path string) map[string]any {
		t.Helper()
		var records []types.Record
		err := emitLaunchdRecord(t.Context(), path, launchdTarget{Kind: launchdAgent, Domain: "gui/501", UID: 501},
			launchdOverrides{disabled: make(map[string]struct{})}, nil, nil, nil, resolveStatusWithLaunchctl,
			func(record types.Record) error { records = append(records, record); return nil })
		if err != nil || len(records) != 1 {
			t.Fatalf("emitLaunchdRecord() = %v, %d records; want one record", err, len(records))
		}
		if records[0].Data["tag"] != "custom" {
			t.Fatalf("tag = %v, want custom", records[0].Data["tag"])
		}
		return records[0].Data
	}

	root := t.TempDir()
	path := filepath.Join(root, "com.example.item.plist")
	original := writePlist(path, "com.example.item")
	data := emit(path)
	if got := data["file"].(map[string]any)["sha1"]; got != sha1Sum(original) {
		t.Fatalf("unchanged plist: file.sha1 = %v, want %s", got, sha1Sum(original))
	}

	replacement := filepath.Join(root, "replacement.tmp")
	replaced := writePlist(replacement, "com.example.replaced.with.longer.label")
	launchdAfterLstat = func(p string) {
		if err := os.Rename(replacement, p); err != nil {
			t.Errorf("replace plist: %v", err)
		}
	}
	t.Cleanup(func() { launchdAfterLstat = nil })
	data = emit(path)
	fileObject := data["file"].(map[string]any)
	if digest, ok := fileObject["sha1"]; ok {
		t.Fatalf("replaced plist: file.sha1 = %v, want no sha1 for bytes of another inode", digest)
	}
	if data["plist_raw_sha1"] != sha1Sum(replaced) {
		t.Fatalf("plist_raw_sha1 = %v, want the SHA-1 of the bytes read", data["plist_raw_sha1"])
	}
}

// TestLaunchItemsKeepDirectoryOrderWithWorkers checks that the items of one
// directory are checked at the same time and that the records keep the
// directory order when the checks finish out of order.
func TestLaunchItemsKeepDirectoryOrderWithWorkers(t *testing.T) {
	agents := t.TempDir()
	bin := t.TempDir()
	for i := range 8 {
		program := filepath.Join(bin, fmt.Sprintf("item%d", i))
		if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>com.example.item%d</string><key>Program</key><string>%s</string></dict></plist>`, i, program)
		if err := os.WriteFile(filepath.Join(agents, fmt.Sprintf("com.example.item%d.plist", i)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setLaunchdFixture(t, []string{agents}, nil, nil, nil)
	oldCommand := launchctlCommand
	launchctlCommand = func(ctx context.Context, _ ...string) *exec.Cmd { return exec.CommandContext(ctx, "/usr/bin/true") }
	t.Cleanup(func() { launchctlCommand = oldCommand })
	handles := newSystemTestEnrichmentHandles()
	var work outOfOrderWork
	handles.CodeSign.Before = work.delay

	recs, err := collectSystemTestModule(t.Context(), launchdModule{}, handles)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	var paths []string
	for _, rec := range recs[:len(recs)-1] {
		paths = append(paths, rec.SourcePath)
	}
	want := make([]string, 8)
	for i := range want {
		want[i] = fmt.Sprintf("com.example.item%d.plist", i)
	}
	work.assertOrder(t, paths, want)
}

// An empty plist decodes as an empty dictionary: the record has no
// plist_error and is not partial. No evidence is lost.
func TestLaunchItemsEmptyPlistNotPartial(t *testing.T) {
	agents := t.TempDir()
	emptyPath := filepath.Join(agents, "com.example.empty.plist")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setLaunchdFixture(t, []string{agents}, nil, nil, nil)

	recs, status, err := collectLaunchd(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	want := map[string]any{"items_emitted": 1, "plist_errors": 0, "plist_unparsed_count": 0, "partial": false}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}
	if len(recs) != 1 || recs[0].SourcePath != emptyPath {
		t.Fatalf("records = %v, want one record of %s", recs, emptyPath)
	}
	for _, key := range []string{"plist_error", "evidence_partial"} {
		if _, ok := recs[0].Data[key]; ok {
			t.Errorf("%s = %v, want absent", key, recs[0].Data[key])
		}
	}
}

// A launch item plist whose read fails with no bytes lost its evidence: the
// record has evidence_partial, and the status gets plist_errors, a plist
// issue and partial (R2).
func TestLaunchItemsPlistReadWithoutBytesSetsPartial(t *testing.T) {
	agents := t.TempDir()
	path := filepath.Join(agents, "com.example.gone.plist")
	if err := os.WriteFile(path, []byte(`<plist version="1.0"><dict/></plist>`), 0o600); err != nil {
		t.Fatal(err)
	}
	setLaunchdFixture(t, []string{agents}, nil, nil, nil)
	oldCommand := launchctlCommand
	launchctlCommand = func(ctx context.Context, _ ...string) *exec.Cmd { return exec.CommandContext(ctx, "/usr/bin/true") }
	t.Cleanup(func() { launchctlCommand = oldCommand })
	// After the lstat, a directory replaces the plist, so the read gets no
	// bytes.
	launchdAfterLstat = func(p string) {
		if err := os.Remove(p); err != nil {
			t.Errorf("remove plist: %v", err)
		}
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Errorf("replace plist: %v", err)
		}
	}
	t.Cleanup(func() { launchdAfterLstat = nil })

	recs, err := collectSystemTestModule(t.Context(), launchdModule{}, newSystemTestEnrichmentHandles())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("records = %d, want the item and the status", len(recs))
	}
	item, status := recs[0], recs[1]
	if item.Data["evidence_partial"] != true || item.Data["plist_error"] == nil || item.Data["plist_raw_base64"] != nil {
		t.Errorf("item = %v, want evidence_partial, plist_error and no bytes", item.Data)
	}
	if status.Data["plist_errors"] != 1 || status.Data["plist_unparsed_count"] != 0 || status.Data["partial"] != true {
		t.Errorf("status plist_errors/plist_unparsed_count/partial = %v/%v/%v, want 1/0/true", status.Data["plist_errors"], status.Data["plist_unparsed_count"], status.Data["partial"])
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "plist" || issues[0]["path"] != path {
		t.Errorf("source_issues = %v, want one plist issue for %s", status.Data["source_issues"], path)
	}
}
