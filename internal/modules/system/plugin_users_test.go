// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
)

func TestPluginAccountHomesPreservesUserScopeAndFailures(t *testing.T) {
	accounts := []map[string]any{
		{"dsAttrTypeStandard:UniqueID": []string{"501"}, "dsAttrTypeStandard:RecordName": []string{"analyst", "alias"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/Users/analyst with spaces", "/Volumes/Users/analyst"}},
		{"dsAttrTypeStandard:UniqueID": []string{"0"}, "dsAttrTypeStandard:RecordName": []string{"root"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/var/root"}},
		{"dsAttrTypeStandard:UniqueID": []string{"100"}, "dsAttrTypeStandard:RecordName": []string{"service"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/var/empty"}},
		{"dsAttrTypeStandard:UniqueID": []string{"-2"}, "dsAttrTypeStandard:RecordName": []string{"service-account"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/var/empty"}},
		{"dsAttrTypeStandard:UniqueID": []string{"not a number"}},
		{"dsAttrTypeStandard:UniqueID": []string{"502"}, "dsAttrTypeStandard:RecordName": []string{"missing-home"}},
	}
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		raw, err := plist.Marshal(accounts, format)
		if err != nil {
			t.Fatal(err)
		}
		homes, issues := parseAccountHomes(raw)
		want := []pluginHome{{Path: "/Users/analyst with spaces", Username: "analyst"}, {Path: "/Volumes/Users/analyst", Username: "analyst"}, {Path: "/var/root", Username: "root"}}
		if !reflect.DeepEqual(homes, want) || len(issues) != 2 {
			t.Errorf("format %d: homes = %+v, want %+v; issues = %+v, want 2 entries", format, homes, want, issues)
		}
	}
}

func TestPluginAccountHomesMalformedEvidence(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte("not a plist"), []byte("<plist><dict/></plist>")} {
		homes, issues := parseAccountHomes(raw)
		if len(homes) != 0 || len(issues) != 1 || issues[0].Error == "" {
			t.Errorf("parseAccountHomes(%q): homes = %d, want 0; issues = %+v, want one non-empty issue", raw, len(homes), issues)
		}
	}
}

func TestPluginAccountHomesMixedTypesRemainCoverageEvidence(t *testing.T) {
	accounts := []map[string]any{{"dsAttrTypeStandard:UniqueID": []any{"501"}, "dsAttrTypeStandard:RecordName": []any{"fixture", false}, "dsAttrTypeStandard:NFSHomeDirectory": []any{"/Users/fixture", uint64(7), "/Volumes/Users/fixture"}}}
	raw, err := plist.Marshal(accounts, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	homes, issues := parseAccountHomes(raw)
	if len(homes) != 2 || len(issues) != 2 {
		t.Errorf("homes = %d, want 2; issues = %d, want 2", len(homes), len(issues))
	}
	for _, issue := range issues {
		if !strings.Contains(issue.Error, "value") {
			t.Errorf("issue message = %q, want it to name the offending value index", issue.Error)
		}
	}
}

func TestPluginAccountQueryRequestsParsedAttributes(t *testing.T) {
	// parseAccountHomes reads these Directory Services attributes. The dscl
	// query must name each one rather than rely on implicit output fields.
	for _, attribute := range []string{"NFSHomeDirectory", "UniqueID", "RecordName"} {
		if !slices.Contains(pluginAccountQuery, attribute) {
			t.Errorf("dscl query %q does not request %s", pluginAccountQuery, attribute)
		}
	}
}

// A failed identity, verify or close step on the /Users descriptor is a
// whole-source failure, so its issue has a stage.
func TestPluginHomesUsersDescriptorFailuresHaveStage(t *testing.T) {
	failure := errors.New("injected failure")
	for _, tc := range []struct {
		stage string
		set   func(*pluginUsersDirSteps)
	}{
		{stage: "identity", set: func(s *pluginUsersDirSteps) {
			s.identity = func(*os.File) (collection.FileIdentity, error) { return collection.FileIdentity{}, failure }
		}},
		{stage: "verify", set: func(s *pluginUsersDirSteps) {
			s.verify = func(context.Context, string, collection.FileIdentity, bool) error { return failure }
		}},
		{stage: "close", set: func(s *pluginUsersDirSteps) {
			s.close = func(f *os.File) error { _ = f.Close(); return failure }
		}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			old := pluginUsersDir
			t.Cleanup(func() { pluginUsersDir = old })
			tc.set(&pluginUsersDir)
			_, issues := discoverPluginHomes(t.Context())
			var found bool
			for _, issue := range issues {
				if issue.Path == "/Users" && strings.Contains(issue.Error, failure.Error()) {
					found = true
					if issue.Stage != tc.stage {
						t.Errorf("issue = %#v, want stage %q", issue, tc.stage)
					}
				}
			}
			if !found {
				t.Fatalf("issues = %#v, want a /Users issue with the injected failure", issues)
			}
		})
	}
}

// A failed dscl keeps all of its stderr in the directory_service issue:
// quoted text, or base64 when it is not valid UTF-8.
func TestDiscoverPluginHomesKeepsDsclStderr(t *testing.T) {
	oldCommand := homeDiscoveryCommand
	t.Cleanup(func() { homeDiscoveryCommand = oldCommand })
	for name, tc := range map[string]struct{ stderr, want string }{
		"text":      {stderr: "DS Error: -14136 (eDSRecordNotFound)\n", want: `discover account homes: exit status 23; stderr: "DS Error: -14136 (eDSRecordNotFound)"`},
		"long":      {stderr: strings.Repeat("E", 100000), want: `discover account homes: exit status 23; stderr: "` + strings.Repeat("E", 100000) + `"`},
		"non-UTF-8": {stderr: "DS\xff\xfe", want: "discover account homes: exit status 23; stderr_base64: RFP//g=="},
		"no stderr": {want: "discover account homes: exit status 23"},
	} {
		t.Run(name, func(t *testing.T) {
			homeDiscoveryCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != "/usr/bin/dscl" || !slices.Equal(args, pluginAccountQuery) {
					t.Fatalf("unexpected command %q %v", name, args)
				}
				// Only fixture bytes go to the shell, as a positional argument.
				return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1" >&2; exit 23`, "dscl-fixture", tc.stderr)
			}
			_, issues := discoverPluginHomes(t.Context())
			for _, issue := range issues {
				if issue.Path == "directory_service" {
					if issue.Error != tc.want || issue.Stage != "run" {
						t.Fatalf("issue = %q (stage %q), want %q (stage run)", issue.Error, issue.Stage, tc.want)
					}
					return
				}
			}
			t.Fatalf("issues = %#v, want a directory_service issue", issues)
		})
	}
}
