// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/registry"

	_ "github.com/DataDog/kangal/internal/modules/ai/claude"
	_ "github.com/DataDog/kangal/internal/modules/apps/ide"
	_ "github.com/DataDog/kangal/internal/modules/browser/chrome"
	_ "github.com/DataDog/kangal/internal/modules/browser/safari"
	_ "github.com/DataDog/kangal/internal/modules/execution"
	_ "github.com/DataDog/kangal/internal/modules/filesystem"
	_ "github.com/DataDog/kangal/internal/modules/logs"
	_ "github.com/DataDog/kangal/internal/modules/network"
	_ "github.com/DataDog/kangal/internal/modules/packages"
	_ "github.com/DataDog/kangal/internal/modules/system"
)

func TestListOutput(t *testing.T) {
	var out bytes.Buffer
	cmd := *listCmd
	cmd.SetOut(&out)

	if err := cmd.RunE(&cmd, nil); err != nil {
		t.Fatalf("list RunE returned error: %v", err)
	}

	got := out.String()
	note := "Use -m with a group name, or with a module name; module names do not need the category prefix shown below."
	noteIndex := strings.Index(got, note)
	groupsIndex := strings.Index(got, "Available Groups:\n")
	if noteIndex == -1 {
		t.Fatalf("list output missing usage note\nOutput:\n%s", got)
	}
	if groupsIndex == -1 {
		t.Fatalf("list output missing groups header\nOutput:\n%s", got)
	}
	if noteIndex > groupsIndex {
		t.Fatalf("usage note appears after groups header\nOutput:\n%s", got)
	}

	for _, want := range []string{
		"Available Groups:\n",
		"all                  - all available modules (see module list below)",
		"forensic/persistence - at_jobs, authorization_plugins, btm_login_items, chrome_extensions",
		"network              - neighbor_cache, network_connections, wireless_devices",
		"triage               - forensic/persistence + chrome_cookies, chrome_downloads, chrome_history, keychain_items, safari_downloads, safari_history",
		"Available Modules:\n",
		"browser/chrome_cookies (triage)",
		"browser/chrome_downloads (triage)",
		"filesystem/filesystem_timeline",
		"network/neighbor_cache",
		"network/network_connections",
		"network/wireless_devices",
		"logs/unifiedlogs",
		"system/keychain_items (triage)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("list output missing %q\nOutput:\n%s", want, got)
		}
	}

	for _, unwanted := range []string{
		"all: [",
		"(default)",
		"  Use -m with a group name",
		"logs/unifiedlogs (triage)",
		"packages/npm_packages (triage)",
	} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("list output unexpectedly contains %q\nOutput:\n%s", unwanted, got)
		}
	}
}

func TestWriteGroupMembersDiagnostics(t *testing.T) {
	var out bytes.Buffer
	writeGroupMembers(&out, len("group"), "group", []string{"known", "missing"}, []string{"known", "missing"}, registry.GroupDiagnostics{
		UnknownModules: []registry.UnknownGroupModule{{Group: "group", Module: "missing"}},
		Cycles:         []registry.GroupCycle{{Group: "group", Path: []string{"group", "group"}}},
	})

	got := out.String()
	for _, want := range []string{
		"group - known, missing (unknown)",
		"[cyclic group reference skipped: group -> group]",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("diagnostic output missing %q\nOutput:\n%s", want, got)
		}
	}
}
