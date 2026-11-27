// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

const (
	fwGlobalState = "Firewall is enabled. (State = 1)\n"
	fwBlockAll    = "Firewall has block all state set to disabled.\n"
	fwAllowSigned = "Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software ENABLED.\n"
	fwStealth     = "Firewall stealth mode is on\n"
	fwManaged     = "Firewall settings cannot be modified from command line on managed Mac computers.\n"
	fwApps        = "Total number of apps = 3\n\n" +
		"1 : /Applications/Example App.app/Contents/MacOS/Example App \n\t\t\t (Allow incoming connections)\n\n" +
		"2 : /opt/tools/blocked-tool \n\t\t\t (Block incoming connections)\n\n" +
		"3 : com.example.bundle \n\t\t\t (Allow incoming connections)\n"
	fwPFInfo = "Status: Enabled for 0 days 00:02:03           Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                        0\n"
	fwDenied = "pfctl: /dev/pf: Permission denied\n"
)

// fwCommand is the result of one fake command.
type fwCommand struct {
	stdout, stderr string
	err            error
}

type fwCall struct {
	path string
	args []string
}

type fwCalls struct {
	mu    sync.Mutex
	calls []fwCall
}

func (c *fwCalls) all() []fwCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls)
}

func (c *fwCalls) count(path string) int {
	n := 0
	for _, call := range c.all() {
		if call.path == path {
			n++
		}
	}
	return n
}

// fwUseRunner replaces the command runner with fn for one test.
func fwUseRunner(t *testing.T, fn func(path string, args []string) fwCommand) *fwCalls {
	t.Helper()
	calls := &fwCalls{}
	original := firewallCommandRunner
	firewallCommandRunner = func(_ context.Context, _ time.Duration, name string, args ...string) (commandResult, error) {
		calls.mu.Lock()
		calls.calls = append(calls.calls, fwCall{path: name, args: slices.Clone(args)})
		calls.mu.Unlock()
		c := fn(name, args)
		return commandResult{stdout: []byte(c.stdout), stderr: c.stderr}, c.err
	}
	t.Cleanup(func() { firewallCommandRunner = original })
	return calls
}

func fwKey(path string, args ...string) string { return firewallCommandLine(path, args) }

// fwUseOutputs replaces the runner with a map from command line to result.
// A command that is not in the map fails with no output.
func fwUseOutputs(t *testing.T, outputs map[string]fwCommand) *fwCalls {
	t.Helper()
	return fwUseRunner(t, func(path string, args []string) fwCommand {
		if c, ok := outputs[fwKey(path, args...)]; ok {
			return c
		}
		return fwCommand{err: fmt.Errorf("%s: unexpected command", fwKey(path, args...))}
	})
}

func fwExitError(t *testing.T) error {
	t.Helper()
	err := exec.CommandContext(t.Context(), "/usr/bin/false").Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("/usr/bin/false error = %v, want an exit error", err)
	}
	return err
}

// fwBaseOutputs returns the outputs of an unprivileged run: socketfilterfw
// works and pfctl cannot open /dev/pf.
func fwBaseOutputs(t *testing.T) map[string]fwCommand {
	t.Helper()
	sfw := firewallSocketfilterfwPath
	return map[string]fwCommand{
		fwKey(sfw, "--getglobalstate"): {stdout: fwGlobalState},
		fwKey(sfw, "--getblockall"):    {stdout: fwBlockAll},
		fwKey(sfw, "--getallowsigned"): {stdout: fwAllowSigned},
		fwKey(sfw, "--getstealthmode"): {stdout: fwStealth},
		fwKey(sfw, "--listapps"):       {stdout: fwApps},
		fwKey(firewallPfctlPath, "-s", "info"): {
			stderr: fwDenied,
			err:    fmt.Errorf("/sbin/pfctl -s info: %w; stderr: pfctl: /dev/pf: Permission denied", fwExitError(t)),
		},
	}
}

// fwAltq is the stderr noise that macOS pfctl prints on every call.
const fwAltq = "No ALTQ support in kernel\nALTQ related functions disabled\n"

// fwAnchorFirewallRules is the -sr output of the 250.ApplicationFirewall
// anchor in the form of a root run on macOS.
const fwAnchorFirewallRules = "scrub in all fragment reassemble\n" +
	"block drop in quick inet proto icmp all icmp-type echoreq\n" +
	"block drop in quick inet6 proto ipv6-icmp all icmp6-type echoreq\n" +
	"block drop in quick on lo0 inet proto icmp all icmp-type echoreq\n"

// fwAnchors are the anchors of the -v -s Anchors output of a macOS host.
var fwAnchors = []string{"com.apple", "com.apple/200.AirDrop", "com.apple/250.ApplicationFirewall"}

// fwRootOutputs adds the pfctl outputs of a run as root. Each pfctl call
// prints the ALTQ lines on stderr, as on macOS.
func fwRootOutputs(t *testing.T) map[string]fwCommand {
	t.Helper()
	outputs := fwBaseOutputs(t)
	pf := firewallPfctlPath
	outputs[fwKey(pf, "-s", "info")] = fwCommand{stdout: fwPFInfo, stderr: fwAltq}
	outputs[fwKey(pf, "-s", "References")] = fwCommand{stdout: "PID Process Name TOKEN TIMESTAMP\n", stderr: fwAltq}
	outputs[fwKey(pf, "-v", "-s", "Anchors")] = fwCommand{stdout: "  com.apple\n  com.apple/200.AirDrop\n  com.apple/250.ApplicationFirewall\n", stderr: fwAltq}
	outputs[fwKey(pf, "-s", "rules")] = fwCommand{stdout: "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n", stderr: fwAltq}
	outputs[fwKey(pf, "-s", "nat")] = fwCommand{stdout: "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n", stderr: fwAltq}
	outputs[fwKey(pf, "-s", "Tables")] = fwCommand{stdout: "blocklist\nallowlist\n", stderr: fwAltq}
	outputs[fwKey(pf, "-t", "blocklist", "-T", "show")] = fwCommand{stdout: "   192.0.2.1\n", stderr: fwAltq}
	outputs[fwKey(pf, "-t", "allowlist", "-T", "show")] = fwCommand{stdout: "   198.51.100.7\n", stderr: fwAltq}
	for _, anchor := range fwAnchors {
		outputs[fwKey(pf, "-a", anchor, "-s", "rules")] = fwCommand{stderr: fwAltq}
		outputs[fwKey(pf, "-a", anchor, "-s", "nat")] = fwCommand{stderr: fwAltq}
		outputs[fwKey(pf, "-a", anchor, "-s", "Tables")] = fwCommand{stderr: fwAltq}
	}
	outputs[fwKey(pf, "-a", "com.apple", "-s", "rules")] = fwCommand{stdout: "anchor \"200.AirDrop/*\" all\nanchor \"250.ApplicationFirewall/*\" all\n", stderr: fwAltq}
	outputs[fwKey(pf, "-a", "com.apple/250.ApplicationFirewall", "-s", "rules")] = fwCommand{stdout: fwAnchorFirewallRules, stderr: fwAltq}
	return outputs
}

func fwDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	return dir
}

func fwWrite(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("Chmod(%q): %v", path, err)
	}
}

func fwTestdata(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", name, err)
	}
	return raw
}

// fwUsePaths points the module at a fixture directory. No file exists yet.
func fwUsePaths(t *testing.T) string {
	t.Helper()
	dir := fwDir(t)
	original := firewallPaths
	firewallPaths = firewallPathSet{
		pfConf:       filepath.Join(dir, "pf.conf"),
		pfAnchors:    filepath.Join(dir, "pf.anchors"),
		legacyPlist:  filepath.Join(dir, "alf.plist"),
		managedPlist: filepath.Join(dir, "managed.plist"),
	}
	t.Cleanup(func() { firewallPaths = original })
	return dir
}

func fwStream(t *testing.T) []types.Record {
	t.Helper()
	recs, err := collectTestModule(t.Context(), firewallModule{})
	if err != nil {
		t.Fatalf("Stream error = %v", err)
	}
	return recs
}

func fwKinds(recs []types.Record) []string {
	var kinds []string
	for _, r := range recs {
		kinds = append(kinds, fmt.Sprint(r.Data["record_kind"]))
	}
	return kinds
}

func fwInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	}
	return -1
}

func fwCounter(t *testing.T, status types.Record, key string) int {
	t.Helper()
	v, ok := status.Data[key]
	if !ok {
		t.Fatalf("status key %q is absent; keys: %v", key, status.Data)
	}
	return fwInt(v)
}

func fwRequireCounters(t *testing.T, status types.Record, want map[string]int) {
	t.Helper()
	for key, n := range want {
		if got := fwCounter(t, status, key); got != n {
			t.Errorf("status %s = %d, want %d", key, got, n)
		}
	}
}

func fwPartial(status types.Record) bool { return status.Data["partial"] == true }

// fwFileByPath returns the pf_config_file record of path.
func fwFileByPath(t *testing.T, recs []types.Record, path string) types.Record {
	t.Helper()
	for _, r := range recordsByKind(recs, "pf_config_file") {
		if r.Data["path"] == path {
			return r
		}
	}
	t.Fatalf("no pf_config_file record for %q; kinds: %v", path, fwKinds(recs))
	return types.Record{}
}

func fwRefs(t *testing.T, rec types.Record) []map[string]any {
	t.Helper()
	refs, _ := rec.Data["file_references"].([]map[string]any)
	return refs
}

func fwSHA1(raw []byte) string {
	sum := sha1.Sum(raw)
	return hex.EncodeToString(sum[:])
}

func TestFirewallPlan(t *testing.T) {
	m := firewallModule{}
	if !reflect.DeepEqual(m.Plan(), collection.ModulePlan{}) {
		t.Errorf("Plan() = %#v, want an empty plan", m.Plan())
	}
	if m.Name() != "firewall" || m.Category() != "network" {
		t.Errorf("Name, Category = %q, %q, want firewall, network", m.Name(), m.Category())
	}
}

// fwHappyFixture writes a stock-like ruleset, the managed plist and the
// root outputs. It returns the fixture directory.
func fwHappyFixture(t *testing.T) string {
	t.Helper()
	dir := fwUsePaths(t)
	anchor := filepath.Join(dir, "pf.anchors", "com.apple")
	fwWrite(t, firewallPaths.pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\nload anchor \"com.apple\" from \""+anchor+"\"\n"))
	fwWrite(t, anchor, []byte("anchor \"200.AirDrop/*\"\n"))
	fwWrite(t, firewallPaths.managedPlist, fwTestdata(t, "firewall_managed.xml"))
	fwUseOutputs(t, fwRootOutputs(t))
	return dir
}

func TestFirewallHappyPath(t *testing.T) {
	dir := fwHappyFixture(t)
	recs := fwStream(t)

	// Each app rule follows its --listapps record, and the five alf_query
	// records come before the pf_query records.
	wantKinds := []string{"pf_config_file", "pf_config_file", "alf_plist",
		"alf_query", "alf_query", "alf_query", "alf_query", "alf_query",
		"alf_app_rule", "alf_app_rule", "alf_app_rule",
	}
	for range 8 + 3*len(fwAnchors) {
		wantKinds = append(wantKinds, "pf_query")
	}
	wantKinds = append(wantKinds, collection.StatusRecordKind)
	if got := fwKinds(recs); !slices.Equal(got, wantKinds) {
		t.Fatalf("record kinds = %v\nwant %v", got, wantKinds)
	}

	conf := recs[0]
	if conf.Data["path"] != firewallPaths.pfConf || conf.Data["discovery"] != "default_path" || fwFileObject(t, conf.Data, firewallPaths.pfConf, collection.FileSourceFstat)["object_type"] != "regular" {
		t.Errorf("pf.conf record = %#v", conf.Data)
	}
	listing := recs[1]
	if listing.Data["path"] != filepath.Join(dir, "pf.anchors", "com.apple") || listing.Data["discovery"] != "pf_anchors_listing" {
		t.Errorf("anchors record = %#v", listing.Data)
	}
	refs := fwRefs(t, conf)
	if len(refs) != 1 || refs[0]["directive"] != "load_anchor" || refs[0]["outcome"] != "duplicate" || refs[0]["line_number"] != 3 {
		t.Errorf("pf.conf file_references = %#v, want one duplicate load_anchor on line 3", refs)
	}

	plist := recs[2]
	if plist.Data["source_type"] != "managed_firewall_policy" {
		t.Errorf("alf_plist source_type = %v", plist.Data["source_type"])
	}
	body, _ := plist.Data["plist"].(map[string]any)
	if body["EnableFirewall"] != true || body["BlockAllIncoming"] != false {
		t.Errorf("alf_plist plist = %#v", plist.Data["plist"])
	}

	alf := recordsByKind(recs, "alf_query")
	if alf[0].Data["global_state"] != 1 || alf[0].Data["global_state_label"] != "on" {
		t.Errorf("--getglobalstate record = %#v", alf[0].Data)
	}
	if alf[1].Data["block_all"] != false {
		t.Errorf("--getblockall record = %#v", alf[1].Data)
	}
	if alf[2].Data["allow_signed_builtin"] != true || alf[2].Data["allow_signed_downloaded"] != true {
		t.Errorf("--getallowsigned record = %#v", alf[2].Data)
	}
	if alf[3].Data["stealth_mode"] != true {
		t.Errorf("--getstealthmode record = %#v", alf[3].Data)
	}
	if alf[4].Data["reported_app_count"] != 3 || alf[4].Data["option"] != "--listapps" {
		t.Errorf("--listapps record = %#v", alf[4].Data)
	}
	if alf[0].Data["socketfilterfw_output"] != fwGlobalState || alf[0].Data["exit_code"] != 0 {
		t.Errorf("--getglobalstate raw output or exit code = %#v", alf[0].Data)
	}
	apps := recordsByKind(recs, "alf_app_rule")
	if apps[0].Data["application"] != "/Applications/Example App.app/Contents/MacOS/Example App" || apps[0].Data["allowed"] != true {
		t.Errorf("first app rule = %#v", apps[0].Data)
	}
	if apps[1].Data["allowed"] != false || apps[1].Data["rule"] != "Block incoming connections" {
		t.Errorf("second app rule = %#v", apps[1].Data)
	}

	pf := recordsByKind(recs, "pf_query")
	names := []string{"info", "references", "anchors", "rules", "nat", "tables", "table_addresses", "table_addresses"}
	for i, want := range names {
		if pf[i].Data["query"] != want {
			t.Errorf("pf_query %d = %v, want %s", i, pf[i].Data["query"], want)
		}
	}
	if pf[0].Data["pf_status"] != "Enabled" || pf[0].Data["pf_enabled_duration"] != "0 days 00:02:03" {
		t.Errorf("pfctl -s info record = %#v", pf[0].Data)
	}
	if pf[0].Data["pfctl_stderr"] != fwAltq {
		t.Errorf("pfctl stderr = %#v, want the ALTQ line kept", pf[0].Data["pfctl_stderr"])
	}
	if pf[6].Data["table"] != "blocklist" || !slices.Equal(pf[6].Data["arguments"].([]string), []string{"-t", "blocklist", "-T", "show"}) {
		t.Errorf("first table record = %#v", pf[6].Data)
	}
	if pf[3].Data["anchor"] != nil || !slices.Equal(pf[3].Data["arguments"].([]string), []string{"-s", "rules"}) {
		t.Errorf("main rules record = %#v, want -s rules and no anchor", pf[3].Data)
	}
	for i, anchor := range fwAnchors {
		for j, query := range []string{"rules", "nat", "tables"} {
			rec := pf[8+3*i+j]
			if rec.Data["query"] != query || rec.Data["anchor"] != anchor || rec.Data["arguments"].([]string)[1] != anchor {
				t.Errorf("anchor query %s %s = %#v", anchor, query, rec.Data)
			}
		}
	}
	if got := pf[8+3*2].Data["pfctl_output"]; got != fwAnchorFirewallRules {
		t.Errorf("250.ApplicationFirewall rules output = %#v, want %#v", got, fwAnchorFirewallRules)
	}

	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{
		"pf_config_files_emitted": 2, "pf_queries_emitted": 8 + 3*len(fwAnchors), "alf_queries_emitted": 5,
		"alf_app_rules_emitted": 3, "alf_plists_emitted": 1, "artifacts_excluded": 1,
		"pf_references_excluded": 1, "pf_queries_skipped": 0, "alf_queries_unparsed_count": 0,
	})
	if fwPartial(status) {
		t.Errorf("partial = true, want false; status %#v", status.Data)
	}
}

func TestFirewallSocketfilterfwParse(t *testing.T) {
	tests := []struct {
		name, option, output string
		want                 map[string]any
		wantParseError       bool
	}{
		{"state on", "--getglobalstate", "Firewall is enabled. (State = 1)", map[string]any{"global_state": 1, "global_state_label": "on"}, false},
		{"state off", "--getglobalstate", "Firewall is disabled. (State = 0)", map[string]any{"global_state": 0, "global_state_label": "off"}, false},
		{"state block all", "--getglobalstate", "Firewall is set to block all. (State = 2)", map[string]any{"global_state": 2, "global_state_label": "block_all"}, false},
		{"state unknown code", "--getglobalstate", "Firewall is odd. (State = 7)", map[string]any{"global_state": 7}, false},
		{"block all long wording off", "--getblockall", "Firewall has block all state set to disabled.", map[string]any{"block_all": false}, false},
		{"block all long wording on", "--getblockall", "Firewall has block all state set to enabled.", map[string]any{"block_all": true}, false},
		{"block all short wording on", "--getblockall", "Block all ENABLED!", map[string]any{"block_all": true}, false},
		{"block all short wording off", "--getblockall", "Block all DISABLED!", map[string]any{"block_all": false}, false},
		{"allow signed pair on", "--getallowsigned", fwAllowSigned, map[string]any{"allow_signed_builtin": true, "allow_signed_downloaded": true}, false},
		{"allow signed mixed", "--getallowsigned",
			"Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software DISABLED.\n",
			map[string]any{"allow_signed_builtin": true, "allow_signed_downloaded": false}, false},
		{"stealth on", "--getstealthmode", "Firewall stealth mode is on", map[string]any{"stealth_mode": true}, false},
		{"stealth off", "--getstealthmode", "Firewall stealth mode is off", map[string]any{"stealth_mode": false}, false},
		{"managed text, state", "--getglobalstate", fwManaged, map[string]any{}, true},
		{"managed text, block all", "--getblockall", fwManaged, map[string]any{}, true},
		{"managed text, allow signed", "--getallowsigned", fwManaged, map[string]any{}, true},
		{"managed text, stealth", "--getstealthmode", fwManaged, map[string]any{}, true},
		{"one allow signed line", "--getallowsigned", "Automatically allow built-in signed software ENABLED.\n", map[string]any{"allow_signed_builtin": true}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := map[string]any{}
			parseErr := parseFirewallALF(tt.option, tt.output, data)
			if (parseErr != "") != tt.wantParseError {
				t.Errorf("parse error = %q, want error: %v", parseErr, tt.wantParseError)
			}
			if !reflect.DeepEqual(data, tt.want) {
				t.Errorf("parsed fields = %#v, want %#v", data, tt.want)
			}
		})
	}
}

func TestFirewallManagedTextKeepsRawOutput(t *testing.T) {
	fwUsePaths(t)
	outputs := fwRootOutputs(t)
	sfw := firewallSocketfilterfwPath
	for _, option := range []string{"--getglobalstate", "--getblockall", "--getallowsigned", "--getstealthmode"} {
		outputs[fwKey(sfw, option)] = fwCommand{stdout: fwManaged}
	}
	fwUseOutputs(t, outputs)
	recs := fwStream(t)

	alf := recordsByKind(recs, "alf_query")
	if len(alf) != 5 {
		t.Fatalf("alf_query records = %d, want 5", len(alf))
	}
	for _, r := range alf[:4] {
		if r.Data["parse_error"] == nil || r.Data["socketfilterfw_output"] != fwManaged {
			t.Errorf("%v record = %#v, want parse_error and the raw output", r.Data["option"], r.Data)
		}
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{"alf_queries_unparsed_count": 4})
	if fwPartial(status) {
		t.Errorf("partial = true, want false: the managed text keeps the raw output (%#v)", collection.PartialReasons(status.Data))
	}
}

func TestFirewallListApps(t *testing.T) {
	t.Run("parse", func(t *testing.T) {
		out := "Total number of apps = 5\n\n" +
			"1 : /Applications/Example App.app/Contents/MacOS/Example App \n\t\t\t (Allow incoming connections)\n\n" +
			"2 : /opt/tools/odd \n\t\t\t (Something else)\n\n" +
			"3 : /opt/tools/no-rule \n" +
			"4 : /opt/tools/blocked \n\t\t\t (Block incoming connections)\n" +
			"garbage line\n" +
			"5 : /opt/tools/last \n\t\t\t (Allow incoming connections)\n"
		apps := parseFirewallApps(out)
		if apps.reported == nil || *apps.reported != 5 {
			t.Fatalf("reported = %v, want 5", apps.reported)
		}
		if len(apps.entries) != 5 {
			t.Fatalf("entries = %d, want 5 (entries after a corrupt entry stay)", len(apps.entries))
		}
		first := apps.entries[0]
		if first.index != 1 || first.application != "/Applications/Example App.app/Contents/MacOS/Example App" ||
			first.allowed == nil || !*first.allowed || first.parseError != "" || len(first.lines) != 2 {
			t.Errorf("first entry = %#v", first)
		}
		if odd := apps.entries[1]; odd.rule != "Something else" || odd.allowed != nil || odd.parseError == "" || len(odd.lines) != 2 {
			t.Errorf("unknown-rule entry = %#v, want the rule kept, no allowed value and a parse error", odd)
		}
		if missing := apps.entries[2]; missing.hasRule || missing.parseError == "" || len(missing.lines) != 1 {
			t.Errorf("missing-rule entry = %#v", missing)
		}
		if blocked := apps.entries[3]; blocked.allowed == nil || *blocked.allowed {
			t.Errorf("block entry = %#v", blocked)
		}
		if last := apps.entries[4]; last.index != 5 || last.parseError != "" {
			t.Errorf("last entry = %#v", last)
		}
		if !slices.Equal(apps.unparsed, []string{"garbage line"}) {
			t.Errorf("unparsed = %v, want the garbage line", apps.unparsed)
		}
	})

	t.Run("stream", func(t *testing.T) {
		fwUsePaths(t)
		outputs := fwBaseOutputs(t)
		outputs[fwKey(firewallSocketfilterfwPath, "--listapps")] = fwCommand{stdout: "Total number of apps = 3\n" +
			"1 : /opt/a \n\t (Something else)\n" +
			"2 : /opt/b \n" +
			"stray text\n" +
			"3 : /opt/c \n\t (Allow incoming connections)\n"}
		fwUseOutputs(t, outputs)
		recs := fwStream(t)
		rules := recordsByKind(recs, "alf_app_rule")
		if len(rules) != 3 {
			t.Fatalf("alf_app_rule records = %d, want 3", len(rules))
		}
		query := recordsByKind(recs, "alf_query")[4]
		if !reflect.DeepEqual(query.Data["unparsed_lines"], []string{"stray text"}) || query.Data["parse_error"] == nil {
			t.Errorf("--listapps record = %#v, want unparsed_lines and a parse_error", query.Data)
		}
		status := requireStatus(t, recs, collection.TerminationCompleted)
		fwRequireCounters(t, status, map[string]int{"alf_app_rules_unparsed_count": 2, "alf_app_rules_emitted": 3})
		if n := len(statusIssues(status, "app_count_mismatch")); n != 0 {
			t.Errorf("app_count_mismatch issues = %d, want 0 when the count agrees", n)
		}
	})

	t.Run("count mismatch is partial", func(t *testing.T) {
		fwUsePaths(t)
		outputs := fwRootOutputs(t)
		outputs[fwKey(firewallSocketfilterfwPath, "--listapps")] = fwCommand{stdout: "Total number of apps = 5\n" +
			"1 : /opt/a \n\t (Allow incoming connections)\n"}
		fwUseOutputs(t, outputs)
		recs := fwStream(t)
		status := requireStatus(t, recs, collection.TerminationCompleted)
		if n := len(statusIssues(status, "app_count_mismatch")); n != 1 {
			t.Fatalf("app_count_mismatch issues = %d, want 1", n)
		}
		if !fwPartial(status) {
			t.Error("partial = false, want true after a count mismatch")
		}
	})
}

func TestFirewallReferences(t *testing.T) {
	tests := []struct {
		name  string
		conf  string
		files map[string]string
		// wantOutcomes are the outcomes in file_references of pf.conf.
		wantOutcomes   []string
		wantDirectives []string
		wantFiles      int
		wantExcluded   int
	}{
		{"include", "include \"{dir}/a.conf\"\n", map[string]string{"a.conf": "# empty\n"},
			[]string{"collected"}, []string{"include"}, 2, 0},
		{"load anchor with quoted name", "load anchor \"x\" from \"{dir}/b.conf\"\n", map[string]string{"b.conf": "\n"},
			[]string{"collected"}, []string{"load_anchor"}, 2, 0},
		{"load anchor with plain name", "load anchor x from \"{dir}/b.conf\"\n", map[string]string{"b.conf": "\n"},
			[]string{"collected"}, []string{"load_anchor"}, 2, 0},
		{"table files", "table <bad> persist file \"{dir}/t1\" file \"{dir}/t2\"\n", map[string]string{"t1": "192.0.2.1\n", "t2": "192.0.2.2\n"},
			[]string{"collected", "collected"}, []string{"table_file", "table_file"}, 3, 0},
		{"include with single quotes", "include '{dir}/a.conf'\n", map[string]string{"a.conf": "# empty\n"},
			[]string{"collected"}, []string{"include"}, 2, 0},
		{"load anchor with single quotes", "load anchor 'x' from '{dir}/b.conf'\n", map[string]string{"b.conf": "\n"},
			[]string{"collected"}, []string{"load_anchor"}, 2, 0},
		{"table file with single quotes", "table <bad> persist file '{dir}/t1'\n", map[string]string{"t1": "192.0.2.1\n"},
			[]string{"collected"}, []string{"table_file"}, 2, 0},
		{"table with a trailing comment", "table <bad> { 192.0.2.1 } # file \"{dir}/t1\"\n", map[string]string{"t1": "192.0.2.1\n"},
			nil, nil, 1, 0},
		{"hash in a quoted path", "include \"{dir}/a#b.conf\" # comment\n", map[string]string{"a#b.conf": "\n"},
			[]string{"collected"}, []string{"include"}, 2, 0},
		{"commented line", "# include \"{dir}/a.conf\"\n   # load anchor x from \"{dir}/a.conf\"\n", map[string]string{"a.conf": "\n"},
			nil, nil, 1, 0},
		{"relative path", "include \"rules/a.conf\"\n", nil,
			[]string{"not_absolute"}, []string{"include"}, 1, 1},
		{"absent target", "include \"{dir}/missing.conf\"\n", nil,
			[]string{"absent"}, []string{"include"}, 1, 1},
		{"self include", "include \"{dir}/pf.conf\"\n", nil,
			[]string{"duplicate"}, []string{"include"}, 1, 1},
		{"cycle", "include \"{dir}/a.conf\"\n", map[string]string{"a.conf": "include \"{dir}/b.conf\"\n", "b.conf": "include \"{dir}/a.conf\"\n"},
			[]string{"collected"}, []string{"include"}, 3, 1},
		{"same file twice", "include \"{dir}/a.conf\"\ninclude \"{dir}/a.conf\"\n", map[string]string{"a.conf": "\n"},
			[]string{"collected", "duplicate"}, []string{"include", "include"}, 2, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := fwUsePaths(t)
			fwUseOutputs(t, fwBaseOutputs(t))
			fwWrite(t, firewallPaths.pfConf, []byte(strings.ReplaceAll(tt.conf, "{dir}", dir)))
			for name, content := range tt.files {
				fwWrite(t, filepath.Join(dir, name), []byte(strings.ReplaceAll(content, "{dir}", dir)))
			}
			recs := fwStream(t)
			if got := len(recordsByKind(recs, "pf_config_file")); got != tt.wantFiles {
				t.Errorf("pf_config_file records = %d, want %d", got, tt.wantFiles)
			}
			var outcomes, directives []string
			for _, ref := range fwRefs(t, fwFileByPath(t, recs, firewallPaths.pfConf)) {
				outcomes = append(outcomes, fmt.Sprint(ref["outcome"]))
				directives = append(directives, fmt.Sprint(ref["directive"]))
			}
			if !slices.Equal(outcomes, tt.wantOutcomes) || !slices.Equal(directives, tt.wantDirectives) {
				t.Errorf("outcomes, directives = %v, %v; want %v, %v", outcomes, directives, tt.wantOutcomes, tt.wantDirectives)
			}
			status := requireStatus(t, recs, collection.TerminationCompleted)
			fwRequireCounters(t, status, map[string]int{"pf_references_excluded": tt.wantExcluded})
		})
	}
}

func TestFirewallReferenceFields(t *testing.T) {
	dir := fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	line := "include \"" + dir + "/sub/../a.conf\" # trailing comment"
	fwWrite(t, firewallPaths.pfConf, []byte("\n"+line+"\n"))
	fwWrite(t, filepath.Join(dir, "a.conf"), []byte("x\n"))
	recs := fwStream(t)

	ref := fwRefs(t, fwFileByPath(t, recs, firewallPaths.pfConf))[0]
	if ref["line_number"] != 2 || ref["line"] != line || ref["reference"] != dir+"/sub/../a.conf" || ref["resolved_path"] != filepath.Join(dir, "a.conf") {
		t.Errorf("reference entry = %#v", ref)
	}
	child := fwFileByPath(t, recs, filepath.Join(dir, "a.conf"))
	if child.Data["discovery"] != "reference" || child.Data["reference_depth"] != 1 ||
		child.Data["referenced_from_path"] != firewallPaths.pfConf || child.Data["reference_line_number"] != 2 ||
		child.Data["written_path"] != dir+"/sub/../a.conf" {
		t.Errorf("referenced file record = %#v", child.Data)
	}
}

func TestFirewallReferencePathMapping(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/pf.anchors/x":     "/private/etc/pf.anchors/x",
		"/var/db/x":             "/private/var/db/x",
		"/tmp/x":                "/private/tmp/x",
		"/etc":                  "/private/etc",
		"/etcetera/x":           "/etcetera/x",
		"/private/etc/x":        "/private/etc/x",
		"/Library/x/../y":       "/Library/y",
		"/etc/pf.anchors/../pf": "/private/etc/pf",
	} {
		if got := mapFirewallPath(in); got != want {
			t.Errorf("mapFirewallPath(%q) = %q, want %q", in, got, want)
		}
	}

	fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	fwWrite(t, firewallPaths.pfConf, []byte("include \"/etc/kangal-firewall-test-absent.conf\"\n"))
	recs := fwStream(t)
	ref := fwRefs(t, fwFileByPath(t, recs, firewallPaths.pfConf))[0]
	if ref["resolved_path"] != "/private/etc/kangal-firewall-test-absent.conf" || ref["outcome"] != "absent" {
		t.Errorf("reference entry = %#v, want the /private path and outcome absent", ref)
	}
}

func TestFirewallReferenceDepth(t *testing.T) {
	dir := fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	// pf.conf is depth 0 and f12 is depth 12. The old limit was 8. f12
	// names f1 again: seen ends the loop.
	const last = 12
	fwWrite(t, firewallPaths.pfConf, []byte("include \""+dir+"/f1\"\n"))
	for i := 1; i <= last; i++ {
		next := i + 1
		if i == last {
			next = 1
		}
		fwWrite(t, filepath.Join(dir, fmt.Sprintf("f%d", i)), []byte(fmt.Sprintf("include \"%s/f%d\"\n", dir, next)))
	}
	recs := fwStream(t)

	if got := len(recordsByKind(recs, "pf_config_file")); got != last+1 {
		t.Errorf("pf_config_file records = %d, want %d (pf.conf and f1 to f%d)", got, last+1, last)
	}
	deepest := fwFileByPath(t, recs, filepath.Join(dir, fmt.Sprintf("f%d", last)))
	if deepest.Data["reference_depth"] != last {
		t.Errorf("f%d depth = %v, want %d", last, deepest.Data["reference_depth"], last)
	}
	if refs := fwRefs(t, deepest); len(refs) != 1 || refs[0]["outcome"] != "duplicate" {
		t.Errorf("f%d references = %#v, want one duplicate", last, refs)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	// fwBaseOutputs makes pfctl fail, so only the reference counters are
	// checked here.
	fwRequireCounters(t, status, map[string]int{"pf_references_excluded": 1, "pf_config_file_errors": 0})
	if _, ok := status.Data["pf_references_skipped"]; ok {
		t.Error("status has the removed pf_references_skipped counter")
	}
}

func TestFirewallSymlinks(t *testing.T) {
	dir := fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	target := filepath.Join(dir, "target.conf")
	fwWrite(t, target, []byte("# real content\n"))
	fwWrite(t, filepath.Join(dir, "real", "inner.conf"), []byte("# inner\n"))
	for link, to := range map[string]string{
		filepath.Join(dir, "pf.anchors", "linked"): target,
		filepath.Join(dir, "reflink"):              target,
		filepath.Join(dir, "linkdir"):              filepath.Join(dir, "real"),
	} {
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	fwWrite(t, firewallPaths.pfConf, []byte("include \""+dir+"/reflink\"\ninclude \""+dir+"/linkdir/inner.conf\"\n"))
	recs := fwStream(t)

	anchorLink := fwFileByPath(t, recs, filepath.Join(dir, "pf.anchors", "linked"))
	if file := fwFileObject(t, anchorLink.Data, filepath.Join(dir, "pf.anchors", "linked"), collection.FileSourceFstatat); file["object_type"] != "symlink" || file["symlink_target"] != target {
		t.Errorf("anchors symlink record = %#v", anchorLink.Data)
	}
	refLink := fwFileByPath(t, recs, filepath.Join(dir, "reflink"))
	if file := fwFileObject(t, refLink.Data, filepath.Join(dir, "reflink"), collection.FileSourceFstatat); file["object_type"] != "symlink" || file["symlink_target"] != target {
		t.Errorf("referenced symlink record = %#v", refLink.Data)
	}
	for _, r := range []types.Record{anchorLink, refLink} {
		if r.Data["content_base64"] != nil || r.Data["content"] != nil {
			t.Errorf("symlink record %v has content, want none", r.Data["path"])
		}
	}
	for _, r := range recordsByKind(recs, "pf_config_file") {
		if r.Data["path"] == target {
			t.Error("the symlink target was read, want it left alone")
		}
	}
	refs := fwRefs(t, fwFileByPath(t, recs, firewallPaths.pfConf))
	if len(refs) != 2 || refs[0]["outcome"] != "symlink" || refs[1]["outcome"] != "symlink_ancestor" ||
		refs[1]["symlink_ancestor_path"] != filepath.Join(dir, "linkdir") {
		t.Errorf("pf.conf references = %#v, want symlink and symlink_ancestor with the linkdir link", refs)
	}
	fwRequireLinkStat(t, refs[1], "symlink_ancestor_file", filepath.Join(dir, "linkdir"), filepath.Join(dir, "real"))
	for _, r := range recordsByKind(recs, "pf_config_file") {
		if r.Data["path"] == filepath.Join(dir, "linkdir", "inner.conf") || r.Data["path"] == filepath.Join(dir, "real", "inner.conf") {
			t.Errorf("record %v, want no record through the symlinked ancestor", r.Data["path"])
		}
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{"pf_config_file_errors": 0, "pf_references_excluded": 2})
	if reasons := collection.PartialReasons(status.Data); slices.ContainsFunc(reasons, func(r collection.Reason) bool {
		return r.Source == "pf_config_file_errors" || strings.HasPrefix(r.Path, filepath.Join(dir, "linkdir"))
	}) {
		t.Errorf("partial reasons = %#v, want none for a symlinked ancestor", reasons)
	}
}

func TestFirewallAnchorsDirEntries(t *testing.T) {
	dir := fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	fwWrite(t, filepath.Join(dir, "pf.anchors", "plain"), []byte("anchor \"x\"\n"))
	if err := os.Mkdir(filepath.Join(dir, "pf.anchors", "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	recs := fwStream(t)

	excluded := recordsByKind(recs, "excluded_entry")
	if len(excluded) != 1 || excluded[0].Data["path"] != filepath.Join(dir, "pf.anchors", "subdir") || excluded[0].Data["reason"] == "" {
		t.Fatalf("excluded_entry records = %#v, want one for subdir", excluded)
	}
	if got := len(recordsByKind(recs, "pf_config_file")); got != 1 {
		t.Errorf("pf_config_file records = %d, want 1 (the plain file)", got)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{"pf_anchor_entries_excluded": 1, "pf_config_files_emitted": 1})
	if reasons := collection.PartialReasons(status.Data); slices.ContainsFunc(reasons, func(r collection.Reason) bool { return r.Source == "pf_anchor_entries_excluded" }) {
		t.Error("an excluded directory is a partial reason, want none")
	}
}

func TestFirewallPFConfFailure(t *testing.T) {
	fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	if err := os.Mkdir(firewallPaths.pfConf, 0o755); err != nil {
		t.Fatal(err)
	}
	recs := fwStream(t)

	var found bool
	for _, r := range recordsByKind(recs, collection.ErrorRecordKind) {
		if r.Data["source"] == firewallPaths.pfConf {
			found = true
		}
	}
	if !found {
		t.Fatalf("no collection_error for pf.conf; kinds %v", fwKinds(recs))
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	requireSourceError(t, status, firewallPaths.pfConf, "not a regular file")
	if !fwPartial(status) {
		t.Error("partial = false, want true when pf.conf cannot be read")
	}
}

// TestFirewallPFFileItemFailure checks that a referenced file or a pf.anchors
// file that Kangal cannot read is an item failure: a pf_config_file record
// with read_error and evidence_partial, a read issue, the
// pf_config_file_errors counter, and a partial run.
func TestFirewallPFFileItemFailure(t *testing.T) {
	t.Run("referenced", func(t *testing.T) {
		dir := fwUsePaths(t)
		fwUseOutputs(t, fwRootOutputs(t))
		referenced := filepath.Join(dir, "refdir")
		if err := os.Mkdir(referenced, 0o755); err != nil {
			t.Fatal(err)
		}
		fwWrite(t, firewallPaths.pfConf, []byte("include \""+referenced+"\"\n"))
		recs := fwStream(t)

		refs := fwRefs(t, fwFileByPath(t, recs, firewallPaths.pfConf))
		if len(refs) != 1 || refs[0]["outcome"] != "read_error" {
			t.Errorf("pf.conf references = %#v, want one read_error", refs)
		}
		fwRequireItemFailure(t, recs, referenced)
	})
	t.Run("pf.anchors entry", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a file with mode 0")
		}
		dir := fwUsePaths(t)
		fwUseOutputs(t, fwRootOutputs(t))
		entry := filepath.Join(dir, "pf.anchors", "locked")
		fwWrite(t, entry, []byte("anchor \"x\"\n"))
		if err := os.Chmod(entry, 0); err != nil {
			t.Fatal(err)
		}
		fwRequireItemFailure(t, fwStream(t), entry)
	})
}

func fwRequireItemFailure(t *testing.T, recs []types.Record, path string) {
	t.Helper()
	rec := fwFileByPath(t, recs, path)
	if rec.Data["read_error"] == nil || rec.Data["evidence_partial"] != true || rec.Data["content_base64"] != nil {
		t.Errorf("record of %s = %#v, want read_error and evidence_partial", path, rec.Data)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireIssueKinds(t, status, "read")
	fwRequireCounters(t, status, map[string]int{"pf_config_file_errors": 1})
	if !fwPartial(status) {
		t.Error("partial = false, want true")
	}
	if reasons := collection.PartialReasons(status.Data); !slices.ContainsFunc(reasons, func(r collection.Reason) bool {
		return r.Source == "pf_config_file_errors"
	}) {
		t.Errorf("partial reasons = %#v, want pf_config_file_errors", reasons)
	}
}

func TestFirewallDirectoryListingFailure(t *testing.T) {
	dir := fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	// A file in place of the directory: the open of the directory fails.
	fwWrite(t, filepath.Join(dir, "pf.anchors"), []byte("not a directory"))
	recs := fwStream(t)

	var found bool
	for _, r := range recordsByKind(recs, collection.ErrorRecordKind) {
		if r.Data["source"] == firewallPaths.pfAnchors {
			found = true
		}
	}
	if !found {
		t.Fatalf("no collection_error for the pf.anchors directory; kinds %v", fwKinds(recs))
	}
	if !fwPartial(requireStatus(t, recs, collection.TerminationCompleted)) {
		t.Error("partial = false, want true")
	}
}

func TestFirewallPfctlGate(t *testing.T) {
	fwUsePaths(t)
	calls := fwUseOutputs(t, fwBaseOutputs(t))
	recs := fwStream(t)

	errs := recordsByKind(recs, collection.ErrorRecordKind)
	if len(errs) != 1 || errs[0].Data["source"] != "pfctl" {
		t.Fatalf("collection_error records = %#v, want exactly one for pfctl", errs)
	}
	if errs[0].Data["pfctl_stderr"] != fwDenied || errs[0].Data["pfctl_output"] != "" {
		t.Errorf("collection_error fields = %#v, want the whole stderr and the empty output", errs[0].Data)
	}
	if n := calls.count(firewallPfctlPath); n != 1 {
		t.Errorf("pfctl runs = %d, want 1 (the gate only)", n)
	}
	if len(recordsByKind(recs, "pf_query")) != 0 {
		t.Error("pf_query records exist after a failed gate")
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{"pf_queries_skipped": 5})
	if !fwPartial(status) {
		t.Error("partial = false, want true")
	}
	reasons := collection.PartialReasons(status.Data)
	if len(reasons) == 0 || reasons[0].Cause != collection.CauseRoot || reasons[0].Source != "pfctl" {
		t.Errorf("partial reasons = %#v, want a first reason with cause root for pfctl", reasons)
	}
}

func TestFirewallPfctlOutputWithError(t *testing.T) {
	fwUsePaths(t)
	outputs := fwRootOutputs(t)
	outputs[fwKey(firewallPfctlPath, "-s", "rules")] = fwCommand{
		stdout: "anchor \"x\" all\n", stderr: "pfctl: warning\n",
		err: fmt.Errorf("/sbin/pfctl: %w; stderr: pfctl: warning", fwExitError(t)),
	}
	fwUseOutputs(t, outputs)
	recs := fwStream(t)

	if errs := recordsByKind(recs, collection.ErrorRecordKind); len(errs) != 0 {
		t.Errorf("collection_error records = %d, want 0 when the command printed output", len(errs))
	}
	var rules types.Record
	for _, r := range recordsByKind(recs, "pf_query") {
		if r.Data["query"] == "rules" && r.Data["anchor"] == nil {
			rules = r
		}
	}
	if rules.Data["pfctl_output"] != "anchor \"x\" all\n" || rules.Data["exit_code"] != 1 || rules.Data["pfctl_stderr"] != "pfctl: warning\n" {
		t.Fatalf("rules record = %#v, want the output, exit code 1 and the stderr", rules.Data)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	requireSourceError(t, status, "pfctl", "run:")
	if !fwPartial(status) {
		t.Error("partial = false, want true after a command failure")
	}
}

func TestFirewallTimeout(t *testing.T) {
	fwUsePaths(t)
	outputs := fwBaseOutputs(t)
	outputs[fwKey(firewallSocketfilterfwPath, "--getstealthmode")] = fwCommand{
		err: fmt.Errorf("socketfilterfw --getstealthmode: %w", context.DeadlineExceeded),
	}
	fwUseOutputs(t, outputs)
	recs := fwStream(t)

	var found bool
	for _, r := range recordsByKind(recs, collection.ErrorRecordKind) {
		if r.Data["source"] == "socketfilterfw" {
			found = true
		}
	}
	if !found {
		t.Fatal("no collection_error for socketfilterfw after a timeout")
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	requireSourceError(t, status, "socketfilterfw", "deadline exceeded")
	if !fwPartial(status) {
		t.Error("partial = false, want true")
	}
	if got := len(recordsByKind(recs, "alf_query")); got != 4 {
		t.Errorf("alf_query records = %d, want 4 (the others stay)", got)
	}
}

func TestFirewallRunnerTimeout(t *testing.T) {
	_, err := runFirewallCommand(t.Context(), 50*time.Millisecond, "/bin/sleep", "5")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runFirewallCommand error = %v, want a deadline exceeded error", err)
	}
}

func TestFirewallManyTablesAreAllQueried(t *testing.T) {
	fwUsePaths(t)
	// The old limit stopped at 4096 pfctl runs.
	const names = 4100
	var table strings.Builder
	for i := range names {
		fmt.Fprintf(&table, "t%04d\n", i)
	}
	calls := fwUseRunner(t, func(path string, args []string) fwCommand {
		if path != firewallPfctlPath {
			return fwCommand{}
		}
		switch {
		case slices.Equal(args, []string{"-s", "info"}):
			return fwCommand{stdout: fwPFInfo}
		case slices.Equal(args, []string{"-s", "Tables"}):
			return fwCommand{stdout: table.String()}
		}
		return fwCommand{}
	})
	recs := fwStream(t)

	if n, want := calls.count(firewallPfctlPath), len(firewallPFQueries)+names; n != want {
		t.Errorf("pfctl runs = %d, want %d", n, want)
	}
	var tableRecords int
	for _, r := range recordsByKind(recs, "pf_query") {
		if r.Data["query"] == "table_addresses" {
			tableRecords++
		}
	}
	if tableRecords != names {
		t.Errorf("table_addresses records = %d, want %d", tableRecords, names)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	if fwPartial(status) {
		t.Errorf("partial = true, want false; status %#v", status.Data)
	}
	if errs := recordsByKind(recs, collection.ErrorRecordKind); len(errs) != 0 {
		t.Errorf("collection_error records = %#v, want none", errs)
	}
}

func TestFirewallPlists(t *testing.T) {
	const aliasSHA1 = "0c7a623fd2bbc05b06423be359e4021d36e721ad" // sha1 of the bytes 00 01 02, from shasum
	check := func(t *testing.T, rec types.Record) {
		t.Helper()
		if rec.Data["source_type"] != "legacy_alf_preferences" || rec.Data["path"] != firewallPaths.legacyPlist {
			t.Errorf("alf_plist = %#v", rec.Data)
		}
		body, _ := rec.Data["plist"].(map[string]any)
		apps, _ := body["applications"].([]any)
		if len(apps) != 1 {
			t.Fatalf("plist applications = %#v", body["applications"])
		}
		app, _ := apps[0].(map[string]any)
		if app["alias"] != "AAEC" || app["bundleid"] != "com.example.app" {
			t.Errorf("application entry = %#v, want the base64 stand-in for alias and source key spelling", app)
		}
		values, _ := rec.Data["plist_values"].(map[string]any)
		want := map[string]any{"value_type": "bytes", "sha1": aliasSHA1, "original_length": 3}
		if !reflect.DeepEqual(values["/applications/0/alias"], want) || len(values) != 1 {
			t.Errorf("plist_values = %#v, want only the alias stand-in", values)
		}
	}
	t.Run("binary", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwBaseOutputs(t))
		raw := fwTestdata(t, "firewall_legacy_alf.bplist")
		fwWrite(t, firewallPaths.legacyPlist, raw)
		rec := requireKindRecord(t, fwStream(t), "alf_plist")
		check(t, rec)
		if rec.Data["content_sha1"] != fwSHA1(raw) || rec.Data["content_original_length"] != len(raw) || rec.Data["plist_normalized"] != nil {
			t.Errorf("binary plist content keys = %#v", rec.Data)
		}
	})
	t.Run("xml", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwBaseOutputs(t))
		fwWrite(t, firewallPaths.legacyPlist, fwTestdata(t, "firewall_legacy_alf.xml"))
		check(t, requireKindRecord(t, fwStream(t), "alf_plist"))
	})
	t.Run("relaxed xml retry", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwBaseOutputs(t))
		raw := string(fwTestdata(t, "firewall_managed.xml"))
		raw = strings.Replace(raw, `<?xml version="1.0" encoding="UTF-8"?>`, `<?xml version=1.0 encoding=UTF-8?>`, 1)
		raw = strings.Replace(raw, `<plist version="1.0">`, `<plist version=1.0>`, 1)
		fwWrite(t, firewallPaths.managedPlist, []byte(raw))
		rec := requireKindRecord(t, fwStream(t), "alf_plist")
		body, _ := rec.Data["plist"].(map[string]any)
		if rec.Data["plist_normalized"] != true || body["EnableFirewall"] != true {
			t.Fatalf("relaxed plist record = %#v, want plist_normalized and the decoded plist", rec.Data)
		}
		got, err := base64.StdEncoding.DecodeString(fmt.Sprint(rec.Data["content_base64"]))
		if err != nil || string(got) != raw || rec.Data["content_sha1"] != fwSHA1([]byte(raw)) {
			t.Errorf("relaxed plist bytes were not kept whole (err %v)", err)
		}
	})
	t.Run("corrupt keeps the bytes and is not partial", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwRootOutputs(t))
		fwWrite(t, firewallPaths.legacyPlist, []byte("this is not a plist"))
		recs := fwStream(t)
		rec := requireKindRecord(t, recs, "alf_plist")
		if rec.Data["parse_error"] == nil || rec.Data["content_base64"] != base64.StdEncoding.EncodeToString([]byte("this is not a plist")) ||
			rec.Data["content_sha1"] != fwSHA1([]byte("this is not a plist")) || rec.Data["content_original_length"] != 19 || rec.Data["evidence_partial"] != nil {
			t.Errorf("corrupt plist record = %#v", rec.Data)
		}
		status := requireStatus(t, recs, collection.TerminationCompleted)
		fwRequireCounters(t, status, map[string]int{"alf_plists_unparsed_count": 1, "alf_plist_errors": 0})
		if fwPartial(status) {
			t.Errorf("partial = true, want false; status %#v", status.Data)
		}
	})
	t.Run("absent", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwRootOutputs(t))
		recs := fwStream(t)
		if len(recordsByKind(recs, "alf_plist")) != 0 {
			t.Error("alf_plist records exist for absent files")
		}
		status := requireStatus(t, recs, collection.TerminationCompleted)
		fwRequireCounters(t, status, map[string]int{"artifacts_excluded": 4, "alf_plists_emitted": 0})
	})
	t.Run("unreadable is an item error", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwRootOutputs(t))
		if err := os.Mkdir(firewallPaths.legacyPlist, 0o755); err != nil {
			t.Fatal(err)
		}
		recs := fwStream(t)
		rec := requireKindRecord(t, recs, "alf_plist")
		if rec.Data["read_error"] == nil || rec.Data["evidence_partial"] != true {
			t.Errorf("unreadable plist record = %#v", rec.Data)
		}
		status := requireStatus(t, recs, collection.TerminationCompleted)
		fwRequireIssueKinds(t, status, "read")
		fwRequireCounters(t, status, map[string]int{"alf_plist_errors": 1})
		if !fwPartial(status) {
			t.Error("partial = false, want true")
		}
	})
}

func TestFirewallPlistValueStandIns(t *testing.T) {
	zero := 0.0
	decoded := map[string]any{"items": []any{map[string]any{
		"blob":      []byte{0x00, 0xff, 0x10},
		"last/Used": time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		"in/range":  time.Date(2024, 5, 6, 7, 8, 9, 10, time.UTC),
		"nan":       zero / zero,
	}}}
	values := map[string]any{}
	root, _ := walkFirewallPlist(decoded, "", values).(map[string]any)
	items, _ := root["items"].([]any)
	item, _ := items[0].(map[string]any)
	wantItem := map[string]any{"blob": "AP8Q", "last/Used": "10000-01-01T00:00:00Z", "in/range": "2024-05-06T07:08:09.00000001Z", "nan": "NaN"}
	if !reflect.DeepEqual(item, wantItem) {
		t.Errorf("walked item = %#v, want %#v", item, wantItem)
	}
	wantValues := map[string]any{
		"/items/0/blob":       map[string]any{"value_type": "bytes", "sha1": "a14c2fba17201c1ead45b6c4af4409fbfc16ba8a", "original_length": 3},
		"/items/0/last~1Used": map[string]any{"value_type": "date", "error": "out of range"},
		"/items/0/nan":        map[string]any{"value_type": "float", "error": "out of range"},
	}
	if !reflect.DeepEqual(values, wantValues) {
		t.Errorf("values = %#v, want %#v", values, wantValues)
	}
}

func TestFirewallNonUTF8(t *testing.T) {
	fwUsePaths(t)
	outputs := fwBaseOutputs(t)
	outputs[fwKey(firewallSocketfilterfwPath, "--getglobalstate")] = fwCommand{stdout: "Firewall is enabled. (State = 1)\n\xff\xfe", stderr: "warn \xc3\x28"}
	fwUseOutputs(t, outputs)
	conf := []byte("# bad bytes \xff\xfe\n")
	fwWrite(t, firewallPaths.pfConf, conf)
	recs := fwStream(t)

	alf := recordsByKind(recs, "alf_query")[0]
	if alf.Data["socketfilterfw_output"] != nil || alf.Data["socketfilterfw_stderr"] != nil {
		t.Errorf("alf_query has text keys for non-UTF-8 bytes: %#v", alf.Data)
	}
	if alf.Data["socketfilterfw_output_base64"] != base64.StdEncoding.EncodeToString([]byte("Firewall is enabled. (State = 1)\n\xff\xfe")) ||
		alf.Data["socketfilterfw_stderr_base64"] != base64.StdEncoding.EncodeToString([]byte("warn \xc3\x28")) {
		t.Errorf("alf_query base64 keys = %#v", alf.Data)
	}
	if alf.Data["global_state"] != 1 {
		t.Errorf("global_state = %v, want 1 (parsing still works)", alf.Data["global_state"])
	}
	file := fwFileByPath(t, recs, firewallPaths.pfConf)
	if file.Data["content"] != nil || file.Data["content_base64"] != base64.StdEncoding.EncodeToString(conf) {
		t.Errorf("pf.conf record content keys = %#v, want only content_base64", file.Data)
	}
}

func TestFirewallLargeFile(t *testing.T) {
	fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	content := []byte(strings.Repeat("# a long comment line in a ruleset file\n", 40000))
	if len(content) < 1<<20 {
		t.Fatalf("fixture is %d bytes, want more than 1 MiB", len(content))
	}
	fwWrite(t, firewallPaths.pfConf, content)
	recs := fwStream(t)

	file := fwFileByPath(t, recs, firewallPaths.pfConf)
	if file.Data["content_sha1"] != fwSHA1(content) || file.Data["content_original_length"] != len(content) || file.Data["content"] != string(content) {
		t.Errorf("large file keys: sha1 %v, length %v", file.Data["content_sha1"], file.Data["content_original_length"])
	}
	if object := file.Data["file"].(map[string]any); object["sha1"] != fwSHA1(content) {
		t.Errorf("file.sha1 = %v, want the SHA-1 of the whole file", object["sha1"])
	}
	got, err := base64.StdEncoding.DecodeString(fmt.Sprint(file.Data["content_base64"]))
	if err != nil || len(got) != len(content) {
		t.Errorf("content_base64 length = %d (err %v), want %d", len(got), err, len(content))
	}
	for key := range file.Data {
		if strings.HasSuffix(key, "_truncated") || key == "skip_reason" || key == "evidence_partial" {
			t.Errorf("large file has the key %q, want the whole file with no truncation", key)
		}
	}
}

func TestFirewallTimestamps(t *testing.T) {
	t.Run("out of range year", func(t *testing.T) {
		info := fwStatInfo{stat: syscall.Stat_t{Mode: syscall.S_IFREG | 0o644}}
		info.stat.Mtimespec = syscall.Timespec{Sec: 253402300800, Nsec: 7} // 10000-01-01T00:00:00Z
		if got, ok := firewallModifiedTime(info); ok {
			t.Errorf("firewallModifiedTime = %v, true, want no event time for a year past 9999", got)
		}
		file := collection.FileObjectFromInfo("/x", collection.FileSourceFstat, info, collection.FileObjectOptions{})
		if file["modified_time"] != nil || file["modified_time_error"] != "out of range" || file["modified_time_raw"] != "253402300800.000000007" {
			t.Errorf("out of range file object = %#v", file)
		}
	})
	t.Run("file metadata", func(t *testing.T) {
		fwUsePaths(t)
		fwUseOutputs(t, fwBaseOutputs(t))
		fwWrite(t, firewallPaths.pfConf, []byte("# x\n"))
		mtime := time.Unix(1700000000, 500000000)
		if err := os.Chtimes(firewallPaths.pfConf, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		recs := fwStream(t)
		file := fwFileByPath(t, recs, firewallPaths.pfConf)
		object := fwFileObject(t, file.Data, firewallPaths.pfConf, collection.FileSourceFstat)
		if object["modified_time_raw"] != "1700000000.500000000" || object["modified_time"] != "2023-11-14T22:13:20.5Z" {
			t.Errorf("modified keys = %v, %v", object["modified_time_raw"], object["modified_time"])
		}
		if !file.EventTime.Equal(mtime.UTC()) || !strings.Contains(file.EventTimeDesc, "modification time of the ruleset file") {
			t.Errorf("event time = %v (%q), want the modification time", file.EventTime, file.EventTimeDesc)
		}
		if object["mode"] != uint32(0o100644) || object["access_mask"] != uint32(0o644) || object["uid"] != uint32(os.Getuid()) {
			t.Errorf("mode, access_mask, uid = %v, %v, %v", object["mode"], object["access_mask"], object["uid"])
		}
		for _, key := range []string{"device", "inode", "gid", "changed_time", "changed_time_raw", "birth_time", "birth_time_raw"} {
			if object[key] == nil {
				t.Errorf("metadata key %q is null", key)
			}
		}
		for _, key := range []string{"device", "inode", "uid", "gid", "mode", "mode_label", "file_type", "symlink_target", "modified_time", "modified_raw", "changed_time", "changed_raw", "birth_time", "birth_raw"} {
			if _, ok := file.Data[key]; ok {
				t.Errorf("pf_config_file has %q outside the file object", key)
			}
		}
		for _, r := range recordsByKind(recs, "alf_query") {
			if !strings.HasPrefix(r.EventTimeDesc, "collection_time (") || r.EventTime.IsZero() {
				t.Errorf("command record event time = %v (%q)", r.EventTime, r.EventTimeDesc)
			}
		}
	})
}

func TestFirewallCallbackRejection(t *testing.T) {
	fwHappyFixture(t)
	m := firewallModule{}
	total := len(fwStream(t))
	for _, at := range []int{1, 3, total / 2, total} {
		t.Run(fmt.Sprintf("call %d", at), func(t *testing.T) {
			statustest.SinkFailure(t, m, newTestCollectionRun(m), at)
		})
	}
}

func TestFirewallCancellation(t *testing.T) {
	fwHappyFixture(t)
	m := firewallModule{}
	t.Run("statustest", func(t *testing.T) {
		statustest.Cancelled(t, m, newTestCollectionRun(m))
		statustest.RejectAfterCancel(t, m, newTestCollectionRun(m))
	})
	stopErr := errors.New("stop the run")
	t.Run("permissive sink", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		var recs []types.Record
		err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
			recs = append(recs, r)
			if len(recs) == 2 {
				cancel(stopErr)
			}
			return nil
		})
		if !errors.Is(err, stopErr) {
			t.Fatalf("Stream error = %v, want %v", err, stopErr)
		}
		requireStatus(t, recs, collection.TerminationCancelled)
		if len(recordsByKind(recs, collection.ErrorRecordKind)) != 0 {
			t.Error("a cancellation wrote a collection_error record")
		}
	})
	t.Run("production-like sink", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		calls := 0
		err := m.Stream(ctx, newTestCollectionRun(m), func(types.Record) error {
			calls++
			if calls == 2 {
				cancel(stopErr)
			}
			return context.Cause(ctx)
		})
		if !errors.Is(err, stopErr) {
			t.Fatalf("Stream error = %v, want %v", err, stopErr)
		}
		if calls != 2 {
			t.Errorf("callback calls = %d, want 2 (none after the rejection)", calls)
		}
	})
	t.Run("a command stopped by the cancellation is not a source failure", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		fwUseRunner(t, func(string, []string) fwCommand {
			cancel(stopErr)
			return fwCommand{err: errors.New("signal: killed")}
		})
		var recs []types.Record
		err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
			recs = append(recs, r)
			return nil
		})
		if !errors.Is(err, stopErr) {
			t.Fatalf("Stream error = %v, want %v", err, stopErr)
		}
		status := requireStatus(t, recs, collection.TerminationCancelled)
		if errs := recordsByKind(recs, collection.ErrorRecordKind); len(errs) != 0 {
			t.Errorf("collection_error records = %d, want 0 after a cancellation", len(errs))
		}
		if sourceErrors, _ := status.Data["source_errors"].(map[string]string); len(sourceErrors) > 1 || (len(sourceErrors) == 1 && sourceErrors["context"] == "") {
			t.Errorf("source_errors = %v, want at most the cancel cause", sourceErrors)
		}
	})
}

func TestFirewallStatusContract(t *testing.T) {
	fwUsePaths(t)
	fwUseRunner(t, func(string, []string) fwCommand { return fwCommand{} })
	m := firewallModule{}
	t.Run("completed", func(t *testing.T) {
		status := statustest.Completed(t, "firewall", m, newTestCollectionRun(m))
		for _, counter := range firewallCounters {
			if _, ok := status.Data[counter]; !ok {
				t.Errorf("status counter %q is absent, want it present at 0", counter)
			}
		}
		fwRequireCounters(t, status, map[string]int{"pf_config_files_emitted": 0, "alf_plists_emitted": 0, "artifacts_excluded": 4})
	})
	t.Run("sink failure", func(t *testing.T) {
		statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
	})
}

func TestFirewallCommandRunner(t *testing.T) {
	t.Run("command setup", func(t *testing.T) {
		cmd := newFirewallCommand(t.Context(), firewallPfctlPath, "-s", "info")
		if !filepath.IsAbs(cmd.Path) || cmd.Path != firewallPfctlPath {
			t.Errorf("Path = %q, want %q", cmd.Path, firewallPfctlPath)
		}
		wantEnv := []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C", "HOME=/var/empty"}
		if !slices.Equal(cmd.Env, wantEnv) {
			t.Errorf("Env = %v, want %v", cmd.Env, wantEnv)
		}
		if cmd.Dir != "/" || cmd.WaitDelay != 5*time.Second {
			t.Errorf("Dir, WaitDelay = %q, %v, want /, 5s", cmd.Dir, cmd.WaitDelay)
		}
	})
	t.Run("environment and directory reach the process", func(t *testing.T) {
		res, err := runFirewallCommand(t.Context(), 10*time.Second, "/bin/sh", "-c", `printf '%s|%s|%s|%s|' "$PATH" "$LC_ALL" "$LANG" "$HOME"; pwd`)
		if err != nil {
			t.Fatalf("runFirewallCommand error = %v", err)
		}
		if got, want := strings.TrimSpace(string(res.stdout)), "/usr/bin:/bin:/usr/sbin:/sbin|C|C|/var/empty|/"; got != want {
			t.Fatalf("stdout = %q, want %q", got, want)
		}
	})
	t.Run("whole stderr and stdout on failure", func(t *testing.T) {
		res, err := runFirewallCommand(t.Context(), 10*time.Second, "/bin/sh", "-c", `printf out; /usr/bin/yes x | /usr/bin/head -c 300000 >&2; exit 3`)
		if err == nil || firewallExitCode(err) != 3 {
			t.Fatalf("error = %v, exit code %d, want exit code 3", err, firewallExitCode(err))
		}
		if string(res.stdout) != "out" || len(res.stderr) != 300000 {
			t.Errorf("stdout = %q, stderr length = %d, want out and 300000", res.stdout, len(res.stderr))
		}
	})
}

func TestFirewallRecordEnvelope(t *testing.T) {
	dir := fwHappyFixture(t)
	recs := fwStream(t)
	collected := recs[0].Collected
	for _, rec := range recs {
		kind, _ := rec.Data["record_kind"].(string)
		if rec.Hostname != "test-host" || rec.Tool != "kangal" || rec.Module != "firewall" || rec.Username != "" {
			t.Errorf("%s envelope = host %q tool %q module %q user %q", kind, rec.Hostname, rec.Tool, rec.Module, rec.Username)
		}
		if !rec.Collected.Equal(collected) {
			t.Errorf("%s Collected = %v, want the shared %v", kind, rec.Collected, collected)
		}
		switch kind {
		case "pf_config_file", "alf_plist":
			if path, _ := rec.Data["path"].(string); rec.SourcePath != path {
				t.Errorf("%s SourcePath = %q, want the file path %q", kind, rec.SourcePath, path)
			}
		case "alf_app_rule":
			if want := fwKey(firewallSocketfilterfwPath, "--listapps"); rec.SourcePath != want {
				t.Errorf("alf_app_rule SourcePath = %q, want %q", rec.SourcePath, want)
			}
		case "pf_query", "alf_query":
			if line, _ := rec.Data["command_line"].(string); line == "" || rec.SourcePath != line {
				t.Errorf("%s SourcePath = %q, want command_line %q", kind, rec.SourcePath, line)
			}
		}
	}
	if dir == "" {
		t.Fatal("empty fixture directory")
	}
}

// TestFirewallPFQueryEventTimeDesc checks that the -s References record does
// not say that the output has no timestamp: it has a TIMESTAMP column.
func TestFirewallPFQueryEventTimeDesc(t *testing.T) {
	fwHappyFixture(t)
	recs := fwStream(t)
	var seen bool
	for _, rec := range recordsByKind(recs, "pf_query") {
		want := "collection_time (pfctl output has no timestamp)"
		if rec.Data["query"] == "references" {
			seen = true
			want = "collection_time (the TIMESTAMP column of the References output stays in pfctl_output and is not parsed)"
		}
		if rec.EventTimeDesc != want || !rec.EventTime.Equal(rec.Collected) {
			t.Errorf("%s event_time_desc = %q at %v, want %q at the collection time", rec.SourcePath, rec.EventTimeDesc, rec.EventTime, want)
		}
	}
	if !seen {
		t.Fatal("no references pf_query record")
	}
}

func TestFirewallParsePFInfo(t *testing.T) {
	tests := []struct {
		name        string
		output      string
		status, dur string
		ok          bool
	}{
		{"enabled with duration", fwPFInfo, "Enabled", "0 days 00:02:03", true},
		{"disabled", "Status: Disabled                                 Debug: Urgent\n", "Disabled", "", true},
		{"enabled without duration", "Status: Enabled\n", "Enabled", "", true},
		{"no status line", "garbage\n", "", "", false},
	}
	for _, tt := range tests {
		status, duration, ok := parsePFInfo(tt.output)
		if status != tt.status || duration != tt.dur || ok != tt.ok {
			t.Errorf("%s: parsePFInfo(%q) = %q, %q, %v; want %q, %q, %v", tt.name, tt.output, status, duration, ok, tt.status, tt.dur, tt.ok)
		}
	}
}

func TestFirewallPFInfoUnparsedKeepsRawOutput(t *testing.T) {
	fwUsePaths(t)
	outputs := fwRootOutputs(t)
	outputs[fwKey(firewallPfctlPath, "-s", "info")] = fwCommand{stdout: "garbage\n"}
	fwUseOutputs(t, outputs)
	recs := fwStream(t)
	var info types.Record
	for _, rec := range recordsByKind(recs, "pf_query") {
		if rec.Data["query"] == "info" {
			info = rec
		}
	}
	if info.Data["parse_error"] == nil || info.Data["pfctl_output"] != "garbage\n" || info.Data["pf_status"] != nil {
		t.Errorf("info record = %#v, want parse_error, the raw output and no pf_status", info.Data)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{"pf_queries_unparsed_count": 1})
	if fwPartial(status) {
		t.Error("partial = true, want false: the raw output is kept")
	}
}

func TestFirewallNonGatePFQueryFailure(t *testing.T) {
	fwUsePaths(t)
	outputs := fwRootOutputs(t)
	outputs[fwKey(firewallPfctlPath, "-s", "Tables")] = fwCommand{err: fwExitError(t), stderr: "boom\n"}
	delete(outputs, fwKey(firewallPfctlPath, "-t", "blocklist", "-T", "show"))
	delete(outputs, fwKey(firewallPfctlPath, "-t", "allowlist", "-T", "show"))
	fwUseOutputs(t, outputs)
	recs := fwStream(t)
	if n := len(recordsByKind(recs, "collection_error")); n != 1 {
		t.Errorf("collection_error records = %d, want 1 for the failed tables query", n)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	if !fwPartial(status) {
		t.Error("partial = false, want true after a pfctl query with no output")
	}
	if n := len(recordsByKind(recs, "pf_query")); n != 5+3*len(fwAnchors) {
		t.Errorf("pf_query records = %d, want the 5 other queries and the anchor queries", n)
	}
}

// fwRequireIssueKinds fails unless the status issues have exactly these kinds.
func fwRequireIssueKinds(t *testing.T, status types.Record, want ...string) {
	t.Helper()
	issues, _ := status.Data["source_issues"].([]map[string]any)
	var got []string
	for _, issue := range issues {
		got = append(got, issue["kind"].(string))
	}
	if !slices.Equal(got, want) {
		t.Errorf("issue kinds = %v, want %v", got, want)
	}
}

func TestFirewallPfctlStderrError(t *testing.T) {
	fwUsePaths(t)
	outputs := fwRootOutputs(t)
	// pfctl -a '*' on macOS: the main ruleset, an error line on stderr, and
	// exit 0.
	outputs[fwKey(firewallPfctlPath, "-s", "rules")] = fwCommand{
		stdout: "anchor \"com.apple/*\" all\n",
		stderr: fwAltq + "pfctl: DIOCGETRULES: Invalid argument\n",
	}
	fwUseOutputs(t, outputs)
	recs := fwStream(t)

	if errs := recordsByKind(recs, collection.ErrorRecordKind); len(errs) != 0 {
		t.Errorf("collection_error records = %d, want 0 when the command printed output", len(errs))
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	requireSourceError(t, status, "pfctl", "pfctl: DIOCGETRULES: Invalid argument")
	if !fwPartial(status) {
		t.Error("partial = false, want true after a pfctl error line on stderr")
	}
	errText, _ := status.Data["source_errors"].(map[string]string)
	if strings.Contains(fmt.Sprint(errText), "ALTQ") {
		t.Errorf("source_errors = %v, want no ALTQ noise", errText)
	}
}

func TestFirewallPfctlAltqNoiseIsNotError(t *testing.T) {
	fwHappyFixture(t)
	recs := fwStream(t)
	status := requireStatus(t, recs, collection.TerminationCompleted)
	if fwPartial(status) {
		t.Errorf("partial = true with only ALTQ lines on stderr; status %#v", status.Data)
	}
}

func TestFirewallPfctlAnchorTables(t *testing.T) {
	fwUsePaths(t)
	outputs := fwRootOutputs(t)
	pf := firewallPfctlPath
	anchor := "com.apple/250.ApplicationFirewall"
	outputs[fwKey(pf, "-a", anchor, "-s", "Tables")] = fwCommand{stdout: "inner\n", stderr: fwAltq}
	outputs[fwKey(pf, "-a", anchor, "-t", "inner", "-T", "show")] = fwCommand{stdout: "   203.0.113.9\n", stderr: fwAltq}
	fwUseOutputs(t, outputs)
	recs := fwStream(t)

	var found bool
	for _, r := range recordsByKind(recs, "pf_query") {
		if r.Data["query"] == "table_addresses" && r.Data["anchor"] == anchor {
			found = true
			if r.Data["table"] != "inner" || r.Data["pfctl_output"] != "   203.0.113.9\n" ||
				!slices.Equal(r.Data["arguments"].([]string), []string{"-a", anchor, "-t", "inner", "-T", "show"}) {
				t.Errorf("anchor table record = %#v", r.Data)
			}
		}
	}
	if !found {
		t.Fatal("no table_addresses record for the anchor table")
	}
	if errs := recordsByKind(recs, collection.ErrorRecordKind); len(errs) != 0 {
		t.Errorf("collection_error records = %#v, want none", errs)
	}
}

func TestFirewallManyAnchorsAreAllQueried(t *testing.T) {
	fwUsePaths(t)
	// The old limit of 4096 pfctl runs stopped before the last anchors.
	const anchors = 1400
	var list strings.Builder
	for i := range anchors {
		fmt.Fprintf(&list, "a%04d\n", i)
	}
	calls := fwUseRunner(t, func(path string, args []string) fwCommand {
		if path != firewallPfctlPath {
			return fwCommand{}
		}
		switch {
		case slices.Equal(args, []string{"-s", "info"}):
			return fwCommand{stdout: fwPFInfo}
		case slices.Equal(args, []string{"-v", "-s", "Anchors"}):
			return fwCommand{stdout: list.String()}
		}
		return fwCommand{}
	})
	recs := fwStream(t)

	if n, want := calls.count(firewallPfctlPath), len(firewallPFQueries)+anchors*len(firewallPFAnchorQueries); n != want {
		t.Errorf("pfctl runs = %d, want %d", n, want)
	}
	status := requireStatus(t, recs, collection.TerminationCompleted)
	if fwPartial(status) {
		t.Errorf("partial = true, want false; status %#v", status.Data)
	}
}

func TestFirewallAppRuleSpacing(t *testing.T) {
	apps := parseFirewallApps("Total number of apps = 2\n" +
		"1 : /opt/a \n\t\t ( Allow incoming connections )\n" +
		"2 : /opt/b \n\t\t (  Block incoming connections)\n")
	if len(apps.entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(apps.entries))
	}
	first, second := apps.entries[0], apps.entries[1]
	if first.allowed == nil || !*first.allowed || first.parseError != "" || first.rule != " Allow incoming connections " {
		t.Errorf("first entry = %#v, want allowed true and the raw rule text", first)
	}
	if second.allowed == nil || *second.allowed || second.parseError != "" {
		t.Errorf("second entry = %#v, want allowed false", second)
	}
}

func TestFirewallAnchorsDirSymlink(t *testing.T) {
	dir := fwUsePaths(t)
	fwUseOutputs(t, fwBaseOutputs(t))
	target := filepath.Join(dir, "real-anchors")
	fwWrite(t, filepath.Join(target, "com.apple"), []byte("anchor \"x\"\n"))
	if err := os.Symlink(target, firewallPaths.pfAnchors); err != nil {
		t.Fatal(err)
	}
	// The stock pf.conf names a file in pf.anchors. The symbolic link is an
	// ancestor of the referenced path.
	anchor := filepath.Join(firewallPaths.pfAnchors, "com.apple")
	fwWrite(t, firewallPaths.pfConf, []byte("load anchor \"com.apple\" from \""+anchor+"\"\n"))
	recs := fwStream(t)

	for _, r := range recordsByKind(recs, collection.ErrorRecordKind) {
		if r.Data["source"] == firewallPaths.pfAnchors {
			t.Errorf("collection_error record %#v, want none for a symlinked pf.anchors", r.Data)
		}
	}
	refs := fwRefs(t, fwFileByPath(t, recs, firewallPaths.pfConf))
	if len(refs) != 1 || refs[0]["outcome"] != "symlink_ancestor" ||
		refs[0]["symlink_ancestor_path"] != firewallPaths.pfAnchors {
		t.Errorf("pf.conf file_references = %#v, want one symlink_ancestor reference with the pf.anchors link and target", refs)
	}
	if n := len(recordsByKind(recs, "pf_config_file")); n != 1 {
		t.Errorf("pf_config_file records = %d, want 1 (pf.conf only)", n)
	}
	excluded := recordsByKind(recs, "excluded_entry")
	if len(excluded) != 1 || excluded[0].Data["path"] != firewallPaths.pfAnchors ||
		excluded[0].Data["reason"] == "" {
		t.Fatalf("excluded_entry records = %#v, want one for pf.anchors", excluded)
	}
	fwRequireLinkStat(t, refs[0], "symlink_ancestor_file", firewallPaths.pfAnchors, target)
	fwRequireLinkStat(t, excluded[0].Data, "file", firewallPaths.pfAnchors, target)
	status := requireStatus(t, recs, collection.TerminationCompleted)
	fwRequireCounters(t, status, map[string]int{
		"symlinks_excluded": 1, "pf_config_files_emitted": 1, "pf_references_excluded": 1, "pf_config_file_errors": 0,
	})
	if reasons := collection.PartialReasons(status.Data); slices.ContainsFunc(reasons, func(r collection.Reason) bool {
		return strings.HasPrefix(r.Source, firewallPaths.pfAnchors) || strings.HasPrefix(r.Path, firewallPaths.pfAnchors) ||
			r.Source == "symlinks_excluded" || r.Source == "pf_config_file_errors"
	}) {
		t.Errorf("partial reasons = %#v, want none for the symlink or the reference through it", reasons)
	}
}

// fwRequireLinkStat checks that data[key] is the file metadata object of the
// symbolic link at link, from its fstatat: the inode, the link type and the
// target.
func fwRequireLinkStat(t *testing.T, data map[string]any, key, link, target string) {
	t.Helper()
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	file, ok := data[key].(map[string]any)
	if !ok {
		t.Fatalf("%s = %#v, want the file metadata object; data %#v", key, data[key], data)
	}
	fwCheckFileObject(t, file, link, collection.FileSourceFstatat)
	if file["inode"] != stat.Ino || file["object_type"] != "symlink" || file["symlink_target"] != target {
		t.Errorf("link object = inode %v object_type %v symlink_target %v, want inode %v, symlink, %s", file["inode"], file["object_type"], file["symlink_target"], stat.Ino, target)
	}
	for _, flat := range []string{"symlink_target", "inode", "mode", "mode_label", "modified_time", "modified_raw"} {
		if _, ok := data[flat]; ok {
			t.Errorf("%q is outside the file object; data %#v", flat, data)
		}
	}
}

// fwFileObject returns data.file and checks that it is the file metadata
// object of path with source.
func fwFileObject(t *testing.T, data map[string]any, path, source string) map[string]any {
	t.Helper()
	file, ok := data["file"].(map[string]any)
	if !ok {
		t.Fatalf("data.file = %#v, want the file metadata object", data["file"])
	}
	fwCheckFileObject(t, file, path, source)
	return file
}

func fwCheckFileObject(t *testing.T, file map[string]any, path, source string) {
	t.Helper()
	for _, key := range []string{
		"path", "source", "object_type", "mode", "access_mask", "uid", "gid", "owner_user", "owner_group",
		"device", "inode", "link_count", "logical_size", "flags", "stat_generation", "write_generation",
		"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
		"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
	} {
		if _, ok := file[key]; !ok {
			t.Errorf("file object of %s has no %s", path, key)
		}
	}
	if file["path"] != path || file["source"] != source {
		t.Errorf("file object path = %v, source = %v, want %s and %s", file["path"], file["source"], path, source)
	}
}

// fwStatInfo is an fs.FileInfo with a chosen stat.
type fwStatInfo struct{ stat syscall.Stat_t }

func (i fwStatInfo) Name() string      { return "x" }
func (i fwStatInfo) Size() int64       { return i.stat.Size }
func (i fwStatInfo) Mode() fs.FileMode { return 0o644 }
func (i fwStatInfo) ModTime() time.Time {
	return time.Unix(i.stat.Mtimespec.Sec, i.stat.Mtimespec.Nsec)
}
func (i fwStatInfo) IsDir() bool { return false }
func (i fwStatInfo) Sys() any    { return &i.stat }

// A symbolic link whose link text Kangal could not read gives a symlink
// object with a null symlink_target and the reason in symlink_target_error.
func TestFirewallFileObjectSymlinkTargetError(t *testing.T) {
	link := filepath.Join(t.TempDir(), "pf.conf")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	object := firewallFileObject(link, collection.FileSourceFstatat, info, "", collection.SymlinkTargetChangedAfterLstat)
	if object["object_type"] != "symlink" || object["symlink_target"] != nil || object["symlink_target_error"] != "changed after lstat" {
		t.Errorf("object_type, symlink_target, symlink_target_error = %#v, %#v, %#v; want symlink, nil, changed after lstat",
			object["object_type"], object["symlink_target"], object["symlink_target_error"])
	}
}

// TestFirewallFailedReadKeepsReadBytes checks that a read that fails after
// some bytes keeps those bytes in the pf_config_file record, with read_error
// and evidence_partial.
func TestFirewallFailedReadKeepsReadBytes(t *testing.T) {
	var recs []types.Record
	r := &firewallRun{
		ctx:  t.Context(),
		seen: map[string]struct{}{},
		st: collection.NewStatus(collection.StatusEnvelope{Module: firewallName, Category: netCategory}, func(rec types.Record) error {
			recs = append(recs, rec)
			return nil
		}),
	}
	read := []byte("pass in all\n\xff")
	err := r.emitPFFile(&firewallFile{path: "/private/etc/pf.conf", discovery: "default_path", read: firewallRead{
		state: firewallReadFailed, stage: "read", err: errors.New("read: input/output error"), raw: read,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %d", len(recs))
	}
	data := recs[0].Data
	sum := sha1.Sum(read)
	if data["read_error"] != "read: input/output error" || data["evidence_partial"] != true ||
		data["content_base64"] != base64.StdEncoding.EncodeToString(read) ||
		data["content_sha1"] != hex.EncodeToString(sum[:]) || data["content_original_length"] != len(read) {
		t.Errorf("record = %#v, want read_error, evidence_partial and the bytes read", data)
	}
}
