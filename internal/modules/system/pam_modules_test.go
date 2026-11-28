// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic output contract.
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

// pamTestSHA is a SHA-1 handle that follows the contract of the production
// service: Observe rejects a path that is not canonical, never follows a
// symlink (a symlink in a folder above the path gives a FileSymlinkError with
// that folder as the component), a final symlink gives a
// FileSymlinkError with the link identity, and a path that is not a regular
// file gives a FileIntegrityError.
type pamTestSHA struct {
	observed  []string
	digested  []string
	digestErr error
	// observeErr, when set, supplies an error for a path.
	observeErr func(path string) error
}

func (h *pamTestSHA) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	if err := ctx.Err(); err != nil {
		return collection.FileReference{}, err
	}
	h.observed = append(h.observed, path)
	reference := collection.FileReference{Path: path, OriginalPath: path}
	if filepath.Clean(path) != path {
		return collection.FileReference{}, fmt.Errorf("file path %q must be canonical; use %q", path, filepath.Clean(path))
	}
	if h.observeErr != nil {
		if err := h.observeErr(path); err != nil {
			return reference, err
		}
	}
	for dir := "/"; ; {
		next, _, _ := strings.Cut(strings.TrimPrefix(path, dir), "/")
		if next == "" || dir+next == path {
			break
		}
		dir += next
		if info, err := os.Lstat(dir); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			target, _ := os.Readlink(dir)
			return reference, &collection.FileSymlinkError{Path: path, Component: dir, Target: target}
		}
		dir += "/"
	}
	info, err := os.Lstat(path)
	if err != nil {
		return reference, &collection.FileIntegrityError{Path: path, Stage: "pre-open", Err: err}
	}
	reference.Identity = pamIdentity(info)
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, linkErr := os.Readlink(path)
		reference.SymlinkTarget = target
		return reference, errors.Join(&collection.FileSymlinkError{Path: path, Component: path, Target: target, Identity: reference.Identity}, linkErr)
	case !info.Mode().IsRegular():
		return reference, &collection.FileIntegrityError{Path: path, Stage: "pre-open", Issues: []string{"not_regular_file"}}
	}
	return reference, nil
}

func (h *pamTestSHA) Digest(_ context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	h.digested = append(h.digested, reference.Path)
	if h.digestErr != nil {
		return collection.SHA1Result{}, h.digestErr
	}
	raw, err := os.ReadFile(reference.Path)
	if err != nil {
		return collection.SHA1Result{}, err
	}
	return collection.SHA1Result{Digest: pamTestSum(raw), Reference: reference}, nil
}

func pamTestSum(raw []byte) string {
	sum := sha1.Sum(raw) // #nosec G401 -- SHA-1 is the required forensic output contract.
	return hex.EncodeToString(sum[:])
}

// pamTestSign is a code-signing handle for module files. The result func
// gives the answer for a path. The verify func gives the Apple anchor
// answer; without it, every file passes the Apple anchor check.
type pamTestSign struct {
	inspected []string
	verified  []string
	result    func(path string) (collection.CodeSignResult, error)
	verify    func(path string) (collection.AppleSignatureResult, error)
}

var pamPlatformChain = []string{"macOS Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"}

func (h *pamTestSign) Inspect(_ context.Context, reference collection.FileReference) (collection.CodeSignResult, error) {
	h.inspected = append(h.inspected, reference.Path)
	if h.result != nil {
		return h.result(reference.Path)
	}
	return collection.CodeSignResult{Signed: true, Authorities: pamPlatformChain, Identifier: "com.apple.fixture", Source: "fixture"}, nil
}

func (*pamTestSign) InspectBundle(context.Context, string) (collection.CodeSignResult, error) {
	return collection.CodeSignResult{}, errors.New("unexpected bundle signing call")
}

func (*pamTestSign) VerifyAppleBundle(context.Context, string) (collection.AppleSignatureResult, error) {
	return collection.AppleSignatureResult{}, errors.New("unexpected Apple verification call")
}

func (h *pamTestSign) VerifyAppleFile(_ context.Context, reference collection.FileReference) (collection.AppleSignatureResult, error) {
	h.verified = append(h.verified, reference.Path)
	if h.verify != nil {
		return h.verify(reference.Path)
	}
	return pamVerifiedApple(), nil
}

func pamVerifiedApple() collection.AppleSignatureResult {
	valid, anchor := true, true
	return collection.AppleSignatureResult{Status: "apple", SignatureValid: &valid, AppleAnchor: &anchor, Source: "fixture"}
}

// pamFixture is a policy directory and two module directories in a temp
// directory.
type pamFixture struct {
	t      *testing.T
	root   string
	policy string
	libA   string
	libB   string
	sha    *pamTestSHA
	sign   *pamTestSign
	module pamModulesModule
}

func newPamFixture(t *testing.T) *pamFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &pamFixture{t: t, root: root, sha: &pamTestSHA{}, sign: &pamTestSign{}}
	f.policy, f.libA, f.libB = filepath.Join(root, "pam.d"), filepath.Join(root, "lib", "pam"), filepath.Join(root, "local", "pam")
	for _, dir := range []string{f.policy, f.libA, f.libB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.module = pamModulesModule{
		roots:      []pamPolicyRoot{{f.policy, 3, pamStyleDir}},
		moduleDirs: []string{f.libA, f.libB},
	}
	return f
}

func (f *pamFixture) write(path, content string) string {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func (f *pamFixture) policyFile(name, content string) string {
	return f.write(filepath.Join(f.policy, name), content)
}
func (f *pamFixture) lib(name string) string {
	return f.write(filepath.Join(f.libA, name), "module "+name)
}
func (f *pamFixture) localLib(name string) string {
	return f.write(filepath.Join(f.libB, name), "module "+name)
}

func (f *pamFixture) run() *collection.Run {
	f.t.Helper()
	return pamTestRun(f.t, f.module, f.sha, f.sign)
}

func pamTestRun(t *testing.T, m pamModulesModule, sha collection.SHA1Handle, sign collection.CodeSignHandle) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatal(err)
	}
	options := []collection.RunOption{plans}
	if sha != nil {
		option, err := collection.WithSHA1Handle(sha)
		if err != nil {
			t.Fatal(err)
		}
		options = append(options, option)
	}
	if sign != nil {
		option, err := collection.WithCodeSignHandle(sign)
		if err != nil {
			t.Fatal(err)
		}
		options = append(options, option)
	}
	return collection.NewRun(collection.NewSnapshot("fixture", time.Unix(1_700_000_000, 0), "fixture-host"), options...)
}

// pamResult is the output of one Stream call, split by record kind.
type pamResult struct {
	all    []types.Record
	files  []types.Record
	rules  []types.Record
	mods   []types.Record
	errs   []types.Record
	status map[string]any
	err    error
}

func (f *pamFixture) collect() pamResult {
	f.t.Helper()
	return pamCollect(f.t, f.module, f.run())
}

func pamCollect(t *testing.T, m pamModulesModule, run *collection.Run) pamResult {
	t.Helper()
	var res pamResult
	res.err = m.Stream(t.Context(), run, func(r types.Record) error {
		res.all = append(res.all, r)
		switch r.Data["record_kind"] {
		case "pam_policy_file":
			res.files = append(res.files, r)
		case "pam_rule":
			res.rules = append(res.rules, r)
		case "pam_module":
			res.mods = append(res.mods, r)
		case collection.ErrorRecordKind:
			res.errs = append(res.errs, r)
		case collection.StatusRecordKind:
			res.status = r.Data
		}
		return nil
	})
	if err := statustest.Validate(res.all); err != nil {
		t.Errorf("status contract: %v", err)
	}
	return res
}

func (r pamResult) file(t *testing.T, name string) types.Record {
	t.Helper()
	for _, rec := range r.files {
		if filepath.Base(rec.SourcePath) == name {
			return rec
		}
	}
	t.Fatalf("no pam_policy_file record for %q", name)
	return types.Record{}
}

func (r pamResult) module(t *testing.T, path string) types.Record {
	t.Helper()
	for _, rec := range r.mods {
		if rec.Data["path"] == path {
			return rec
		}
	}
	t.Fatalf("no pam_module record for %q", path)
	return types.Record{}
}

func (r pamResult) rulesOf(name string) []types.Record {
	var out []types.Record
	for _, rec := range r.rules {
		if rec.Data["service"] == name {
			out = append(out, rec)
		}
	}
	return out
}

func pamWantStatus(t *testing.T, status map[string]any, want map[string]any) {
	t.Helper()
	for key, value := range want {
		if status[key] != value {
			t.Errorf("status %s = %v, want %v", key, status[key], value)
		}
	}
}

func TestPamModulesPlan(t *testing.T) {
	want := collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign}}
	if got := (pamModulesModule{}).Plan(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Plan() = %+v, want %+v", got, want)
	}
}

func TestPamModulesDefaultRoots(t *testing.T) {
	const managed = "/private/var/db/ManagedConfigurationFiles/com.apple.pam/etc"
	want := []pamPolicyRoot{
		{managed + "/pam.d", 1, "pam_d"},
		{managed + "/pam.conf", 2, "pam_conf"},
		{"/private/etc/pam.d", 3, "pam_d"},
		{"/private/etc/pam.conf", 4, "pam_conf"},
		{"/usr/local/etc/pam.d", 5, "pam_d"},
		{"/usr/local/etc/pam.conf", 6, "pam_conf"},
		{"/usr/share/pam.d", 7, "pam_d"},
	}
	if got := pamDefaultRoots(); !reflect.DeepEqual(got, want) {
		t.Errorf("pamDefaultRoots() = %v, want %v", got, want)
	}
	if got, want := pamDefaultModuleDirs(), []string{"/usr/lib/pam", "/usr/local/lib/pam"}; !slices.Equal(got, want) {
		t.Errorf("pamDefaultModuleDirs() = %v, want %v", got, want)
	}
}

func TestPamModulesParseLines(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		logical  []string
		numbers  []int
		physical []int
		raw      []string
	}{
		{"tabs and runs of spaces", "auth\t\trequired   pam_a.so  x=1\n", []string{"auth required pam_a.so x=1"}, []int{1}, []int{1}, []string{"auth\t\trequired   pam_a.so  x=1"}},
		{"comment in the middle", "auth required pam_a.so # note\n", []string{"auth required pam_a.so"}, []int{1}, []int{1}, []string{"auth required pam_a.so # note"}},
		{"comment only and blank lines", "# one\n\n   \n\t# two\n", nil, nil, nil, nil},
		{"line number after comments", "# c\n\nauth required pam_a.so\n", []string{"auth required pam_a.so"}, []int{3}, []int{1}, []string{"auth required pam_a.so"}},
		{"continuation over three lines", "auth required \\\n  pam_a.so \\\n  arg\nsession required pam_b.so\n",
			[]string{"auth required pam_a.so arg", "session required pam_b.so"}, []int{1, 4}, []int{3, 1},
			[]string{"auth required \\\n  pam_a.so \\\n  arg", "session required pam_b.so"}},
		{"continuation at end of file", "auth required pam_a.so \\", []string{"auth required pam_a.so \\"}, []int{1}, []int{1}, []string{"auth required pam_a.so \\"}},
		{"continuation and line feed at end of file", "a \\\n", []string{"a"}, []int{1}, []int{1}, []string{"a \\"}},
		{"continuation after white space", "auth required \\  \n pam_a.so\n", []string{"auth required pam_a.so"}, []int{1}, []int{2}, []string{"auth required \\  \n pam_a.so"}},
		{"blank line ends a continuation", "auth required \\\n\nsession required pam_b.so\n",
			[]string{"auth required", "session required pam_b.so"}, []int{1, 3}, []int{2, 1}, []string{"auth required \\\n", "session required pam_b.so"}},
		{"comment line ends a continuation", "auth required \\\n# c\nsession required pam_b.so\n",
			[]string{"auth required", "session required pam_b.so"}, []int{1, 3}, []int{2, 1}, []string{"auth required \\\n# c", "session required pam_b.so"}},
		{"carriage return is white space", "auth\trequired\r pam_a.so\r\n", []string{"auth required pam_a.so"}, []int{1}, []int{1}, []string{"auth\trequired\r pam_a.so\r"}},
		{"last line without a line feed", "auth required pam_a.so", []string{"auth required pam_a.so"}, []int{1}, []int{1}, []string{"auth required pam_a.so"}},
		{"comment at end of file", "auth required pam_a.so\n# end", []string{"auth required pam_a.so"}, []int{1}, []int{1}, []string{"auth required pam_a.so"}},
		{"empty file", "", nil, nil, nil, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lines := parsePamLines([]byte(test.content))
			var logical, raw []string
			var numbers, physical []int
			for _, line := range lines {
				logical = append(logical, line.logical)
				raw = append(raw, string(line.raw))
				numbers = append(numbers, line.number)
				physical = append(physical, line.physical)
			}
			if !slices.Equal(logical, test.logical) || !slices.Equal(numbers, test.numbers) || !slices.Equal(physical, test.physical) || !slices.Equal(raw, test.raw) {
				t.Errorf("parsePamLines(%q):\n logical %q, want %q\n numbers %v, want %v\n physical %v, want %v\n raw %q, want %q",
					test.content, logical, test.logical, numbers, test.numbers, physical, test.physical, raw, test.raw)
			}
		})
	}
}

func TestPamModulesParseRules(t *testing.T) {
	tests := []struct {
		name    string
		logical string
		style   string
		want    pamRule
	}{
		{"plain rule", "auth required pam_a.so", pamStyleDir, pamRule{facility: "auth", control: "required", module: "pam_a.so", arguments: []string{}}},
		{"arguments", "account required pam_group.so group=admin,wheel no_warn", pamStyleDir, pamRule{facility: "account", control: "required", module: "pam_group.so", arguments: []string{"group=admin,wheel", "no_warn"}}},
		{"case is kept in the module and lowered in the keywords", "AUTH Sufficient Pam_X.so Key=Value", pamStyleDir, pamRule{facility: "auth", control: "sufficient", module: "Pam_X.so", arguments: []string{"Key=Value"}}},
		{"include", "auth include sudo_local", pamStyleDir, pamRule{facility: "auth", control: "include", includeTarget: "sudo_local", arguments: []string{}}},
		{"include with extra words", "auth include sudo_local more", pamStyleDir, pamRule{facility: "auth", control: "include", includeTarget: "sudo_local", arguments: []string{"more"}}},
		{"binding", "session binding pam_a.so", pamStyleDir, pamRule{facility: "session", control: "binding", module: "pam_a.so", arguments: []string{}}},
		{"requisite", "password requisite pam_a.so", pamStyleDir, pamRule{facility: "password", control: "requisite", module: "pam_a.so", arguments: []string{}}},
		{"Linux-PAM bracket control", "auth [success=1 default=ignore] pam_a.so", pamStyleDir, pamRule{facility: "auth", parseError: `invalid control flag "[success=1"`}},
		{"missing module", "auth required", pamStyleDir, pamRule{facility: "auth", control: "required", parseError: "missing module name"}},
		{"missing control", "auth", pamStyleDir, pamRule{facility: "auth", parseError: "missing control flag"}},
		{"missing include target", "auth include", pamStyleDir, pamRule{facility: "auth", control: "include", parseError: "missing include target"}},
		{"invalid facility", "login required pam_a.so", pamStyleDir, pamRule{parseError: `invalid facility "login"`}},
		{"Linux-PAM at include", "@include common-auth", pamStyleDir, pamRule{parseError: `invalid facility "@include"`}},
		{"Linux-PAM substack", "auth substack common-auth", pamStyleDir, pamRule{facility: "auth", parseError: `invalid control flag "substack"`}},
		{"pam.conf service column", "sshd auth required pam_a.so x", pamStyleConf, pamRule{service: "sshd", facility: "auth", control: "required", module: "pam_a.so", arguments: []string{"x"}}},
		{"pam.conf with only a service", "sshd", pamStyleConf, pamRule{service: "sshd", parseError: "missing facility"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := parsePamRule(test.logical, test.style); !reflect.DeepEqual(got, test.want) {
				t.Errorf("parsePamRule(%q, %s) = %+v, want %+v", test.logical, test.style, got, test.want)
			}
		})
	}
}

func TestPamModulesResolution(t *testing.T) {
	f := newPamFixture(t)
	abs := f.write(filepath.Join(f.root, "elsewhere.so.2"), "absolute module")
	f.lib("pam_two.so.2")
	f.lib("pam_two.so")
	f.lib("pam_plain.so")
	f.localLib("pam_local.so.2")
	if err := os.Symlink("/not/read/target", filepath.Join(f.libA, "pam_link.so.2")); err != nil {
		t.Fatal(err)
	}
	f.policyFile("svc", strings.Join([]string{
		"auth required pam_two.so",
		"auth required pam_plain.so",
		"auth required pam_local.so",
		"auth required " + strings.TrimSuffix(abs, ".2"),
		"auth required sub/pam_rel.so",
		"auth required pam_link.so",
		"auth required pam_missing.so",
	}, "\n")+"\n")
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	tests := []struct {
		module     string
		state      string
		form       string
		resolved   string
		candidates []string
	}{
		{"pam_two.so", "found", "bare", filepath.Join(f.libA, "pam_two.so.2"), []string{filepath.Join(f.libA, "pam_two.so.2"), filepath.Join(f.libA, "pam_two.so"), filepath.Join(f.libB, "pam_two.so.2"), filepath.Join(f.libB, "pam_two.so")}},
		{"pam_plain.so", "found", "bare", filepath.Join(f.libA, "pam_plain.so"), []string{filepath.Join(f.libA, "pam_plain.so.2"), filepath.Join(f.libA, "pam_plain.so"), filepath.Join(f.libB, "pam_plain.so.2"), filepath.Join(f.libB, "pam_plain.so")}},
		{"pam_local.so", "found", "bare", filepath.Join(f.libB, "pam_local.so.2"), []string{filepath.Join(f.libA, "pam_local.so.2"), filepath.Join(f.libA, "pam_local.so"), filepath.Join(f.libB, "pam_local.so.2"), filepath.Join(f.libB, "pam_local.so")}},
		{strings.TrimSuffix(abs, ".2"), "found", "absolute", abs, []string{abs, strings.TrimSuffix(abs, ".2")}},
		{"sub/pam_rel.so", "relative_unresolved", "relative", "", nil},
		{"pam_link.so", "symlink", "bare", filepath.Join(f.libA, "pam_link.so.2"), []string{filepath.Join(f.libA, "pam_link.so.2"), filepath.Join(f.libA, "pam_link.so"), filepath.Join(f.libB, "pam_link.so.2"), filepath.Join(f.libB, "pam_link.so")}},
		{"pam_missing.so", "not_found", "bare", "", []string{filepath.Join(f.libA, "pam_missing.so.2"), filepath.Join(f.libA, "pam_missing.so"), filepath.Join(f.libB, "pam_missing.so.2"), filepath.Join(f.libB, "pam_missing.so")}},
	}
	for _, test := range tests {
		t.Run(test.module, func(t *testing.T) {
			var rule types.Record
			for _, rec := range res.rules {
				if rec.Data["module"] == test.module {
					rule = rec
				}
			}
			if rule.Data == nil {
				t.Fatalf("no rule for module %q", test.module)
			}
			d := rule.Data
			if d["module_resolution_state"] != test.state || d["module_name_form"] != test.form {
				t.Errorf("state/form = %v/%v, want %v/%v", d["module_resolution_state"], d["module_name_form"], test.state, test.form)
			}
			if got, _ := d["module_resolved_path"].(string); got != test.resolved {
				t.Errorf("module_resolved_path = %q, want %q", got, test.resolved)
			}
			got, _ := d["module_candidate_paths"].([]string)
			if !slices.Equal(got, test.candidates) {
				t.Errorf("module_candidate_paths = %q, want %q", got, test.candidates)
			}
			if test.resolved != "" {
				if want := filepath.Dir(test.resolved) == f.libA; d["module_in_standard_directory"] != want {
					t.Errorf("module_in_standard_directory = %v, want %v", d["module_in_standard_directory"], want)
				}
			} else if _, ok := d["module_in_standard_directory"]; ok {
				t.Error("module_in_standard_directory is present for an unresolved module")
			}
		})
	}
	link := res.module(t, filepath.Join(f.libA, "pam_link.so.2"))
	linkFile, _ := link.Data["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "symlink module file", linkFile, "symlink_target")
	if linkFile["object_type"] != "symlink" || linkFile["symlink_target"] != "/not/read/target" || linkFile["source"] != "fstatat" || linkFile["path"] != filepath.Join(f.libA, "pam_link.so.2") {
		t.Errorf("symlink module file = %v", linkFile)
	}
	for _, old := range []string{"file_type", "symlink_target", "metadata"} {
		if _, ok := link.Data[old]; ok {
			t.Errorf("symlink module has the old key %s", old)
		}
	}
	for _, key := range []string{"sha1", "sha1_error", "signing", "platform_signed"} {
		if _, ok := link.Data[key]; ok {
			t.Errorf("symlink module has %s; Kangal must not follow it", key)
		}
	}
	if slices.Contains(f.sha.digested, filepath.Join(f.libA, "pam_link.so.2")) || slices.Contains(f.sign.inspected, filepath.Join(f.libA, "pam_link.so.2")) {
		t.Error("Digest or Inspect ran on a symlink")
	}
	pamWantStatus(t, res.status, map[string]any{"modules_not_found_count": 1, "partial": false, "enrichment_failed_count": 0})
}

func TestPamModulesHappyPath(t *testing.T) {
	f := newPamFixture(t)
	f.policyFile("sudo", "# sudo: auth account password session\nauth       include      sudo_local\nauth       sufficient   pam_smartcard.so\nauth       required     pam_opendirectory.so\n")
	f.policyFile("sudo_local", "auth       sufficient     pam_tid.so\n")
	f.policyFile("other", "auth required pam_opendirectory.so\naccount required pam_opendirectory.so\n")
	for _, name := range []string{"pam_tid.so.2", "pam_smartcard.so.2", "pam_opendirectory.so.2", "pam_env.so.2"} {
		f.lib(name)
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	if len(res.files) != 3 || len(res.rules) != 6 || len(res.mods) != 4 {
		t.Fatalf("files/rules/modules = %d/%d/%d, want 3/6/4", len(res.files), len(res.rules), len(res.mods))
	}
	sudoLocal := res.file(t, "sudo_local")
	if sudoLocal.Data["policy_search_rank"] != 3 || sudoLocal.Data["policy_style"] != "pam_d" || sudoLocal.Data["service"] != "sudo_local" || pamTestFile(t, sudoLocal.Data)["object_type"] != "regular" || sudoLocal.Data["rule_count"] != 1 {
		t.Errorf("sudo_local file record = %v", sudoLocal.Data)
	}
	include := res.rulesOf("sudo")[0]
	if include.Data["control"] != "include" || include.Data["include_target"] != "sudo_local" || include.Data["line_number"] != 2 {
		t.Errorf("sudo include rule = %v", include.Data)
	}
	if _, ok := include.Data["module"]; ok {
		t.Error("an include rule has a module")
	}
	tid := res.module(t, filepath.Join(f.libA, "pam_tid.so.2"))
	wantRefs := []map[string]any{{"policy_path": filepath.Join(f.policy, "sudo_local"), "line_number": 1, "service": "sudo_local"}}
	if !reflect.DeepEqual(tid.Data["references"], wantRefs) || tid.Data["referenced"] != true {
		t.Errorf("pam_tid references/referenced = %v/%v", tid.Data["references"], tid.Data["referenced"])
	}
	if got, _ := tid.Data["discovery"].([]string); !slices.Equal(got, []string{"reference", "directory_listing"}) {
		t.Errorf("pam_tid discovery = %v", tid.Data["discovery"])
	}
	if tid.Data["sha1"] != pamTestSum([]byte("module pam_tid.so.2")) || tid.Data["platform_signed"] != true || tid.Data["in_standard_directory"] != true {
		t.Errorf("pam_tid sha1/platform_signed/in_standard_directory = %v/%v/%v", tid.Data["sha1"], tid.Data["platform_signed"], tid.Data["in_standard_directory"])
	}
	if file, _ := tid.Data["file"].(map[string]any); file["sha1"] != tid.Data["sha1"] {
		t.Errorf("pam_tid file.sha1 = %v, want data.sha1 %v", file["sha1"], tid.Data["sha1"])
	}
	// One module, referenced by two rules in two files: one record, complete references.
	od := res.module(t, filepath.Join(f.libA, "pam_opendirectory.so.2"))
	if refs, _ := od.Data["references"].([]map[string]any); len(refs) != 3 {
		t.Errorf("pam_opendirectory references = %v, want 3", od.Data["references"])
	}
	env := res.module(t, filepath.Join(f.libA, "pam_env.so.2"))
	if env.Data["referenced"] != false || env.Data["discovery"].([]string)[0] != "directory_listing" || len(env.Data["discovery"].([]string)) != 1 {
		t.Errorf("pam_env referenced/discovery = %v/%v", env.Data["referenced"], env.Data["discovery"])
	}
	if refs, ok := env.Data["references"].([]map[string]any); !ok || len(refs) != 0 {
		t.Errorf("pam_env references = %#v, want an empty list", env.Data["references"])
	}
	pamWantStatus(t, res.status, map[string]any{
		"policy_roots_count": 1, "artifacts_excluded": 0, "symlinks_excluded": 0, "policy_files_emitted": 3, "rules_emitted": 6, "rules_unparsed_count": 0,
		"modules_emitted": 4, "modules_unreferenced_count": 1, "modules_not_found_count": 0,
		"policy_symlinks_count": 0, "policy_non_regular_count": 0, "policy_read_errors": 0, "enrichment_failed_count": 0, "partial": false,
	})
}

func TestPamModulesExactContentAndTimes(t *testing.T) {
	f := newPamFixture(t)
	content := "# header\r\nauth required pam_a.so\r\n\r\n"
	path := f.policyFile("svc", content)
	mtime := time.Unix(1_600_000_123, 456_000_000)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	res := f.collect()
	rec := res.file(t, "svc")
	d := rec.Data
	if d["content"] != content || d["content_sha1"] != pamTestSum([]byte(content)) || d["content_original_length"] != len(content) {
		t.Errorf("content/sha1/length = %q/%v/%v", d["content"], d["content_sha1"], d["content_original_length"])
	}
	if raw, err := base64.StdEncoding.DecodeString(d["content_base64"].(string)); err != nil || string(raw) != content {
		t.Errorf("content_base64 = %q, %v", raw, err)
	}
	if !rec.EventTime.Equal(mtime) || rec.EventTimeDesc != "policy file modification time (st_mtime); last content change, not when PAM read it" {
		t.Errorf("event time = %v (%q), want %v", rec.EventTime, rec.EventTimeDesc, mtime)
	}
	metadata := pamTestFile(t, d)
	if metadata["path"] != path || metadata["source"] != "fstatat" || metadata["object_type"] != "regular" {
		t.Errorf("file = %v, want an fstatat regular object of %q", metadata, path)
	}
	if metadata["modified_time_raw"] != "1600000123.456000000" || metadata["modified_time"] != "2020-09-13T12:28:43.456Z" || metadata["logical_size"] != int64(len(content)) || metadata["uid"] != uint32(os.Getuid()) {
		t.Errorf("metadata = %v", metadata)
	}
	rule := res.rules[0]
	if rule.Data["raw_line"] != "auth required pam_a.so\r" || rule.Data["raw_line_sha1"] != pamTestSum([]byte("auth required pam_a.so\r")) || rule.Data["line_number"] != 2 {
		t.Errorf("rule raw_line/sha1/line_number = %q/%v/%v", rule.Data["raw_line"], rule.Data["raw_line_sha1"], rule.Data["line_number"])
	}
	if !rule.EventTime.Equal(mtime) || rule.EventTimeDesc != "policy file modification time (st_mtime); the line may be older" || rule.SourcePath != path {
		t.Errorf("rule event time/source = %v (%q) %s", rule.EventTime, rule.EventTimeDesc, rule.SourcePath)
	}
	if rule.Collected.IsZero() || !rule.Collected.Equal(rec.Collected) || rule.Hostname != "fixture-host" || rule.Username != "" {
		t.Errorf("rule envelope collected/hostname/username = %v/%q/%q", rule.Collected, rule.Hostname, rule.Username)
	}
}

func TestPamModulesNonUTF8KeepsRawBytes(t *testing.T) {
	f := newPamFixture(t)
	raw := "auth required pam_a.so key=\xff\xfe\n"
	f.policyFile("svc", raw)
	res := f.collect()
	file := res.file(t, "svc").Data
	if _, ok := file["content"]; ok {
		t.Error("content is present for bytes that are not valid UTF-8")
	}
	if file["content_base64"] != base64.StdEncoding.EncodeToString([]byte(raw)) || file["content_sha1"] != pamTestSum([]byte(raw)) {
		t.Errorf("content_base64/content_sha1 = %v/%v", file["content_base64"], file["content_sha1"])
	}
	rule := res.rules[0].Data
	if _, ok := rule["raw_line"]; ok {
		t.Error("raw_line is present for bytes that are not valid UTF-8")
	}
	line := "auth required pam_a.so key=\xff\xfe"
	if rule["raw_line_base64"] != base64.StdEncoding.EncodeToString([]byte(line)) || rule["raw_line_sha1"] != pamTestSum([]byte(line)) || rule["raw_line_original_length"] != len(line) {
		t.Errorf("rule raw_line_base64/sha1/length = %v/%v/%v", rule["raw_line_base64"], rule["raw_line_sha1"], rule["raw_line_original_length"])
	}
	if res.status["partial"] != false {
		t.Errorf("partial = %v, want false", res.status["partial"])
	}
}

func TestPamModulesParseErrorsKeepTheRawLine(t *testing.T) {
	f := newPamFixture(t)
	f.policyFile("svc", "auth [success=1 default=ignore] pam_a.so\nauth required\nlogin required pam_b.so\nauth required pam_c.so\n")
	res := f.collect()
	if len(res.rules) != 4 {
		t.Fatalf("rules = %d, want 4: a parse error must not drop a line", len(res.rules))
	}
	wantErrors := []string{`invalid control flag "[success=1"`, "missing module name", `invalid facility "login"`, ""}
	for i, want := range wantErrors {
		got, _ := res.rules[i].Data["parse_error"].(string)
		if got != want {
			t.Errorf("rule %d parse_error = %q, want %q", i+1, got, want)
		}
		if res.rules[i].Data["raw_line_base64"] == nil || res.rules[i].Data["logical_line"] == nil {
			t.Errorf("rule %d lacks the raw line or the logical line", i+1)
		}
	}
	pamWantStatus(t, res.status, map[string]any{"rules_unparsed_count": 3, "rules_emitted": 4, "partial": false, "policy_read_errors": 0})
}

func TestPamModulesPamConfStyle(t *testing.T) {
	f := newPamFixture(t)
	conf := f.write(filepath.Join(f.root, "pam.conf"), "# comment\nsshd auth required pam_a.so debug\nlogin session optional pam_b.so\n")
	f.lib("pam_a.so.2")
	f.module.roots = []pamPolicyRoot{{conf, 4, pamStyleConf}}
	res := f.collect()
	file := res.file(t, "pam.conf").Data
	if file["policy_style"] != "pam_conf" || file["policy_root_path"] != conf || file["policy_search_rank"] != 4 || file["path"] != conf || file["rule_count"] != 2 {
		t.Errorf("pam.conf file record = %v", file)
	}
	if _, ok := file["service"]; ok {
		t.Error("a pam_conf file record has a service")
	}
	if len(res.rules) != 2 || res.rules[0].Data["service"] != "sshd" || res.rules[1].Data["service"] != "login" || res.rules[0].Data["module"] != "pam_a.so" || res.rules[0].Data["line_number"] != 2 {
		t.Errorf("pam.conf rules = %v", res.rules)
	}
	if got, _ := res.rules[0].Data["arguments"].([]string); !slices.Equal(got, []string{"debug"}) {
		t.Errorf("arguments = %v", got)
	}
}

func TestPamModulesMissingSourcesAreExcluded(t *testing.T) {
	f := newPamFixture(t)
	missing := filepath.Join(f.root, "absent")
	f.module = pamModulesModule{
		roots: []pamPolicyRoot{
			{filepath.Join(missing, "pam.d"), 1, pamStyleDir},
			{filepath.Join(missing, "pam.conf"), 2, pamStyleConf},
			{filepath.Join(f.root, "pam.conf"), 4, pamStyleConf}, // parent exists, file is absent
		},
		moduleDirs: []string{filepath.Join(missing, "lib"), filepath.Join(missing, "local")},
	}
	res := f.collect()
	if res.err != nil || len(res.errs) != 0 || len(res.all) != 1 {
		t.Fatalf("err = %v, collection_error records = %d, records = %d; want a clean run with only the status", res.err, len(res.errs), len(res.all))
	}
	pamWantStatus(t, res.status, map[string]any{"policy_roots_count": 3, "artifacts_excluded": 5, "symlinks_excluded": 0, "partial": false})
	if _, ok := res.status["source_errors"]; ok {
		t.Errorf("source_errors = %v, want none", res.status["source_errors"])
	}
}

func TestPamModulesUnlistableRootIsASourceFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can list a directory with mode 000")
	}
	f := newPamFixture(t)
	f.policyFile("svc", "auth required pam_a.so\n")
	if err := os.Chmod(f.policy, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.policy, 0o755) })
	res := f.collect()
	if res.err != nil || len(res.errs) != 1 {
		t.Fatalf("err = %v, collection_error records = %d, want 1", res.err, len(res.errs))
	}
	if res.errs[0].Data["source"] != f.policy || res.errs[0].SourcePath != f.policy {
		t.Errorf("collection_error source/path = %v/%s, want %s", res.errs[0].Data["source"], res.errs[0].SourcePath, f.policy)
	}
	sources, _ := res.status["source_errors"].(map[string]string)
	if sources[f.policy] == "" || res.status["partial"] != true {
		t.Errorf("source_errors = %v, partial = %v; want an entry for the root and partial", res.status["source_errors"], res.status["partial"])
	}
}

func TestPamModulesPolicySymlinksAndNonRegularEntries(t *testing.T) {
	f := newPamFixture(t)
	secret := f.write(filepath.Join(f.root, "target.txt"), "auth required pam_target.so\n")
	if err := os.Symlink(secret, filepath.Join(f.policy, "linked")); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(f.policy, "subdir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(subdir, "inner"), "auth required pam_inner.so\n")
	if err := unix.Mkfifo(filepath.Join(f.policy, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	linked := res.file(t, "linked").Data
	linkedFile, _ := linked["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "policy symlink file", linkedFile, "symlink_target")
	if linkedFile["object_type"] != "symlink" || linkedFile["symlink_target"] != secret || linked["content_base64"] != nil || linked["rule_count"] != nil {
		t.Errorf("symlink record = %v", linked)
	}
	for _, name := range []string{"subdir", "fifo"} {
		d := res.file(t, name).Data
		if d["content_base64"] != nil || d["rule_count"] != nil || d["file"] == nil {
			t.Errorf("%s record = %v", name, d)
		}
	}
	if pamTestFile(t, res.file(t, "subdir").Data)["object_type"] != "directory" || pamTestFile(t, res.file(t, "fifo").Data)["object_type"] != "fifo" {
		t.Error("the directory or the fifo has the wrong object_type")
	}
	if len(res.rules) != 0 {
		t.Errorf("rules = %d: Kangal followed a symlink or entered a directory", len(res.rules))
	}
	pamWantStatus(t, res.status, map[string]any{"policy_symlinks_count": 1, "policy_non_regular_count": 2, "policy_files_emitted": 3, "partial": false, "policy_read_errors": 0})
}

func TestPamModulesFileReplacedBetweenLstatAndRead(t *testing.T) {
	f := newPamFixture(t)
	path := f.policyFile("svc", "auth required pam_a.so\n")
	f.module.afterLstat = func(p string) {
		other := f.write(filepath.Join(f.root, "replacement"), "auth sufficient pam_permit.so\n")
		if err := os.Rename(other, p); err != nil {
			t.Error(err)
		}
	}
	res := f.collect()
	d := res.file(t, "svc").Data
	if d["read_error"] == nil || d["evidence_partial"] != true || d["content_base64"] != nil {
		t.Errorf("record read_error/evidence_partial/content = %v/%v/%v", d["read_error"], d["evidence_partial"], d["content_base64"])
	}
	if issues, _ := d["integrity_issues"].([]string); len(issues) != 1 || !strings.Contains(issues[0], path) {
		t.Errorf("integrity_issues = %v", d["integrity_issues"])
	}
	if len(res.rules) != 0 {
		t.Errorf("rules = %d, want 0: the replaced file must not be parsed", len(res.rules))
	}
	pamWantStatus(t, res.status, map[string]any{"policy_read_errors": 1, "partial": true, "evidence_partial_emitted": 1})
}

// A read that fails after some bytes keeps them in the read-failure prefix
// fields: content_base64, content_prefix_sha1, content_original_length (the
// fstat size) and content_truncated. There is no whole-file content_sha1.
func TestPamModulesReadFailureKeepsPrefix(t *testing.T) {
	f := newPamFixture(t)
	content := "auth required pam_a.so\n"
	f.policyFile("svc", content)
	f.module.readAt = func(dir *os.File, name string, baseline fs.FileInfo) ([]byte, os.FileInfo, error) {
		raw, opened, err := safefile.ReadAllAt(dir, name, baseline)
		if err != nil {
			t.Fatal(err)
		}
		return raw[:5], opened, errors.New("input/output error")
	}
	res := f.collect()
	d := res.file(t, "svc").Data
	prefix := []byte(content[:5])
	want := map[string]any{
		"content_base64":          base64.StdEncoding.EncodeToString(prefix),
		"content_prefix_sha1":     pamTestSum(prefix),
		"content_original_length": int64(len(content)),
		"content_truncated":       true,
		"evidence_partial":        true,
	}
	for key, value := range want {
		if d[key] != value {
			t.Errorf("%s = %#v, want %#v", key, d[key], value)
		}
	}
	for _, key := range []string{"content", "content_sha1"} {
		if _, ok := d[key]; ok {
			t.Errorf("%s = %v, want absent", key, d[key])
		}
	}
	if d["read_error"] != "input/output error" {
		t.Errorf("read_error = %v", d["read_error"])
	}
	pamWantStatus(t, res.status, map[string]any{"policy_read_errors": 1, "partial": true, "evidence_partial_emitted": 1})
}

// A policy file that grows after the lstat is read whole: the record keeps
// every byte with changed_during_read, and it is not partial.
func TestPamModulesFileGrowingDuringReadKeepsItsBytes(t *testing.T) {
	f := newPamFixture(t)
	content := "auth required pam_a.so\n"
	grown := content + "auth required pam_b.so\n"
	f.policyFile("svc", content)
	f.module.afterLstat = func(p string) {
		file, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = file.Close() }()
		if _, err := file.WriteString("auth required pam_b.so\n"); err != nil {
			t.Error(err)
		}
	}
	res := f.collect()
	d := res.file(t, "svc").Data
	if d["changed_during_read"] != true || d["evidence_partial"] != nil || d["content_original_length"] != len(grown) || d["content_sha1"] != pamTestSum([]byte(grown)) || d["content"] != grown {
		t.Errorf("changed_during_read/evidence_partial/length/sha1/content = %v/%v/%v/%v/%q", d["changed_during_read"], d["evidence_partial"], d["content_original_length"], d["content_sha1"], d["content"])
	}
	for _, key := range []string{"content_truncated", "content_file_size", "skip_reason"} {
		if _, ok := d[key]; ok {
			t.Errorf("%s present, want absent", key)
		}
	}
	if len(res.rules) != 2 || d["rule_count"] != 2 {
		t.Errorf("rules = %d, want both lines", len(res.rules))
	}
	pamWantStatus(t, res.status, map[string]any{"policy_read_errors": 0, "partial": false})
}

func TestPamModulesEnrichmentFailuresAreNotPartial(t *testing.T) {
	f := newPamFixture(t)
	f.policyFile("svc", "auth required pam_ok.so\nauth required pam_bad.so\n")
	f.lib("pam_ok.so.2")
	f.sha.digestErr = errors.New("fixture hash failure")
	f.sha.observeErr = func(path string) error {
		if strings.HasSuffix(path, "pam_bad.so.2") {
			return errors.New("fixture observe failure")
		}
		return nil
	}
	f.sign.result = func(string) (collection.CodeSignResult, error) {
		return collection.CodeSignResult{}, errors.New("fixture signing failure")
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	ok := res.module(t, filepath.Join(f.libA, "pam_ok.so.2")).Data
	if file, _ := ok["file"].(map[string]any); file["sha1"] != nil {
		t.Errorf("file.sha1 = %v, want none after a hash failure", file["sha1"])
	}
	if ok["sha1_error"] != "fixture hash failure" || ok["sha1"] != nil {
		t.Errorf("sha1_error/sha1 = %v/%v", ok["sha1_error"], ok["sha1"])
	}
	signing, _ := ok["signing"].(map[string]any)
	if signing["error"] != "fixture signing failure" {
		t.Errorf("signing = %v", signing)
	}
	if _, present := signing["signed"]; present {
		t.Error("signed is present when the signing check failed")
	}
	if _, present := signing["adhoc"]; present {
		t.Error("adhoc is present when the signing check failed")
	}
	if _, present := ok["platform_signed"]; present {
		t.Error("platform_signed is present without authorities")
	}
	var bad types.Record
	for _, rec := range res.rules {
		if rec.Data["module"] == "pam_bad.so" {
			bad = rec
		}
	}
	if bad.Data["module_resolution_state"] != "observe_error" || bad.Data["module_resolution_error"] != "fixture observe failure" || bad.Data["module_resolved_path"] != nil {
		t.Errorf("bad rule state/error/path = %v/%v/%v", bad.Data["module_resolution_state"], bad.Data["module_resolution_error"], bad.Data["module_resolved_path"])
	}
	pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": 3, "partial": false, "evidence_partial_emitted": 0})
	issues, _ := res.status["source_issues"].([]map[string]any)
	if len(issues) != 3 {
		t.Fatalf("source_issues = %v, want 3", res.status["source_issues"])
	}
	for _, issue := range issues {
		if issue["kind"] != "enrichment" {
			t.Errorf("issue kind = %v, want enrichment", issue["kind"])
		}
	}
	if _, present := res.status["source_errors"]; present {
		t.Errorf("source_errors = %v, want none", res.status["source_errors"])
	}
}

func TestPamModulesSigningFlags(t *testing.T) {
	developer := []string{"Developer ID Application: Example (TEAM123456)", "Developer ID Certification Authority", "Apple Root CA"}
	tests := []struct {
		name      string
		result    collection.CodeSignResult
		platform  any
		adhoc     bool
		authority bool
	}{
		{"platform signer", collection.CodeSignResult{Signed: true, Authorities: pamPlatformChain}, true, false, true},
		{"developer id", collection.CodeSignResult{Signed: true, Authorities: developer, TeamID: "TEAM123456"}, false, false, true},
		{"leaf name that only ends like a platform signer", collection.CodeSignResult{Signed: true, Authorities: []string{"Evil macOS Software Signing", "Apple Root CA"}}, false, false, true},
		{"ad hoc", collection.CodeSignResult{Adhoc: true}, nil, true, false},
		{"unsigned", collection.CodeSignResult{}, nil, false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newPamFixture(t)
			f.lib("pam_x.so.2")
			f.sign.result = func(string) (collection.CodeSignResult, error) { return test.result, nil }
			res := f.collect()
			d := res.module(t, filepath.Join(f.libA, "pam_x.so.2")).Data
			signing, _ := d["signing"].(map[string]any)
			if signing["adhoc"] != test.adhoc || signing["signed"] != test.result.Signed {
				t.Errorf("signing = %v", signing)
			}
			if got, present := d["platform_signed"]; present != test.authority || (present && got != test.platform) {
				t.Errorf("platform_signed = %v (present %v), want %v (present %v)", got, present, test.platform, test.authority)
			}
			if test.result.TeamID != "" && signing["team_id"] != test.result.TeamID {
				t.Errorf("team_id = %v", signing["team_id"])
			}
			if res.status["partial"] != false {
				t.Error("a signing result must not set partial")
			}
		})
	}
}

func TestPamModulesNoLimitsOnLargeFiles(t *testing.T) {
	f := newPamFixture(t)
	f.lib("pam_big.so.2")
	var b strings.Builder
	const rules = 5000 // more than the 4096 items per artifact of BOUNDS
	for i := range rules {
		fmt.Fprintf(&b, "# comment %d\nauth required pam_big.so arg%d\n", i, i)
	}
	content := b.String()
	f.policyFile("svc", content)
	res := f.collect()
	d := res.file(t, "svc").Data
	if d["rule_count"] != rules || len(res.rules) != rules || d["content_original_length"] != len(content) || d["content_sha1"] != pamTestSum([]byte(content)) {
		t.Errorf("rule_count/rules/length = %v/%d/%v, want %d rules and %d bytes", d["rule_count"], len(res.rules), d["content_original_length"], rules, len(content))
	}
	if refs, _ := res.module(t, filepath.Join(f.libA, "pam_big.so.2")).Data["references"].([]map[string]any); len(refs) != rules {
		t.Errorf("references = %d, want %d", len(refs), rules)
	}
	if res.status["partial"] != false {
		t.Error("a large file must not set partial")
	}
}

func TestPamModulesListsUnreferencedAndNonFileEntries(t *testing.T) {
	f := newPamFixture(t)
	f.localLib("staged.so.2")
	if err := os.Mkdir(filepath.Join(f.libB, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := f.collect()
	staged := res.module(t, filepath.Join(f.libB, "staged.so.2")).Data
	if staged["referenced"] != false || staged["in_standard_directory"] != false || staged["sha1"] == nil || staged["signing"] == nil {
		t.Errorf("staged module = %v", staged)
	}
	nested := res.module(t, filepath.Join(f.libB, "nested")).Data
	if pamTestFile(t, nested)["object_type"] != "directory" || nested["sha1"] != nil || nested["sha1_error"] != nil || nested["signing"] != nil {
		t.Errorf("directory entry = %v", nested)
	}
	pamWantStatus(t, res.status, map[string]any{"modules_emitted": 2, "modules_unreferenced_count": 2, "enrichment_failed_count": 0, "partial": false})
}

func TestPamModulesStatusCountersAtZero(t *testing.T) {
	f := newPamFixture(t)
	f.module = pamModulesModule{roots: []pamPolicyRoot{}, moduleDirs: []string{}}
	res := f.collect()
	want := map[string]any{"partial": false, "records_emitted": 0}
	for _, counter := range []string{
		"policy_roots_count", "artifacts_excluded", "symlinks_excluded", "policy_files_emitted", "rules_emitted", "rules_unparsed_count",
		"policy_symlinks_count", "policy_non_regular_count", "policy_read_errors",
		"modules_emitted", "modules_unreferenced_count", "modules_not_found_count", "enrichment_failed_count",
	} {
		want[counter] = 0
	}
	pamWantStatus(t, res.status, want)
}

func TestPamModulesStatusContract(t *testing.T) {
	empty := newPamFixture(t)
	empty.module = pamModulesModule{roots: []pamPolicyRoot{}, moduleDirs: []string{}}
	statustest.Completed(t, "pam_modules", empty.module, empty.run())
	statustest.SinkFailure(t, empty.module, empty.run(), 1)
	statustest.Cancelled(t, empty.module, empty.run())
	statustest.RejectAfterCancel(t, empty.module, empty.run())
}

func pamPopulatedFixture(t *testing.T) *pamFixture {
	f := newPamFixture(t)
	f.policyFile("a", "auth required pam_a.so\naccount required pam_a.so\n")
	f.policyFile("b", "auth required pam_a.so\n")
	f.lib("pam_a.so.2")
	return f
}

// The populated fixture emits 2 policy files, 3 rules, 1 module and the status: 7 records.
func TestPamModulesCallbackRejectionStopsTheModule(t *testing.T) {
	for _, at := range []int{1, 2, 4, 6, 7} {
		t.Run(fmt.Sprintf("record %d", at), func(t *testing.T) {
			f := pamPopulatedFixture(t)
			statustest.SinkFailure(t, f.module, f.run(), at)
		})
	}
}

func TestPamModulesCancellationKeepsTheCause(t *testing.T) {
	stopErr := errors.New("fixture stop")
	for _, production := range []bool{false, true} {
		t.Run(fmt.Sprintf("production-like sink %v", production), func(t *testing.T) {
			f := pamPopulatedFixture(t)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var records []types.Record
			calls := 0
			err := f.module.Stream(ctx, f.run(), func(r types.Record) error {
				calls++
				if production && ctx.Err() != nil {
					return context.Cause(ctx)
				}
				records = append(records, r)
				if len(records) == 3 {
					cancel(stopErr)
				}
				return nil
			})
			if !errors.Is(err, stopErr) {
				t.Fatalf("Stream = %v, want the cancel cause", err)
			}
			if production {
				if calls != 4 {
					t.Errorf("callback calls = %d, want 4: 3 records, then the rejected status", calls)
				}
				return
			}
			last := records[len(records)-1]
			if last.Data["record_kind"] != collection.StatusRecordKind || last.Data["termination"] != collection.TerminationCancelled || len(records) != 4 {
				t.Errorf("records = %d, last = %v; want 3 records and a cancelled status", len(records), last.Data)
			}
		})
	}
}

func TestPamModulesMissingHandleFailsOnce(t *testing.T) {
	f := newPamFixture(t)
	run := pamTestRun(t, f.module, f.sha, nil) // the plan declares code signing; the run has no handle
	res := pamCollect(t, f.module, run)
	if res.err == nil || !strings.Contains(res.err.Error(), "unavailable") {
		t.Fatalf("Stream error = %v, want a missing handle error", res.err)
	}
	if len(res.all) != 1 || res.status["termination"] != collection.TerminationFailed {
		t.Errorf("records = %d, termination = %v; want one failed status", len(res.all), res.status["termination"])
	}
}

// A symlink in a folder above a module is a defined resolution state with the
// link as data. It is not an enrichment failure, and Kangal does not follow it.
func TestPamModulesSymlinkAboveModuleIsNotAnEnrichmentFailure(t *testing.T) {
	f := newPamFixture(t)
	f.policyFile("svc", "auth optional pam_reattach.so\n")
	f.sha.observeErr = func(path string) error {
		return errors.Join(&collection.FileSymlinkError{Path: path, Component: f.libA, Target: "../Cellar/pam-reattach/1/lib/pam"})
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	d := res.rulesOf("svc")[0].Data
	if d["module_resolution_state"] != "symlink_component" || d["module_symlink_component"] != f.libA || d["module_symlink_target"] != "../Cellar/pam-reattach/1/lib/pam" {
		t.Errorf("state/component/target = %v/%v/%v", d["module_resolution_state"], d["module_symlink_component"], d["module_symlink_target"])
	}
	if _, ok := d["module_resolution_error"]; ok {
		t.Error("module_resolution_error is present for a symlink component")
	}
	pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": 0, "partial": false})
}

func TestPamModulesSymlinkedFoldersAreExcludedWithTheLink(t *testing.T) {
	f := newPamFixture(t)
	realPolicy := filepath.Join(f.root, "real-policy")
	realLib := filepath.Join(f.root, "real-lib")
	for _, dir := range []string{realPolicy, realLib} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkPolicy, linkLib := filepath.Join(f.root, "link-policy"), filepath.Join(f.root, "link-lib")
	for link, target := range map[string]string{linkPolicy: realPolicy, linkLib: realLib} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	f.module = pamModulesModule{roots: []pamPolicyRoot{{linkPolicy, 3, pamStyleDir}}, moduleDirs: []string{linkLib}}
	res := f.collect()
	if res.err != nil || len(res.errs) != 0 {
		t.Fatalf("err = %v, collection_error records = %d, want none", res.err, len(res.errs))
	}
	pamWantStatus(t, res.status, map[string]any{"artifacts_excluded": 0, "symlinks_excluded": 2, "partial": false})
	found := map[string]string{}
	for _, rec := range res.all {
		if rec.Data["record_kind"] == collection.ExcludedRecordKind {
			found[rec.Data["path"].(string)], _ = rec.Data["symlink_target"].(string)
		}
	}
	if found[linkPolicy] != realPolicy || found[linkLib] != realLib {
		t.Errorf("excluded symlink targets = %v, want %s and %s", found, realPolicy, realLib)
	}
}

func TestPamModulesFailedObservationIsCountedOnce(t *testing.T) {
	f := newPamFixture(t)
	module := f.lib("pam_bad.so.2")
	f.policyFile("svc", "auth required pam_bad.so\n")
	f.sha.observeErr = func(path string) error {
		if path == module {
			return errors.New("observe failed")
		}
		return nil
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": 1, "partial": false})
	count := 0
	for _, p := range f.sha.observed {
		if p == module {
			count++
		}
	}
	if count != 1 {
		t.Errorf("Observe ran %d times for %s, want 1", count, module)
	}
	// The rule names the module, so the record is referenced even though the
	// lookup failed.
	d := res.module(t, module).Data
	if d["referenced"] != true || len(d["references"].([]map[string]any)) != 1 {
		t.Errorf("referenced/references = %v/%v, want the rule", d["referenced"], d["references"])
	}
	pamWantStatus(t, res.status, map[string]any{"modules_unreferenced_count": 0})
}

// A self-signed certificate can have a platform leaf name. platform_signed
// comes from the Apple anchor check, not from the displayed name.
func TestPamModulesPlatformSignedNeedsAppleAnchor(t *testing.T) {
	valid, notAnchored := true, false
	invalidSignature := false
	selfSigned := collection.AppleSignatureResult{Status: "non_apple", SignatureValid: &valid, AppleAnchor: &notAnchored}
	modified := collection.AppleSignatureResult{Status: "invalid", Diagnostic: "invalid signature (code or signature have been modified)", SignatureValid: &invalidSignature}
	tests := []struct {
		name       string
		verify     func(string) (collection.AppleSignatureResult, error)
		platform   any
		present    bool
		status     any
		diagnostic any
		issues     int
	}{
		{"verified Apple file", func(string) (collection.AppleSignatureResult, error) { return pamVerifiedApple(), nil }, true, true, "apple", nil, 0},
		{"self-signed platform leaf name", func(string) (collection.AppleSignatureResult, error) { return selfSigned, nil }, false, true, "non_apple", nil, 0},
		{"modified Apple file", func(string) (collection.AppleSignatureResult, error) { return modified, nil }, false, true, "invalid", modified.Diagnostic, 0},
		{"verification failed", func(string) (collection.AppleSignatureResult, error) {
			return collection.AppleSignatureResult{Status: "unknown", Error: "fixture verify timeout"}, errors.New("fixture verify timeout")
		}, nil, false, "unknown", nil, 1},
		// A failed check keeps the codesign output that Kangal read.
		{"verification failed after output", func(string) (collection.AppleSignatureResult, error) {
			return collection.AppleSignatureResult{Status: "unknown", Diagnostic: "partial codesign output", SignatureValid: &valid, Error: "fixture verify killed"}, errors.New("fixture verify killed")
		}, nil, false, "unknown", "partial codesign output", 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newPamFixture(t)
			module := f.lib("pam_x.so.2")
			f.sign.result = func(string) (collection.CodeSignResult, error) {
				return collection.CodeSignResult{Signed: true, Authorities: []string{"Software Signing"}, Source: "fixture"}, nil
			}
			f.sign.verify = test.verify
			res := f.collect()
			if res.err != nil {
				t.Fatal(res.err)
			}
			d := res.module(t, module).Data
			if got, present := d["platform_signed"]; present != test.present || got != test.platform {
				t.Errorf("platform_signed = %v (present %v), want %v (present %v)", got, present, test.platform, test.present)
			}
			if got := d["platform_signature_status"]; got != test.status {
				t.Errorf("platform_signature_status = %v, want %v", got, test.status)
			}
			if got := d["platform_signature_diagnostic"]; got != test.diagnostic {
				t.Errorf("platform_signature_diagnostic = %v, want %v", got, test.diagnostic)
			}
			if got, present := d["platform_signature_error"]; present != (test.issues > 0) {
				t.Errorf("platform_signature_error = %v (present %v), want present %v", got, present, test.issues > 0)
			}
			if d["evidence_partial"] != nil {
				t.Errorf("evidence_partial = %v, want absent for a failed enrichment", d["evidence_partial"])
			}
			if !reflect.DeepEqual(d["signing"].(map[string]any)["authorities"], []string{"Software Signing"}) {
				t.Errorf("signing = %v, want the displayed authorities", d["signing"])
			}
			if !slices.Equal(f.sign.verified, []string{module}) {
				t.Errorf("verified = %v, want %v", f.sign.verified, module)
			}
			pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": test.issues, "partial": false})
		})
	}
}

// A third-party leaf name is not Apple, so it needs no anchor check.
func TestPamModulesThirdPartyLeafSkipsAppleAnchor(t *testing.T) {
	f := newPamFixture(t)
	module := f.lib("pam_x.so.2")
	f.sign.result = func(string) (collection.CodeSignResult, error) {
		return collection.CodeSignResult{Signed: true, Authorities: []string{"Developer ID Application: Example (TEAM123456)"}}, nil
	}
	res := f.collect()
	if d := res.module(t, module).Data; d["platform_signed"] != false || len(f.sign.verified) != 0 {
		t.Errorf("platform_signed = %v, verified = %v", d["platform_signed"], f.sign.verified)
	}
}

// codesign exits 1 with "code object is not signed at all" for a file without
// a signature. That is a signing result, not a failed check.
func TestPamModulesUnsignedModuleIsNotAnEnrichmentFailure(t *testing.T) {
	f := newPamFixture(t)
	module := f.lib("pam_x.so.2")
	f.sign.result = func(path string) (collection.CodeSignResult, error) {
		text := `security tool "codesign" failed for "` + path + `": exit status 1: ` + path + `: code object is not signed at all`
		return collection.CodeSignResult{Source: "fixture", Error: text}, errors.New(text)
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	d := res.module(t, module).Data
	want := map[string]any{"signed": false, "adhoc": false, "source": "fixture"}
	if !reflect.DeepEqual(d["signing"], want) {
		t.Errorf("signing = %v, want %v", d["signing"], want)
	}
	if _, present := d["platform_signed"]; present {
		t.Errorf("platform_signed = %v, want absent without authorities", d["platform_signed"])
	}
	pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": 0, "partial": false})
	if _, present := res.status["source_issues"]; present {
		t.Errorf("source_issues = %v, want none", res.status["source_issues"])
	}
}

// OpenPAM gives an absolute module name to the kernel, which accepts "//" and
// "/./". Kangal removes them so that the rule joins to the module file.
func TestPamModulesNonCanonicalAbsoluteModuleNameResolves(t *testing.T) {
	f := newPamFixture(t)
	module := f.lib("pam_x.so")
	dotted := f.libA + "/./pam_x.so"
	doubled := "/" + f.libA + "//pam_x.so"
	f.policyFile("svc", "auth required "+dotted+"\naccount required "+doubled+"\n")
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	for i, raw := range []string{dotted, doubled} {
		d := res.rules[i].Data
		if d["module"] != raw || d["module_resolution_state"] != "found" || d["module_resolved_path"] != module {
			t.Errorf("rule %d module/state/path = %v/%v/%v, want %s/found/%s", i, d["module"], d["module_resolution_state"], d["module_resolved_path"], raw, module)
		}
		if got, _ := d["module_candidate_paths"].([]string); !slices.Equal(got, []string{module + ".2", module}) {
			t.Errorf("rule %d module_candidate_paths = %q", i, got)
		}
	}
	if len(res.mods) != 1 {
		t.Fatalf("pam_module records = %d, want 1", len(res.mods))
	}
	d := res.module(t, module).Data
	if d["referenced"] != true || len(d["references"].([]map[string]any)) != 2 || d["sha1"] == nil {
		t.Errorf("referenced/references/sha1 = %v/%v/%v", d["referenced"], d["references"], d["sha1"])
	}
	pamWantStatus(t, res.status, map[string]any{"modules_unreferenced_count": 0, "enrichment_failed_count": 0})
}

// The kernel resolves ".." after it follows the component before it. Here
// "link" is a symlink to another folder, so OpenPAM loads that folder's parent
// pam_x.so, not the lib pam_x.so that text cleaning names. Kangal does not
// resolve a name with "..".
func TestPamModulesDotDotAbsoluteModuleNameIsUnresolved(t *testing.T) {
	f := newPamFixture(t)
	decoy := f.lib("pam_x.so")
	other := filepath.Join(f.root, "other", "sub")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.root, "other", "pam_x.so"), "loaded module")
	if err := os.Symlink(other, filepath.Join(f.libA, "link")); err != nil {
		t.Fatal(err)
	}
	raw := f.libA + "/link/../pam_x.so"
	f.policyFile("svc", "auth sufficient "+raw+"\n")
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	d := res.rules[0].Data
	if d["module"] != raw || d["module_name_form"] != "absolute" || d["module_resolution_state"] != "dotdot_unresolved" {
		t.Errorf("module/form/state = %v/%v/%v, want %s/absolute/dotdot_unresolved", d["module"], d["module_name_form"], d["module_resolution_state"], raw)
	}
	for _, key := range []string{"module_resolved_path", "module_candidate_paths", "module_resolution_error"} {
		if _, present := d[key]; present {
			t.Errorf("%s = %v, want absent", key, d[key])
		}
	}
	if got := res.module(t, decoy).Data["referenced"]; got != false {
		t.Errorf("decoy referenced = %v, want false", got)
	}
	pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": 0, "modules_not_found_count": 0, "partial": false})
}

// The event time of a module is its st_mtime. A symlink has the time of the
// link from lstat. A module without metadata uses the collection time.
func TestPamModulesModuleEventTimes(t *testing.T) {
	f := newPamFixture(t)
	file := f.lib("pam_file.so.2")
	link := filepath.Join(f.libA, "pam_link.so.2")
	if err := os.Symlink("/not/read/target", link); err != nil {
		t.Fatal(err)
	}
	lost := f.lib("pam_lost.so.2")
	fileTime := time.Unix(1_600_000_123, 456_000_000)
	if err := os.Chtimes(file, fileTime, fileTime); err != nil {
		t.Fatal(err)
	}
	linkTime := time.Unix(1_500_000_000, 0)
	if err := unix.Lutimes(link, []unix.Timeval{unix.NsecToTimeval(linkTime.UnixNano()), unix.NsecToTimeval(linkTime.UnixNano())}); err != nil {
		t.Fatal(err)
	}
	f.sha.observeErr = func(path string) error {
		if path == lost {
			return errors.New("fixture observe failure")
		}
		return nil
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	tests := []struct {
		path, desc, source string
		time               time.Time
	}{
		{file, pamModuleDesc, "fstat", fileTime},
		{link, pamModuleLinkDesc, "fstatat", linkTime},
		{lost, "collection_time (module file metadata unavailable)", "not_observed", time.Unix(1_700_000_000, 0)},
	}
	for _, test := range tests {
		rec := res.module(t, test.path)
		if !rec.EventTime.Equal(test.time) || rec.EventTimeDesc != test.desc {
			t.Errorf("%s event time = %v (%q), want %v (%q)", filepath.Base(test.path), rec.EventTime, rec.EventTimeDesc, test.time, test.desc)
		}
		if metadata := pamTestFile(t, rec.Data); metadata["source"] != test.source || metadata["path"] != test.path {
			t.Errorf("%s file source = %v, path = %v; want %s and %s", filepath.Base(test.path), metadata["source"], metadata["path"], test.source, test.path)
		}
	}
}

// The SHA-1 service does not follow the system symlinks /etc, /tmp and /var.
// OpenPAM loads an absolute module name through them, so Kangal resolves the
// name in the /private form. The rule keeps the name as written.
func TestPamModulesAbsoluteModuleNameUnderTmpResolves(t *testing.T) {
	f := newPamFixture(t)
	dir, err := os.MkdirTemp("/tmp", "kangal-pam-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f.write(filepath.Join(dir, "pam_evil.so"), "planted module")
	raw := "/tmp/" + filepath.Base(dir) + "/pam_evil.so"
	resolved := "/private" + raw
	f.policyFile("svc", "auth sufficient "+raw+"\n")
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	d := res.rules[0].Data
	if d["module"] != raw || d["module_resolution_state"] != "found" || d["module_resolved_path"] != resolved {
		t.Errorf("module/state/path = %v/%v/%v, want %s/found/%s", d["module"], d["module_resolution_state"], d["module_resolved_path"], raw, resolved)
	}
	if got, _ := d["module_candidate_paths"].([]string); !slices.Equal(got, []string{resolved + ".2", resolved}) {
		t.Errorf("module_candidate_paths = %q", got)
	}
	m := res.module(t, resolved).Data
	if m["referenced"] != true || m["sha1"] != pamTestSum([]byte("planted module")) || m["signing"] == nil {
		t.Errorf("referenced/sha1/signing = %v/%v/%v", m["referenced"], m["sha1"], m["signing"])
	}
	pamWantStatus(t, res.status, map[string]any{"enrichment_failed_count": 0, "modules_not_found_count": 0, "partial": false})
}

// OpenPAM keeps a NUL byte in the line buffer, but its C string ends at the
// NUL. The module and arguments come from the text before the NUL. The raw
// line and the logical line keep the hidden tail, and nul_in_line flags it.
func TestPamModulesNulInLineEndsTheParsedText(t *testing.T) {
	f := newPamFixture(t)
	f.lib("pam_a.so")
	f.lib("pam_evil.so")
	content := "auth required pam_a.so x=1 \x00 pam_evil.so y\nauth required pam_evil.so\n"
	f.policyFile("svc", content)
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	if len(res.rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(res.rules))
	}
	d := res.rules[0].Data
	if d["module"] != "pam_a.so" || !reflect.DeepEqual(d["arguments"], []string{"x=1"}) || d["nul_in_line"] != true {
		t.Errorf("module/arguments/nul_in_line = %v/%q/%v, want pam_a.so/[x=1]/true", d["module"], d["arguments"], d["nul_in_line"])
	}
	if d["logical_line"] != "auth required pam_a.so x=1 \x00 pam_evil.so y" {
		t.Errorf("logical_line = %q, want the whole line", d["logical_line"])
	}
	if d["raw_line_base64"] != base64.StdEncoding.EncodeToString([]byte("auth required pam_a.so x=1 \x00 pam_evil.so y")) {
		t.Errorf("raw_line_base64 = %v, want the whole line", d["raw_line_base64"])
	}
	if _, ok := res.rules[1].Data["nul_in_line"]; ok {
		t.Error("nul_in_line is present on a line without a NUL byte")
	}
	if refs := res.module(t, filepath.Join(f.libA, "pam_evil.so")).Data["references"].([]map[string]any); len(refs) != 1 || refs[0]["line_number"] != 2 {
		t.Errorf("pam_evil.so references = %v, want only line 2", refs)
	}
}

// A policy symlink and a policy entry that is not a file have the time of the
// entry from lstat, with a description that says so.
func TestPamModulesPolicyLinkAndEntryEventTimes(t *testing.T) {
	f := newPamFixture(t)
	link := filepath.Join(f.policy, "linked")
	if err := os.Symlink("/not/read/target", link); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(f.policy, "subdir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkTime := time.Unix(1_500_000_000, 0)
	if err := unix.Lutimes(link, []unix.Timeval{unix.NsecToTimeval(linkTime.UnixNano()), unix.NsecToTimeval(linkTime.UnixNano())}); err != nil {
		t.Fatal(err)
	}
	dirTime := time.Unix(1_400_000_000, 0)
	if err := os.Chtimes(subdir, dirTime, dirTime); err != nil {
		t.Fatal(err)
	}
	res := f.collect()
	if res.err != nil {
		t.Fatal(res.err)
	}
	for _, test := range []struct {
		name, desc string
		time       time.Time
	}{
		{"linked", pamPolicyLinkDesc, linkTime},
		{"subdir", pamPolicyEntryDesc, dirTime},
	} {
		rec := res.file(t, test.name)
		if !rec.EventTime.Equal(test.time) || rec.EventTimeDesc != test.desc {
			t.Errorf("%s event time = %v (%q), want %v (%q)", test.name, rec.EventTime, rec.EventTimeDesc, test.time, test.desc)
		}
	}
}

// pamTestFile returns the file object of a pam record and checks its key
// set. A symlink object also has symlink_target.
func pamTestFile(t *testing.T, data map[string]any) map[string]any {
	t.Helper()
	file, ok := data["file"].(map[string]any)
	if !ok {
		t.Fatalf("file = %#v, want a file object", data["file"])
	}
	switch {
	case file["object_type"] == "symlink":
		assertSystemFileObjectKeys(t, "file", file, "symlink_target")
	case data["sha1"] != nil:
		// A hashed module has the digest in the object.
		assertSystemFileObjectKeys(t, "file", file, "sha1")
	default:
		assertSystemFileObjectKeys(t, "file", file)
	}
	for _, old := range []string{"file_type", "metadata", "symlink_target"} {
		if _, present := data[old]; present {
			t.Errorf("record has the old key %q", old)
		}
	}
	return file
}

// A policy link that is a different link after the lstat has a symlink object
// with no target text and the reason "changed after lstat".
func TestPamModulesPolicySymlinkChangedAfterLstat(t *testing.T) {
	f := newPamFixture(t)
	link := filepath.Join(f.policy, "linked")
	if err := os.Symlink("/first/target", link); err != nil {
		t.Fatal(err)
	}
	f.module.afterLstat = func(p string) {
		if p != link {
			return
		}
		replacement := filepath.Join(f.root, "replacement-link")
		if err := os.Symlink("/second/target", replacement); err != nil {
			t.Error(err)
		}
		if err := os.Rename(replacement, p); err != nil {
			t.Error(err)
		}
	}
	res := f.collect()
	d := res.file(t, "linked").Data
	file, _ := d["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "changed policy link", file, "symlink_target", "symlink_target_error")
	if file["object_type"] != "symlink" || file["symlink_target"] != nil || file["symlink_target_error"] != collection.SymlinkTargetChangedAfterLstat {
		t.Errorf("file = %v, want a symlink object with symlink_target null and symlink_target_error %q", file, collection.SymlinkTargetChangedAfterLstat)
	}
	if d["read_error"] == nil || d["evidence_partial"] != true {
		t.Errorf("read_error/evidence_partial = %v/%v", d["read_error"], d["evidence_partial"])
	}
}

// A policy entry whose lstat fails has a not_observed file object.
func TestPamModulesPolicyLstatFailureHasNotObservedFile(t *testing.T) {
	f := newPamFixture(t)
	conf := filepath.Join(f.root, strings.Repeat("n", 300))
	f.module.roots = []pamPolicyRoot{{conf, 1, pamStyleConf}}
	res := f.collect()
	if res.err != nil || len(res.files) != 1 {
		t.Fatalf("err = %v, policy file records = %d; want one record", res.err, len(res.files))
	}
	d := res.files[0].Data
	file := pamTestFile(t, d)
	assertSystemFileObjectKeys(t, "lstat failure", file)
	if file["source"] != collection.FileSourceNotObserved || file["path"] != conf || file["inode"] != nil {
		t.Errorf("file = %v, want a not_observed object of %s", file, conf)
	}
	if d["read_error"] == nil || d["evidence_partial"] != true {
		t.Errorf("read_error/evidence_partial = %v/%v", d["read_error"], d["evidence_partial"])
	}
}
