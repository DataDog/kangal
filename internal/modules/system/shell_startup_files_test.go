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
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

var errShellStop = errors.New("stop shell_startup collection")

// newShellStartupTestWalk returns a walk whose status keeps every emitted
// record in recs.
func newShellStartupTestWalk() (*shellStartupWalk, *[]types.Record) {
	recs := &[]types.Record{}
	st := collection.NewStatus(collection.StatusEnvelope{Module: shellStartupModuleName, Category: shellStartupCategory}, func(r types.Record) error {
		*recs = append(*recs, r)
		return nil
	})
	return &shellStartupWalk{stats: &shellStartupStats{}, st: st}, recs
}

func makeShellMod(homes, roots []string) shellStartupModule {
	targets := shellStartupTargets{SystemRoots: roots}
	for _, home := range homes {
		targets.Homes = append(targets.Homes, shellHome{Home: home, Username: filepath.Base(home)})
	}
	return shellStartupModule{
		targetsResolver: func(context.Context) shellStartupTargets { return targets },
	}
}

func collectShell(t *testing.T, homes, roots []string) []types.Record {
	t.Helper()
	recs, err := collectSystemTestModule(t.Context(), makeShellMod(homes, roots), nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return recs
}

func splitShellRecords(t *testing.T, recs []types.Record) (status types.Record, files []types.Record) {
	t.Helper()
	var statusCount int
	for _, r := range recs {
		if r.Data["record_kind"] == collection.StatusRecordKind {
			if statusCount == 0 {
				status = r
			}
			statusCount++
			continue
		}
		files = append(files, r)
	}
	if statusCount != 1 {
		t.Fatalf("expected exactly 1 status record, got %d (total %d)", statusCount, len(recs))
	}
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status record: %v", err)
	}
	return status, files
}

// findShellRecord returns the file record for path. It ignores the
// collection_error records for the same path.
func findShellRecord(t *testing.T, files []types.Record, path string) types.Record {
	t.Helper()
	for _, r := range files {
		if r.Data["path"] == path && r.Data["record_kind"] != collection.ErrorRecordKind {
			return r
		}
	}
	t.Fatalf("no record found for path %q", path)
	return types.Record{}
}

func writeShellFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating dir for %q: %v", path, err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("writing %q: %v", path, err)
	}
}

func verifyShellRecordFields(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != shellStartupModuleName {
		t.Errorf("record %q: module = %q, want %q", rec.SourcePath, rec.Module, shellStartupModuleName)
	}
	if rec.Category != shellStartupCategory {
		t.Errorf("record %q: category = %q, want %q", rec.SourcePath, rec.Category, shellStartupCategory)
	}
	if rec.Hostname == "" {
		t.Errorf("record %q: hostname should not be empty", rec.SourcePath)
	}
	if rec.Collected.IsZero() {
		t.Errorf("record %q: collected time should not be zero", rec.SourcePath)
	}
	if rec.Tool != "kangal" {
		t.Errorf("record %q: tool = %q, want %q", rec.SourcePath, rec.Tool, "kangal")
	}
	if rec.ToolVersion != types.Version {
		t.Errorf("record %q: tool_version = %q, want %q", rec.SourcePath, rec.ToolVersion, types.Version)
	}
	if rec.Data == nil {
		t.Errorf("record %q: data should not be nil", rec.SourcePath)
	}
}

// =============================================================================
// Pure helper unit tests
// =============================================================================

func TestParseShellSourceDirectives(t *testing.T) {
	content := []byte(strings.Join([]string{
		`# a comment`,
		`source "$HOME/.privilegesalias"`,
		`. ~/.zsh_aliases`,
		`source ./relative_frag.sh`,
		`[ -r "/etc/zshrc_$TERM_PROGRAM" ] && . "/etc/zshrc_$TERM_PROGRAM"`,
		`command source "$HOME/.extra"`,
		`builtin . /opt/lib/init.sh`,
		`source '$HOME/.secret'`,
		`echo "not a source"`,
		`cd .`, // must not match the bare-dot cd
		`mysource notmatched`,
		`eval "$(brew shellenv)"`,
	}, "\n"))
	got := parseShellSourceDirectives(content)
	want := []string{
		`"$HOME/.privilegesalias"`,
		`~/.zsh_aliases`,
		`./relative_frag.sh`,
		`"/etc/zshrc_$TERM_PROGRAM"`,
		`"$HOME/.extra"`,
		`/opt/lib/init.sh`,
		`'$HOME/.secret'`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("parseShellSourceDirectives:\n got  %q\n want %q", got, want)
	}
}

func TestResolveShellReference(t *testing.T) {
	home := "/Users/jane"
	tests := []struct {
		name        string
		raw         string
		sourcingDir string
		home        string
		zdotdir     string
		wantPaths   []string
		wantReason  bool
	}{
		{"home var", `"$HOME/.privilegesalias"`, "/Users/jane", home, "", []string{"/Users/jane/.privilegesalias"}, false},
		{"tilde", `~/.zsh_aliases`, "/Users/jane", home, "", []string{"/Users/jane/.zsh_aliases"}, false},
		{"zdotdir default home", `${ZDOTDIR:-$HOME}/.zshrc`, "", home, "", []string{"/Users/jane/.zshrc"}, false},
		{"zdotdir set", `$ZDOTDIR/.zshrc`, "", home, "/Users/jane/.config/zsh", []string{"/Users/jane/.config/zsh/.zshrc"}, false},
		{"zdotdir brace-default set", `${ZDOTDIR:-$HOME}/.zshrc`, "", home, "/Users/jane/.config/zsh", []string{"/Users/jane/.config/zsh/.zshrc"}, false},
		{"relative", `./frag.sh`, "/etc", "", "", []string{"/etc/frag.sh"}, false},
		{"absolute", `/opt/payload.sh`, "/etc", "", "", []string{"/opt/payload.sh"}, false},
		{"command substitution", `"$(echo x)"`, "/etc", home, "", nil, true},
		{"unknown var", `$UNDEFINED_THING`, "/etc", home, "", nil, true},
		{"var mid path", `$UNKNOWN/sub`, "/etc", home, "", nil, true},
		{"empty", `""`, "/etc", home, "", nil, true},
		{"relative no base", `frag.sh`, "", "", "", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			paths, reason := resolveShellReference(tc.raw, tc.sourcingDir, tc.home, tc.zdotdir)
			if tc.wantReason {
				if reason == "" {
					t.Errorf("resolveShellReference(%q): expected an unresolved reason, got paths=%v", tc.raw, paths)
				}
				if len(paths) != 0 {
					t.Errorf("resolveShellReference(%q): reason=%q but paths=%v (want nil paths when unresolved)", tc.raw, reason, paths)
				}
				return
			}
			if reason != "" {
				t.Errorf("resolveShellReference(%q): unexpected reason %q", tc.raw, reason)
			}
			if !slices.Equal(paths, tc.wantPaths) {
				t.Errorf("resolveShellReference(%q) = %v, want %v", tc.raw, paths, tc.wantPaths)
			}
		})
	}
}

func TestResolveShellReferenceTrailingVarGlob(t *testing.T) {
	dir := t.TempDir()
	writeShellFile(t, filepath.Join(dir, "zshrc_Apple_Terminal"), []byte("x\n"))
	writeShellFile(t, filepath.Join(dir, "zshrc_iTerm"), []byte("y\n"))

	raw := filepath.Join(dir, "zshrc_") + "$TERM_PROGRAM"
	paths, reason := resolveShellReference(raw, dir, "", "")
	if reason != "" {
		t.Fatalf("unexpected reason %q", reason)
	}
	want := []string{filepath.Join(dir, "zshrc_Apple_Terminal"), filepath.Join(dir, "zshrc_iTerm")}
	slices.Sort(paths)
	slices.Sort(want)
	if !slices.Equal(paths, want) {
		t.Errorf("trailing-var glob = %v, want %v", paths, want)
	}
}

func TestParseZDotDirAssignment(t *testing.T) {
	home := "/Users/jane"
	tests := []struct {
		name    string
		content string
		want    string
		wantOK  bool
	}{
		{"export home-relative", `export ZDOTDIR="$HOME/.config/zsh"`, "/Users/jane/.config/zsh", true},
		{"plain absolute", "ZDOTDIR=/opt/zsh\n", "/opt/zsh", true},
		{"tilde", "ZDOTDIR=~/zdot\n", "/Users/jane/zdot", true},
		{"export tilde", "export ZDOTDIR=~/zdot\n", "/Users/jane/zdot", true},
		{"last wins", "ZDOTDIR=/a\nZDOTDIR=/b\n", "/b", true},
		{"none", "echo hi\n", "", false},
		{"unresolved var", "ZDOTDIR=$SOMETHING/zsh\n", "", false},
		{"relative ignored", "ZDOTDIR=relative/zsh\n", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseZDotDirAssignment([]byte(tc.content), home)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (got %q)", ok, tc.wantOK, got)
			}
			if ok && got != tc.want {
				t.Errorf("zdotdir = %q, want %q", got, tc.want)
			}
		})
	}
}

// =============================================================================
// Integration tests
// =============================================================================

func TestShellStartupHappyPath(t *testing.T) {
	home := t.TempDir()
	etc := t.TempDir()

	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("export FOO=bar\n"))
	writeShellFile(t, filepath.Join(home, ".zlogin"), []byte("echo login\n"))
	writeShellFile(t, filepath.Join(home, ".cshrc"), []byte("setenv FOO bar\n"))
	writeShellFile(t, filepath.Join(home, ".bash_profile"), []byte("alias ll='ls -la'\n"))

	writeShellFile(t, filepath.Join(etc, "profile"), []byte("# system profile\n"))
	writeShellFile(t, filepath.Join(etc, "paths"), []byte("/usr/bin\n/bin\n"))
	writeShellFile(t, filepath.Join(etc, "csh.cshrc"), []byte("# system csh\n"))
	writeShellFile(t, filepath.Join(etc, "zlogin"), []byte("# system zlogin\n"))
	writeShellFile(t, filepath.Join(etc, "profile.d", "tool.sh"), []byte("export X=1\n"))
	writeShellFile(t, filepath.Join(etc, "paths.d", "tool"), []byte("/opt/tool/bin\n"))

	status, files := splitShellRecords(t, collectShell(t, []string{home}, []string{etc}))

	// User zsh rc.
	zshrc := findShellRecord(t, files, filepath.Join(home, ".zshrc"))
	verifyShellRecordFields(t, zshrc)
	checkField(t, zshrc, "scope", "user")
	checkField(t, zshrc, "shell_family", "zsh")
	checkField(t, zshrc, "load_phase", phaseRC)
	checkField(t, zshrc, "home", home)
	if file, _ := zshrc.Data["file"].(map[string]any); file["sha1"] != sha1Sum([]byte("export FOO=bar\n")) || file["sha1"] != zshrc.Data["content_sha1"] {
		t.Errorf("zshrc file.sha1 = %v, want content_sha1 %v", file["sha1"], zshrc.Data["content_sha1"])
	}
	if zshrc.Data["content_raw"] != "export FOO=bar\n" {
		t.Errorf("zshrc content_raw = %q, want %q", zshrc.Data["content_raw"], "export FOO=bar\n")
	}
	fileMeta := assertRecordFileObject(t, "zshrc", zshrc.Data, "file", filepath.Join(home, ".zshrc"), "sha1")
	for _, key := range []string{"path", "source", "object_type", "mode", "access_mask", "logical_size", "modified_time", "modified_time_raw", "uid", "gid", "inode", "device"} {
		if fileMeta[key] == nil {
			t.Errorf("zshrc file metadata[%q] = nil, want non-nil; full map: %v", key, fileMeta)
		}
	}
	// birth_time is null when the volume gives no birth time.

	// New families/phases.
	checkField(t, findShellRecord(t, files, filepath.Join(home, ".zlogin")), "load_phase", phaseLogin)
	checkField(t, findShellRecord(t, files, filepath.Join(home, ".cshrc")), "shell_family", "csh")

	// System files including the ones the static list missed.
	pathsRec := findShellRecord(t, files, filepath.Join(etc, "paths"))
	checkField(t, pathsRec, "scope", "system")
	checkField(t, pathsRec, "load_phase", phasePathList)
	checkField(t, pathsRec, "shell_family", "sh")
	if pathsRec.Data["content_raw"] != "/usr/bin\n/bin\n" {
		t.Errorf("paths content_raw = %q, want %q", pathsRec.Data["content_raw"], "/usr/bin\n/bin\n")
	}
	checkField(t, findShellRecord(t, files, filepath.Join(etc, "csh.cshrc")), "shell_family", "csh")
	findShellRecord(t, files, filepath.Join(etc, "zlogin"))
	findShellRecord(t, files, filepath.Join(etc, "profile.d", "tool.sh"))
	findShellRecord(t, files, filepath.Join(etc, "paths.d", "tool"))

	if got := status.Data["user_files_emitted"].(int); got != 4 {
		t.Errorf("user_files_emitted = %d, want 4", got)
	}
	if status.Data["follows_source_directives"] != true {
		t.Error("status should advertise follows_source_directives=true")
	}
}

func TestShellStartupTermProgramGlob(t *testing.T) {
	etc := t.TempDir()
	// /etc/zshrc sources the per-terminal variant; the variants are also globbed.
	writeShellFile(t, filepath.Join(etc, "zshrc"), []byte(`[ -r "/etc/zshrc_$TERM_PROGRAM" ] && . "/etc/zshrc_$TERM_PROGRAM"`+"\n"))
	writeShellFile(t, filepath.Join(etc, "zshrc_Apple_Terminal"), []byte("# terminal support\n"))
	writeShellFile(t, filepath.Join(etc, "zshrc_iTerm2"), []byte("# iterm2\n"))

	_, files := splitShellRecords(t, collectShell(t, nil, []string{etc}))

	for _, p := range []string{filepath.Join(etc, "zshrc_Apple_Terminal"), filepath.Join(etc, "zshrc_iTerm2")} {
		variant := findShellRecord(t, files, p)
		if variant.Data["term_program_variant"] != true {
			t.Errorf("%s: expected term_program_variant=true, got %v", p, variant.Data["term_program_variant"])
		}
		checkField(t, variant, "shell_family", "zsh")
		checkField(t, variant, "load_phase", phaseRC)
		checkField(t, variant, "scope", "system")
	}
	// The base /etc/zshrc must NOT be flagged as a variant.
	if base := findShellRecord(t, files, filepath.Join(etc, "zshrc")); base.Data["term_program_variant"] == true {
		t.Error("base /etc/zshrc must not have term_program_variant=true")
	}
}

func TestShellStartupZDotDirRelocation(t *testing.T) {
	home := t.TempDir()
	zdot := filepath.Join(home, ".config", "zsh")

	// ~/.zshenv (read first, at the default HOME location) relocates ZDOTDIR.
	writeShellFile(t, filepath.Join(home, ".zshenv"), []byte(`export ZDOTDIR="$HOME/.config/zsh"`+"\n"))
	// The real .zshrc now lives under ZDOTDIR, not directly under HOME.
	writeShellFile(t, filepath.Join(zdot, ".zshrc"), []byte("export RELOCATED=1\n"))

	_, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	// The relocated .zshrc must be found via ZDOTDIR resolution, classified as
	// a real zsh rc file (not as a "sourced" referenced file).
	rec := findShellRecord(t, files, filepath.Join(zdot, ".zshrc"))
	checkField(t, rec, "shell_family", "zsh")
	checkField(t, rec, "load_phase", phaseRC)
	checkField(t, rec, "scope", "user")
	if rec.Data["content_raw"] != "export RELOCATED=1\n" {
		t.Errorf("relocated .zshrc content = %q", rec.Data["content_raw"])
	}
	// The .zshenv that set ZDOTDIR (at the default HOME location) is also captured.
	zshenvRec := findShellRecord(t, files, filepath.Join(home, ".zshenv"))
	checkField(t, zshenvRec, "load_phase", phaseEnv)
	checkField(t, zshenvRec, "scope", "user")
}

func TestShellStartupSourceFollowing(t *testing.T) {
	home := t.TempDir()

	zshrc := filepath.Join(home, ".zshrc")
	writeShellFile(t, zshrc, []byte(strings.Join([]string{
		`source "$HOME/.privilegesalias"`,
		`. ~/.zsh_aliases`,
		`source ./relative_frag.sh`,
		`source "$(echo dynamic)"`,
		`source $UNDEFINED_VAR`,
	}, "\n")+"\n"))
	writeShellFile(t, filepath.Join(home, ".privilegesalias"), []byte("alias priv='sudo'\n"))
	writeShellFile(t, filepath.Join(home, ".zsh_aliases"), []byte("alias x=y\n"))
	writeShellFile(t, filepath.Join(home, "relative_frag.sh"), []byte("export FRAG=1\n"))

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	// Parent lists its resolved references and surfaces the unresolvable ones.
	parent := findShellRecord(t, files, zshrc)
	refs, ok := parent.Data["sourced_references"].([]string)
	if !ok {
		t.Fatalf("sourced_references should be []string, got %T", parent.Data["sourced_references"])
	}
	wantRefs := []string{
		filepath.Join(home, ".privilegesalias"),
		filepath.Join(home, ".zsh_aliases"),
		filepath.Join(home, "relative_frag.sh"),
	}
	sortedRefs := slices.Clone(refs)
	slices.Sort(sortedRefs)
	slices.Sort(wantRefs)
	if !slices.Equal(sortedRefs, wantRefs) {
		t.Errorf("sourced_references = %v, want exactly %v", refs, wantRefs)
	}
	unresolved, ok := parent.Data["unresolved_references"].([]map[string]any)
	if !ok || len(unresolved) != 2 {
		t.Fatalf("expected 2 unresolved_references (command substitution + unknown var), got %v", parent.Data["unresolved_references"])
	}

	// The non-standard sourced fragment is collected as a referenced_file —
	// the key win over a fixed-name collector.
	priv := findShellRecord(t, files, filepath.Join(home, ".privilegesalias"))
	checkField(t, priv, "source_type", string(shellStartupSourceReferenced))
	checkField(t, priv, "referenced_by", zshrc)
	checkField(t, priv, "load_phase", phaseSourced)
	if priv.Data["content_raw"] != "alias priv='sudo'\n" {
		t.Errorf("privilegesalias content = %q", priv.Data["content_raw"])
	}
	findShellRecord(t, files, filepath.Join(home, ".zsh_aliases"))
	findShellRecord(t, files, filepath.Join(home, "relative_frag.sh"))

	if got := status.Data["referenced_files_emitted"].(int); got != 3 {
		t.Errorf("referenced_files_emitted = %d, want 3", got)
	}
	if got := status.Data["unresolved_references_count"].(int); got != 2 {
		t.Errorf("unresolved_references_count = %d, want 2", got)
	}
}

func TestShellStartupSourceCycleTerminates(t *testing.T) {
	home := t.TempDir()
	zshrc := filepath.Join(home, ".zshrc")
	fragA := filepath.Join(home, "frag_a.sh")
	writeShellFile(t, zshrc, []byte(`source "$HOME/frag_a.sh"`+"\n"))
	writeShellFile(t, fragA, []byte(`source "$HOME/.zshrc"`+"\n")) // points back — must not loop

	_, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	// Each file appears exactly once despite the cycle.
	var zshrcCount, fragCount int
	for _, r := range files {
		switch r.Data["path"] {
		case zshrc:
			zshrcCount++
		case fragA:
			fragCount++
		}
	}
	if zshrcCount != 1 || fragCount != 1 {
		t.Errorf("cycle produced duplicates: .zshrc=%d frag_a=%d (want 1 each)", zshrcCount, fragCount)
	}

	// The forward edge is recorded and the deduped back-edge still carries its
	// provenance (referenced_by), so the cycle is surfaced, not silently broken.
	zshrcRec := findShellRecord(t, files, zshrc)
	if refs, _ := zshrcRec.Data["sourced_references"].([]string); !slices.Contains(refs, fragA) {
		t.Errorf("zshrc sourced_references %v should contain %q", refs, fragA)
	}
	fragRec := findShellRecord(t, files, fragA)
	checkField(t, fragRec, "referenced_by", zshrc)
	checkField(t, fragRec, "load_phase", phaseSourced)
}

// BASH_ENV/ENV name a file sourced for non-interactive bash/sh; ZDOTDIR
// relocates the zsh dotfiles. All three must be followed from a startup file.
func TestShellStartupEnvVarFollowing(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".bashrc"), []byte(strings.Join([]string{
		`export BASH_ENV="$HOME/.bashenv"`,
		`export ENV="$HOME/.shenv"`,
		`export ZDOTDIR="$HOME/zd"`,
	}, "\n")+"\n"))
	writeShellFile(t, filepath.Join(home, ".bashenv"), []byte("export FROM_BASH_ENV=1\n"))
	writeShellFile(t, filepath.Join(home, ".shenv"), []byte("export FROM_ENV=1\n"))
	writeShellFile(t, filepath.Join(home, "zd", ".zshrc"), []byte("export FROM_ZDOTDIR=1\n"))

	_, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	bashEnv := findShellRecord(t, files, filepath.Join(home, ".bashenv"))
	checkField(t, bashEnv, "source_type", string(shellStartupSourceReferenced))
	checkField(t, bashEnv, "reference_kind", "bash_env")
	checkField(t, bashEnv, "referenced_by", filepath.Join(home, ".bashrc"))

	checkField(t, findShellRecord(t, files, filepath.Join(home, ".shenv")), "reference_kind", "env")

	// ZDOTDIR assignment in an rc file relocates the zsh dotfiles; the .zshrc
	// under the named dir is collected as a referenced file.
	zRec := findShellRecord(t, files, filepath.Join(home, "zd", ".zshrc"))
	checkField(t, zRec, "reference_kind", "zdotdir")
}

// When a startup file is itself a symlink, the target's content (the code that
// runs) must be captured even though we never read through the link.
func TestShellStartupSymlinkedRcTargetCaptured(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(t.TempDir(), "payload.zsh")
	if err := os.WriteFile(target, []byte("evil_payload\n"), 0o644); err != nil {
		t.Fatalf("writing target: %v", err)
	}
	link := filepath.Join(home, ".zshrc")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}

	_, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	// The symlink itself: metadata-only, with the resolved target recorded.
	linkRec := findShellRecord(t, files, link)
	if linkRec.Data["content_raw"] != nil {
		t.Error("symlinked rc: content must not be read through the link")
	}
	if issues, ok := linkRec.Data["integrity_issues"].([]string); !ok || !slices.Contains(issues, "symbolic_link") {
		t.Errorf("symlinked rc: expected symbolic_link integrity issue, got %v", linkRec.Data["integrity_issues"])
	}
	checkField(t, linkRec, "symlink_target_resolved", target)

	// The target: full content captured as a referenced_file.
	targetRec := findShellRecord(t, files, target)
	checkField(t, targetRec, "source_type", string(shellStartupSourceReferenced))
	checkField(t, targetRec, "reference_kind", "symlink_target")
	checkField(t, targetRec, "referenced_by", link)
	if targetRec.Data["content_raw"] != "evil_payload\n" {
		t.Errorf("symlink target content = %q, want %q", targetRec.Data["content_raw"], "evil_payload\n")
	}
}

func TestShellStartupKshAndFish(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".kshrc"), []byte("alias k=ksh\n"))
	writeShellFile(t, filepath.Join(home, ".config", "fish", "config.fish"), []byte("set -x FOO bar\n"))
	writeShellFile(t, filepath.Join(home, ".config", "fish", "conf.d", "tool.fish"), []byte("set -x X 1\n"))

	_, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	kshRec := findShellRecord(t, files, filepath.Join(home, ".kshrc"))
	checkField(t, kshRec, "shell_family", "ksh")
	checkField(t, kshRec, "load_phase", phaseRC)
	checkField(t, kshRec, "scope", "user")
	checkField(t, findShellRecord(t, files, filepath.Join(home, ".config", "fish", "config.fish")), "shell_family", "fish")
	// conf.d entry is reached via the per-user fish directory walk.
	confd := findShellRecord(t, files, filepath.Join(home, ".config", "fish", "conf.d", "tool.fish"))
	checkField(t, confd, "shell_family", "fish")
	checkField(t, confd, "scope", "user")
}

// A file that sources the same path many times must enqueue/collect it once —
// duplicate source directives cannot inflate the reference queue or produce
// duplicate records.
func TestShellStartupDuplicateReferencesDeduped(t *testing.T) {
	home := t.TempDir()
	frag := filepath.Join(home, ".frag.sh")
	writeShellFile(t, frag, []byte("export FRAG=1\n"))
	lines := make([]string, 50)
	for i := range lines {
		lines[i] = `source "$HOME/.frag.sh"`
	}
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte(strings.Join(lines, "\n")+"\n"))

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	var n int
	for _, f := range files {
		if f.Data["path"] == frag {
			n++
		}
	}
	if n != 1 {
		t.Errorf("expected exactly 1 referenced record for %q despite 50 source lines, got %d", frag, n)
	}
	if got := status.Data["referenced_files_emitted"].(int); got != 1 {
		t.Errorf("referenced_files_emitted = %d, want 1", got)
	}
}

// A startup file larger than the old 640 KiB limit is kept whole, and a
// source directive at its end is followed.
func TestShellStartupLargeFileKeptWhole(t *testing.T) {
	home := t.TempDir()
	frag := filepath.Join(home, "late.sh")
	writeShellFile(t, frag, []byte("export LATE=1\n"))
	big := append(bytes.Repeat([]byte("# pad\n"), (640<<10)/6+1), []byte("source "+frag+"\n")...)
	zshenvPath := filepath.Join(home, ".zshenv")
	writeShellFile(t, zshenvPath, big)

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	rec := findShellRecord(t, files, zshenvPath)
	if rec.Data["content_raw"] != string(big) || rec.Data["content_size"] != len(big) {
		t.Errorf("content_size = %v, want all %d bytes", rec.Data["content_size"], len(big))
	}
	if file, _ := rec.Data["file"].(map[string]any); file["sha1"] != sha1Sum(big) {
		t.Errorf("file.sha1 = %v, want the whole-file SHA-1", file["sha1"])
	}
	for _, key := range []string{"content_truncated", "directives_possibly_incomplete", "evidence_partial"} {
		if _, ok := rec.Data[key]; ok {
			t.Errorf("%s = %v, want absent", key, rec.Data[key])
		}
	}
	findShellRecord(t, files, frag)
	if _, ok := status.Data["truncated_files_skipped"]; ok || status.Data["partial"] != false {
		t.Errorf("status = %v, want no truncated_files_skipped and partial false", status.Data)
	}
}

func TestShellStartupBinaryContentBase64(t *testing.T) {
	home := t.TempDir()
	content := []byte{0xff, 0xfe, 0x00, 0x01}
	zshrcPath := filepath.Join(home, ".zshrc")
	writeShellFile(t, zshrcPath, content)

	_, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	rec := findShellRecord(t, files, zshrcPath)
	if rec.Data["content_binary"] != true {
		t.Error("expected content_binary=true for non-UTF8 content")
	}
	if got, want := rec.Data["content_base64"], base64.StdEncoding.EncodeToString(content); got != want {
		t.Errorf("content_base64 = %v, want %v", got, want)
	}
	if rec.Data["content_raw"] != nil {
		t.Error("content_raw should be absent for binary content")
	}
}

func TestShellStartupSymlinkMetadataOnly(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(t.TempDir(), "payload.sh")
	if err := os.WriteFile(target, []byte("malicious\n"), 0o644); err != nil {
		t.Fatalf("writing target: %v", err)
	}
	link := filepath.Join(home, ".zshrc")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	rec := findShellRecord(t, files, link)
	if rec.Data["read_error"] == nil {
		t.Error("expected read_error for symlink")
	}
	issues, ok := rec.Data["integrity_issues"].([]string)
	if !ok || len(issues) == 0 || issues[0] != "symbolic_link" {
		t.Errorf("expected symbolic_link integrity issue, got %v", rec.Data["integrity_issues"])
	}
	if rec.Data["content_raw"] != nil {
		t.Error("symlink content must not be read")
	}
	if status.Data["symlinks_count"] != 1 {
		t.Errorf("symlinks_count = %v, want 1", status.Data["symlinks_count"])
	}
}

// A symlinked startup directory must be followed: on a compromised host the
// symlink target is what the shell actually reads, so its contents are evidence.
func TestShellStartupSymlinkedDirFollowed(t *testing.T) {
	etc := t.TempDir()
	realDir := filepath.Join(t.TempDir(), "real_profile_d")
	writeShellFile(t, filepath.Join(realDir, "evil.sh"), []byte("evil\n"))
	if err := os.Symlink(realDir, filepath.Join(etc, "profile.d")); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}

	status, files := splitShellRecords(t, collectShell(t, nil, []string{etc}))

	// The symlinked directory must be followed: its contents are what runs.
	findShellRecord(t, files, filepath.Join(etc, "profile.d", "evil.sh"))

	// The status must surface the followed symlink so the analyst sees the redirection.
	if status.Data["symlink_dirs_followed_count"] != 1 {
		t.Errorf("symlink_dirs_followed_count = %v, want 1", status.Data["symlink_dirs_followed_count"])
	}
}

func TestShellStartupRecursesSubdirectories(t *testing.T) {
	etc := t.TempDir()
	nestedPath := filepath.Join(etc, "profile.d", "nested", "deep.sh")
	writeShellFile(t, nestedPath, []byte("deep\n"))

	status, files := splitShellRecords(t, collectShell(t, nil, []string{etc}))

	findShellRecord(t, files, nestedPath)
	if status.Data["subdirs_recursed_count"] != 1 {
		t.Errorf("subdirs_recursed_count = %v, want 1", status.Data["subdirs_recursed_count"])
	}
}

func TestShellStartupMissingNoError(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "ghost-home")
	etc := filepath.Join(base, "ghost-etc")

	status, files := splitShellRecords(t, collectShell(t, []string{home}, []string{etc}))

	if len(files) != 0 {
		t.Fatalf("expected 0 file records for absent targets, got %d", len(files))
	}
	wantAbsent := len(userCandidateNames()) + len(systemSpecs)
	if status.Data["files_excluded"] != wantAbsent {
		t.Errorf("files_excluded = %v, want %d", status.Data["files_excluded"], wantAbsent)
	}
	// One system root's profile.d + paths.d, plus the home's fish conf.d.
	wantDirsAbsent := len(systemShellStartupDirs) + 1
	if status.Data["dirs_excluded"] != wantDirsAbsent {
		t.Errorf("dirs_excluded = %v, want %d", status.Data["dirs_excluded"], wantDirsAbsent)
	}
}

func TestShellStartupHermeticOverride(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("x\n"))

	status, _ := splitShellRecords(t, collectShell(t, []string{home}, nil)) // homes only; no system roots

	if status.Data["system_roots_scanned_count"] != 0 {
		t.Errorf("system_roots_scanned_count = %v, want 0", status.Data["system_roots_scanned_count"])
	}
	if status.Data["system_files_emitted"] != 0 {
		t.Errorf("system_files_emitted = %v, want 0", status.Data["system_files_emitted"])
	}
}

func TestShellStartupUnreadableHomeCollapsed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not constrain root; cannot simulate an inaccessible home")
	}
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("x\n"))
	if err := os.Chmod(home, 0o000); err != nil {
		t.Fatalf("os.Chmod(%q, 0o000): %v", home, err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })

	status, all := splitShellRecords(t, collectShell(t, []string{home}, nil))
	// The home is a whole source: one collection_error record for it (R2).
	// The ZDOTDIR lookup of the home's .zshenv also fails: one more
	// collection_error record. No file record.
	var files, errs []types.Record
	for _, r := range all {
		if r.Data["record_kind"] == collection.ErrorRecordKind {
			errs = append(errs, r)
			continue
		}
		files = append(files, r)
	}
	if len(files) != 0 {
		t.Fatalf("file records = %v, want none for an inaccessible home", files)
	}
	zshenv := filepath.Join(home, ".zshenv")
	if len(errs) != 2 || errs[0].Data["source"] != zshenv || errs[1].Data["source"] != home {
		t.Fatalf("collection_error records = %v, want one for %s and one for %s", errs, zshenv, home)
	}
	if text, _ := errs[0].Data["error"].(string); !strings.HasPrefix(text, "zdotdir_lookup: ") {
		t.Errorf("ZDOTDIR lookup error = %q, want the zdotdir_lookup stage", text)
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if text, _ := errs[1].Data["error"].(string); !strings.HasPrefix(text, "lstat: ") || sourceErrors[home] != text {
		t.Errorf("home error = %q, source_errors = %v, want the lstat stage under %s", text, sourceErrors, home)
	}
	// The home failure keeps the account and the candidate paths that the
	// run did not check (R10).
	user := filepath.Base(home)
	if errs[1].Username != user || errs[1].Data["home_user"] != user {
		t.Errorf("home error username = %q, home_user = %v, want %q", errs[1].Username, errs[1].Data["home_user"], user)
	}
	unchecked, _ := errs[1].Data["unchecked_files"].([]string)
	if !slices.Contains(unchecked, filepath.Join(home, ".zshrc")) || !slices.Contains(unchecked, filepath.Join(home, ".bash_profile")) {
		t.Errorf("unchecked_files = %v, want the home candidates", unchecked)
	}
	if status.Data["home_read_errors"] != 1 {
		t.Errorf("home_read_errors = %v, want 1", status.Data["home_read_errors"])
	}
	// Clean discovery, but an unreadable home is a surfaced failure (OUT-4).
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true with home_read_errors 1", status.Data["partial"])
	}
}

// An unreadable home with a $ZDOTDIR set by the system zshenv keeps the
// $ZDOTDIR candidate paths in unchecked_files (R10).
func TestShellStartupUnreadableHomeKeepsZDotDirCandidates(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not constrain root; cannot simulate an inaccessible home")
	}
	etc := t.TempDir()
	zdotdir := t.TempDir()
	writeShellFile(t, filepath.Join(etc, "zshenv"), []byte("ZDOTDIR="+zdotdir+"\n"))
	home := t.TempDir()
	if err := os.Chmod(home, 0o000); err != nil {
		t.Fatalf("os.Chmod(%q, 0o000): %v", home, err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })

	_, all := splitShellRecords(t, collectShell(t, []string{home}, []string{etc}))
	var homeErr *types.Record
	for i, r := range all {
		if r.Data["record_kind"] == collection.ErrorRecordKind && r.Data["source"] == home {
			homeErr = &all[i]
		}
	}
	if homeErr == nil {
		t.Fatalf("no collection_error record for %s in %v", home, all)
	}
	unchecked, _ := homeErr.Data["unchecked_files"].([]string)
	for _, want := range []string{filepath.Join(home, ".zshenv"), filepath.Join(zdotdir, ".zshenv"), filepath.Join(zdotdir, ".zshrc"), filepath.Join(home, ".bashrc")} {
		if !slices.Contains(unchecked, want) {
			t.Errorf("unchecked_files = %v, want %s", unchecked, want)
		}
	}
}

// A file deeper than the old 16-level limit is collected: the walk enters
// only real directories, so it needs no depth limit.
func TestShellStartupDeepFileCollected(t *testing.T) {
	etc := t.TempDir()
	dir := filepath.Join(etc, "profile.d")
	for range 17 {
		dir = filepath.Join(dir, "d")
	}
	deep := filepath.Join(dir, "deep.sh")
	writeShellFile(t, deep, []byte("deep\n"))

	status, files := splitShellRecords(t, collectShell(t, nil, []string{etc}))
	if rec := findShellRecord(t, files, deep); rec.Data["content_raw"] != "deep\n" {
		t.Errorf("deep file record = %#v, want its content", rec.Data)
	}
	if _, ok := status.Data["depth_limit_skipped"]; ok || status.Data["partial"] != false {
		t.Errorf("status = %#v, want no depth_limit_skipped and partial false", status.Data)
	}
}

// A subdirectory link inside a startup directory is an entry link: the walk
// does not enter it, so a link back to the root cannot loop.
func TestShellStartupSubdirLinkNotFollowed(t *testing.T) {
	etc := t.TempDir()
	root := filepath.Join(etc, "profile.d")
	writeShellFile(t, filepath.Join(root, "a.sh"), []byte("a\n"))
	loop := filepath.Join(root, "loop")
	if err := os.Symlink(root, loop); err != nil {
		t.Fatal(err)
	}

	status, files := splitShellRecords(t, collectShell(t, nil, []string{etc}))
	rec := findShellRecord(t, files, loop)
	if issues, _ := rec.Data["integrity_issues"].([]string); !slices.Contains(issues, "symbolic_link") {
		t.Errorf("link record = %#v, want a symbolic_link entry record", rec.Data)
	}
	for _, r := range files {
		if path, _ := r.Data["path"].(string); strings.HasPrefix(path, loop+string(os.PathSeparator)) {
			t.Errorf("record %s is below the link, want none", path)
		}
	}
	if status.Data["termination"] != collection.TerminationCompleted {
		t.Errorf("termination = %v, want completed", status.Data["termination"])
	}
}

// A permission error in a *subdirectory* of the home (e.g. ~/.config/fish) must
// NOT mark the whole home unreadable: the readable files directly under the home
// are still collected, and no collection_error record for the home is emitted.
func TestShellStartupSubdirPermissionDoesNotCollapseHome(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not constrain root")
	}
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("export OK=1\n"))
	// fish config lives under ~/.config/fish; make that subtree unsearchable.
	fishDir := filepath.Join(home, ".config", "fish")
	writeShellFile(t, filepath.Join(fishDir, "config.fish"), []byte("set -x X 1\n"))
	if err := os.Chmod(fishDir, 0o000); err != nil {
		t.Fatalf("os.Chmod(%q, 0o000): %v", fishDir, err)
	}
	t.Cleanup(func() { _ = os.Chmod(fishDir, 0o755) })

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	// The home itself is searchable, so .zshrc must still be collected...
	zshrc := findShellRecord(t, files, filepath.Join(home, ".zshrc"))
	if zshrc.Data["content_raw"] != "export OK=1\n" {
		t.Errorf(".zshrc content = %v, want collected", zshrc.Data["content_raw"])
	}
	// ...and the home must NOT be reported as unreadable.
	if status.Data["home_read_errors"] != 0 {
		t.Errorf("home_read_errors = %v, want 0 (only a subdir was inaccessible)", status.Data["home_read_errors"])
	}
	for _, f := range files {
		if f.Data["record_kind"] == collection.ErrorRecordKind && f.Data["source"] == home {
			t.Errorf("a subdir permission error must not produce a collection_error for the home: %v", f.Data)
		}
	}
}

func TestShellStartupEmitsFileAndStatus(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("x\n"))

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))
	if len(files) == 0 {
		t.Fatal("expected file records")
	}
	if status.Data["record_kind"] != collection.StatusRecordKind {
		t.Fatalf("status record kind = %v, want %s", status.Data["record_kind"], collection.StatusRecordKind)
	}
}

func TestShellStartupStreamCallsCallback(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("x\n"))

	var count int
	err := makeShellMod([]string{home}, nil).Stream(t.Context(), newTestCollectionRun(makeShellMod([]string{home}, nil)), func(types.Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if count < 2 {
		t.Errorf("Stream callback count = %d, want >= 2 (at least 1 file + 1 status)", count)
	}
}

// A chain A→B→C exercises the refDepth increment across multiple levels.
func TestShellStartupSourceChainDepth(t *testing.T) {
	home := t.TempDir()
	zshrc := filepath.Join(home, ".zshrc")
	fragB := filepath.Join(home, "frag_b.sh")
	fragC := filepath.Join(home, "frag_c.sh")
	writeShellFile(t, zshrc, []byte(`source "$HOME/frag_b.sh"`+"\n"))
	writeShellFile(t, fragB, []byte(`source "$HOME/frag_c.sh"`+"\n"))
	writeShellFile(t, fragC, []byte("export DEEP=1\n"))

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	// Depth must increment at each hop: frag_b (sourced by .zshrc) = 1, frag_c = 2.
	bRec := findShellRecord(t, files, fragB)
	if got := bRec.Data["ref_depth"]; got != 1 {
		t.Errorf("frag_b ref_depth = %v, want 1", got)
	}
	cRec := findShellRecord(t, files, fragC)
	checkField(t, cRec, "referenced_by", fragB)
	if got := cRec.Data["ref_depth"]; got != 2 {
		t.Errorf("frag_c ref_depth = %v, want 2", got)
	}
	if got := status.Data["referenced_files_emitted"].(int); got != 2 {
		t.Errorf("referenced_files_emitted = %d, want 2 (frag_b + frag_c)", got)
	}
}

// A symlink reached via a source directive must still be metadata-only (the
// symlink guard is on the shared emit path, not just the primary-candidate path).
func TestShellStartupReferencedSymlinkMetadataOnly(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(t.TempDir(), "payload.sh")
	if err := os.WriteFile(target, []byte("malicious\n"), 0o644); err != nil {
		t.Fatalf("writing target: %v", err)
	}
	link := filepath.Join(home, "alias.sh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte(`source "$HOME/alias.sh"`+"\n"))

	status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))

	rec := findShellRecord(t, files, link)
	if rec.Data["content_raw"] != nil {
		t.Error("referenced symlink: content must not be read")
	}
	issues, ok := rec.Data["integrity_issues"].([]string)
	if !ok || !slices.Contains(issues, "symbolic_link") {
		t.Errorf("referenced symlink: expected symbolic_link integrity issue, got %v", rec.Data["integrity_issues"])
	}
	if status.Data["symlinks_count"].(int) < 1 {
		t.Errorf("symlinks_count = %v, want >= 1", status.Data["symlinks_count"])
	}
}

func TestShellStartupStreamStopsOnCallbackError(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("x\n"))

	err := makeShellMod([]string{home}, nil).Stream(t.Context(), newTestCollectionRun(makeShellMod([]string{home}, nil)), func(types.Record) error {
		return errShellStop
	})
	if !errors.Is(err, errShellStop) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
}

func TestShellStartupContextCancellation(t *testing.T) {
	home := t.TempDir()
	writeShellFile(t, filepath.Join(home, ".zshrc"), []byte("x\n"))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	recs, err := collectSystemTestModule(ctx, makeShellMod([]string{home}, nil), nil)
	if err == nil {
		t.Fatalf("expected cancellation error, got nil (records=%d)", len(recs))
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func checkField(t *testing.T, rec types.Record, key, want string) {
	t.Helper()
	if got := rec.Data[key]; got != want {
		t.Errorf("record %q: data[%q] = %v, want %q", rec.SourcePath, key, got, want)
	}
}

// A home the directory service does not list is still collected, but no
// account name is derived for it (ACQ-6): its records name no user, and the
// status record carries its home_without_account issue. A listed home is
// named by its RecordName, never by an owner-UID lookup.
func TestShellStartupFilesUnlistedHomeCollected(t *testing.T) {
	base := t.TempDir()
	listed := filepath.Join(base, "listed")
	unlisted := filepath.Join(base, "departed")
	path := filepath.Join(unlisted, ".bashrc")
	content := []byte("export DEPARTED_FIXTURE=present\n")
	writeShellFile(t, path, content)
	listedPath := filepath.Join(listed, ".zshenv")
	writeShellFile(t, listedPath, []byte("export LISTED_FIXTURE=present\n"))
	setHomeDiscoveryFixture(t, []userHome{{Home: listed, UID: 501, Username: "alice"}}, nil, func() []userHome {
		return []userHome{{Home: unlisted, UID: 502}}
	})
	// Use the real caller's target discovery (including userHomes). Replace
	// only system roots afterwards, so Stream reads no host /etc artifacts.
	targets := (shellStartupModule{}).resolveTargets(t.Context())
	targets.SystemRoots = []string{t.TempDir()}
	mod := shellStartupModule{targetsResolver: func(context.Context) shellStartupTargets { return targets }}
	recs, err := collectSystemTestModule(t.Context(), mod, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, files := splitShellRecords(t, recs)
	rec := findShellRecord(t, files, path)
	if rec.Data["content_raw"] != string(content) || rec.SourcePath != path || rec.Data["home"] != unlisted || rec.Data["scope"] != "user" {
		t.Fatalf("unlisted startup artifact not faithfully collected: %+v", rec)
	}
	if got, ok := rec.Data["home_user"]; ok || rec.Username != "" {
		t.Errorf("unlisted home record names a user: home_user = %v (present %v), Username = %q", got, ok, rec.Username)
	}
	if listedRec := findShellRecord(t, files, listedPath); listedRec.Data["home_user"] != "alice" || listedRec.Username != "alice" {
		t.Errorf("listed home record: home_user = %v, Username = %q, want the RecordName alice", listedRec.Data["home_user"], listedRec.Username)
	}
	want := []map[string]any{{"kind": "home_without_account", "path": unlisted, "error": ""}}
	if got := status.Data["source_issues"]; !reflect.DeepEqual(got, want) {
		t.Errorf("source_issues = %v, want %v", got, want)
	}
	if got, ok := status.Data["partial"]; !ok || got != false {
		t.Errorf("partial = %v (present %v), want false: home_without_account loses no evidence", got, ok)
	}
}

// A cancelled run returns its cause, never a dscl failure (R12). Finish
// keeps the custom cause under source_errors["context"].
func TestShellStartupFilesCancelledDiscovery(t *testing.T) {
	setHomeDiscoveryFixture(t, nil, nil, nil)
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("fixture cancellation cause")
	homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		cancel(cause) // cancelled while dscl runs
		return nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}}
	}
	recs, err := collectSystemTestModule(ctx, shellStartupModule{}, nil)
	if !errors.Is(err, cause) || len(recs) != 1 {
		t.Fatalf("collect = %+v, %v; want only the status record and the cause", recs, err)
	}
	wantErrors := map[string]string{"context": cause.Error()}
	if recs[0].Data["termination"] != collection.TerminationCancelled || !reflect.DeepEqual(recs[0].Data["source_errors"], wantErrors) {
		t.Errorf("status = %v, want cancelled and source_errors %v", recs[0].Data, wantErrors)
	}
}

// A dscl failure is a failed source: one collection_error record, a
// source_errors entry and partial, and the run continues with the homes.
// A fake dscl exits 1 with a live context, so the failure is a real source
// failure and not a cancellation.
func TestShellStartupFilesDsclFailure(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".zshrc")
	writeShellFile(t, path, []byte("export FIXTURE=1\n"))
	oldCommand := homeDiscoveryCommand
	t.Cleanup(func() { homeDiscoveryCommand = oldCommand })
	homeDiscoveryCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", "exit 1")
	}
	_, dsclIssues := dsclUsersDetailed(t.Context())
	if len(dsclIssues) != 1 || dsclIssues[0].Reason != "dscl_exec_failed" {
		t.Fatalf("dscl issues = %+v, want one dscl_exec_failed", dsclIssues)
	}
	targets := shellStartupTargetsFor([]userHome{{Home: home, UID: 502}}, append(dsclIssues,
		dsclDiscoveryIssue{Home: "/Users/Shared", Reason: "users_shared"}))
	targets.SystemRoots = []string{t.TempDir()}
	mod := shellStartupModule{targetsResolver: func(context.Context) shellStartupTargets { return targets }}
	recs, err := collectSystemTestModule(t.Context(), mod, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, files := splitShellRecords(t, recs)
	findShellRecord(t, files, path)
	var dsclErrors int
	for _, r := range files {
		if r.Data["record_kind"] == "collection_error" && r.Data["source"] == "dscl" && r.Data["error"] == "exec: exit status 1" {
			dsclErrors++
		}
	}
	if dsclErrors != 1 {
		t.Errorf("dscl collection_error records = %d, want 1", dsclErrors)
	}
	if status.Data["partial"] != true || !reflect.DeepEqual(status.Data["source_errors"], map[string]string{"dscl": "exec: exit status 1"}) {
		t.Errorf("status partial/source_errors = %v/%v, want true and the dscl error", status.Data["partial"], status.Data["source_errors"])
	}
	if status.Data["homes_excluded"] != 1 || status.Data["accounts_excluded"] != 0 {
		t.Errorf("homes_excluded/accounts_excluded = %v/%v, want 1/0", status.Data["homes_excluded"], status.Data["accounts_excluded"])
	}
}

// A reference chain longer than the old 8-level limit is followed to its
// end, and a cycle of references ends at a path that is already queued.
func TestShellStartupReferenceChainFollowed(t *testing.T) {
	for _, kind := range []string{"source", "symlink", "BASH_ENV"} {
		for _, cycle := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_cycle_%v", kind, cycle), func(t *testing.T) {
				home, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				const length = 9
				paths := []string{filepath.Join(home, ".bashrc")}
				for i := 1; i <= length; i++ {
					paths = append(paths, filepath.Join(home, fmt.Sprintf("ref%d", i)))
				}
				for i, path := range paths {
					next := ""
					if i < length {
						next = paths[i+1]
					} else if cycle {
						next = paths[1]
					}
					switch {
					case next == "":
						writeShellFile(t, path, []byte("export END=1\n"))
					case kind == "symlink":
						if err := os.Symlink(next, path); err != nil {
							t.Fatal(err)
						}
					case kind == "source":
						writeShellFile(t, path, []byte("source "+next+"\n"))
					case kind == "BASH_ENV":
						writeShellFile(t, path, []byte("BASH_ENV="+next+"\n"))
					}
				}
				status, files := splitShellRecords(t, collectShell(t, []string{home}, nil))
				if status.Data["partial"] != false {
					t.Errorf("status = %#v, want partial false", status.Data)
				}
				for _, key := range []string{"references_skipped", "ref_cap_reached"} {
					if _, ok := status.Data[key]; ok {
						t.Errorf("status has %s", key)
					}
				}
				if len(files) != length+1 {
					t.Errorf("files = %d, want %d", len(files), length+1)
				}
			})
		}
	}
}

// A system startup directory that is a symbolic link to a file is left out
// by design: one excluded_entry record, and the status is not partial (R6).
func TestShellStartupSymlinkDirToFileIsExcluded(t *testing.T) {
	etc := t.TempDir()
	writeShellFile(t, filepath.Join(etc, "target"), []byte("x\n"))
	link := filepath.Join(etc, "profile.d")
	if err := os.Symlink(filepath.Join(etc, "target"), link); err != nil {
		t.Fatal(err)
	}

	status, recs := splitShellRecords(t, collectShell(t, nil, []string{etc}))
	var excluded []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ExcludedRecordKind {
			excluded = append(excluded, r)
		}
	}
	if len(excluded) != 1 || excluded[0].Data["path"] != link {
		t.Fatalf("excluded_entry records = %v, want one for %s", excluded, link)
	}
	if status.Data["symlink_dirs_excluded"] != 1 || status.Data["partial"] != false {
		t.Errorf("symlink_dirs_excluded/partial = %v/%v, want 1 and false", status.Data["symlink_dirs_excluded"], status.Data["partial"])
	}
}

// More than the old 512 referenced files are all followed.
func TestShellStartupManyReferencesFollowed(t *testing.T) {
	home := t.TempDir()
	var script bytes.Buffer
	for i := range 513 {
		fmt.Fprintf(&script, "source %s/missing%d\n", home, i)
	}
	writeShellFile(t, filepath.Join(home, ".zshrc"), script.Bytes())

	status, recs := splitShellRecords(t, collectShell(t, []string{home}, nil))
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ErrorRecordKind || r.Data["skip_reason"] != nil {
			t.Errorf("record %v, want no collection_error and no skip_reason", r.Data)
		}
	}
	if status.Data["referenced_files_excluded"] != 513 || status.Data["partial"] != false {
		t.Errorf("referenced_files_excluded = %v partial = %v, want 513 and false", status.Data["referenced_files_excluded"], status.Data["partial"])
	}
}

// TestShellStartupFilesStatusContract checks the standard collection_status
// record on an empty fixture: no home and one empty system root.
func TestShellStartupFilesStatusContract(t *testing.T) {
	root := t.TempDir()
	m := shellStartupModule{targetsResolver: func(context.Context) shellStartupTargets {
		return shellStartupTargets{SystemRoots: []string{root}, ReportDiscovery: true}
	}}
	statustest.Completed(t, "shell_startup_files", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}

// walkDir below the root does not follow a directory that is a symbolic
// link: it emits one link record, queues the target as a referenced file,
// and reads nothing below the link.
func TestShellStartupWalkDirLinkBelowRootNotFollowed(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "real")
	writeShellFile(t, filepath.Join(target, "inside.sh"), []byte("inside\n"))
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	walk, recs := newShellStartupTestWalk()
	walk.seen = map[string]struct{}{}
	walk.enqueued = map[string]struct{}{}
	tmpl := shellTarget{scope: "system", sourceType: shellStartupSourceSystemFile}
	if err := walk.walkDir(t.Context(), link, tmpl, 1); err != nil {
		t.Fatal(err)
	}
	if len(*recs) != 1 || (*recs)[0].Data["path"] != link {
		t.Fatalf("records = %v, want one record for the link", *recs)
	}
	if issues, _ := (*recs)[0].Data["integrity_issues"].([]string); !slices.Contains(issues, "symbolic_link") {
		t.Errorf("link record = %v, want a symbolic_link entry", (*recs)[0].Data)
	}
	if len(walk.refQueue) != 1 || walk.refQueue[0].path != target {
		t.Errorf("reference queue = %v, want the link target %s", walk.refQueue, target)
	}
}
