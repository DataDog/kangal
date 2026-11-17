// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

func writeGitHooksTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitHooksShareConfigPath(developerDir string) string {
	return filepath.Join(developerDir, "usr", "share", "git-core", "gitconfig")
}

// TestGitHooksSystemInstallsDefaultSelection checks the default Apple Git rule: the xcode_select_link
// target first, then Xcode when its developer directory exists, else the Command Line Tools.
func TestGitHooksSystemInstallsDefaultSelection(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(t *testing.T, p gitHooksSystemPaths) string // returns the developer dir to link, or ""
		makeXcode   bool
		wantInstall string
		wantShare   func(p gitHooksSystemPaths) string
	}{
		{
			name:        "no_link_no_xcode_uses_clt",
			wantInstall: gitHooksInstallAppleCLT,
			wantShare:   func(p gitHooksSystemPaths) string { return gitHooksShareConfigPath(p.cltDeveloperDir) },
		},
		{
			name:        "no_link_xcode_present_uses_xcode",
			makeXcode:   true,
			wantInstall: gitHooksInstallAppleXcode,
			wantShare:   func(p gitHooksSystemPaths) string { return gitHooksShareConfigPath(p.xcodeDeveloperDir) },
		},
		{
			name:        "link_to_clt_wins_over_xcode",
			makeXcode:   true,
			setup:       func(_ *testing.T, p gitHooksSystemPaths) string { return p.cltDeveloperDir },
			wantInstall: gitHooksInstallAppleCLT,
			wantShare:   func(p gitHooksSystemPaths) string { return gitHooksShareConfigPath(p.cltDeveloperDir) },
		},
		{
			name:        "link_to_xcode",
			setup:       func(_ *testing.T, p gitHooksSystemPaths) string { return p.xcodeDeveloperDir },
			wantInstall: gitHooksInstallAppleXcode,
			wantShare:   func(p gitHooksSystemPaths) string { return gitHooksShareConfigPath(p.xcodeDeveloperDir) },
		},
		{
			name:      "link_to_other_xcode",
			makeXcode: true,
			setup: func(_ *testing.T, p gitHooksSystemPaths) string {
				return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(p.xcodeDeveloperDir))), "Xcode-beta.app", "Contents", "Developer")
			},
			wantInstall: gitHooksInstallAppleXcode,
			wantShare: func(p gitHooksSystemPaths) string {
				return gitHooksShareConfigPath(filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(p.xcodeDeveloperDir))), "Xcode-beta.app", "Contents", "Developer"))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := isolatedGitHooksSystemPaths(t)
			if tt.makeXcode {
				if err := os.MkdirAll(p.xcodeDeveloperDir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if tt.setup != nil {
				if err := os.MkdirAll(filepath.Dir(p.xcodeSelectLink), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tt.setup(t, p), p.xcodeSelectLink); err != nil {
					t.Fatal(err)
				}
			}
			installs, defaultIndex, _ := gitHooksSystemInstalls(p)
			got := installs[defaultIndex]
			want := []string{tt.wantShare(p), p.etcGitconfig}
			if got.install != tt.wantInstall || !slices.Equal(got.files, want) {
				t.Fatalf("default = %s %v, want %s %v", got.install, got.files, tt.wantInstall, want)
			}
		})
	}
}

// runGitHooksStreamRecords runs Stream over the fixture under runGitHooksWithTimeout and returns its
// records. fifos are the FIFO paths of the fixture: the timeout cleanup opens them to unblock Stream.
func runGitHooksStreamRecords(t *testing.T, fifos ...string) []types.Record {
	t.Helper()
	var records []types.Record
	var streamErr error
	run := newGitHooksTestRun(t)
	runGitHooksWithTimeout(t, "Stream", func() {
		streamErr = (gitHooksModule{}).Stream(t.Context(), run, func(r types.Record) error {
			records = append(records, r)
			return nil
		})
	}, fifos...)
	if streamErr != nil {
		t.Fatal(streamErr)
	}
	return records
}

func makeGitHooksTestHookDir(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pre-commit"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func setupGitHooksHooklessRepo(t *testing.T, root string) string {
	t.Helper()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	writeGitHooksTestFile(t, filepath.Join(gitDir, "HEAD"), "ref: refs/heads/main\n")
	return scan
}

// TestStream_gitHooksSystemCandidatesPerInstallation sets core.hooksPath in /etc/gitconfig (Apple Git) and in
// the Homebrew arm64 gitconfig. The Homebrew value must not hide the /etc value in the default fields,
// both values must appear in core_hooks_path_system_candidates, and both directories must get shared
// hook records. Omits t.Parallel(); mutates the package-level seams.
func TestStream_gitHooksSystemCandidatesPerInstallation(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	useSearchRoots(t, scan)

	appleHooks := filepath.Join(root, "apple_hooks")
	brewHooks := filepath.Join(root, "brew_hooks")
	makeGitHooksTestHookDir(t, appleHooks, "#!/bin/sh\necho apple\n")
	makeGitHooksTestHookDir(t, brewHooks, "#!/bin/sh\necho brew\n")

	p := isolatedGitHooksSystemPaths(t)
	writeGitHooksTestFile(t, p.etcGitconfig, "[core]\n\thooksPath = "+appleHooks+"\n")
	writeGitHooksTestFile(t, p.homebrewArm64Gitconfig, "[core]\n\thooksPath = "+brewHooks+"\n")
	useGitHooksSystemPaths(t, p)

	records := runGitHooksStreamRecords(t)
	rec := theRepoRecord(t, records)
	if got, _ := rec.Data["core_hooks_path_config_origin"].(string); got != p.etcGitconfig {
		t.Fatalf("core_hooks_path_config_origin = %q, want %q (Homebrew must not hide Apple Git)", got, p.etcGitconfig)
	}
	if got, _ := rec.Data["core_hooks_path_resolved"].(string); canonicalRealPath(got) != canonicalRealPath(appleHooks) {
		t.Fatalf("core_hooks_path_resolved = %q, want %q", got, appleHooks)
	}

	candidates, ok := rec.Data["core_hooks_path_system_candidates"].([]map[string]any)
	if !ok || len(candidates) != 2 {
		t.Fatalf("core_hooks_path_system_candidates = %#v, want 2 entries", rec.Data["core_hooks_path_system_candidates"])
	}
	wantCandidates := []struct{ install, origin, dir string }{
		{gitHooksInstallAppleCLT, p.etcGitconfig, appleHooks},
		{gitHooksInstallHomebrewArm64, p.homebrewArm64Gitconfig, brewHooks},
	}
	for i, want := range wantCandidates {
		c := candidates[i]
		if c["git_install"] != want.install || c["config_origin"] != want.origin || c["raw"] != want.dir {
			t.Fatalf("candidate %d = %v, want install %s origin %s raw %s", i, c, want.install, want.origin, want.dir)
		}
		if got, _ := c["resolved"].(string); canonicalRealPath(got) != canonicalRealPath(want.dir) {
			t.Fatalf("candidate %d resolved = %q, want %q", i, got, want.dir)
		}
	}

	shared := sharedHookRecords(records)
	origins := map[string]string{}
	for _, r := range shared {
		hookPath, ok := r.Data["hook_path"].(string)
		if !ok {
			t.Fatalf("shared hook record has no hook_path; data=%v", r.Data)
		}
		dir := canonicalRealPath(filepath.Dir(hookPath))
		origins[dir], _ = r.Data["core_hooks_path_config_origin"].(string)
	}
	if got := origins[canonicalRealPath(appleHooks)]; got != p.etcGitconfig {
		t.Fatalf("Apple shared hook origin = %q, want %q; shared=%v", got, p.etcGitconfig, recordPaths(shared))
	}
	if got := origins[canonicalRealPath(brewHooks)]; got != p.homebrewArm64Gitconfig {
		t.Fatalf("Homebrew shared hook origin = %q, want %q; shared=%v", got, p.homebrewArm64Gitconfig, recordPaths(shared))
	}
}

// TestStream_gitHooksDefaultFollowsAppleSelection sets different values in the Xcode and Command Line Tools
// share gitconfig files. The default fields follow the selected developer directory. Omits
// t.Parallel(); mutates the package-level seams.
func TestStream_gitHooksDefaultFollowsAppleSelection(t *testing.T) {
	tests := []struct {
		name      string
		makeXcode bool
		linkCLT   bool
		linkXcode bool
		want      string
	}{
		{name: "clt_fallback", want: gitHooksInstallAppleCLT},
		{name: "xcode_fallback", makeXcode: true, want: gitHooksInstallAppleXcode},
		{name: "xcode_select_link", makeXcode: true, linkCLT: true, want: gitHooksInstallAppleCLT},
		{name: "xcode_select_link_to_xcode", makeXcode: true, linkXcode: true, want: gitHooksInstallAppleXcode},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			scan := setupGitHooksHooklessRepo(t, root)
			useSearchRoots(t, scan)
			p := isolatedGitHooksSystemPaths(t)
			xcodeHooks := filepath.Join(root, "xcode_hooks")
			cltHooks := filepath.Join(root, "clt_hooks")
			makeGitHooksTestHookDir(t, xcodeHooks, "#!/bin/sh\necho xcode\n")
			makeGitHooksTestHookDir(t, cltHooks, "#!/bin/sh\necho clt\n")
			// Writing the Xcode share file creates the Xcode developer directory, so the xcode
			// fallback cases write it only when the case says Xcode exists.
			if tt.makeXcode {
				writeGitHooksTestFile(t, gitHooksShareConfigPath(p.xcodeDeveloperDir), "[core]\n\thooksPath = "+xcodeHooks+"\n")
			}
			writeGitHooksTestFile(t, gitHooksShareConfigPath(p.cltDeveloperDir), "[core]\n\thooksPath = "+cltHooks+"\n")
			if tt.linkCLT || tt.linkXcode {
				if err := os.MkdirAll(filepath.Dir(p.xcodeSelectLink), 0o755); err != nil {
					t.Fatal(err)
				}
				target := p.cltDeveloperDir
				if tt.linkXcode {
					target = p.xcodeDeveloperDir
				}
				if err := os.Symlink(target, p.xcodeSelectLink); err != nil {
					t.Fatal(err)
				}
			}
			useGitHooksSystemPaths(t, p)

			rec := theRepoRecord(t, runGitHooksStreamRecords(t))
			wantOrigin := gitHooksShareConfigPath(p.cltDeveloperDir)
			if tt.want == gitHooksInstallAppleXcode {
				wantOrigin = gitHooksShareConfigPath(p.xcodeDeveloperDir)
			}
			if got, _ := rec.Data["core_hooks_path_config_origin"].(string); got != wantOrigin {
				t.Fatalf("core_hooks_path_config_origin = %q, want %q", got, wantOrigin)
			}
			if got, _ := rec.Data["core_hooks_path_scope"].(string); got != coreHooksPathScopeSystem {
				t.Fatalf("core_hooks_path_scope = %q, want system", got)
			}
		})
	}
}

// TestStream_gitHooksNoSystemCandidatesOmitsField checks that the candidates field is absent when no
// installation defines core.hooksPath. Omits t.Parallel(); mutates the package-level seams.
func TestStream_gitHooksNoSystemCandidatesOmitsField(t *testing.T) {
	scan := setupGitHooksHooklessRepo(t, t.TempDir())
	useSearchRoots(t, scan)
	rec := theRepoRecord(t, runGitHooksStreamRecords(t))
	if v, ok := rec.Data["core_hooks_path_system_candidates"]; ok {
		t.Fatalf("core_hooks_path_system_candidates = %v, want absent", v)
	}
}
