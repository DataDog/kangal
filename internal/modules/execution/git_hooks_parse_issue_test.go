// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package execution

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGitHooksMalformedHooksPathNamesFile checks that a malformed or bare
// core.hooksPath line adds an issue that names the file, so the analyst can
// find the bad line.
func TestGitHooksMalformedHooksPathNamesFile(t *testing.T) {
	for _, test := range []struct {
		name    string
		content string
	}{
		{name: "malformed value", content: "[core]\n\thooksPath = \"unterminated\n"},
		{name: "bare key with extra text", content: "[core]\n\thooksPath x\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "gitconfig")
			if err := os.WriteFile(cfg, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got := parseLastCoreHooksPathFromFile(cfg)
			if !got.configError {
				t.Errorf("configError = false, want true")
			}
			if len(got.fileIssues) != 1 || !strings.Contains(got.fileIssues[0], cfg) {
				t.Errorf("fileIssues = %q, want one issue that names %q", got.fileIssues, cfg)
			}
		})
	}
}
