// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ACQ-9: Kangal logs at Debug, and at Error only for a failure that reaches
// the command result. No code outside tests uses Info or Warn.
func TestNoInfoOrWarnLogging(t *testing.T) {
	pattern := regexp.MustCompile(`\blog\.(Info|Warn)\(\)|\.Ctx\([^)]*\)\.(Info|Warn)\(\)`)
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(src), "\n") {
				if pattern.MatchString(line) {
					t.Errorf("%s:%d uses Info or Warn logging (ACQ-9): %s", path, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}
