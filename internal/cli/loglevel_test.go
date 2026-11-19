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

// noInfoOrWarnPattern finds zerolog calls at Info, Warn, Trace, Fatal or
// Panic level, a WithLevel call, and a Log call (no level). It covers
// log.<level>(), log.Logger.<level>(), log.Ctx(...).<level>() and
// zerolog.Ctx(...).<level>(), as CHK-3 in kangal-checks.sh does. It does not
// find calls on a logger that a variable holds.
var noInfoOrWarnPattern = regexp.MustCompile(`\b(?:log\.(?:Ctx\((?:[^()]|\([^()]*\))*\)\.|Logger\.)?|zerolog\.Ctx\((?:[^()]|\([^()]*\))*\)\.)(Trace|Info|Warn|Fatal|Panic|WithLevel|Log)\(`)

// chainBreak joins a call chain that continues on the next line, so the
// pattern also finds "log.\n\tWarn()".
var chainBreak = regexp.MustCompile(`\.\s*\n\s*`)

// ACQ-9: outside tests, Kangal logs at Debug, and at Error only for a failure
// that reaches the command result. This test finds the call forms that
// noInfoOrWarnPattern describes.
func TestNoInfoOrWarnLogging(t *testing.T) {
	scanned := map[string]bool{}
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
			scanned[filepath.ToSlash(path)] = true
			for _, match := range noInfoOrWarnPattern.FindAllString(chainBreak.ReplaceAllString(string(src), "."), -1) {
				t.Errorf("%s uses %s logging (ACQ-9 allows Debug, and Error for a failure that reaches the command result)", path, match)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	// The walk must reach the code that it guards.
	for _, want := range []string{"../../internal/cli/collect.go", "../../cmd/kangal/main.go"} {
		if !scanned[want] {
			t.Fatalf("the scan did not read %s", want)
		}
	}
}
