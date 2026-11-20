// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func helpText(t *testing.T, name string) string {
	t.Helper()
	setHelpFlagText(rootCmd) // as Execute does
	cmd, _, err := rootCmd.Find([]string{name})
	if err != nil {
		t.Fatalf("find %s: %v", name, err)
	}
	var out bytes.Buffer
	cmd.SetOut(&out)
	t.Cleanup(func() { cmd.SetOut(nil) })
	if err := cmd.Help(); err != nil {
		t.Fatalf("%s help: %v", name, err)
	}
	return out.String()
}

// Every collect flag belongs to a help group, so a new flag cannot appear
// outside the groups.
func TestCollectFlagsHaveHelpGroup(t *testing.T) {
	collectCmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Name == "help" {
			return
		}
		if _, ok := f.Annotations[helpGroupAnnotation]; !ok {
			t.Errorf("--%s has no help group", f.Name)
		}
	})
}

func TestCollectHelpShowsGroupsAndExamples(t *testing.T) {
	text := helpText(t, "collect")
	pos := 0
	for _, header := range []string{"Usage:", "Examples:", "Collection:", "Output:", "Upload:", "Flags:"} {
		i := strings.Index(text[pos:], "\n"+header+"\n")
		if header == "Usage:" {
			i = strings.Index(text[pos:], header)
		}
		if i < 0 {
			t.Fatalf("collect help has no %q after position %d:\n%s", header, pos, text)
		}
		pos += i + 1
	}
	for _, example := range []string{
		"kangal collect -m triage",
		"--no-archive",
		"--tcp 9000",
		"sudo -E kangal collect -m all --s3-upload",
		"--out records.json.gz --s3-upload",
	} {
		if !strings.Contains(text, example) {
			t.Errorf("collect help has no example with %q", example)
		}
	}
	if !strings.Contains(text, "⚠️") || !strings.Contains(text, "sudo -E") {
		t.Error("collect help has no sudo -E warning for --s3-upload")
	}
}

// Help text fits an 80-column terminal.
func TestHelpLinesFitEightyColumns(t *testing.T) {
	for _, name := range []string{"collect", "show", "list", "version"} {
		for i, line := range strings.Split(helpText(t, name), "\n") {
			if n := len([]rune(line)); n > 80 {
				t.Errorf("%s help line %d has %d columns: %q", name, i+1, n, line)
			}
		}
	}
}
