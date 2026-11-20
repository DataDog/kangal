// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func helpText(t *testing.T, name string) string {
	t.Helper()
	rootCmd.InitDefaultHelpCmd() // as Execute does
	setHelpFlagText(rootCmd)
	cmd := rootCmd
	if name != "kangal" {
		var err error
		if cmd, _, err = rootCmd.Find([]string{name}); err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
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
		if values := f.Annotations[helpGroupAnnotation]; len(values) == 0 || !slices.Contains(collectHelpGroups, values[0]) {
			t.Errorf("--%s help group = %q, want one of %q", f.Name, values, collectHelpGroups)
		}
	})
}

func TestCollectHelpShowsGroupsAndExamples(t *testing.T) {
	text := helpText(t, "collect")
	pos := 0
	for _, header := range []string{"Usage:", "Examples:", "Collection:", "Output:", "Upload:", "Flags:", "Global Flags:"} {
		i := strings.Index(text[pos:], header+"\n")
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
	if usage := collectCmd.Flags().Lookup("s3-upload").Usage; !strings.Contains(usage, "⚠️ use sudo -E") {
		t.Errorf("--s3-upload usage = %q, want the sudo -E warning", usage)
	}
}

// Every command, also cobra's help command, has "show help for <command>",
// and -v is a global flag in every build.
func TestHelpFlagTextAndVerbose(t *testing.T) {
	for _, name := range []string{"kangal", "collect", "show", "list", "version", "help"} {
		helpText(t, "kangal")
		cmd := rootCmd
		if name != "kangal" {
			cmd, _, _ = rootCmd.Find([]string{name})
		}
		if f := cmd.Flags().Lookup("help"); f == nil || f.Usage != "show help for "+cmd.Name() {
			t.Errorf("%s -h usage = %v, want show help for %s", name, f, cmd.Name())
		}
	}
	if f := rootCmd.PersistentFlags().Lookup("verbose"); f == nil || f.Shorthand != "v" {
		t.Errorf("verbose flag = %v, want a persistent -v", f)
	}
}

// wrapUsageTemplate must change cobra's template; a new cobra version with a
// different template would otherwise leave help unwrapped.
func TestUsageTemplateWrapsFlags(t *testing.T) {
	if tpl := rootCmd.UsageTemplate(); strings.Count(tpl, "FlagUsagesWrapped") != 2 {
		t.Errorf("root usage template does not wrap both flag lists:\n%s", tpl)
	}
}

func TestSetHelpGroupRejectsUnknownGroup(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("setHelpGroup with an unknown group did not panic")
		}
	}()
	setHelpGroup(collectCmd, "Outputs", "out")
}

// Help text fits an 80-column terminal, also in the profiling build. The
// count is in runes: the only wide character, ⚠️, is 2 runes and 2 columns.
func TestHelpLinesFitEightyColumns(t *testing.T) {
	for _, name := range []string{"kangal", "collect", "show", "list", "version"} {
		t.Run(name, func(t *testing.T) {
			for i, line := range strings.Split(helpText(t, name), "\n") {
				if n := len([]rune(line)); n > helpWidth {
					t.Errorf("line %d has %d columns: %q", i+1, n, line)
				}
			}
		})
	}
}

// Root help lists the commands in order of use, with cobra's help last.
func TestRootHelpListsCommandsInOrderOfUse(t *testing.T) {
	text := helpText(t, "kangal")
	pos := 0
	for _, name := range []string{"collect", "show", "list", "version", "help"} {
		i := strings.Index(text[pos:], "\n  "+name+" ")
		if i < 0 {
			t.Fatalf("root help has no %q after position %d:\n%s", name, pos, text)
		}
		pos += i + 1
	}
}
