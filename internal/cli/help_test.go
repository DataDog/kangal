// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func helpText(t *testing.T, name string) string {
	t.Helper()
	return helpTextStyle(t, name, style{})
}

// helpTextStyle gives the help of the command name, written with the style
// st.
func helpTextStyle(t *testing.T, name string, st style) string {
	t.Helper()
	orig := helpOutputStyle
	helpOutputStyle = func(io.Writer) style { return st }
	t.Cleanup(func() { helpOutputStyle = orig })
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

// setHelpColor must set the usage template. The help golden tests check the
// wrapped flags.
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

var updateHelpGolden = flag.Bool("update-help-golden", false, "rewrite the help golden files in testdata")

// helpCommands are the commands that the help golden tests check.
var helpCommands = []string{"kangal", "collect", "show", "list", "version", "help"}

// Help without colour stays the same text, byte for byte. Each build has its
// own golden files, because the profiling build adds global flags.
func TestHelpGolden(t *testing.T) {
	for _, name := range helpCommands {
		t.Run(name, func(t *testing.T) {
			got := helpText(t, name)
			golden := filepath.Join("testdata", "help_"+name+helpGoldenSuffix+".golden")
			if *updateHelpGolden {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatalf("write %s: %v", golden, err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("read golden file (run go test -run TestHelpGolden ./internal/cli -update-help-golden): %v", err)
			}
			if got != string(want) {
				t.Errorf("help differs from %s\nGot:\n%s", golden, got)
			}
		})
	}
}

// With colour on, the help has the same text and layout: without the escape
// sequences, it is the help without colour.
func TestHelpColorKeepsText(t *testing.T) {
	for _, name := range helpCommands {
		t.Run(name, func(t *testing.T) {
			plain := helpText(t, name)
			colored := helpTextStyle(t, name, style{on: true})
			if !strings.Contains(colored, "\x1b[") {
				t.Fatalf("help with colour has no escape sequence\nOutput:\n%s", colored)
			}
			if got := stripEscapes(colored); got != plain {
				t.Errorf("help with colour, without escapes, differs from help without colour\nGot:\n%s\nWant:\n%s", got, plain)
			}
			if strings.Contains(plain, "\x1b") {
				t.Errorf("help without colour has an escape sequence:\n%q", plain)
			}
		})
	}
}

// Section titles are bold tan; command and flag names are bold.
func TestHelpColorParts(t *testing.T) {
	const (
		tan  = "\x1b[1m\x1b[38;5;180m"
		bold = "\x1b[1m"
	)
	title := func(s string) string { return tan + s + escReset + "\n" }
	root := helpTextStyle(t, "kangal", style{on: true})
	for _, want := range []string{
		title("Usage:"),
		title("Available Commands:"),
		title("Flags:"),
		"\n  " + bold + "collect" + escReset + "     Run modules",
		"\n  " + bold + "help" + escReset + "        Help about any command",
		"\n  " + bold + "-h, --help" + escReset + " ",
		"\n  " + bold + "-v, --verbose" + escReset + " ",
	} {
		if !strings.Contains(root, want) {
			t.Errorf("root help with colour has no %q\nOutput:\n%q", want, root)
		}
	}

	collect := helpTextStyle(t, "collect", style{on: true})
	for _, want := range []string{
		title("Usage:"),
		title("Examples:"),
		title("Collection:"),
		title("Output:"),
		title("Upload:"),
		title("Flags:"),
		title("Global Flags:"),
		"\n  " + bold + "-m, --modules" + escReset + " string",
		"\n  " + bold + "-t, --tcp" + escReset + " string",
		"\n      " + bold + "--concurrency" + escReset + " int",
	} {
		if !strings.Contains(collect, want) {
			t.Errorf("collect help with colour has no %q\nOutput:\n%q", want, collect)
		}
	}

	list := helpTextStyle(t, "list", style{on: true, trueColor: true})
	for _, want := range []string{"Usage:", "Examples:", "Flags:", "Global Flags:"} {
		if !strings.Contains(list, "\x1b[1m\x1b[38;2;201;164;108m"+want+escReset+"\n") {
			t.Errorf("list help with 24-bit colour has no tan %q\nOutput:\n%q", want, list)
		}
	}
}

// The help function picks colour from the help output: a buffer gets none.
func TestHelpColorFollowsOutput(t *testing.T) {
	rootCmd.InitDefaultHelpCmd()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	t.Cleanup(func() { rootCmd.SetOut(nil) })
	if err := rootCmd.Help(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("help to a buffer has an escape sequence:\n%q", out.String())
	}

	// With colour on during the help, the style is off again after it.
	orig := helpOutputStyle
	t.Cleanup(func() { helpOutputStyle = orig })
	helpOutputStyle = func(io.Writer) style { return style{on: true} }
	if err := rootCmd.Help(); err != nil {
		t.Fatal(err)
	}
	if helpStyle != (style{}) {
		t.Errorf("helpStyle after rootCmd.Help() = %+v, want style{}", helpStyle)
	}
}
