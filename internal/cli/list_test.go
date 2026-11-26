// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/registry"

	_ "github.com/DataDog/kangal/internal/modules/activity"
	_ "github.com/DataDog/kangal/internal/modules/ai/claude"
	_ "github.com/DataDog/kangal/internal/modules/ai/codex"
	_ "github.com/DataDog/kangal/internal/modules/apps/ide"
	_ "github.com/DataDog/kangal/internal/modules/browser/chrome"
	_ "github.com/DataDog/kangal/internal/modules/browser/safari"
	_ "github.com/DataDog/kangal/internal/modules/execution"
	_ "github.com/DataDog/kangal/internal/modules/filesystem"
	_ "github.com/DataDog/kangal/internal/modules/logs"
	_ "github.com/DataDog/kangal/internal/modules/network"
	_ "github.com/DataDog/kangal/internal/modules/packages"
	_ "github.com/DataDog/kangal/internal/modules/system"
)

var updateListGolden = flag.Bool("update-list-golden", false, "rewrite the kangal list golden files in testdata")

// The binary imports its module packages in cmd/kangal/modules.go. This test
// imports them too; when a package is missing here, the summary checks below
// do not see its modules.
func TestListTestImportsAllModulePackages(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "cmd", "kangal", "modules.go"), nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse cmd/kangal/modules.go: %v", err)
	}
	registered := make(map[string]bool)
	for _, m := range registry.All() {
		typ := reflect.TypeOf(m)
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		registered[typ.PkgPath()] = true
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("import path %s: %v", imp.Path.Value, err)
		}
		if !strings.Contains(path, "/internal/modules/") {
			continue
		}
		if !registered[path] {
			t.Errorf("list_test.go does not import module package %s", path)
		}
	}
}

func TestModuleSummariesMatchRegisteredModules(t *testing.T) {
	for _, name := range moduleNames() {
		if strings.TrimSpace(moduleSummaries[name]) == "" {
			t.Errorf("module %q has no summary in moduleSummaries", name)
		}
	}
	for name := range moduleSummaries {
		if _, ok := registry.Get(name); !ok {
			t.Errorf("moduleSummaries names unknown module %q", name)
		}
	}
}

func TestGroupPurposesMatchRegisteredGroups(t *testing.T) {
	groups := registry.AllGroups()
	for _, g := range groups {
		if strings.TrimSpace(groupPurposes[g]) == "" {
			t.Errorf("group %q has no purpose in groupPurposes", g)
		}
	}
	for name := range groupPurposes {
		if !slices.Contains(groups, name) {
			t.Errorf("groupPurposes names unknown group %q", name)
		}
	}
}

func TestLargeOutputModulesRegistered(t *testing.T) {
	if want := []string{"fsevents", "unifiedlogs", "filesystem_timeline"}; !slices.Equal(largeOutputModules, want) {
		t.Fatalf("largeOutputModules = %v, want %v", largeOutputModules, want)
	}
	for _, name := range largeOutputModules {
		if _, ok := registry.Get(name); !ok {
			t.Errorf("large-output module %q is not registered", name)
		}
	}
}

// The note names the real collect flags.
func TestLargeOutputNoteNamesCollectFlags(t *testing.T) {
	for _, flagName := range []string{"no-compression", "tcp"} {
		if collectCmd.Flags().Lookup(flagName) == nil {
			t.Errorf("collect has no --%s flag", flagName)
		}
		if !strings.Contains(largeOutputNote(style{}), "--"+flagName) {
			t.Errorf("large-output note does not name --%s", flagName)
		}
	}
	const want = "!!! Large output: fsevents, unifiedlogs and filesystem_timeline can write tens of GB. Keep compression on (do not use --no-compression) or send the output with --tcp."
	if largeOutputNote(style{}) != want {
		t.Errorf("largeOutputNote(style{}) = %q, want %q", largeOutputNote(style{}), want)
	}
}

// The note names the modules of largeOutputModules, so that the list is the
// one place to change.
func TestLargeOutputNoteFollowsModuleList(t *testing.T) {
	saved := largeOutputModules
	t.Cleanup(func() { largeOutputModules = saved })
	const tail = " can write tens of GB. Keep compression on (do not use --no-compression) or send the output with --tcp."
	for _, tt := range []struct {
		modules []string
		want    string
	}{
		{nil, ""},
		{[]string{"a"}, "!!! Large output: a" + tail},
		{[]string{"a", "b"}, "!!! Large output: a and b" + tail},
		{[]string{"a", "b", "c", "d"}, "!!! Large output: a, b, c and d" + tail},
	} {
		largeOutputModules = tt.modules
		if got := largeOutputNote(style{}); got != tt.want {
			t.Errorf("modules %v: largeOutputNote(style{}) = %q, want %q", tt.modules, got, tt.want)
		}
	}
}

// registeredCount counts only the names that resolve to a registered module.
func TestRegisteredCount(t *testing.T) {
	if got := registeredCount([]string{"fsevents", "no_such_module", "process"}); got != 2 {
		t.Errorf("registeredCount = %d, want 2", got)
	}
	if got := registeredCount(nil); got != 0 {
		t.Errorf("registeredCount(nil) = %d, want 0", got)
	}
}

// The overview and kangal list <group> show the same module count.
func TestListGroupCountSameInOverviewAndDetail(t *testing.T) {
	overview, err := runList(t, 140)
	if err != nil {
		t.Fatalf("list returned error: %v", err)
	}
	for _, g := range namedGroups() {
		detail, err := runList(t, 140, g)
		if err != nil {
			t.Fatalf("list %s returned error: %v", g, err)
		}
		m := regexp.MustCompile(`^` + regexp.QuoteMeta(g) + `(?: !!!)? \(group, (\d+ modules?)\)\n`).FindStringSubmatch(detail)
		if m == nil {
			t.Fatalf("list %s header has no count\nOutput:\n%s", g, detail)
		}
		line := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(g) + `(?: !!!)? +` + regexp.QuoteMeta(m[1]) + `  `)
		if !line.MatchString(overview) {
			t.Errorf("overview count for %q differs from list %s (%s)", g, g, m[1])
		}
	}
}

// runList runs kangal list in a new test process. Other tests in this
// package register test modules, and the registry has no way to remove them.
// The new process runs only TestListHelperProcess, so its registry holds
// only the modules of the binary.
func runList(t *testing.T, width int, args ...string) (string, error) {
	t.Helper()
	return runListEnv(t, nil, width, args...)
}

// runListColor runs kangal list with colour on, as in a terminal. With
// trueColor, the terminal has 24-bit colour.
func runListColor(t *testing.T, trueColor bool, width int, args ...string) (string, error) {
	t.Helper()
	value := "256"
	if trueColor {
		value = "24bit"
	}
	return runListEnv(t, []string{"KANGAL_LIST_COLOR=" + value}, width, args...)
}

func runListEnv(t *testing.T, env []string, width int, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestListHelperProcess$")
	cmd.Env = append(os.Environ(), env...)
	cmd.Env = append(cmd.Env,
		"KANGAL_LIST_HELPER=1",
		"KANGAL_LIST_WIDTH="+strconv.Itoa(width),
		"KANGAL_LIST_ARGS="+strings.Join(args, " "),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if testing.Verbose() && stderr.Len() > 0 {
		t.Logf("list helper stderr:\n%s", stderr.String())
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return stdout.String(), nil
	case errors.As(err, &exitErr) && exitErr.ExitCode() == listHelperFailed:
		return stdout.String(), errors.New(strings.TrimSpace(stderr.String()))
	default:
		t.Fatalf("list helper process: %v\nstderr:\n%s", err, stderr.String())
		return "", nil
	}
}

// listHelperFailed is the exit code of the helper process when list
// returns an error.
const listHelperFailed = 3

func TestListHelperProcess(t *testing.T) {
	if os.Getenv("KANGAL_LIST_HELPER") != "1" {
		t.Skip("runs only as the helper process of runList")
	}
	width, err := strconv.Atoi(os.Getenv("KANGAL_LIST_WIDTH"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	listWidth = func(io.Writer) int { return width }
	switch os.Getenv("KANGAL_LIST_COLOR") {
	case "256":
		listStyle = func(io.Writer) style { return style{on: true} }
	case "24bit":
		listStyle = func(io.Writer) style { return style{on: true, trueColor: true} }
	default:
		// The test process can run in a terminal; the golden files have no
		// colour.
		listStyle = func(io.Writer) style { return style{} }
	}
	cmd := *listCmd
	cmd.SetOut(os.Stdout)
	if err := cmd.RunE(&cmd, strings.Fields(os.Getenv("KANGAL_LIST_ARGS"))); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(listHelperFailed)
	}
	os.Exit(0)
}

// moduleNames gives the names of the registered modules that come from the
// module packages. Other tests in this package register test modules.
func moduleNames() []string {
	var out []string
	for _, m := range registry.All() {
		typ := reflect.TypeOf(m)
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if strings.Contains(typ.PkgPath(), "/internal/modules/") {
			out = append(out, m.Name())
		}
	}
	return out
}

func assertLinesFit(t *testing.T, got string, width int) {
	t.Helper()
	for i, line := range strings.Split(got, "\n") {
		if n := utf8.RuneCountInString(line); n > width {
			t.Errorf("line %d has %d columns, more than %d: %q", i+1, n, width, line)
		}
	}
}

// oneLine joins the words of s with single spaces, so that a check can find
// text that the output wraps.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestListOverview(t *testing.T) {
	for _, width := range []int{80, 140} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			got, err := runList(t, width)
			if err != nil {
				t.Fatalf("list returned error: %v", err)
			}
			assertLinesFit(t, got, width)

			golden := filepath.Join("testdata", fmt.Sprintf("list_overview_%d.golden", width))
			if *updateListGolden {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("read golden file (run go test -run TestListOverview ./internal/cli -update-list-golden): %v", err)
			}
			if got != string(want) {
				t.Errorf("list output differs from %s; run with -update-list-golden and review the diff\nGot:\n%s", golden, got)
			}

			groupsAt := strings.Index(got, "\nGroups:\n")
			catsAt := strings.Index(got, "\nCategories")
			if groupsAt < 0 || catsAt < 0 || groupsAt > catsAt {
				t.Fatalf("list output has no Groups section before a Categories section\nOutput:\n%s", got)
			}
			groupsPart, catsPart := got[groupsAt:catsAt], got[catsAt:]

			for _, g := range registry.AllGroups() {
				if registry.IsCategory(g) {
					flag := g
					if short := registry.ShortName(g); short != "" {
						flag = short
					}
					if !regexp.MustCompile(`(?m)^ +` + regexp.QuoteMeta(g) + `  \(-m ` + regexp.QuoteMeta(flag) + `\)$`).MatchString(catsPart) {
						t.Errorf("Categories section has no line for %q with -m", g)
					}
					continue
				}
				members, _ := registry.GroupMembers(g)
				if g == "all" {
					members = moduleNames()
				}
				noun := "modules"
				if len(members) == 1 {
					noun = "module"
				}
				flag := ""
				if short := registry.ShortName(g); short != "" {
					flag = `\(-m ` + regexp.QuoteMeta(short) + `\) `
				}
				line := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(g) + `( !!!)? +` + strconv.Itoa(len(members)) + ` ` + noun + `  ` + flag)
				if !line.MatchString(groupsPart) {
					t.Errorf("Groups section has no line for %q with %d %s", g, len(members), noun)
				}
			}
			for _, want := range []string{
				"\n  browser  (-m browser)\n",
				"\n    browser/chrome  (-m chrome)\n",
				"\n    ai/claude  (-m claude)\n",
			} {
				if !strings.Contains(catsPart, want) {
					t.Errorf("Categories section has no %q", want)
				}
			}
			if !regexp.MustCompile(`(?m)^  forensic/persistence +\d+ modules  \(-m persistence\) `).MatchString(groupsPart) {
				t.Errorf("Groups section has no short name for forensic/persistence\nOutput:\n%s", groupsPart)
			}
			if !regexp.MustCompile(`(?m)^  all !!! `).MatchString(groupsPart) {
				t.Errorf("group all has no !!! marker\nOutput:\n%s", groupsPart)
			}

			for _, name := range moduleNames() {
				re := regexp.MustCompile(`(?m)^ +` + regexp.QuoteMeta(name) + `( !!!)?( |$)`)
				matches := re.FindAllStringSubmatch(catsPart, -1)
				if len(matches) != 1 {
					t.Errorf("Categories section shows module %q %d times, want once", name, len(matches))
					continue
				}
				marked := matches[0][1] != ""
				if want := slices.Contains(largeOutputModules, name); marked != want {
					t.Errorf("module %q marker = %v, want %v", name, marked, want)
				}
			}

			trimmed := strings.TrimRight(got, "\n")
			lastBlock := trimmed[strings.LastIndex(trimmed, "\n\n")+2:]
			if oneLine(lastBlock) != largeOutputNote(style{}) {
				t.Errorf("last block = %q, want the large-output note", lastBlock)
			}
			if c := strings.Count(oneLine(got), largeOutputNote(style{})); c != 1 {
				t.Errorf("large-output note appears %d times, want once", c)
			}
		})
	}
}

// A narrow terminal wraps the summaries; it never cuts a module name.
func TestListOverviewNarrowKeepsNames(t *testing.T) {
	got, err := runList(t, 30)
	if err != nil {
		t.Fatalf("list returned error: %v", err)
	}
	for _, name := range moduleNames() {
		if !regexp.MustCompile(`(?m)^ +` + regexp.QuoteMeta(name) + `( !!!)?( |$)`).MatchString(got) {
			t.Errorf("narrow output has no full module name %q", name)
		}
		if !strings.Contains(oneLine(got), oneLine(moduleSummaries[name])) {
			t.Errorf("narrow output lost the summary of %q", name)
		}
	}
}

func TestListDetailGroup(t *testing.T) {
	got, err := runList(t, 80, "triage")
	if err != nil {
		t.Fatalf("list triage returned error: %v", err)
	}
	assertLinesFit(t, got, 80)
	members := registry.ResolveModules([]string{"triage"})
	if !strings.HasPrefix(got, fmt.Sprintf("triage (group, %d modules)\n", len(members))) {
		t.Errorf("list triage header is wrong\nOutput:\n%s", got)
	}
	if !strings.Contains(oneLine(got), oneLine(groupPurposes["triage"])) {
		t.Errorf("list triage has no purpose\nOutput:\n%s", got)
	}
	pos := 0
	for _, name := range members {
		re := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(name) + ` +`)
		loc := re.FindStringIndex(got[pos:])
		if loc == nil {
			t.Fatalf("list triage has no %q after position %d (order %v)\nOutput:\n%s", name, pos, members, got)
		}
		pos += loc[1]
		if !strings.Contains(oneLine(got), oneLine(moduleSummaries[name])) {
			t.Errorf("list triage has no summary for %q", name)
		}
	}
	if strings.Contains(got, "Large output") {
		t.Errorf("list triage shows the large-output note; triage has no large-output module\nOutput:\n%s", got)
	}
	if !strings.Contains(got, "kangal collect -m triage") {
		t.Errorf("list triage has no collect example\nOutput:\n%s", got)
	}
}

func TestListDetailNoteForLargeOutput(t *testing.T) {
	for _, tt := range []struct {
		name string
		want bool
	}{
		{"all", true},
		{"fsevents", true},
		{"unifiedlogs", true},
		{"filesystem_timeline", true},
		{"filesystem", true},
		{"logs", true},
		{"browser", false},
		{"live", false},
		{"cron_jobs", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runList(t, 80, tt.name)
			if err != nil {
				t.Fatalf("list %s returned error: %v", tt.name, err)
			}
			assertLinesFit(t, got, 80)
			if has := strings.Contains(oneLine(got), largeOutputNote(style{})); has != tt.want {
				t.Errorf("list %s large-output note = %v, want %v\nOutput:\n%s", tt.name, has, tt.want, got)
			}
		})
	}
}

func TestListDetailCategory(t *testing.T) {
	got, err := runList(t, 80, "browser/chrome")
	if err != nil {
		t.Fatalf("list browser/chrome returned error: %v", err)
	}
	if !strings.HasPrefix(got, "browser/chrome (category, 5 modules)\n") {
		t.Errorf("list browser/chrome header is wrong\nOutput:\n%s", got)
	}
	for _, name := range []string{"chrome_cookies", "chrome_downloads", "chrome_extensions", "chrome_history", "chrome_notifications"} {
		if !regexp.MustCompile(`(?m)^  ` + name + ` `).MatchString(got) {
			t.Errorf("list browser/chrome has no %q\nOutput:\n%s", name, got)
		}
	}
}

// kangal list <short name> shows the same details as the full name.
func TestListDetailShortName(t *testing.T) {
	short, err := runList(t, 80, "chrome")
	if err != nil {
		t.Fatalf("list chrome returned error: %v", err)
	}
	full, err := runList(t, 80, "browser/chrome")
	if err != nil {
		t.Fatalf("list browser/chrome returned error: %v", err)
	}
	if short != full {
		t.Errorf("list chrome differs from list browser/chrome\nchrome:\n%s\nbrowser/chrome:\n%s", short, full)
	}
	if !strings.Contains(full, "kangal collect -m chrome\n") {
		t.Errorf("list browser/chrome has no collect example with the short name\nOutput:\n%s", full)
	}
}

// kangal list with a short name of two or more groups gives an error that
// names each full name.
func TestListDetailAmbiguousShortName(t *testing.T) {
	orig := resolveName
	t.Cleanup(func() { resolveName = orig })
	resolveName = func(name string) (string, error) {
		return "", &registry.AmbiguousNameError{Name: name, Matches: []string{"browser/chrome", "x/chrome"}}
	}
	var buf bytes.Buffer
	err := writeListDetail(&buf, 80, style{}, "chrome")
	var ambiguous *registry.AmbiguousNameError
	if !errors.As(err, &ambiguous) {
		t.Fatalf("writeListDetail(..., \"chrome\") error = %v, want an AmbiguousNameError", err)
	}
	if buf.Len() != 0 {
		t.Errorf("list wrote output: %q", buf.String())
	}
}

func TestListDetailModule(t *testing.T) {
	got, err := runList(t, 80, "fsevents")
	if err != nil {
		t.Fatalf("list fsevents returned error: %v", err)
	}
	assertLinesFit(t, got, 80)
	m, ok := registry.Get("fsevents")
	if !ok {
		t.Fatal("fsevents is not registered")
	}
	if !strings.HasPrefix(got, "fsevents !!! (module)\n") {
		t.Errorf("list fsevents header is wrong\nOutput:\n%s", got)
	}
	if !strings.Contains(oneLine(got), oneLine(m.Description())) {
		t.Errorf("list fsevents does not show the full description\nOutput:\n%s", got)
	}
	if !regexp.MustCompile(`(?m)^Groups:   all$`).MatchString(got) {
		t.Errorf("list fsevents groups line is not exactly \"Groups:   all\"\nOutput:\n%s", got)
	}
	for _, want := range []string{"Category: filesystem (-m filesystem)", "kangal collect -m fsevents"} {
		if !strings.Contains(got, want) {
			t.Errorf("list fsevents has no %q\nOutput:\n%s", want, got)
		}
	}

	got, err = runList(t, 80, "chrome_extensions")
	if err != nil {
		t.Fatalf("list chrome_extensions returned error: %v", err)
	}
	for _, want := range []string{"Category: browser/chrome (-m chrome), browser (-m browser)", "Groups:   all, forensic/persistence (-m persistence), triage"} {
		if !strings.Contains(got, want) {
			t.Errorf("list chrome_extensions has no %q\nOutput:\n%s", want, got)
		}
	}

	got, err = runList(t, 200, "neighbor_cache")
	if err != nil {
		t.Fatalf("list neighbor_cache returned error: %v", err)
	}
	if want := "forensic/peripherals (-m peripherals)"; !strings.Contains(got, want) {
		t.Errorf("list neighbor_cache has no %q\nOutput:\n%s", want, got)
	}
}

func TestListUnknownName(t *testing.T) {
	got, err := runList(t, 80, "nope")
	if err == nil {
		t.Fatalf("list nope returned no error\nOutput:\n%s", got)
	}
	if want := `unknown module, group or category: "nope"; run kangal list to see the names`; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if got != "" {
		t.Errorf("list nope wrote output: %q", got)
	}
}

func TestListAcceptsAtMostOneName(t *testing.T) {
	if err := listCmd.Args(listCmd, []string{"a", "b"}); err == nil {
		t.Error("list accepted two names")
	}
	if err := listCmd.Args(listCmd, []string{"a"}); err != nil {
		t.Errorf("list rejected one name: %v", err)
	}
}

// Output that is not a terminal, such as a pipe or a file, uses 80 columns.
func TestListWidthWithoutTerminal(t *testing.T) {
	if got := defaultListWidth(&bytes.Buffer{}); got != 80 {
		t.Errorf("width for a buffer = %d, want 80", got)
	}
	f, err := os.CreateTemp(t.TempDir(), "list")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := defaultListWidth(f); got != 80 {
		t.Errorf("width for a file = %d, want 80", got)
	}
}

func TestWrapText(t *testing.T) {
	for _, tt := range []struct {
		text  string
		width int
		want  []string
	}{
		{"one two three", 7, []string{"one two", "three"}},
		{"one two three", 80, []string{"one two three"}},
		{"abcdefghij", 4, []string{"abcd", "efgh", "ij"}},
		{"", 10, []string{""}},
		{"a ⚠ b", 3, []string{"a ⚠", "b"}},
	} {
		if got := wrapText(tt.text, tt.width); !slices.Equal(got, tt.want) {
			t.Errorf("wrapText(%q, %d) = %q, want %q", tt.text, tt.width, got, tt.want)
		}
	}
}

func TestWriteGroupModulesDiagnostics(t *testing.T) {
	var buf bytes.Buffer
	cycles := []registry.GroupCycle{{Group: "group", Path: []string{"group", "group"}}}
	large := writeGroupModules(&buf, 80, style{}, []string{"fsevents", "missing"}, cycles)
	got := buf.String()
	if !large {
		t.Error("writeGroupModules returned false for a list with fsevents")
	}
	for _, want := range []string{
		"  missing (unknown)\n",
		"  [cyclic group reference skipped: group -> group]\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output has no %q\nOutput:\n%s", want, got)
		}
	}
	if !regexp.MustCompile(`(?m)^  fsevents !!!\s+\S`).MatchString(got) {
		t.Errorf("fsevents row has no summary\nOutput:\n%s", got)
	}
	if strings.Contains(got, "missing (unknown) ") || strings.Count(got, "missing") != 1 {
		t.Errorf("unknown module row is wrong\nOutput:\n%s", got)
	}

	buf.Reset()
	if writeGroupModules(&buf, 80, style{}, []string{"missing"}, nil) {
		t.Error("writeGroupModules returned true for a list with only an unknown module")
	}
}

// With colour on, kangal list writes the same text and layout: without the
// escape sequences, the output is the output without colour.
func TestListColorKeepsTextAndLayout(t *testing.T) {
	for _, tt := range []struct {
		width int
		args  []string
	}{
		{80, nil},
		{140, nil},
		{30, nil},
		{80, []string{"triage"}},
		{80, []string{"all"}},
		{80, []string{"chrome"}},
		{80, []string{"fsevents"}},
		{80, []string{"chrome_extensions"}},
	} {
		t.Run(fmt.Sprint(tt.width, tt.args), func(t *testing.T) {
			plain, err := runList(t, tt.width, tt.args...)
			if err != nil {
				t.Fatalf("list returned error: %v", err)
			}
			for _, trueColor := range []bool{false, true} {
				colored, err := runListColor(t, trueColor, tt.width, tt.args...)
				if err != nil {
					t.Fatalf("list with colour returned error: %v", err)
				}
				if !strings.Contains(colored, "\x1b[") {
					t.Fatalf("list with colour has no escape sequence\nOutput:\n%s", colored)
				}
				if got := stripEscapes(colored); got != plain {
					t.Errorf("list with colour, without escapes, differs from list without colour\nGot:\n%s\nWant:\n%s", got, plain)
				}
			}
			if strings.Contains(plain, "\x1b") {
				t.Errorf("list without colour has an escape sequence\nOutput:\n%q", plain)
			}
		})
	}
}

// Titles are bold tan, group and category names are bold, and summaries and
// purposes have no colour.
func TestListColorParts(t *testing.T) {
	const (
		tan256  = "\x1b[1m\x1b[38;5;180m"
		tan24   = "\x1b[1m\x1b[38;2;201;164;108m"
		boldSeq = "\x1b[1m"
	)
	got, err := runListColor(t, false, 140)
	if err != nil {
		t.Fatalf("list returned error: %v", err)
	}
	for _, want := range []string{
		tan256 + "Groups:" + escReset + "\n",
		tan256 + "Categories:" + escReset + "\n",
		"  " + boldSeq + "triage" + escReset + " ",
		"  " + boldSeq + "browser" + escReset + "  (-m browser)\n",
		"    " + boldSeq + "browser/chrome" + escReset + "  (-m chrome)\n",
		"  " + moduleSummaries["chrome_cookies"] + "\n",
		"  " + groupPurposes["all"] + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("list with colour has no %q", want)
		}
	}

	got, err = runListColor(t, true, 80, "fsevents")
	if err != nil {
		t.Fatalf("list fsevents returned error: %v", err)
	}
	for _, want := range []string{
		boldSeq + "fsevents" + escReset + " ",
		tan24 + "Category:" + escReset + " filesystem",
		tan24 + "Groups:" + escReset + "   all",
		tan24 + "Collect:" + escReset + " kangal collect -m fsevents",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("list fsevents with colour has no %q\nOutput:\n%q", want, got)
		}
	}
}

// Colour is on only for a terminal, without NO_COLOR and with a TERM other
// than dumb.
func TestNewStyle(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	if got := newStyle(f, env(nil)); got.on {
		t.Errorf("newStyle(file, nil env) = %+v, want style{}", got)
	}
	if got := newStyle(&bytes.Buffer{}, env(nil)); got.on {
		t.Errorf("newStyle(buffer, nil env) = %+v, want style{}", got)
	}

	orig := isTerminal
	t.Cleanup(func() { isTerminal = orig })
	isTerminal = func(*os.File) bool { return true }
	for _, tt := range []struct {
		vars map[string]string
		want style
	}{
		{nil, style{on: true}},
		{map[string]string{"TERM": "xterm-256color"}, style{on: true}},
		{map[string]string{"COLORTERM": "truecolor"}, style{on: true, trueColor: true}},
		{map[string]string{"COLORTERM": "24bit"}, style{on: true, trueColor: true}},
		{map[string]string{"NO_COLOR": "1"}, style{}},
		{map[string]string{"NO_COLOR": "1", "COLORTERM": "truecolor"}, style{}},
		{map[string]string{"TERM": "dumb"}, style{}},
	} {
		if got := newStyle(f, env(tt.vars)); got != tt.want {
			t.Errorf("newStyle(terminal, %v) = %+v, want %+v", tt.vars, got, tt.want)
		}
	}
	if got := (style{}).title("Groups:"); got != "Groups:" {
		t.Errorf("style{}.title(%q) = %q, want %q", "Groups:", got, "Groups:")
	}
}

// The large-output marker is "!!!": bold red with colour, and the large-output
// note starts with it.
func TestLargeOutputMarker(t *testing.T) {
	const red = "\x1b[1m\x1b[31m!!!\x1b[0m"
	if got := markedName(style{}, "fsevents"); got != "fsevents !!!" {
		t.Errorf("markedName without colour = %q, want %q", got, "fsevents !!!")
	}
	if got := markedName(style{on: true}, "fsevents"); got != "fsevents "+red {
		t.Errorf("markedName with colour = %q, want %q", got, "fsevents "+red)
	}
	if got := largeOutputNote(style{}); !strings.HasPrefix(got, "!!! ") {
		t.Errorf("note without colour = %q, want the !!! marker first", got)
	}
	if got := largeOutputNote(style{on: true}); !strings.HasPrefix(got, red+" ") {
		t.Errorf("note with colour = %q, want the bold red !!! marker first", got)
	}
	got, err := runListColor(t, false, 80)
	if err != nil {
		t.Fatalf("list returned error: %v", err)
	}
	if !strings.Contains(got, "\n  \x1b[1mall\x1b[0m "+red+" ") {
		t.Errorf("group all has no bold red marker\nOutput:\n%q", got)
	}
	if !strings.Contains(got, "\n\n"+red+" Large output:") {
		t.Errorf("the note does not start with the bold red marker\nOutput:\n%q", got)
	}
}
