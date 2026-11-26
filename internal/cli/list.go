// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/DataDog/kangal/internal/progress"
	"github.com/DataDog/kangal/internal/registry"
)

// defaultWidth is the line width when the output is not a terminal.
const defaultWidth = 80

// minTextWidth is the smallest width for a summary or purpose column. When
// less space is free, the text goes on the next line.
const minTextWidth = 20

// largeMarker follows the name of each large-output module and of the group
// all, and starts the large-output note. It is ASCII, so it has the same
// width in all terminals. With colour, it is bold red.
const largeMarker = "!!!"

// largeOutputModules are the modules that write tens of millions of records.
// A live run gave: fsevents 113 M, unifiedlogs 37 M, filesystem_timeline
// 11 M records; the next largest modules gave 0.45 M (codex_transcripts)
// and 0.13 M.
var largeOutputModules = []string{"fsevents", "unifiedlogs", "filesystem_timeline"}

// largeOutputNote gives the warning that kangal list shows for the
// large-output modules. It names the modules of largeOutputModules and the
// collect flags --no-compression and --tcp. With no large-output modules,
// it gives "".
func largeOutputNote(st style) string {
	names := largeOutputModules
	if len(names) == 0 {
		return ""
	}
	list := names[len(names)-1]
	if len(names) > 1 {
		list = strings.Join(names[:len(names)-1], ", ") + " and " + list
	}
	return st.warn(largeMarker) + " Large output: " + list + " can write tens of GB. Keep compression on (do not use --no-compression) or send the output with --tcp."
}

// groupPurposes gives one short line for each group and each category. A
// test makes sure that each registered group has a purpose.
var groupPurposes = map[string]string{
	// Named groups.
	"all":                  "All modules.",
	"forensic/peripherals": "Attached devices, wireless devices, devices on the local network and open network connections.",
	"forensic/persistence": "Items that start code or content again without a new user action: at startup, at login, on a schedule, when an app starts, or through browser push.",
	"live":                 "Live system state: processes, sockets, neighbors and sessions.",
	"triage":               "First response. It lists live state, then persistence items, then install history and firewall settings, then user activity. The scheduler sets the start order.",

	// Categories, from the module package paths.
	"activity":       "Login and session records.",
	"ai":             "AI tool data.",
	"ai/claude":      "Claude Code data.",
	"ai/codex":       "Codex CLI data.",
	"apps":           "Application extensions and automation files.",
	"apps/ide":       "IDE extensions and automation files.",
	"browser":        "Browser history, downloads, cookies, extensions and notifications.",
	"browser/chrome": "Google Chrome data.",
	"browser/safari": "Safari data.",
	"execution":      "Processes, shell commands and Git hooks.",
	"filesystem":     "File system metadata and change records.",
	"logs":           "System logs.",
	"network":        "Network sockets, neighbors, wireless history and firewall settings.",
	"packages":       "Installed software packages.",
	"system":         "System configuration, persistence items and privacy settings.",
}

// moduleSummaries gives one short line for each module. The module's own
// Description is the long text; kangal list <module> shows it. A test makes
// sure that each registered module has a summary.
var moduleSummaries = map[string]string{
	"at_jobs":                   "Scheduled at(1) jobs and their configuration.",
	"authorization_plugins":     "Authorization plug-ins and their code signatures.",
	"btm_login_items":           "Background Task Manager login items.",
	"chrome_cookies":            "Chrome cookies.",
	"chrome_downloads":          "Chrome download history.",
	"chrome_extensions":         "Chrome extensions and their install data.",
	"chrome_history":            "Chrome browsing history.",
	"chrome_notifications":      "Chrome notification permissions and history.",
	"claude_transcripts":        "Claude Code session transcripts.",
	"codex_transcripts":         "Codex CLI session transcripts, prompt history and threads.",
	"configuration_profiles":    "Installed configuration profiles.",
	"connected_devices":         "Attached displays, audio, Thunderbolt and USB devices.",
	"cron_jobs":                 "Cron tables and their configuration.",
	"cursor_extensions":         "Cursor extensions.",
	"directory_service_plugins": "Directory service plug-ins.",
	"dyld_environment":          "DYLD environment variables that can insert code.",
	"emond":                     "Event Monitor (emond) rules.",
	"filesystem_timeline":       "Metadata and time stamps of all files on the startup disk.",
	"firewall":                  "PF and Application Firewall settings and rules.",
	"fsevents":                  "File system change records from FSEvents journals.",
	"git_hooks":                 "Git hooks in all repositories.",
	"ide_automation":            "IDE hooks.json and tasks.json files.",
	"install_history":           "Installer history and package receipts.",
	"kernel_extensions":         "Kernel extensions and their load status.",
	"keychain_items":            "Keychain item metadata, without secret values.",
	"launch_items":              "Launch agents and launch daemons.",
	"login_hooks":               "Login and logout hooks and login scripts.",
	"neighbor_cache":            "ARP and NDP neighbor caches.",
	"network_connections":       "Open TCP and UDP sockets and their processes.",
	"npm_packages":              "Global and local npm packages.",
	"pam_modules":               "PAM policy files, their rules and PAM module files.",
	"preference_panes":          "Installed preference panes.",
	"process":                   "Running processes and their open files.",
	"quicklook_plugins":         "Quick Look plug-ins.",
	"safari_downloads":          "Safari download history.",
	"safari_extensions":         "Safari extensions.",
	"safari_history":            "Safari browsing history.",
	"safari_notifications":      "Safari notification permissions.",
	"shell_history":             "Bash and zsh command history.",
	"shell_startup_files":       "Shell startup files for each user and for the system.",
	"spotlight_importers":       "Spotlight importers.",
	"sudo_history":              "Commands run with sudo, from the Unified Log.",
	"system_extensions":         "System extensions and their code signatures.",
	"tal_apps_relaunch":         "Apps that macOS opens again after a restart.",
	"tcc_grants":                "Privacy (TCC) grants to apps and tools.",
	"unifiedlogs":               "All Unified Log entries.",
	"utmpx":                     "Login, session and boot records.",
	"vscode_extensions":         "VS Code extensions.",
	"wireless_devices":          "Known Wi-Fi networks and Bluetooth devices.",
}

// listWidth gives the line width for the output w. Tests replace it.
var listWidth = defaultListWidth

// listStyle gives the colour style for the output w. Tests replace it.
var listStyle = func(w io.Writer) style { return newStyle(w, os.Getenv) }

// defaultListWidth gives the terminal width when w is a terminal, else 80.
func defaultListWidth(w io.Writer) int {
	if f, ok := w.(*os.File); ok && progress.IsTerminal(f) {
		width, _ := progress.Size(f)
		return width
	}
	return defaultWidth
}

var listCmd = &cobra.Command{
	Use:   "list [name]",
	Short: "List the modules and groups",
	Long: `List the groups, the categories and the modules.
Give a group, category or module name to see its details.`,
	Example: `  # Show all groups, categories and modules
  kangal list

  # Show the modules of the triage group
  kangal list triage

  # Show the modules of browser/chrome; chrome is its short name
  kangal list chrome

  # Show the full description of a module
  kangal list fsevents`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		width := listWidth(out)
		st := listStyle(out)
		if len(args) == 0 {
			writeListOverview(out, width, st)
			return nil
		}
		return writeListDetail(out, width, st, args[0])
	},
}

func isLargeOutput(name string) bool { return slices.Contains(largeOutputModules, name) }

// markedName gives the name with the large-output marker for the group all
// and for the large-output modules.
func markedName(st style, name string) string {
	if name == "all" || isLargeOutput(name) {
		return name + " " + st.warn(largeMarker)
	}
	return name
}

// markedTitle is markedName with the name in bold, for the name of a group,
// a category or a module at the start of its details.
func markedTitle(st style, name string) string {
	return st.name(name) + strings.TrimPrefix(markedName(st, name), name)
}

// registeredCount counts the names that resolve to a registered module. The
// overview and the group details use it, so they show the same count.
func registeredCount(names []string) int {
	n := 0
	for _, name := range names {
		if _, ok := registry.Get(name); ok {
			n++
		}
	}
	return n
}

func moduleCount(n int) string {
	if n == 1 {
		return "1 module"
	}
	return fmt.Sprintf("%d modules", n)
}

// flagName gives the name to use with -m for a group or category: its short
// name when it has one, such as "chrome" for "browser/chrome", else the full
// name.
func flagName(group string) string {
	if short := registry.ShortName(group); short != "" {
		return short
	}
	return group
}

// namedGroups gives the groups that are not categories, sorted.
func namedGroups() []string {
	var out []string
	for _, g := range registry.AllGroups() {
		if !registry.IsCategory(g) {
			out = append(out, g)
		}
	}
	return out
}

// listRow is one line of the Categories section: a category or a module.
type listRow struct {
	indent int
	name   string
	module bool
}

// categoryRows gives the Categories section as a tree. A category shows the
// modules that are not in one of its child categories, then its children.
func categoryRows() []listRow {
	cats := registry.Categories()
	var rows []listRow
	var walk func(cat string, depth int)
	walk = func(cat string, depth int) {
		rows = append(rows, listRow{indent: 2 + 2*depth, name: cat})
		children := childCategories(cats, cat)
		inChild := make(map[string]bool)
		for _, child := range children {
			members, _ := registry.GroupMembers(child)
			for _, m := range members {
				inChild[m] = true
			}
		}
		members, _ := registry.GroupMembers(cat)
		for _, m := range members {
			if !inChild[m] {
				rows = append(rows, listRow{indent: 4 + 2*depth, name: m, module: true})
			}
		}
		for _, child := range children {
			walk(child, depth+1)
		}
	}
	for _, cat := range cats {
		if parentCategory(cats, cat) == "" {
			walk(cat, 0)
		}
	}
	return rows
}

func writeListOverview(out io.Writer, width int, st style) {
	writeWrapped(out, width, "", "", "Use -m with a group, a category or a module name. For a name with a \"/\", you can also use the last part, such as -m chrome for browser/chrome. Run kangal list <name> to see the details of one name.")
	fmt.Fprintln(out)

	fmt.Fprintln(out, st.title("Groups:"))
	groups := namedGroups()
	nameWidth, countWidth := 0, 0
	counts := make([]string, len(groups))
	for i, g := range groups {
		members, _ := registry.GroupMembers(g)
		counts[i] = moduleCount(registeredCount(members))
		nameWidth = max(nameWidth, visibleWidth(markedName(st, g)))
		countWidth = max(countWidth, len(counts[i]))
	}
	for i, g := range groups {
		// The count is right-aligned, so the numbers line up.
		count := strings.Repeat(" ", countWidth-len(counts[i])) + counts[i]
		left := fmt.Sprintf("  %s  %s  ", padRight(markedTitle(st, g), nameWidth), count)
		// A short name goes before the purpose, so the name column stays
		// narrow.
		purpose := groupPurposes[g]
		if short := registry.ShortName(g); short != "" {
			purpose = "(-m " + short + ") " + purpose
		}
		writeColumns(out, width, left, purpose)
	}
	fmt.Fprintln(out)

	fmt.Fprintln(out, st.title("Categories:"))
	rows := categoryRows()
	column := 0
	for _, r := range rows {
		if r.module {
			column = max(column, r.indent+visibleWidth(markedName(st, r.name))+2)
		}
	}
	for _, r := range rows {
		if !r.module {
			fmt.Fprintf(out, "%s%s  (-m %s)\n", strings.Repeat(" ", r.indent), st.name(r.name), flagName(r.name))
			continue
		}
		left := padRight(strings.Repeat(" ", r.indent)+markedName(st, r.name), column)
		writeColumns(out, width, left, moduleSummaries[r.name])
	}
	if note := largeOutputNote(st); note != "" {
		fmt.Fprintln(out)
		writeWrapped(out, width, "", "", note)
	}
}

// parentCategory gives the nearest category that contains cat by name, such
// as "browser" for "browser/chrome", or "".
func parentCategory(cats []string, cat string) string {
	for i := strings.LastIndex(cat, "/"); i > 0; i = strings.LastIndex(cat[:i], "/") {
		if slices.Contains(cats, cat[:i]) {
			return cat[:i]
		}
	}
	return ""
}

func childCategories(cats []string, cat string) []string {
	var out []string
	for _, c := range cats {
		if parentCategory(cats, c) == cat {
			out = append(out, c)
		}
	}
	return out
}

func writeListDetail(out io.Writer, width int, st style, name string) error {
	full, err := resolveName(name)
	if errors.Is(err, registry.ErrUnknownName) {
		return fmt.Errorf("unknown module, group or category: %q; run kangal list to see the names", name)
	}
	if err != nil {
		return err
	}
	name = full
	if _, isGroup := registry.GetGroup(name); isGroup {
		writeGroupDetail(out, width, st, name)
		return nil
	}
	if m, ok := registry.Get(name); ok {
		writeModuleDetail(out, width, st, m)
		return nil
	}
	// resolveName gave a name that is not registered. Only a test seam can
	// do this.
	return fmt.Errorf("%q is not a registered module or group", name)
}

func writeGroupDetail(out io.Writer, width int, st style, group string) {
	kind := "group"
	if registry.IsCategory(group) {
		kind = "category"
	}
	// A named group keeps its own order, such as the triage order. The
	// group all and the categories have no order, so they are sorted.
	members, diagnostics, _ := registry.GroupMembersWithDiagnostics(group)
	if kind == "group" && group != "all" {
		members, diagnostics, _ = registry.GroupMembersInOrder(group)
	}
	fmt.Fprintf(out, "%s (%s, %s)\n", markedTitle(st, group), kind, moduleCount(registeredCount(members)))
	writeWrapped(out, width, "", "", groupPurposes[group])
	fmt.Fprintln(out)

	fmt.Fprintln(out, st.title("Modules:"))
	large := writeGroupModules(out, width, st, members, diagnostics.Cycles)
	fmt.Fprintln(out)

	if large {
		writeWrapped(out, width, "", "", largeOutputNote(st))
		fmt.Fprintln(out)
	}
	writeWrapped(out, width, st.title("Collect:")+" ", "  ", "kangal collect -m "+flagName(group))
}

// writeGroupModules writes one row for each member and one line for each
// cycle. It returns true when a registered member writes a large output.
func writeGroupModules(out io.Writer, width int, st style, members []string, cycles []registry.GroupCycle) bool {
	column := 0
	for _, m := range members {
		column = max(column, 2+visibleWidth(markedName(st, m))+2)
	}
	large := false
	for _, m := range members {
		if _, ok := registry.Get(m); !ok {
			fmt.Fprintf(out, "  %s (unknown)\n", m)
			continue
		}
		large = large || isLargeOutput(m)
		writeColumns(out, width, padRight("  "+markedName(st, m), column), moduleSummaries[m])
	}
	for _, cycle := range cycles {
		writeWrapped(out, width, "  ", "    ", "[cyclic group reference skipped: "+strings.Join(cycle.Path, " -> ")+"]")
	}
	return large
}

func writeModuleDetail(out io.Writer, width int, st style, m registry.Module) {
	name := m.Name()
	var cats, groups []string
	for _, g := range registry.AllGroups() {
		members, _ := registry.GroupMembers(g)
		if !slices.Contains(members, name) {
			continue
		}
		if registry.IsCategory(g) {
			cats = append(cats, g+" (-m "+flagName(g)+")")
		} else if short := registry.ShortName(g); short != "" {
			groups = append(groups, g+" (-m "+short+")")
		} else {
			groups = append(groups, g)
		}
	}
	// The most specific category comes first, such as browser/chrome
	// before browser.
	sort.SliceStable(cats, func(i, j int) bool {
		return strings.Count(cats[i], "/") > strings.Count(cats[j], "/")
	})

	fmt.Fprintf(out, "%s (module)\n", markedTitle(st, name))
	writeWrapped(out, width, st.title("Category:")+" ", "          ", strings.Join(cats, ", "))
	writeWrapped(out, width, st.title("Groups:")+"   ", "          ", strings.Join(groups, ", "))
	fmt.Fprintln(out)
	writeWrapped(out, width, "", "", m.Description())
	fmt.Fprintln(out)
	if isLargeOutput(name) {
		writeWrapped(out, width, "", "", largeOutputNote(st))
		fmt.Fprintln(out)
	}
	writeWrapped(out, width, st.title("Collect:")+" ", "  ", "kangal collect -m "+name)
}

// padRight pads s with spaces to n visible columns.
func padRight(s string, n int) string {
	if pad := n - visibleWidth(s); pad > 0 {
		return s + strings.Repeat(" ", pad)
	}
	return s
}

// writeColumns writes left, then text wrapped in the column after left. When
// that column is narrower than minTextWidth, text goes on the next lines,
// indented two columns more than the name in left. left is never cut.
func writeColumns(out io.Writer, width int, left, text string) {
	column := visibleWidth(left)
	if width-column >= minTextWidth {
		writeWrapped(out, width, left, strings.Repeat(" ", column), text)
		return
	}
	fmt.Fprintln(out, strings.TrimRight(left, " "))
	indent := strings.Repeat(" ", len(left)-len(strings.TrimLeft(left, " "))+2)
	writeWrapped(out, width, indent, indent, text)
}

// writeWrapped writes text wrapped to width. The first line starts with
// first, the next lines with next.
func writeWrapped(out io.Writer, width int, first, next, text string) {
	lines := wrapText(text, width-visibleWidth(first))
	for i, line := range lines {
		prefix := first
		if i > 0 {
			prefix = next
		}
		fmt.Fprintln(out, strings.TrimRight(prefix+line, " "))
	}
}

// wrapText splits text into lines of at most width visible runes, at spaces.
// A word longer than width is split; no text is lost. Only a word without
// escape sequences can be that long.
func wrapText(text string, width int) []string {
	width = max(width, 1)
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		for visibleWidth(word) > width {
			if line != "" {
				lines = append(lines, line)
				line = ""
			}
			r := []rune(word)
			lines = append(lines, string(r[:width]))
			word = string(r[width:])
		}
		switch {
		case line == "":
			line = word
		case visibleWidth(line)+1+visibleWidth(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
