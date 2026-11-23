// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// helpGroupAnnotation names the help section of a flag.
const helpGroupAnnotation = "kangal_help_group"

// helpWidth is the terminal width that help text fits.
const helpWidth = 80

// collectHelpGroups gives the order of the collect flag sections.
var collectHelpGroups = []string{"Collection", "Output", "Upload"}

// setHelpGroup puts the named flags of cmd into one help section. group must
// be one of collectHelpGroups, so a flag cannot fall out of the help.
func setHelpGroup(cmd *cobra.Command, group string, names ...string) {
	if !slices.Contains(collectHelpGroups, group) {
		panic(fmt.Sprintf("help group %q is not in collectHelpGroups", group))
	}
	for _, name := range names {
		if err := cmd.Flags().SetAnnotation(name, helpGroupAnnotation, []string{group}); err != nil {
			panic(fmt.Sprintf("help group %s: %v", group, err))
		}
	}
}

// helpStyle is the colour style of the help that kangal writes now. The help
// function sets it from the help output, and the usage template and
// collectUsage use it. Help is written on one goroutine.
var helpStyle style

// helpOutputStyle gives the colour style for the help output w. Tests
// replace it.
var helpOutputStyle = func(w io.Writer) style { return newStyle(w, os.Getenv) }

func init() {
	cobra.AddTemplateFunc("helpTitle", func(text string) string { return helpStyle.title(text) })
	cobra.AddTemplateFunc("helpCommand", func(name string, padding int) string {
		return helpStyle.name(name) + strings.Repeat(" ", max(padding-visibleWidth(name), 0))
	})
	cobra.AddTemplateFunc("helpFlags", func(usages string) string { return helpFlagNames(helpStyle, usages) })
}

// flagNamePattern matches the flag names at the start of a pflag usage line,
// such as "-m, --modules" or "--out".
var flagNamePattern = regexp.MustCompile(`(?m)^(\s+)((?:-\w, )?--[\w-]+)`)

// helpFlagNames makes the flag names in pflag usage lines bold. pflag pads
// the lines before, so the columns stay the same.
func helpFlagNames(st style, usages string) string {
	if !st.on {
		return usages
	}
	return flagNamePattern.ReplaceAllStringFunc(usages, func(m string) string {
		name := strings.TrimLeft(m, " \t")
		return m[:len(m)-len(name)] + st.name(name)
	})
}

// usageTemplate is cobra's default usage template with colour: bold tan
// section titles and bold command and flag names. Flag text wraps at
// helpWidth, so every command's help fits an 80-column terminal. Without
// colour, it gives the same text as cobra's template.
var usageTemplate = fmt.Sprintf(`{{helpTitle "Usage:"}}{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if gt (len .Aliases) 0}}

{{helpTitle "Aliases:"}}
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

{{helpTitle "Examples:"}}
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

{{helpTitle "Available Commands:"}}{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{helpCommand .Name .NamePadding}} {{.Short}}{{end}}{{end}}{{else}}{{range $group := .Groups}}

{{helpTitle .Title}}{{range $cmds}}{{if (and (eq .GroupID $group.ID) (or .IsAvailableCommand (eq .Name "help")))}}
  {{helpCommand .Name .NamePadding}} {{.Short}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}

{{helpTitle "Additional Commands:"}}{{range $cmds}}{{if (and (eq .GroupID "") (or .IsAvailableCommand (eq .Name "help")))}}
  {{helpCommand .Name .NamePadding}} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

{{helpTitle "Flags:"}}
{{.LocalFlags.FlagUsagesWrapped %[1]d | trimTrailingWhitespaces | helpFlags}}{{end}}{{if .HasAvailableInheritedFlags}}

{{helpTitle "Global Flags:"}}
{{.InheritedFlags.FlagUsagesWrapped %[1]d | trimTrailingWhitespaces | helpFlags}}{{end}}{{if .HasHelpSubCommands}}

{{helpTitle "Additional help topics:"}}{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

Use "{{.CommandPath}} [command] --help" for more information about a command.{{end}}
`, helpWidth)

// setHelpColor sets the usage template and a help function on the root
// command. The help function picks the colour style from the help output.
// Each command uses them through its parent.
func setHelpColor(root *cobra.Command) {
	root.SetUsageTemplate(usageTemplate)
	help := root.HelpFunc()
	root.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		helpStyle = helpOutputStyle(cmd.OutOrStdout())
		defer func() { helpStyle = style{} }()
		help(cmd, args)
	})
}

// collectUsage prints the usage of a leaf command with its flags in the
// sections of collectHelpGroups. Flags without a section, such as -h, go
// under Flags.
func collectUsage(cmd *cobra.Command) error {
	var b strings.Builder
	st := helpStyle
	fmt.Fprintf(&b, "%s\n  %s\n", st.title("Usage:"), cmd.UseLine())
	if cmd.HasExample() {
		fmt.Fprintf(&b, "\n%s\n%s\n", st.title("Examples:"), cmd.Example)
	}
	sections := map[string]*pflag.FlagSet{}
	other := pflag.NewFlagSet("Flags", pflag.ContinueOnError)
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		values := f.Annotations[helpGroupAnnotation]
		if len(values) == 0 {
			other.AddFlag(f)
			return
		}
		name := values[0]
		fs := sections[name]
		if fs == nil {
			fs = pflag.NewFlagSet(name, pflag.ContinueOnError)
			fs.SortFlags = false
			sections[name] = fs
		}
		fs.AddFlag(f)
	})
	for _, group := range collectHelpGroups {
		if fs := sections[group]; fs != nil && fs.HasAvailableFlags() {
			fmt.Fprintf(&b, "\n%s\n%s", st.title(group+":"), helpFlagNames(st, fs.FlagUsagesWrapped(helpWidth)))
		}
	}
	if other.HasAvailableFlags() {
		fmt.Fprintf(&b, "\n%s\n%s", st.title("Flags:"), helpFlagNames(st, other.FlagUsagesWrapped(helpWidth)))
	}
	if cmd.HasAvailableInheritedFlags() {
		fmt.Fprintf(&b, "\n%s\n%s", st.title("Global Flags:"), helpFlagNames(st, cmd.InheritedFlags().FlagUsagesWrapped(helpWidth)))
	}
	_, err := fmt.Fprint(cmd.OutOrStderr(), b.String())
	return err
}

// setHelpFlagText gives each command the -h text "show help for <command>".
// Call it after InitDefaultHelpCmd, so cobra's help command is included.
func setHelpFlagText(cmd *cobra.Command) {
	cmd.InitDefaultHelpFlag()
	if f := cmd.Flags().Lookup("help"); f != nil {
		f.Usage = "show help for " + cmd.Name()
	}
	for _, child := range cmd.Commands() {
		setHelpFlagText(child)
	}
}
