// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"fmt"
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

// collectUsage prints the usage of a leaf command with its flags in the
// sections of collectHelpGroups. Flags without a section, such as -h, go
// under Flags.
func collectUsage(cmd *cobra.Command) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Usage:\n  %s\n", cmd.UseLine())
	if cmd.HasExample() {
		fmt.Fprintf(&b, "\nExamples:\n%s\n", cmd.Example)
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
			fmt.Fprintf(&b, "\n%s:\n%s", group, fs.FlagUsagesWrapped(helpWidth))
		}
	}
	if other.HasAvailableFlags() {
		fmt.Fprintf(&b, "\nFlags:\n%s", other.FlagUsagesWrapped(helpWidth))
	}
	if cmd.HasAvailableInheritedFlags() {
		fmt.Fprintf(&b, "\nGlobal Flags:\n%s", cmd.InheritedFlags().FlagUsagesWrapped(helpWidth))
	}
	_, err := fmt.Fprint(cmd.OutOrStderr(), b.String())
	return err
}

// wrapUsageTemplate makes cobra's usage template wrap flag text at
// helpWidth, so every command's help fits an 80-column terminal.
func wrapUsageTemplate(cmd *cobra.Command) {
	t := cmd.UsageTemplate()
	t = strings.ReplaceAll(t, ".LocalFlags.FlagUsages |", fmt.Sprintf(".LocalFlags.FlagUsagesWrapped %d |", helpWidth))
	t = strings.ReplaceAll(t, ".InheritedFlags.FlagUsages |", fmt.Sprintf(".InheritedFlags.FlagUsagesWrapped %d |", helpWidth))
	cmd.SetUsageTemplate(t)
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
