// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// helpGroupAnnotation names the help section of a collect flag.
const helpGroupAnnotation = "kangal_help_group"

// helpWidth is the terminal width that help text fits.
const helpWidth = 80

// collectHelpGroups gives the order of the collect flag sections.
var collectHelpGroups = []string{"Collection", "Output", "Upload"}

// setHelpGroup puts the named flags of cmd into one help section.
func setHelpGroup(cmd *cobra.Command, group string, names ...string) {
	for _, name := range names {
		if err := cmd.Flags().SetAnnotation(name, helpGroupAnnotation, []string{group}); err != nil {
			panic(fmt.Sprintf("help group %s: %v", group, err))
		}
	}
}

// groupedUsage prints the usage of cmd with its flags in the sections of
// collectHelpGroups. Flags without a section, such as -h, go under Flags.
func groupedUsage(cmd *cobra.Command) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Usage:\n  %s\n", cmd.UseLine())
	if cmd.HasExample() {
		fmt.Fprintf(&b, "\nExamples:\n%s\n", cmd.Example)
	}
	sections := map[string]*pflag.FlagSet{}
	other := pflag.NewFlagSet("Flags", pflag.ContinueOnError)
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		group := f.Annotations[helpGroupAnnotation]
		if len(group) == 0 {
			other.AddFlag(f)
			return
		}
		if sections[group[0]] == nil {
			sections[group[0]] = pflag.NewFlagSet(group[0], pflag.ContinueOnError)
			sections[group[0]].SortFlags = false
		}
		sections[group[0]].AddFlag(f)
	})
	for _, group := range collectHelpGroups {
		if fs := sections[group]; fs != nil {
			fmt.Fprintf(&b, "\n%s:\n%s", group, fs.FlagUsagesWrapped(helpWidth))
		}
	}
	if other.HasFlags() {
		fmt.Fprintf(&b, "\nFlags:\n%s", other.FlagUsagesWrapped(helpWidth))
	}
	if cmd.HasAvailableInheritedFlags() {
		fmt.Fprintf(&b, "\nGlobal Flags:\n%s", cmd.InheritedFlags().FlagUsagesWrapped(helpWidth))
	}
	_, err := fmt.Fprint(cmd.OutOrStderr(), b.String())
	return err
}

// setHelpFlagText gives each command the -h text "show help for <command>".
func setHelpFlagText(cmd *cobra.Command) {
	cmd.InitDefaultHelpFlag()
	if f := cmd.Flags().Lookup("help"); f != nil {
		f.Usage = "show help for " + cmd.Name()
	}
	for _, child := range cmd.Commands() {
		setHelpFlagText(child)
	}
}
