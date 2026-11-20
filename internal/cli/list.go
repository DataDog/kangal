// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/DataDog/kangal/internal/registry"
)

const listGroupLineWidth = 120

func init() {
	rootCmd.AddCommand(listCmd)
}

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List the modules and module groups",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		fmt.Fprintln(out, "Use -m with a group name, or with a module name; module names do not need the category prefix shown below.")
		fmt.Fprintln(out)

		// First, show available groups
		groups := registry.AllGroups()
		if len(groups) > 0 {
			fmt.Fprintln(out, "Available Groups:")
			maxGroup := 0
			for _, g := range groups {
				if len(g) > maxGroup {
					maxGroup = len(g)
				}
			}
			for _, g := range groups {
				if groupModules, diagnostics, ok := registry.GroupMembersWithDiagnostics(g); ok {
					rawGroup, _ := registry.GetGroup(g)
					writeGroupMembers(out, maxGroup, g, rawGroup, groupModules, diagnostics)
				}
			}
			fmt.Fprintln(out)
		}

		// Then show modules
		fmt.Fprintln(out, "Available Modules:")
		mods := registry.All()
		triageNames := registry.ResolveModules([]string{"triage"})
		triageModules := make(map[string]struct{}, len(triageNames))
		for _, name := range triageNames {
			triageModules[name] = struct{}{}
		}

		// Compute max width for the left column (name + optional triage marker)
		maxLeft := 0
		labels := make([]string, len(mods))
		descs := make([]string, len(mods))
		for i, m := range mods {
			label := fmt.Sprintf("%s/%s", m.Category(), m.Name())
			if _, ok := triageModules[m.Name()]; ok {
				label += " (triage)"
			}
			labels[i] = label
			descs[i] = m.Description()
			if l := len(label); l > maxLeft {
				maxLeft = l
			}
		}

		// Print aligned columns
		for i := range mods {
			if descs[i] == "" {
				fmt.Fprintf(out, "  %s\n", labels[i])
				continue
			}
			fmt.Fprintf(out, "  %-*s - %s\n", maxLeft, labels[i], descs[i])
		}
		return nil
	},
}

func writeGroupMembers(out io.Writer, maxGroup int, group string, rawGroup []string, members []string, diagnostics registry.GroupDiagnostics) {
	unknowns := make(map[string]struct{}, len(diagnostics.UnknownModules))
	for _, unknown := range diagnostics.UnknownModules {
		unknowns[unknown.Module] = struct{}{}
	}

	labels := groupLabels(group, rawGroup, members, unknowns)

	prefix := fmt.Sprintf("  %-*s - ", maxGroup, group)
	continuation := strings.Repeat(" ", len(prefix))
	writeWrappedList(out, prefix, continuation, labels)

	for _, cycle := range diagnostics.Cycles {
		fmt.Fprintf(out, "%s[cyclic group reference skipped: %s]\n", continuation, strings.Join(cycle.Path, " -> "))
	}
}

func groupLabels(group string, rawGroup, members []string, unknowns map[string]struct{}) []string {
	switch group {
	case "all":
		return []string{"all available modules (see module list below)"}
	case "triage":
		if len(rawGroup) == 0 {
			return []string{"(no members)"}
		}
		if len(rawGroup) == 1 {
			return []string{groupLabel(rawGroup[0], unknowns)}
		}
		extras := make([]string, 0, len(rawGroup)-1)
		for _, member := range rawGroup[1:] {
			extras = append(extras, groupLabel(member, unknowns))
		}
		return []string{fmt.Sprintf("%s + %s", groupLabel(rawGroup[0], unknowns), strings.Join(extras, ", "))}
	default:
		labels := make([]string, 0, len(members))
		for _, member := range members {
			labels = append(labels, groupLabel(member, unknowns))
		}
		return labels
	}
}

func groupLabel(member string, unknowns map[string]struct{}) string {
	if _, ok := unknowns[member]; ok {
		return member + " (unknown)"
	}
	return member
}

func writeWrappedList(out io.Writer, prefix, continuation string, items []string) {
	if len(items) == 0 {
		fmt.Fprintln(out, prefix+"(no members)")
		return
	}

	line := prefix
	for i, item := range items {
		token := item
		if i < len(items)-1 {
			token += ","
		}
		if line != prefix && len(line)+1+len(token) > listGroupLineWidth {
			fmt.Fprintln(out, line)
			line = continuation + token
			continue
		}
		if line != prefix {
			line += " "
		}
		line += token
	}
	fmt.Fprintln(out, line)
}
