// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

func init() {
	rootCmd.AddCommand(showCmd)
}

var showCmd = &cobra.Command{
	Use:     "show <module> [flags]",
	Short:   "Run one module and print its records in readable form",
	Long:    "Run one module and print its records in readable form.\nKangal writes no output files.",
	Example: "  kangal show launch_items",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		name := args[0]

		m, ok := registry.Get(name)
		if !ok {
			return fmt.Errorf("unknown module: %s", name)
		}

		collectionID := uuid.New().String()
		plan, err := orchestration.Build([]registry.Module{m}, 1, nil)
		if err != nil {
			return fmt.Errorf("plan collection: %w", err)
		}
		snapshot := newCollectionSnapshot(collectionID)
		return showModule(ctx, plan, snapshot, os.Stdout)
	},
}

func showModule(ctx context.Context, plan *orchestration.Plan, snapshot collection.Snapshot, out io.Writer) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	collectionID := snapshot.CollectionID()

	return plan.Execute(ctx, snapshot, func(record types.Record) error {
		record.CollectionID = collectionID
		return enc.Encode(record)
	}, nil)
}
