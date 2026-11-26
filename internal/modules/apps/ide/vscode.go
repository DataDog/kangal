// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type vscodeModule struct{}

func (vscodeModule) Name() string        { return "vscode_extensions" }
func (vscodeModule) Description() string { return "Enumerate VS Code extensions and merge metadata" }
func (vscodeModule) Category() string    { return "apps" }

func (vscodeModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(vscodeModule{}) }

// Stream enumerates VS Code extensions from ~/.vscode/extensions, reads each extension's
// package.json, and merges relevant metadata from extensions.json when available.
// It ends with one collection_status record.
func (vscodeModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	return streamEditorExtensions(ctx, run, extensionEditor{module: "vscode_extensions", dir: ".vscode", prefix: "vscode"}, fn)
}
