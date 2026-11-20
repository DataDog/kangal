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

type cursorModule struct{}

func (cursorModule) Name() string        { return "cursor_extensions" }
func (cursorModule) Description() string { return "Enumerate Cursor extensions and merge metadata" }
func (cursorModule) Category() string    { return "apps" }

func (cursorModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(cursorModule{}) }

// Stream enumerates Cursor extensions from ~/.cursor/extensions, reads each extension's
// package.json, and merges relevant metadata from extensions.json when available.
// It ends with one collection_status record.
func (cursorModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	return streamEditorExtensions(ctx, run, extensionEditor{module: "cursor_extensions", dir: ".cursor", prefix: "cursor"}, fn)
}
