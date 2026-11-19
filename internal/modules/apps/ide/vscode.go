// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"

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
func (vscodeModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	log.Debug().
		Msg("vscode_extensions: starting collection")

	homes := CandidateHomes()
	if len(homes) == 0 {
		return nil
	}

	var roots []string
	for _, h := range homes {
		roots = append(roots, filepath.Join(h, ".vscode", "extensions"))
	}
	roots = dedupeExisting(roots)
	log.Debug().Int("candidate_roots", len(roots)).Msg("vscode_extensions: built extensions roots list")

	hostname, _ := os.Hostname()
	total := 0

	for _, root := range roots {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Load the index from extensions.json if present for this root
		indexPath := filepath.Join(root, "extensions.json")
		idToMeta := loadExtensionsIndex(indexPath)

		entries, err := os.ReadDir(root)
		if err != nil {
			log.Debug().Err(err).Str("root", root).Msg("vscode_extensions: unable to read extensions root")
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && (e.Type()&os.ModeSymlink) == 0 {
				// Skip non-directories (extensions.json is handled separately)
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".") || name == "extensions.json" {
				continue
			}

			extDir := filepath.Join(root, name)
			// Resolve symlink to actual dir when needed
			if fi, err := os.Stat(extDir); err == nil && !fi.IsDir() {
				continue
			}

			rec, ok := buildExtensionRecord("vscode_extensions", extDir, hostname, idToMeta, "vscode")
			if !ok {
				continue
			}
			if err := fn(rec); err != nil {
				return err
			}
			total++
		}
	}

	if total == 0 {
		log.Debug().Msg("vscode_extensions: no records collected")
	} else {
		log.Debug().Int("records", total).Msg("vscode_extensions: collected records")
	}
	return nil
}
