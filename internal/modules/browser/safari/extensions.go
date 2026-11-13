// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type extensionsModule struct{}

func (extensionsModule) Name() string { return "safari_extensions" }
func (extensionsModule) Description() string {
	return "Safari extensions (Extensions.plist + directory)"
}
func (extensionsModule) Category() string { return "browser" }

func (extensionsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(extensionsModule{}) }

// Stream implements the registry.Module streaming contract by calling fn for each record.
func (extensionsModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	log.Debug().
		Msg("safari_extensions: starting collection")

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_extensions: built home list")

	usersProcessed := 0
	streamErr := iter.ForEach(ctx, func(home, username, hostname string) error {
		usersProcessed++
		if err := streamExtensionsForUser(home, hostname, username, fn); err != nil {
			log.Debug().Err(err).Str("home", home).Str("user", username).Msg("safari_extensions: user collection failed")
			return err
		}
		log.Debug().Str("home", home).Str("user", username).Msg("safari_extensions: processed extensions")
		return nil
	})

	log.Debug().Int("users_processed", usersProcessed).Msg("safari_extensions: finished iterating users")
	return streamErr
}

// streamExtensionsForUser streams extension data for a single user by calling fn for each record.
func streamExtensionsForUser(home, hostname, username string, fn func(types.Record) error) error {
	// 1) Prefer structured data from Extensions.plist
	if err := streamExtensionsPlist(home, hostname, username, fn); err != nil {
		return err
	}

	// 2) Also emit directory listing as filesystem context (best-effort)
	if err := streamExtensionsDirectory(home, hostname, username, fn); err != nil {
		return err
	}

	return nil
}

// streamExtensionsPlist processes Extensions.plist file by calling fn for each record.
func streamExtensionsPlist(home, hostname, username string, fn func(types.Record) error) error {
	plistPath := filepath.Join(home, "Library", "Safari", "Extensions", "Extensions.plist")
	root, err := decodePlist(plistPath)
	if err != nil {
		return nil
	}
	log.Debug().Str("plist", plistPath).Msg("safari_extensions: decoded plist successfully")

	dict, ok := root.(map[string]any)
	if !ok {
		return nil
	}

	proc := newPlistProcessor("safari_extensions", plistPath, hostname, username)

	timePicker := func(flat map[string]any) (time.Time, string) {
		return pickBestTime(flat, time.Now().UTC()), "extension metadata time"
	}

	return proc.streamArrayWithContainer(dict, "Installed Extensions", timePicker, fn)
}

// streamExtensionsDirectory processes Extensions directory contents by calling fn for each record.
func streamExtensionsDirectory(home, hostname, username string, fn func(types.Record) error) error {
	dir := filepath.Join(home, "Library", "Safari", "Extensions")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	builder := newRecordBuilder("safari_extensions")
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			log.Debug().Err(err).Str("path", filepath.Join(dir, e.Name())).Msg("safari_extensions: stat failed")
			continue
		}

		p := filepath.Join(dir, e.Name())
		mt := info.ModTime().UTC()

		data := map[string]any{
			"name":       e.Name(),
			"is_dir":     e.IsDir(),
			"size_bytes": info.Size(),
			"mod_time":   mt.Format(time.RFC3339Nano),
		}

		rec := builder.buildRecord(p, hostname, username, mt, "artifact file mtime", data)
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}
