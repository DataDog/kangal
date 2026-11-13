// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package ide provides modules for collecting and analyzing IDE-related artifacts
// including VS Code/Cursor extensions, hooks.json, and tasks.json files.
package ide

import (
	"encoding/json"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/types"
)

// loadExtensionsIndex reads an extensions.json file (VS Code/Cursor format) and returns a map
// keyed by identifier.id to the raw metadata object.
func loadExtensionsIndex(indexPath string) map[string]map[string]any {
	b, err := os.ReadFile(indexPath)
	if err != nil {
		log.Debug().Str("path", indexPath).Err(err).Msg("ide: failed to read file")
		return nil
	}
	if len(b) == 0 {
		return nil
	}
	var arr []map[string]any
	if err := json.Unmarshal(b, &arr); err != nil {
		log.Debug().Str("path", indexPath).Msg("ide: failed to parse JSON")
		return nil
	}
	index := make(map[string]map[string]any, len(arr))
	for _, item := range arr {
		ident, _ := item["identifier"].(map[string]any)
		if ident == nil {
			continue
		}
		if id, _ := ident["id"].(string); id != "" {
			index[id] = item
		}
	}
	return index
}

// computeExtensionID attempts to determine the identifier in the form "publisher.name".
// Fallbacks:
// 1) publisher + "." + name (from package.json)
// 2) directory prefix before the last '-' (strip trailing version) if it contains a '.'
func computeExtensionID(dir, publisher, name string) string {
	if publisher != "" && name != "" {
		return publisher + "." + name
	}
	base := filepath.Base(dir)
	// Strip trailing "-<version>" if present.
	if i := strings.LastIndex(base, "-"); i > 0 {
		base = base[:i]
	}
	if strings.Contains(base, ".") {
		return base
	}
	return ""
}

// parseInstalledTimestamp extracts the installed timestamp from extensions.json metadata
// (epoch milliseconds) and converts it to time.Time.
func parseInstalledTimestamp(meta map[string]any) time.Time {
	if meta == nil {
		return time.Time{}
	}
	md, _ := meta["metadata"].(map[string]any)
	if md == nil {
		return time.Time{}
	}
	v, ok := md["installedTimestamp"]
	if !ok {
		return time.Time{}
	}
	switch t := v.(type) {
	case float64:
		secs := int64(t) / 1000
		nanos := (int64(t) % 1000) * int64(time.Millisecond)
		return time.Unix(secs, nanos).UTC()
	case int64:
		secs := t / 1000
		nanos := (t % 1000) * int64(time.Millisecond)
		return time.Unix(secs, nanos).UTC()
	case json.Number:
		if iv, err := t.Int64(); err == nil {
			secs := iv / 1000
			nanos := (iv % 1000) * int64(time.Millisecond)
			return time.Unix(secs, nanos).UTC()
		}
	}
	return time.Time{}
}

// buildExtensionRecord creates a types.Record from an extension directory.
// It merges all package.json keys and augments with filesystem and extensions.json metadata.
func buildExtensionRecord(
	moduleName string,
	dir string,
	hostname string,
	index map[string]map[string]any,
	metadataKeyPrefix string, // e.g., "vscode" or "cursor"
) (types.Record, bool) {
	manifestPath := filepath.Join(dir, "package.json")
	b, err := os.ReadFile(manifestPath)
	if err != nil {
		log.Debug().Str("path", manifestPath).Err(err).Msg("ide: failed to read package.json")
		return types.Record{}, false
	}

	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		log.Debug().Str("path", manifestPath).Msg("ide: failed to parse package.json")
		return types.Record{}, false
	}

	// Extract common fields.
	name, _ := raw["name"].(string)
	publisher, _ := raw["publisher"].(string)
	version, _ := raw["version"].(string)
	// Compute extension identifier: publisher.name if possible.
	extID := computeExtensionID(dir, publisher, name)

	// Filesystem times.
	createTime, modTime := FileTimes(dir)
	// Try to get installed timestamp from extensions.json index.
	var installedTime time.Time
	var meta map[string]any
	if extID != "" {
		meta = index[extID]
		installedTime = parseInstalledTimestamp(meta)
	}
	// Event time precedence: installed timestamp > dir creation > dir modification.
	var eventTime time.Time
	var eventDesc string
	if !installedTime.IsZero() {
		eventTime = installedTime
		eventDesc = metadataKeyPrefix + " installed timestamp"
	} else if !createTime.IsZero() {
		eventTime = createTime.UTC()
		eventDesc = "directory creation time"
	} else {
		eventTime = modTime.UTC()
		eventDesc = "directory modification time"
	}

	// Determine username from directory ownership.
	username := UsernameFromPath(dir)

	// Merge data: start with package.json raw fields.
	data := make(map[string]any, len(raw)+8)
	maps.Copy(data, raw)
	data["path_installed"] = dir
	data["dir_created"] = createTime.UTC().Format(time.RFC3339Nano)
	data["dir_modified"] = modTime.UTC().Format(time.RFC3339Nano)
	data["extension_id"] = extID
	data["version_pkg"] = version

	// Merge extensions.json metadata if available.
	if meta != nil {
		// version from index.
		if v, ok := meta["version"].(string); ok {
			data["version_index"] = v
		}
		// installed timestamp as RFC3339 if present (epoch ms).
		if !installedTime.IsZero() {
			data[metadataKeyPrefix+"_installed_timestamp"] = installedTime.Format(time.RFC3339Nano)
		}
		// Include raw metadata record for fidelity.
		data[metadataKeyPrefix+"_metadata"] = meta
		// Alias to match common tooling expectations.
		data["__metadata"] = meta
	}

	return types.Record{
		Module:        moduleName,
		Category:      "apps",
		Hostname:      hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    dir,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}, true
}

// FileTimes returns both creation time and modification time for a directory.
// On macOS, creation time is retrieved via syscall (Birthtimespec).
// Returns (createTime, modTime); either may be zero if unavailable.
func FileTimes(dir string) (time.Time, time.Time) {
	fi, err := os.Stat(dir)
	if err != nil {
		return time.Time{}, time.Time{}
	}
	return FileTimesFromFileInfo(fi)
}

// FileTimesFromFileInfo returns creation and modification times from an existing
// os.FileInfo, avoiding a redundant os.Stat call when FileInfo is already available.
// Returns (createTime, modTime); createTime may be zero if unavailable.
func FileTimesFromFileInfo(fi os.FileInfo) (time.Time, time.Time) {
	modTime := fi.ModTime()
	var createTime time.Time

	// On macOS, retrieve creation time (birth time) via syscall.
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		createTime = time.Unix(stat.Birthtimespec.Sec, stat.Birthtimespec.Nsec)
	}

	return createTime, modTime
}

// UsernameFromPath returns the username that owns the given path.
// On macOS, this uses file ownership to identify the actual user, which is more
// accurate for forensic analysis than using the currently running user.
func UsernameFromPath(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return FileOwnershipFromFileInfo(fi).OwnerUser
}

// FileOwnership holds the numeric and resolved ownership of a file.
type FileOwnership struct {
	UID        uint64
	GID        uint64
	OwnerUser  string
	OwnerGroup string
}

// FileOwnershipFromFileInfo returns ownership metadata from an existing os.FileInfo.
// On macOS, numeric UID/GID are read via syscall and resolved to names via the OS user database.
// Name resolution failures are non-fatal; unresolved fields are left empty.
func FileOwnershipFromFileInfo(fi os.FileInfo) FileOwnership {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileOwnership{}
	}
	own := FileOwnership{
		UID: uint64(stat.Uid),
		GID: uint64(stat.Gid),
	}
	if u, err := user.LookupId(strconv.FormatUint(own.UID, 10)); err == nil {
		own.OwnerUser = u.Username
	}
	if g, err := user.LookupGroupId(strconv.FormatUint(own.GID, 10)); err == nil {
		own.OwnerGroup = g.Name
	}
	return own
}

// CandidateHomes returns a list of user home directories to search.
func CandidateHomes() []string {
	// If running as root, include all user homes under /Users plus root's home when present.
	if os.Geteuid() == 0 {
		var homes []string
		entries, err := os.ReadDir("/Users")
		if err != nil {
			log.Debug().Str("path", "/Users").Err(err).Msg("ide: failed to read /Users directory, user home enumeration incomplete")
		} else {
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				name := e.Name()
				if name == "Shared" || name == "Guest" {
					continue
				}
				homes = append(homes, filepath.Join("/Users", name))
			}
		}
		// Append root's own home directory if present.
		if fi, err := os.Stat("/var/root"); err == nil && fi.IsDir() {
			homes = append(homes, "/var/root")
		}
		return homes
	}
	h, err := os.UserHomeDir()
	if err != nil {
		log.Debug().Err(err).Msg("ide: failed to determine user home directory")
		return nil
	}
	return []string{h}
}

// dedupeExisting returns a deduplicated list of existing directories from the input paths.
func dedupeExisting(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		abs := p
		if !filepath.IsAbs(abs) {
			if a, err := filepath.Abs(p); err == nil {
				abs = a
			}
		}
		if _, ok := seen[abs]; ok {
			continue
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			continue
		}
		seen[abs] = struct{}{}
		out = append(out, abs)
	}
	return out
}
