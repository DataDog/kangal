// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package browser provides shared utilities for browser artifact collection modules.
package browser

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/types"
)

// --- File Operations ---

// CopyFile copies a file from src to dst with fsync for forensic integrity.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// CopyDBWithSidecars creates a temporary copy of a SQLite DB and its WAL/SHM/journal sidecars if present.
// The prefix is used in the temp file name (e.g., "kangal_chrome_history").
// Returns the temp path and a cleanup function to remove temp files.
func CopyDBWithSidecars(srcPath, prefix string) (string, func(), error) {
	tmpFile, err := os.CreateTemp("", prefix+"_*.db")
	if err != nil {
		return "", func() {}, err
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()

	cleanup := func() {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
		_ = os.Remove(tmpPath + "-journal")
	}

	if err := CopyFile(srcPath, tmpPath); err != nil {
		cleanup()
		return "", func() {}, err
	}

	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		sidecarSrc := srcPath + suffix
		if _, err := os.Stat(sidecarSrc); err == nil {
			if err := CopyFile(sidecarSrc, tmpPath+suffix); err != nil {
				log.Debug().Err(err).Str("file", sidecarSrc).Msg("browser: failed copying sidecar")
			} else {
				log.Debug().Str("file", sidecarSrc).Msg("browser: copied sidecar")
			}
		}
	}
	return tmpPath, cleanup, nil
}

// --- SQLite Utilities ---

// ColumnInfo holds metadata about a database column.
type ColumnInfo struct {
	Name   string
	DBType string
}

// GetTableColumns uses PRAGMA table_info to get all column metadata for a table.
func GetTableColumns(ctx context.Context, db *sql.DB, tableName string) ([]ColumnInfo, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", tableName))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var columns []ColumnInfo
	for rows.Next() {
		var cid int
		var name string
		var typeStr string
		var notNull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &typeStr, &notNull, &dfltValue, &pk); err != nil {
			return nil, err
		}
		columns = append(columns, ColumnInfo{
			Name:   name,
			DBType: typeStr,
		})
	}
	return columns, rows.Err()
}

// JoinSelectParts joins SELECT column parts with proper formatting.
// All parts must be validated with IsSafeSQLIdentifier before use to prevent SQL injection.
func JoinSelectParts(parts []string) string {
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, ", ")
}

// IsSafeSQLIdentifier reports whether s is a safe unquoted SQLite identifier.
// Safe identifiers match [A-Za-z_][A-Za-z0-9_]* and must not be empty.
// Use this to validate column/table names before interpolating into raw SQL.
func IsSafeSQLIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
			// valid in any position
		case r >= '0' && r <= '9':
			if i == 0 {
				return false // identifiers must not start with a digit
			}
		default:
			return false
		}
	}
	return true
}

// --- Binary Data Formatting ---

// FormatBinaryData creates a structured representation of binary data for forensic output.
func FormatBinaryData(data []byte) map[string]any {
	return map[string]any{
		"value":  string(data),
		"hex":    fmt.Sprintf("%X", data),
		"base64": base64.StdEncoding.EncodeToString(data),
		"length": len(data),
	}
}

// FormatNullBlob creates a structured representation of a NULL BLOB.
func FormatNullBlob() map[string]any {
	return map[string]any{
		"value":  nil,
		"hex":    nil,
		"base64": nil,
		"length": 0,
	}
}

// --- User Home Discovery ---

// BuildCandidateHomes returns the list of user home directories to probe for browser data.
// If envOverride is set and non-empty, it will be used (comma-separated paths).
// Otherwise, it scans /Users and the current user's HOME.
func BuildCandidateHomes(envOverride string) []string {
	homes := make([]string, 0, 8)
	dedup := map[string]struct{}{}

	if envOverride != "" {
		log.Debug().Str("env", envOverride).Msg("browser: using env override for homes")
		for _, p := range strings.Split(envOverride, ",") {
			h := strings.TrimSpace(p)
			if h == "" {
				continue
			}
			if _, seen := dedup[h]; !seen {
				homes = append(homes, h)
				dedup[h] = struct{}{}
			}
		}
		return homes
	}

	// Try HOME env first
	if home := os.Getenv("HOME"); strings.HasPrefix(home, "/Users/") {
		if _, seen := dedup[home]; !seen {
			homes = append(homes, home)
			dedup[home] = struct{}{}
		}
	} else if u, _ := user.Current(); u != nil && strings.HasPrefix(u.HomeDir, "/Users/") {
		if _, seen := dedup[u.HomeDir]; !seen {
			homes = append(homes, u.HomeDir)
			dedup[u.HomeDir] = struct{}{}
		}
	}

	// Scan all /Users directories
	if ents, err := os.ReadDir("/Users"); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if name == "Shared" {
				continue
			}
			h := filepath.Join("/Users", name)
			if _, seen := dedup[h]; !seen {
				homes = append(homes, h)
				dedup[h] = struct{}{}
			}
		}
	}
	return homes
}

// --- User Iterator ---

// UserIterator holds the candidate user home directories to visit.
type UserIterator struct {
	Homes    []string
	Hostname string
}

// NewUserIterator creates a new iterator over user home directories.
func NewUserIterator(envOverride string) UserIterator {
	hostname, _ := os.Hostname()
	return UserIterator{
		Homes:    BuildCandidateHomes(envOverride),
		Hostname: hostname,
	}
}

// ForEach calls fn with (home, username, hostname) for each user home. It stops
// at and returns the first context or fn error.
func (ui UserIterator) ForEach(ctx context.Context, fn func(home, username, hostname string) error) error {
	for _, home := range ui.Homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(home, filepath.Base(home), ui.Hostname); err != nil {
			return err
		}
	}
	return nil
}

// CallbackError wraps an error returned by a module's record callback so that
// per-artifact fail-open handling can stop collection instead of skipping it.
type CallbackError struct{ Err error }

func (e CallbackError) Error() string { return e.Err.Error() }

func (e CallbackError) Unwrap() error { return e.Err }

// --- Record Building ---

// RecordBuilder is a helper for creating consistent Record structures.
type RecordBuilder struct {
	ModuleName string
	Category   string
}

// NewRecordBuilder creates a new record builder for a specific module.
func NewRecordBuilder(moduleName, category string) RecordBuilder {
	return RecordBuilder{
		ModuleName: moduleName,
		Category:   category,
	}
}

// BuildRecord creates a Record with common fields populated.
func (rb RecordBuilder) BuildRecord(sourcePath, hostname, username string, eventTime time.Time, eventTimeDesc string, data map[string]any) types.Record {
	return types.Record{
		Module:        rb.ModuleName,
		Category:      rb.Category,
		Hostname:      hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventTimeDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// BuildMetadataRecord creates a metadata-only record for when artifact cannot be decoded.
func (rb RecordBuilder) BuildMetadataRecord(sourcePath, hostname, username string, fi os.FileInfo) types.Record {
	mt := fi.ModTime().UTC()
	return rb.BuildRecord(sourcePath, hostname, username, mt, "artifact file mtime", map[string]any{
		"path":       sourcePath,
		"size_bytes": fi.Size(),
		"mod_time":   mt.Format(time.RFC3339Nano),
	})
}

// --- Bit Utilities ---

// BitPositions returns the zero-based bit positions set in n.
func BitPositions(n int64) []int {
	if n == 0 {
		return []int{}
	}
	out := make([]int, 0, 8)
	pos := 0
	for n != 0 {
		if (n & 1) == 1 {
			out = append(out, pos)
		}
		n >>= 1
		pos++
	}
	return out
}
