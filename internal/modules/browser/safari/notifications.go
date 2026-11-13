// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	_ "modernc.org/sqlite"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type notificationsModule struct{}

func (notificationsModule) Name() string { return "safari_notifications" }
func (notificationsModule) Description() string {
	return "Safari notification permissions (PushNotifications.plist + PerSitePreferences.db)"
}
func (notificationsModule) Category() string { return "browser" }

func (notificationsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(notificationsModule{}) }

// Stream implements the registry.Module streaming contract by calling fn for each record.
func (notificationsModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	log.Debug().
		Msg("safari_notifications: starting collection")

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_notifications: built home list")

	usersProcessed := 0
	streamErr := iter.ForEach(ctx, func(home, username, hostname string) error {
		usersProcessed++
		if err := streamNotificationsForUser(ctx, home, hostname, username, fn); err != nil {
			log.Debug().Err(err).Str("home", home).Str("user", username).Msg("safari_notifications: user collection failed")
			return err
		}
		log.Debug().Str("home", home).Str("user", username).Msg("safari_notifications: processed notifications")
		return nil
	})

	log.Debug().Int("users_processed", usersProcessed).Msg("safari_notifications: finished iterating users")
	return streamErr
}

// streamNotificationsForUser streams notification data for a single user by calling fn for each record.
func streamNotificationsForUser(ctx context.Context, home, hostname, username string, fn func(types.Record) error) error {
	// 1) PushNotifications.plist parsing
	if err := streamPushNotificationsPlist(home, hostname, username, fn); err != nil {
		return err
	}

	// 2) PerSitePreferences.db parsing
	if err := streamPerSitePreferencesDb(ctx, home, hostname, username, fn); err != nil {
		return err
	}

	return nil
}

// streamPushNotificationsPlist processes PushNotifications.plist file by calling fn for each record.
func streamPushNotificationsPlist(home, hostname, username string, fn func(types.Record) error) error {
	plistPath := filepath.Join(home, "Library", "Safari", "PushNotifications.plist")
	fi, err := os.Stat(plistPath)
	if err != nil {
		return nil
	}

	builder := newRecordBuilder("safari_notifications")
	root, err := decodePlist(plistPath)
	if err != nil {
		return fn(builder.buildMetadataRecord(plistPath, hostname, username, fi))
	}

	switch rv := root.(type) {
	case map[string]any:
		return streamPlistDict(rv, plistPath, hostname, username, fi, fn)
	case []any:
		return streamPlistArray(rv, plistPath, hostname, username, fi, fn)
	default:
		return nil
	}
}

// streamPlistDict processes dictionary-type plist by calling fn for each record.
func streamPlistDict(dict map[string]any, path string, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	proc := newPlistProcessor("safari_notifications", path, hostname, username)
	timePicker := defaultTimePicker(fi, "notification permission time")

	// Flatten entire dict as one record
	flatRoot := map[string]any{}
	flattenAny("", dict, flatRoot)

	rec := proc.processFlattened(flatRoot, timePicker)
	if err := fn(rec); err != nil {
		return err
	}

	// If known containers exist, emit per-item for readability
	if err := streamNotificationContainers(dict, path, hostname, username, fi, fn); err != nil {
		return err
	}

	return nil
}

// streamNotificationContainers processes known container keys in dict by calling fn for each record.
func streamNotificationContainers(dict map[string]any, path string, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	containers := []string{"PushNotifications", "Notifications", "Sites"}
	proc := newPlistProcessor("safari_notifications", path, hostname, username)
	timePicker := defaultTimePicker(fi, "notification permission time")

	for _, key := range containers {
		if err := proc.streamArrayWithContainer(dict, key, timePicker, fn); err != nil {
			return err
		}
	}
	return nil
}

// streamPlistArray processes array-type plist by calling fn for each record.
func streamPlistArray(items []any, path string, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	proc := newPlistProcessor("safari_notifications", path, hostname, username)
	timePicker := defaultTimePicker(fi, "notification permission time")
	return proc.streamArray(items, timePicker, fn)
}

// streamPerSitePreferencesDb processes PerSitePreferences.db file by calling fn for each record.
func streamPerSitePreferencesDb(ctx context.Context, home, hostname, username string, fn func(types.Record) error) error {
	dbPath := filepath.Join(home, "Library", "Safari", "PerSitePreferences.db")
	if _, err := os.Stat(dbPath); err != nil {
		return nil
	}

	tmpPath, cleanup, err := browser.CopyDBWithSidecars(dbPath, "kangal_safari_notifications")
	if err != nil {
		log.Debug().Err(err).Str("db", dbPath).Msg("safari_notifications: failed staging db")
		return nil
	}
	defer cleanup()
	log.Debug().Str("tmp_path", tmpPath).Str("src_path", dbPath).Msg("safari_notifications: staged temp db")

	return streamNotificationPreferences(ctx, tmpPath, dbPath, hostname, username, fn)
}

// streamNotificationPreferences extracts notification preferences from staged database by calling fn for each record.
func streamNotificationPreferences(ctx context.Context, tmpPath, originalPath, hostname, username string, fn func(types.Record) error) error {
	dsn := fmt.Sprintf("file:%s?mode=rw", tmpPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Debug().Err(err).Str("db", tmpPath).Str("src_path", originalPath).Msg("safari_notifications: open temp db failed")
		return nil
	}
	defer db.Close()
	log.Debug().Str("db", tmpPath).Str("src_path", originalPath).Msg("safari_notifications: opened temp db")

	tableNames := getTableNames(ctx, db)

	for _, tbl := range tableNames {
		if err := streamNotificationTable(ctx, db, tbl, originalPath, hostname, username, fn); err != nil {
			return err
		}
	}

	return nil
}

// getTableNames retrieves all table names from the database
func getTableNames(ctx context.Context, db *sql.DB) []string {
	var names []string
	rs, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return names
	}
	defer rs.Close()

	for rs.Next() {
		var n string
		if err := rs.Scan(&n); err == nil {
			names = append(names, n)
		}
	}
	return names
}

// streamNotificationTable processes a single table for notification-related data by calling fn for each record.
func streamNotificationTable(ctx context.Context, db *sql.DB, tableName, dbPath, hostname, username string, fn func(types.Record) error) error {
	cols := getNotificationTableColumns(ctx, db, tableName)
	keyCol, valCol, domCol := findRelevantColumns(cols)

	if keyCol == "" || valCol == "" || domCol == "" {
		return nil
	}

	return streamNotificationRows(ctx, db, tableName, keyCol, valCol, domCol, dbPath, hostname, username, fn)
}

// getNotificationTableColumns retrieves column information for a table
func getNotificationTableColumns(ctx context.Context, db *sql.DB, tableName string) map[string]struct{} {
	cols := map[string]struct{}{}
	rs, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", tableName))
	if err != nil {
		return cols
	}
	defer rs.Close()

	for rs.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rs.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil {
			cols[strings.ToLower(name)] = struct{}{}
		}
	}
	return cols
}

// findRelevantColumns finds key, value, and domain columns using heuristics
func findRelevantColumns(cols map[string]struct{}) (keyCol, valCol, domCol string) {
	keyCols := []string{"preference", "key", "name"}
	valCols := []string{"value", "setting", "permission"}
	domCols := []string{"domain", "host", "origin", "website"}

	for _, k := range keyCols {
		if _, ok := cols[k]; ok {
			keyCol = k
			break
		}
	}
	for _, v := range valCols {
		if _, ok := cols[v]; ok {
			valCol = v
			break
		}
	}
	for _, d := range domCols {
		if _, ok := cols[d]; ok {
			domCol = d
			break
		}
	}
	return
}

// streamNotificationRows queries and streams notification-related rows by calling fn for each record.
func streamNotificationRows(ctx context.Context, db *sql.DB, tableName, keyCol, valCol, domCol, dbPath, hostname, username string, fn func(types.Record) error) error {
	query := fmt.Sprintf(
		"SELECT %s, %s, %s FROM %s WHERE lower(%s) LIKE '%%notification%%' OR lower(%s) LIKE '%%push%%'",
		domCol, keyCol, valCol, tableName, keyCol, keyCol,
	)

	rs, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil
	}
	defer rs.Close()

	builder := newRecordBuilder("safari_notifications")
	for rs.Next() {
		// Check if context is cancelled
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var domain, key string
		var val any
		if err := rs.Scan(&domain, &key, &val); err != nil {
			continue
		}

		et := time.Now().UTC()

		fields := map[string]any{
			"table":      tableName,
			"domain":     domain,
			"preference": key,
			"value":      val,
		}
		rec := builder.buildRecord(dbPath, hostname, username, et, "collection time", fields)
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}
