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

const notificationsModuleName = "safari_notifications"

func (notificationsModule) Name() string { return notificationsModuleName }
func (notificationsModule) Description() string {
	return "Safari notification permissions (PushNotifications.plist + PerSitePreferences.db)"
}
func (notificationsModule) Category() string { return "browser" }

func (notificationsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(notificationsModule{}) }

// Stream implements the registry.Module streaming contract by calling fn for
// each record. It ends with one collection_status record.
func (notificationsModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("safari_notifications: starting collection")

	iter := newUserIterator()
	r := newSafariRun(run, notificationsModuleName, iter.Hostname, fn)
	r.st.Add("push_notifications_emitted", 0)
	r.st.Add("metadata_emitted", 0)
	r.st.Add("preferences_emitted", 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add("row_scan_errors", 0)
	r.st.Add("homes_count", len(iter.Homes))
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_notifications: built home list")

	streamErr := iter.ForEach(ctx, func(home, username, _ string) error {
		// 1) PushNotifications.plist parsing.
		if err := streamPushNotificationsPlist(r, home, username); err != nil {
			return err
		}
		// 2) PerSitePreferences.db parsing.
		return streamPerSitePreferencesDb(ctx, r, home, username)
	})
	return r.st.Finish(ctx, streamErr)
}

// streamPushNotificationsPlist processes the PushNotifications.plist file. A
// stat or decode failure is a failed source. After a decode failure, the
// module still emits a metadata record for the file. Only sink errors are
// returned.
func streamPushNotificationsPlist(r *safariRun, home, username string) error {
	plistPath := filepath.Join(home, "Library", "Safari", "PushNotifications.plist")
	fi, ok, err := r.statArtifact(plistPath, username)
	if !ok {
		return err
	}

	builder := newRecordBuilder(notificationsModuleName)
	metadata := func() error {
		return r.emitCounted("metadata_emitted", builder.buildMetadataRecord(plistPath, r.hostname, username, fi))
	}
	root, err := decodePlist(plistPath)
	if err != nil {
		if err := r.sourceFailed(plistPath, username, plistStage(err), err); err != nil {
			return err
		}
		return metadata()
	}

	emit := r.counted("push_notifications_emitted")
	switch rv := root.(type) {
	case map[string]any:
		return streamPlistDict(rv, plistPath, r.hostname, username, fi, emit)
	case []any:
		return streamPlistArray(rv, plistPath, r.hostname, username, fi, emit)
	default:
		r.unsupportedSchema(plistPath, fmt.Sprintf("the plist root is %T, want an array or a dictionary", root))
		return metadata()
	}
}

// streamPlistDict processes dictionary-type plist by calling fn for each record.
func streamPlistDict(dict map[string]any, path string, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	proc := newPlistProcessor(notificationsModuleName, path, hostname, username)
	timePicker := defaultTimePicker(fi, "notification permission time")

	// Flatten entire dict as one record
	flatRoot := map[string]any{}
	flattenAny("", dict, flatRoot)

	rec := proc.processFlattened(flatRoot, timePicker)
	if err := fn(rec); err != nil {
		return err
	}

	// If known containers exist, emit per-item for readability
	return streamNotificationContainers(dict, path, hostname, username, fi, fn)
}

// streamNotificationContainers processes known container keys in dict by calling fn for each record.
func streamNotificationContainers(dict map[string]any, path string, hostname, username string, fi os.FileInfo, fn func(types.Record) error) error {
	containers := []string{"PushNotifications", "Notifications", "Sites"}
	proc := newPlistProcessor(notificationsModuleName, path, hostname, username)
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
	proc := newPlistProcessor(notificationsModuleName, path, hostname, username)
	timePicker := defaultTimePicker(fi, "notification permission time")
	return proc.streamArray(items, timePicker, fn)
}

// streamPerSitePreferencesDb processes the PerSitePreferences.db file. A
// stat, staging, open or query failure is a failed source. Only context and
// sink errors are returned.
func streamPerSitePreferencesDb(ctx context.Context, r *safariRun, home, username string) error {
	dbPath := filepath.Join(home, "Library", "Safari", "PerSitePreferences.db")
	if _, ok, err := r.statArtifact(dbPath, username); !ok {
		return err
	}

	tmpPath, cleanup, err := browser.CopyDBWithSidecars(dbPath, "kangal_safari_notifications")
	if err != nil {
		return r.sourceFailed(dbPath, username, "stage", err)
	}
	defer cleanup()
	log.Debug().Str("tmp_path", tmpPath).Str("src_path", dbPath).Msg("safari_notifications: staged temp db")

	dsn := fmt.Sprintf("file:%s?mode=rw", tmpPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return r.sourceFailed(dbPath, username, "open", err)
	}
	defer db.Close()
	log.Debug().Str("db", tmpPath).Str("src_path", dbPath).Msg("safari_notifications: opened temp db")

	if err := streamNotificationPreferences(ctx, r, db, dbPath, username); err != nil {
		if stop := stopErr(ctx, err); stop != nil {
			return stop
		}
		return r.sourceFailed(dbPath, username, "query", err)
	}
	return nil
}

// streamNotificationPreferences emits the notification preference rows of
// every table that has a key, a value and a domain column.
func streamNotificationPreferences(ctx context.Context, r *safariRun, db *sql.DB, dbPath, username string) error {
	tableNames, err := getTableNames(ctx, db)
	if err != nil {
		return err
	}
	for _, tbl := range tableNames {
		if err := streamNotificationTable(ctx, r, db, tbl, dbPath, username); err != nil {
			return err
		}
	}
	return nil
}

// getTableNames retrieves all table names from the database.
func getTableNames(ctx context.Context, db *sql.DB) ([]string, error) {
	rs, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	defer rs.Close()

	var names []string
	for rs.Next() {
		var n string
		if err := rs.Scan(&n); err != nil {
			return nil, fmt.Errorf("list tables: %w", err)
		}
		names = append(names, n)
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	return names, nil
}

// streamNotificationTable processes a single table for notification-related
// data. A table without the needed columns is not a notification table.
func streamNotificationTable(ctx context.Context, r *safariRun, db *sql.DB, tableName, dbPath, username string) error {
	cols, err := getNotificationTableColumns(ctx, db, tableName)
	if err != nil {
		return err
	}
	keyCol, valCol, domCol := findRelevantColumns(cols)

	if keyCol == "" || valCol == "" || domCol == "" {
		return nil
	}

	return streamNotificationRows(ctx, r, db, tableName, keyCol, valCol, domCol, dbPath, username)
}

// getNotificationTableColumns retrieves the lower-case column names of a table.
func getNotificationTableColumns(ctx context.Context, db *sql.DB, tableName string) (map[string]struct{}, error) {
	cols := map[string]struct{}{}
	rs, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", tableName))
	if err != nil {
		return nil, fmt.Errorf("table_info %s: %w", tableName, err)
	}
	defer rs.Close()

	for rs.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rs.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, fmt.Errorf("table_info %s: %w", tableName, err)
		}
		cols[strings.ToLower(name)] = struct{}{}
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("table_info %s: %w", tableName, err)
	}
	return cols, nil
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

// streamNotificationRows queries and streams notification-related rows. A
// row that cannot be scanned adds to row_scan_errors and an issue.
func streamNotificationRows(ctx context.Context, r *safariRun, db *sql.DB, tableName, keyCol, valCol, domCol, dbPath, username string) error {
	query := fmt.Sprintf(
		"SELECT %s, %s, %s FROM %s WHERE lower(%s) LIKE '%%notification%%' OR lower(%s) LIKE '%%push%%'",
		domCol, keyCol, valCol, tableName, keyCol, keyCol,
	)

	rs, err := db.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("select %s: %w", tableName, err)
	}
	defer rs.Close()

	builder := newRecordBuilder(notificationsModuleName)
	for rs.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}

		var domain, key string
		var val any
		if err := rs.Scan(&domain, &key, &val); err != nil {
			log.Debug().Err(err).Str("src_path", dbPath).Str("table", tableName).Msg("safari_notifications: scan failed")
			r.st.Add("row_scan_errors", 1)
			r.st.Issue(collection.Issue{Kind: "row_scan", Path: dbPath, Error: tableName + ": " + err.Error()})
			continue
		}

		et := time.Now().UTC()

		fields := map[string]any{
			"table":      tableName,
			"domain":     domain,
			"preference": key,
			"value":      val,
		}
		rec := builder.buildRecord(dbPath, r.hostname, username, et, "collection time", fields)
		if err := r.emitCounted("preferences_emitted", rec); err != nil {
			return err
		}
	}
	if err := rs.Err(); err != nil {
		return fmt.Errorf("select %s: %w", tableName, err)
	}
	return nil
}
