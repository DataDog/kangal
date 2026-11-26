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
	r := newSafariRun(ctx, run, notificationsModuleName, iter.Hostname, fn)
	r.st.Add("push_notifications_emitted", 0)
	r.st.Add("metadata_emitted", 0)
	r.st.Add(unparsedPlistCounter, 0)
	r.st.Add("preferences_emitted", 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add(browser.SymlinksExcludedCounter, 0)
	r.st.Add("row_scan_errors", 0)
	r.st.Add(browser.SidecarCopyErrorsCounter, 0)
	r.st.Add("table_errors", 0)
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
// stat, open or read failure is a failed source, and the module still emits
// a metadata record for the file. When the bytes do not decode, the metadata
// record keeps them (R16). Only sink errors are returned.
func streamPushNotificationsPlist(r *safariRun, home, username string) error {
	plistPath := filepath.Join(home, "Library", "Safari", "PushNotifications.plist")
	fi, ok, err := r.statArtifact(home, plistPath, username)
	if !ok {
		return err
	}

	builder := newRecordBuilder(notificationsModuleName)
	metadata := func(add func(data map[string]any)) error {
		rec := builder.buildMetadataRecord(plistPath, r.hostname, username, collection.FileSourceLstat, fi)
		if add != nil {
			add(rec.Data)
		}
		return r.emitCounted("metadata_emitted", rec)
	}
	root, raw, err := decodePlist(plistPath)
	if err != nil {
		if !plistKeepsBytes(err) {
			if err := r.sourceFailed(plistPath, plistStage(err), err); err != nil {
				return err
			}
			return metadata(nil)
		}
		return r.plistFailure(plistPath, err, metadata)
	}

	emit := r.counted("push_notifications_emitted")
	switch rv := root.(type) {
	case map[string]any:
		return streamPlistDict(rv, plistPath, r.hostname, username, fi, emit)
	case []any:
		return streamPlistArray(rv, plistPath, r.hostname, username, fi, emit)
	default:
		r.unsupportedSchema(plistPath, fmt.Sprintf("the plist root is %T, want an array or a dictionary", root))
		return metadata(func(data map[string]any) { browser.AddUnparsedBytes(data, "plist", raw, nil) })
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
	if _, ok, err := r.statArtifact(home, dbPath, username); !ok {
		return err
	}

	tmpPath, cleanup, sidecarErrs, err := browser.CopyDBWithSidecars(dbPath, "kangal_safari_notifications")
	if err != nil {
		return r.sourceFailed(dbPath, "stage", err)
	}
	defer cleanup()
	if err := browser.RecordSidecarCopyErrors(r.st, username, sidecarErrs, nil); err != nil {
		return err
	}
	log.Debug().Str("tmp_path", tmpPath).Str("src_path", dbPath).Msg("safari_notifications: staged temp db")

	dsn := fmt.Sprintf("file:%s?mode=rw", tmpPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return r.sourceFailed(dbPath, "open", err)
	}
	defer db.Close()
	log.Debug().Str("db", tmpPath).Str("src_path", dbPath).Msg("safari_notifications: opened temp db")

	if err := streamNotificationPreferences(ctx, r, db, dbPath, username); err != nil {
		if stop := stopErr(ctx, err); stop != nil {
			return stop
		}
		return r.sourceFailed(dbPath, "query", err)
	}
	return nil
}

// streamNotificationPreferences emits the notification preference rows of
// every table that has a key, a value and a domain column. A table that
// fails adds to table_errors and to source_errors[dbPath] as
// "table <name>: <err>", and the module continues with the next table. Only
// the table list error, a context error and a sink error are returned.
func streamNotificationPreferences(ctx context.Context, r *safariRun, db *sql.DB, dbPath, username string) error {
	tableNames, err := getTableNames(ctx, db)
	if err != nil {
		return err
	}
	for _, tbl := range tableNames {
		err := streamNotificationTable(ctx, r, db, tbl, dbPath, username)
		if err == nil {
			continue
		}
		if stop := stopErr(ctx, err); stop != nil {
			return stop
		}
		log.Debug().Err(err).Str("src_path", dbPath).Str("table", tbl).Msg("safari_notifications: table failed")
		r.st.Add("table_errors", 1)
		r.st.SourceError(dbPath, "table "+tbl+": "+err.Error())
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
	rs, err := db.QueryContext(ctx, "PRAGMA table_info("+browser.QuoteIdentifier(tableName)+")")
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
	// Every identifier is quoted: the table name comes from the database.
	dom, key, val := browser.QuoteIdentifier(domCol), browser.QuoteIdentifier(keyCol), browser.QuoteIdentifier(valCol)
	query := "SELECT " + dom + ", " + key + ", " + val + " FROM " + browser.QuoteIdentifier(tableName) +
		" WHERE lower(" + key + ") LIKE '%notification%' OR lower(" + key + ") LIKE '%push%'"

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
