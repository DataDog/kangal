// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type cookiesModule struct{}

func (cookiesModule) Name() string        { return cookiesModuleName }
func (cookiesModule) Description() string { return "Chrome Cookies database" }
func (cookiesModule) Category() string    { return "browser" }

func (cookiesModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(cookiesModule{}) }

const cookiesModuleName = "chrome_cookies"

// cookieDatabases are the cookie databases of one profile.
var cookieDatabases = []string{"Cookies", "Extension Cookies", "Safe Browsing Cookies"}

// Stream implements the registry.Module streaming contract by calling fn for each record.
// If fn returns an error, row iteration stops immediately and no further
// profiles are processed. A database that is absent counts in
// artifacts_excluded. A stage, open or query failure becomes a
// collection_error record and a source_errors entry, and collection
// continues with the next database (forensic fail-open). The last record is
// the collection_status record.
func (m cookiesModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().
		Msg("chrome_cookies: starting collection")
	st := newModuleStatus(cookiesModuleName, run, fn)
	st.Add("profiles_count", 0)
	st.Add("cookies_emitted", 0)
	st.Add("artifacts_excluded", 0)
	st.Add(profilesExcludedCounter, 0)
	st.Add("row_scan_errors", 0)
	st.Add(browser.SidecarCopyErrorsCounter, 0)
	st.Add(browser.SymlinksExcludedCounter, 0)

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("chrome_cookies: built home list")

	report := profileFailureReporter(st)
	streamErr := forEachProfileReport(ctx, iter, report, func(info profileInfo) error {
		st.Add("profiles_count", 1)
		for _, dbName := range cookieDatabases {
			srcPath := filepath.Join(info.profilePath, dbName)
			if err := streamProfileCookies(ctx, st, srcPath, info); err != nil {
				log.Debug().Err(err).
					Str("db", srcPath).
					Str("user", info.username).
					Str("profile", info.profileName).
					Msg("chrome_cookies: profile collection failed")
				return err
			}
		}
		return nil
	})

	log.Debug().Msg("chrome_cookies: finished iterating profiles")
	return st.Finish(ctx, streamErr)
}

// errUnsupportedSchema is returned by streamCookieRows when the cookies table is absent
// or has no columns, indicating an unsupported or corrupt Chrome schema version.
var errUnsupportedSchema = errors.New("cookies table not found or has no columns")

// streamProfileCookies stages and queries the Cookies SQLite database for the given profile.
// It returns only a context error or a sink error.
func streamProfileCookies(ctx context.Context, st *collection.Status, srcPath string, info profileInfo) error {
	fail := func(stage string, err error) error {
		return sourceFailure(st, srcPath, stage, err)
	}
	log.Debug().Str("db", srcPath).Str("user", info.username).Str("profile", info.profileName).Msg("chrome_cookies: checking cookies db")
	fi, err := os.Lstat(srcPath)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		// A symbolic link is excluded by design (R6, R18), also when its
		// target does not exist.
		return browser.ExcludeSymlinkPath(st, srcPath, info.username, fi, chromeProfileFields(info), func(err error) error {
			return fail("stat", err)
		})
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st.Add("artifacts_excluded", 1)
			return nil
		}
		log.Debug().Err(err).Str("db", srcPath).Str("user", info.username).Str("profile", info.profileName).Msg("chrome_cookies: cannot stat cookies db")
		return fail("stat", err)
	}

	tmpPath, cleanup, sidecarErrs, err := browser.CopyDBWithSidecars(srcPath, "kangal_chrome_cookies")
	if err != nil {
		log.Debug().Err(err).Str("db", srcPath).Msg("chrome_cookies: failed to stage temp db")
		return fail("stage", browser.ChangedAfterLstat(err))
	}
	defer cleanup()
	if err := browser.RecordSidecarCopyErrors(st, info.username, sidecarErrs, chromeProfileFields(info)); err != nil {
		return err
	}
	log.Debug().Str("tmp_path", tmpPath).Str("src_path", srcPath).Msg("chrome_cookies: staged temp db")

	// Open read-write so SQLite automatically replays any hot rollback journal
	// left by a crashed or interrupted write transaction on the original database.
	dsn := fmt.Sprintf("file:%s?mode=rw", tmpPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Debug().Err(err).Str("db", tmpPath).Str("src_path", srcPath).Msg("chrome_cookies: failed to open temp db")
		return fail("open", err)
	}
	defer db.Close()
	log.Debug().Str("db", tmpPath).Str("src_path", srcPath).Msg("chrome_cookies: opened temp db")

	count, scanErrors, err := streamCookieRows(ctx, db, info, srcPath, st.Emit)
	st.Add("cookies_emitted", count)
	st.Add("row_scan_errors", scanErrors)
	if err != nil {
		var sinkErr *collection.SinkError
		if errors.As(err, &sinkErr) {
			// The sink failed; stop collecting from other profiles.
			return err
		}
		if ctx.Err() != nil {
			// Context was cancelled; propagate to stop collecting from other profiles.
			return ctx.Err()
		}
		if errors.Is(err, errUnsupportedSchema) {
			log.Debug().Err(err).Str("user", info.username).Str("profile", info.profileName).
				Msg("chrome_cookies: unsupported schema; skipping database")
			st.Issue(collection.Issue{Kind: "unsupported_schema", Path: srcPath, Error: err.Error()})
			return nil
		}
		// Per-database query error (forensic fail-open).
		log.Debug().Err(err).Str("db", tmpPath).Str("src_path", srcPath).Int("records_emitted", count).Msg("chrome_cookies: query failed")
		return fail("query", err)
	}
	log.Debug().Str("user", info.username).Str("profile", info.profileName).Int("records", count).Msg("chrome_cookies: collected records")
	return nil
}

// timestampField is the structured representation of a Chrome-epoch timestamp column.
type timestampField struct {
	Value     int64  `json:"value"`
	Formatted string `json:"formatted"`
}

// enumField is the structured representation of an integer enum column.
type enumField struct {
	Value   int64  `json:"value"`
	Decoded string `json:"decoded"`
}

// timeColumns lists columns that hold Chrome-epoch microsecond timestamps.
// A zero value means unset (e.g. session cookies have expires_utc = 0).
var timeColumns = []string{
	"creation_utc",
	"expires_utc",
	"last_access_utc",
	"last_update_utc",
}

// enumColumnDef pairs a column name with its integer-to-string decode table.
type enumColumnDef struct {
	name   string
	lookup map[int64]string
}

// enumColumns maps column names to their integer-to-string decode tables.
// Source: net/extras/sqlite/sqlite_persistent_cookie_store.cc
var enumColumns = []enumColumnDef{
	// CookieSameSite (net/cookies/cookie_constants.h)
	{"samesite", map[int64]string{
		-1: "unspecified",
		0:  "none",
		1:  "lax",
		2:  "strict",
	}},
	// CookiePriority (net/cookies/cookie_constants.h)
	{"priority", map[int64]string{
		0: "low",
		1: "medium",
		2: "high",
	}},
	// CookieSourceScheme (net/cookies/cookie_constants.h)
	{"source_scheme", map[int64]string{
		0: "unset",
		1: "non_secure",
		2: "secure",
	}},
	// DBCookieSourceType (net/extras/sqlite/sqlite_persistent_cookie_store.cc)
	{"source_type", map[int64]string{
		0: "unknown",
		1: "http",
		2: "script",
		3: "other",
	}},
}

// decodeColumnValue maps a raw SQLite column value to its output representation.
// For BLOB columns the raw "value" key is stripped because cookie values are
// AES-256-GCM encrypted on macOS; exporting raw bytes without that context would be misleading.
func decodeColumnValue(val any, dbType string) any {
	switch v := val.(type) {
	case []byte:
		if dbType == "BLOB" {
			blob := browser.FormatBinaryData(v)
			delete(blob, "value")
			return blob
		}
		return string(v)
	case nil:
		if dbType == "BLOB" {
			blob := browser.FormatNullBlob()
			delete(blob, "value")
			return blob
		}
		return nil
	default:
		return v
	}
}

// streamCookieRows calls fn for each row of the cookies table. It returns the
// number of records that fn accepted and the number of rows that could not be
// scanned. An error from fn is returned as it is.
func streamCookieRows(ctx context.Context, db *sql.DB, info profileInfo, srcPath string, fn func(types.Record) error) (int, int, error) {
	cols, err := browser.GetTableColumns(ctx, db, "cookies")
	if err != nil {
		return 0, 0, fmt.Errorf("failed to introspect cookies table: %w", err)
	}
	log.Debug().Int("cookie_columns", len(cols)).Msg("chrome_cookies: introspected cookies table")

	if len(cols) == 0 {
		return 0, 0, errUnsupportedSchema
	}

	colNames := make([]string, len(cols))
	colDBTypes := make([]string, len(cols))
	selectParts := make([]string, len(cols))
	for i, c := range cols {
		colNames[i] = c.Name
		colDBTypes[i] = c.DBType
		// A column name comes from the database, so quote it. This keeps a
		// column with an unusual name instead of rejecting the table.
		selectParts[i] = browser.QuoteIdentifier(c.Name)
	}

	query := fmt.Sprintf("SELECT %s FROM cookies ORDER BY creation_utc DESC", browser.JoinSelectParts(selectParts))
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to query cookies table: %w", err)
	}
	defer rows.Close()
	log.Debug().Str("user", info.username).Str("profile", info.profileName).Msg("chrome_cookies: executed query, starting row iteration")

	rb := newRecordBuilder(cookiesModuleName)
	cookieDB := filepath.Base(srcPath)

	numCols := len(colNames)
	values := make([]any, numCols)
	ptrs := make([]any, numCols)
	for i := range values {
		ptrs[i] = &values[i]
	}

	var (
		count   int // records successfully emitted via fn
		scanned int // rows successfully scanned from SQLite
		skipped int // rows dropped due to failed scan
	)

	for rows.Next() {
		select {
		case <-ctx.Done():
			return count, skipped, ctx.Err()
		default:
		}

		// values is reused across rows; clear to prevent stale data from a failed
		// scan on this row carrying forward into the next.
		clear(values)
		if err := rows.Scan(ptrs...); err != nil {
			log.Debug().Err(err).
				Str("user", info.username).
				Str("profile", info.profileName).
				Msg("chrome_cookies: scan failed")
			skipped++
			continue
		}
		scanned++

		data := make(map[string]any, numCols)
		var creationMicros int64
		var hasCreationTime bool

		for i, col := range colNames {
			val := values[i]
			data[col] = decodeColumnValue(val, colDBTypes[i])

			if col == "creation_utc" {
				if micros, ok := val.(int64); ok {
					creationMicros = micros
					hasCreationTime = true
				}
			}
		}

		// Cookies with a missing or zero creation_utc are kept: their anomalous
		// timestamps (mapped to 1601-01-01T00:00:00Z when zero) are forensically
		// significant and identifiable through event_time and a null creation_utc.
		if !hasCreationTime || creationMicros == 0 {
			creationMicros = 0
		}

		creationTime := chromeTimeToUTC(creationMicros)

		// Decode Chrome-epoch timestamp columns into structured objects.
		// Zero means unset (e.g. session cookies have expires_utc = 0).
		// creation_utc is included here to produce structured output; its raw int64
		// was already extracted above for event_time.
		for _, col := range timeColumns {
			raw, ok := data[col]
			if !ok {
				continue
			}
			micros, ok := raw.(int64)
			if !ok {
				continue
			}
			if micros == 0 {
				data[col] = nil
				continue
			}
			t := chromeTimeToUTC(micros)
			data[col] = timestampField{
				Value:     micros,
				Formatted: t.UTC().Format(time.RFC3339Nano),
			}
		}

		// Decode enum columns into structured objects with human-readable values.
		for _, def := range enumColumns {
			raw, ok := data[def.name]
			if !ok {
				continue
			}
			v, ok := raw.(int64)
			if !ok {
				continue
			}
			decoded, ok := def.lookup[v]
			if !ok {
				decoded = fmt.Sprintf("unknown(%d)", v)
			}
			data[def.name] = enumField{Value: v, Decoded: decoded}
		}

		// Mask cookie values: retain only the first 7 characters to avoid
		// exposing sensitive cookie content in the output. Applies to both the
		// plaintext value column and the hex/base64 representations of the
		// encrypted value blob.
		if s, ok := data["value"].(string); ok {
			data["value"] = maskCookieValue(s)
		}
		if blob, ok := data["encrypted_value"].(map[string]any); ok {
			if hex, ok := blob["hex"].(string); ok {
				blob["hex"] = maskCookieValue(hex)
			}
			if b64, ok := blob["base64"].(string); ok {
				blob["base64"] = maskCookieValue(b64)
			}
		}

		data["cookie_db"] = cookieDB
		rec := rb.buildRecord(srcPath, info.hostname, info.username, info, creationTime, "cookie creation time", data)
		if err := fn(rec); err != nil {
			return count, skipped, err
		}
		count++
	}

	if err := rows.Err(); err != nil {
		return count, skipped, fmt.Errorf("row iteration error: %w", err)
	}

	log.Debug().
		Int("rows_scanned", scanned).
		Int("rows_skipped", skipped).
		Int("records_emitted", count).
		Str("user", info.username).
		Str("profile", info.profileName).
		Msg("chrome_cookies: finished processing rows")

	return count, skipped, nil
}

// maskCookieValue masks s to avoid exposing sensitive cookie content.
// It shows the first 5 Unicode code points followed by "*****", regardless of
// length. Rune-based slicing is used to avoid splitting multi-byte UTF-8
// sequences. Empty strings are returned unchanged.
func maskCookieValue(s string) string {
	if len(s) == 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) > 5 {
		s = string(runes[:5])
	}
	return s + "*****"
}
