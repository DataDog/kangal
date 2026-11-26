// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

type module struct{}

const historyModuleName = "safari_history"

func (module) Name() string        { return historyModuleName }
func (module) Description() string { return "Safari History.db (items & visits)" }
func (module) Category() string    { return "browser" }

func (module) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(module{}) }

// Stream implements the registry.Module streaming contract by calling fn for
// each record. It ends with one collection_status record.
func (module) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("safari_history: starting collection")

	iter := newUserIterator()
	r := newSafariRun(ctx, run, historyModuleName, iter.Hostname, fn)
	r.st.Add("visits_emitted", 0)
	r.st.Add("artifacts_excluded", 0)
	r.st.Add(browser.SymlinksExcludedCounter, 0)
	r.st.Add("row_scan_errors", 0)
	r.st.Add(browser.SidecarCopyErrorsCounter, 0)
	r.st.Add("homes_count", len(iter.Homes))
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("safari_history: built home list")

	appleEpoch := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

	streamErr := iter.ForEach(ctx, func(home, username, _ string) error {
		srcPath := filepath.Join(home, "Library", "Safari", "History.db")
		return streamUserSafari(ctx, r, home, srcPath, username, appleEpoch)
	})
	return r.st.Finish(ctx, streamErr)
}

// streamUserSafari streams Safari history for a single user db path. Only
// context and sink errors are returned. A stat, staging, open or query
// failure is a failed source: it goes to source_errors and a
// collection_error record, and the run continues (forensic fail-open).
func streamUserSafari(ctx context.Context, r *safariRun, home, srcPath, username string, appleEpoch time.Time) error {
	log.Debug().Str("db", srcPath).Str("user", username).Msg("safari_history: checking history db")
	_, ok, err := r.statArtifact(home, srcPath, username)
	if !ok {
		return err
	}

	tmpPath, cleanup, sidecarErrs, err := browser.CopyDBWithSidecars(srcPath, "kangal_safari_history")
	if err != nil {
		return r.sourceFailed(srcPath, "stage", err)
	}
	defer cleanup()
	if err := browser.RecordSidecarCopyErrors(r.st, username, sidecarErrs, nil); err != nil {
		return err
	}
	log.Debug().Str("tmp_path", tmpPath).Str("src_path", srcPath).Msg("safari_history: staged temp db")

	dsn := fmt.Sprintf("file:%s?mode=rw", tmpPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return r.sourceFailed(srcPath, "open", err)
	}
	defer db.Close()
	log.Debug().Str("db", tmpPath).Str("src_path", srcPath).Msg("safari_history: opened temp db")

	count, err := streamQueryAllColumns(ctx, r, db, appleEpoch, username, srcPath)
	if err != nil {
		if stop := stopErr(ctx, err); stop != nil {
			return stop
		}
		var schemaErr unsupportedSchemaError
		if errors.As(err, &schemaErr) {
			r.unsupportedSchema(srcPath, schemaErr.Error())
			return nil
		}
		log.Debug().Err(err).Str("src_path", srcPath).Int("records_emitted", count).Msg("safari_history: query failed")
		return r.sourceFailed(srcPath, "query", err)
	}
	log.Debug().Str("user", username).Int("records", count).Msg("safari_history: collected records")
	return nil
}

// unsupportedSchemaError reports a History.db without the tables that the
// module reads.
type unsupportedSchemaError struct{ text string }

func (e unsupportedSchemaError) Error() string { return e.text }

// buildDynamicQuery constructs a SELECT query with all columns from both tables.
func buildDynamicQuery(ctx context.Context, db *sql.DB) (string, []string, map[string]string, error) {
	hiCols, err := browser.GetTableColumns(ctx, db, "history_items")
	if err != nil {
		return "", nil, nil, fmt.Errorf("failed to get history_items columns: %w", err)
	}

	hvCols, err := browser.GetTableColumns(ctx, db, "history_visits")
	if err != nil {
		return "", nil, nil, fmt.Errorf("failed to get history_visits columns: %w", err)
	}

	var missing []string
	if len(hiCols) == 0 {
		missing = append(missing, "history_items")
	}
	if len(hvCols) == 0 {
		missing = append(missing, "history_visits")
	}
	if len(missing) > 0 {
		return "", nil, nil, unsupportedSchemaError{text: "the database has no table " + strings.Join(missing, " and no table ")}
	}

	var selectParts []string
	var columnNames []string
	columnTypes := make(map[string]string)

	for _, col := range hvCols {
		selectParts = append(selectParts, fmt.Sprintf("hv.%s", col.Name))
		prefixedName := "hv_" + col.Name
		columnNames = append(columnNames, prefixedName)
		columnTypes[prefixedName] = col.DBType
	}

	for _, col := range hiCols {
		selectParts = append(selectParts, fmt.Sprintf("hi.%s", col.Name))
		prefixedName := "hi_" + col.Name
		columnNames = append(columnNames, prefixedName)
		columnTypes[prefixedName] = col.DBType
	}

	query := fmt.Sprintf(`
		SELECT %s
		FROM history_items hi
		JOIN history_visits hv ON hv.history_item = hi.id
		ORDER BY hv.visit_time DESC
	`, browser.JoinSelectParts(selectParts))

	return query, columnNames, columnTypes, nil
}

// streamQueryAllColumns runs the query and calls fn for each record.
func streamQueryAllColumns(ctx context.Context, r *safariRun, db *sql.DB, appleEpoch time.Time, username, srcPath string) (int, error) {
	query, columnNames, columnTypes, err := buildDynamicQuery(ctx, db)
	if err != nil {
		return 0, err
	}

	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	rb := newRecordBuilder(historyModuleName)
	count := 0
	scanned := 0

	numCols := len(columnNames)
	values := make([]any, numCols)
	valuePtrs := make([]any, numCols)
	for i := range values {
		valuePtrs[i] = &values[i]
	}

	for rows.Next() {
		select {
		case <-ctx.Done():
			return count, ctx.Err()
		default:
		}

		if err := rows.Scan(valuePtrs...); err != nil {
			log.Debug().Err(err).Str("src_path", srcPath).Int("records_emitted", count).Msg("safari_history: scan failed")
			r.st.Add("row_scan_errors", 1)
			r.st.Issue(collection.Issue{Kind: "row_scan", Path: srcPath, Error: err.Error()})
			continue
		}
		scanned++

		data := make(map[string]any)
		var visitTime float64
		var attributes any

		for i, colName := range columnNames {
			val := values[i]
			colType := columnTypes[colName]

			switch v := val.(type) {
			case []byte:
				if colType == "BLOB" {
					data[colName] = browser.FormatBinaryData(v)
				} else {
					data[colName] = string(v)
				}
			case nil:
				if colType == "BLOB" {
					data[colName] = browser.FormatNullBlob()
				} else {
					data[colName] = nil
				}
			default:
				data[colName] = v
			}

			if colName == "hv_visit_time" {
				if vt, ok := val.(float64); ok {
					visitTime = vt
				}
			}
			if colName == "hv_attributes" {
				attributes = val
			}
		}

		t := appleEpoch.Add(time.Duration(visitTime * float64(time.Second)))

		if visitTime != 0 {
			data["hv_visit_time"] = map[string]any{
				"value":     visitTime,
				"formatted": t.UTC().Format(time.RFC3339Nano),
			}
		}

		if attributes != nil {
			if attrInt, ok := attributes.(int64); ok {
				data["hv_attributes"] = map[string]any{
					"value": attrInt,
					"hex":   fmt.Sprintf("0x%X", attrInt),
					"bits":  browser.BitPositions(attrInt),
				}
			}
		}

		rec := rb.buildRecord(srcPath, r.hostname, username, t.UTC(), "browser visit time", data)

		if err := r.emitCounted("visits_emitted", rec); err != nil {
			return count, err
		}
		count++
	}

	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("row iteration error: %w", err)
	}

	log.Debug().
		Int("rows_scanned", scanned).
		Int("records_emitted", count).
		Str("user", username).
		Msg("safari_history: finished processing rows")

	return count, nil
}
