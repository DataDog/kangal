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

	_ "modernc.org/sqlite"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type module struct{}

const historyModuleName = "chrome_history"

func (module) Name() string        { return historyModuleName }
func (module) Description() string { return "Chrome History database (urls & visits)" }
func (module) Category() string    { return "browser" }

func (module) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(module{}) }

// Stream implements the registry.Module streaming contract by calling fn for each record.
// If fn returns an error, collection stops. An absent History database counts
// in artifacts_excluded. A stage, open or query failure becomes a
// collection_error record and a source_errors entry, and collection continues
// with the next profile (forensic fail-open). The last record is the
// collection_status record.
func (module) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().
		Msg("chrome_history: starting collection")
	st := newModuleStatus(historyModuleName, run, fn)
	st.Add("profiles_count", 0)
	st.Add("visits_emitted", 0)
	st.Add("artifacts_excluded", 0)
	st.Add(profilesExcludedCounter, 0)
	st.Add("row_scan_errors", 0)
	st.Add(browser.SidecarCopyErrorsCounter, 0)
	st.Add(browser.SymlinksExcludedCounter, 0)

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("chrome_history: built home list")

	report := profileFailureReporter(st)
	streamErr := forEachProfileReport(ctx, iter, report, func(info profileInfo) error {
		st.Add("profiles_count", 1)
		srcPath := filepath.Join(info.profilePath, "History")
		if err := streamProfileHistory(ctx, st, srcPath, info); err != nil {
			log.Debug().Err(err).
				Str("db", srcPath).
				Str("user", info.username).
				Str("profile", info.profileName).
				Msg("chrome_history: profile collection failed")
			return err
		}
		return nil
	})

	log.Debug().Msg("chrome_history: finished iterating profiles")
	return st.Finish(ctx, streamErr)
}

// errUnsupportedHistorySchema is returned when the urls or the visits table
// is absent or has no columns.
var errUnsupportedHistorySchema = errors.New("urls or visits table not found or has no columns")

// streamProfileHistory streams Chrome history for a single profile db path.
// It returns only a context error or a sink error.
func streamProfileHistory(ctx context.Context, st *collection.Status, srcPath string, info profileInfo) error {
	fail := func(stage string, err error) error {
		return sourceFailure(st, srcPath, stage, err)
	}
	log.Debug().Str("db", srcPath).Str("user", info.username).Str("profile", info.profileName).Msg("chrome_history: checking history db")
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
		log.Debug().Err(err).Str("db", srcPath).Msg("chrome_history: cannot stat history db")
		return fail("stat", err)
	}

	tmpPath, cleanup, sidecarErrs, err := browser.CopyDBWithSidecars(srcPath, "kangal_chrome_history")
	if err != nil {
		log.Debug().Err(err).Str("db", srcPath).Msg("chrome_history: failed to stage temp db")
		return fail("stage", browser.ChangedAfterLstat(err))
	}
	defer cleanup()
	if err := browser.RecordSidecarCopyErrors(st, info.username, sidecarErrs, chromeProfileFields(info)); err != nil {
		return err
	}
	log.Debug().Str("tmp_path", tmpPath).Str("src_path", srcPath).Msg("chrome_history: staged temp db")

	dsn := fmt.Sprintf("file:%s?mode=rw", tmpPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Debug().Err(err).Str("db", tmpPath).Str("src_path", srcPath).Msg("chrome_history: failed to open temp db")
		return fail("open", err)
	}
	defer db.Close()
	log.Debug().Str("db", tmpPath).Str("src_path", srcPath).Msg("chrome_history: opened temp db")

	count, scanErrors, err := streamHistoryRows(ctx, db, info, srcPath, st.Emit)
	st.Add("visits_emitted", count)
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
		if errors.Is(err, errUnsupportedHistorySchema) {
			log.Debug().Err(err).Str("src_path", srcPath).Msg("chrome_history: unsupported schema; skipping database")
			st.Issue(collection.Issue{Kind: "unsupported_schema", Path: srcPath, Error: err.Error()})
			return nil
		}
		// Per-profile query error (forensic fail-open).
		log.Debug().Err(err).Str("db", tmpPath).Str("src_path", srcPath).Int("records_emitted", count).Msg("chrome_history: query failed")
		return fail("query", err)
	}
	log.Debug().Str("user", info.username).Str("profile", info.profileName).Int("records", count).Msg("chrome_history: collected records")
	return nil
}

// buildDynamicQuery constructs a SELECT query with all columns from both tables.
func buildDynamicQuery(ctx context.Context, db *sql.DB) (string, []string, map[string]string, error) {
	urlsCols, err := browser.GetTableColumns(ctx, db, "urls")
	if err != nil {
		return "", nil, nil, fmt.Errorf("failed to get urls columns: %w", err)
	}
	log.Debug().Int("urls_columns", len(urlsCols)).Msg("chrome_history: introspected urls table")

	visitsCols, err := browser.GetTableColumns(ctx, db, "visits")
	if err != nil {
		return "", nil, nil, fmt.Errorf("failed to get visits columns: %w", err)
	}
	log.Debug().Int("visits_columns", len(visitsCols)).Msg("chrome_history: introspected visits table")
	if len(urlsCols) == 0 || len(visitsCols) == 0 {
		return "", nil, nil, errUnsupportedHistorySchema
	}

	// Column names come from the database, so each one is quoted. This keeps
	// a column with an unusual name instead of rejecting the table.
	var selectParts []string
	var columnNames []string
	columnTypes := make(map[string]string)

	for _, col := range visitsCols {
		selectParts = append(selectParts, "v."+browser.QuoteIdentifier(col.Name))
		prefixedName := "v_" + col.Name
		columnNames = append(columnNames, prefixedName)
		columnTypes[prefixedName] = col.DBType
	}

	for _, col := range urlsCols {
		selectParts = append(selectParts, "u."+browser.QuoteIdentifier(col.Name))
		prefixedName := "u_" + col.Name
		columnNames = append(columnNames, prefixedName)
		columnTypes[prefixedName] = col.DBType
	}

	query := fmt.Sprintf(`
		SELECT %s
		FROM urls u
		JOIN visits v ON v.url = u.id
		ORDER BY v.visit_time DESC
	`, browser.JoinSelectParts(selectParts))

	return query, columnNames, columnTypes, nil
}

// streamHistoryRows runs the query and calls fn for each record. It returns
// the number of records that fn accepted and the number of rows that could
// not be scanned. An error from fn is returned as it is.
func streamHistoryRows(ctx context.Context, db *sql.DB, info profileInfo, srcPath string, fn func(types.Record) error) (int, int, error) {
	query, columnNames, columnTypes, err := buildDynamicQuery(ctx, db)
	if err != nil {
		return 0, 0, err
	}
	log.Debug().Int("total_columns", len(columnNames)).Msg("chrome_history: built dynamic query")

	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	log.Debug().Msg("chrome_history: executed query, starting row iteration")

	rb := newRecordBuilder(historyModuleName)
	count := 0
	scanned := 0
	scanErrors := 0

	numCols := len(columnNames)
	values := make([]any, numCols)
	valuePtrs := make([]any, numCols)
	for i := range values {
		valuePtrs[i] = &values[i]
	}

	for rows.Next() {
		select {
		case <-ctx.Done():
			return count, scanErrors, ctx.Err()
		default:
		}

		if err := rows.Scan(valuePtrs...); err != nil {
			log.Debug().Err(err).Str("src_path", srcPath).Int("records_emitted", count).Msg("chrome_history: scan failed")
			scanErrors++
			continue
		}
		scanned++

		data := make(map[string]any)
		var visitTime int64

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

			if colName == "v_visit_time" {
				if vt, ok := val.(int64); ok {
					visitTime = vt
				}
			}
		}

		t := chromeTimeToUTC(visitTime)

		// Format v_visit_time as a structured object. A zero value is anomalous
		// (visit_time should always be set) and is represented as null so it does
		// not silently disagree with the 1601-01-01 event_time derived above.
		if visitTime == 0 {
			data["v_visit_time"] = nil
		} else {
			data["v_visit_time"] = map[string]any{
				"value":     visitTime,
				"formatted": t.UTC().Format(time.RFC3339Nano),
			}
		}

		// Format u_last_visit_time as a structured timestamp object for
		// consistency with other Chrome epoch timestamp fields.
		if raw, ok := data["u_last_visit_time"]; ok {
			if micros, ok := raw.(int64); ok {
				if micros == 0 {
					data["u_last_visit_time"] = nil
				} else {
					ts := chromeTimeToUTC(micros)
					data["u_last_visit_time"] = map[string]any{
						"value":     micros,
						"formatted": ts.UTC().Format(time.RFC3339Nano),
					}
				}
			}
		}

		if transition, ok := data["v_transition"]; ok {
			if transInt, ok := transition.(int64); ok {
				// Chrome stores PageTransition as int32; cast to uint32 before
				// formatting to avoid a misleading sign-extended 64-bit hex value
				// (e.g., 0xFFFFFFFF80000001 instead of the correct 0x80000001).
				data["v_transition"] = map[string]any{
					"value":      transInt,
					"core_type":  decodeTransitionType(transInt),
					"qualifiers": decodeTransitionQualifiers(transInt),
					"hex":        fmt.Sprintf("0x%08X", uint32(transInt)),
				}
			}
		}

		rec := rb.buildRecord(srcPath, info.hostname, info.username, info, t.UTC(), "browser visit time", data)

		if err := fn(rec); err != nil {
			return count, scanErrors, err
		}
		count++
	}

	if err := rows.Err(); err != nil {
		return count, scanErrors, fmt.Errorf("row iteration error: %w", err)
	}

	log.Debug().
		Int("rows_scanned", scanned).
		Int("records_emitted", count).
		Str("user", info.username).
		Str("profile", info.profileName).
		Msg("chrome_history: finished processing rows")

	return count, scanErrors, nil
}

// Chrome transition type constants (core types are in lower 8 bits)
const (
	transitionLink             = 0
	transitionTyped            = 1
	transitionAutoBookmark     = 2
	transitionAutoSubframe     = 3
	transitionManualSubframe   = 4
	transitionGenerated        = 5
	transitionAutoToplevel     = 6
	transitionFormSubmit       = 7
	transitionReload           = 8
	transitionKeyword          = 9
	transitionKeywordGenerated = 10
)

// Transition qualifier flags (higher bits)
const (
	transitionBlockedFlag        = 0x00800000
	transitionForwardBackFlag    = 0x01000000
	transitionFromAddressBarFlag = 0x02000000
	transitionHomePageFlag       = 0x04000000
	transitionFromAPIFlag        = 0x08000000
	transitionChainStartFlag     = 0x10000000
	transitionChainEndFlag       = 0x20000000
	transitionClientRedirectFlag = 0x40000000
	transitionServerRedirectFlag = 0x80000000
)

func decodeTransitionType(transition int64) string {
	coreType := transition & 0xFF
	switch coreType {
	case transitionLink:
		return "link"
	case transitionTyped:
		return "typed"
	case transitionAutoBookmark:
		return "auto_bookmark"
	case transitionAutoSubframe:
		return "auto_subframe"
	case transitionManualSubframe:
		return "manual_subframe"
	case transitionGenerated:
		return "generated"
	case transitionAutoToplevel:
		return "auto_toplevel"
	case transitionFormSubmit:
		return "form_submit"
	case transitionReload:
		return "reload"
	case transitionKeyword:
		return "keyword"
	case transitionKeywordGenerated:
		return "keyword_generated"
	default:
		return fmt.Sprintf("unknown(%d)", coreType)
	}
}

func decodeTransitionQualifiers(transition int64) []string {
	var qualifiers []string
	if transition&transitionBlockedFlag != 0 {
		qualifiers = append(qualifiers, "blocked")
	}
	if transition&transitionForwardBackFlag != 0 {
		qualifiers = append(qualifiers, "forward_back")
	}
	if transition&transitionFromAddressBarFlag != 0 {
		qualifiers = append(qualifiers, "from_address_bar")
	}
	if transition&transitionHomePageFlag != 0 {
		qualifiers = append(qualifiers, "home_page")
	}
	if transition&transitionFromAPIFlag != 0 {
		qualifiers = append(qualifiers, "from_api")
	}
	if transition&transitionChainStartFlag != 0 {
		qualifiers = append(qualifiers, "chain_start")
	}
	if transition&transitionChainEndFlag != 0 {
		qualifiers = append(qualifiers, "chain_end")
	}
	if transition&transitionClientRedirectFlag != 0 {
		qualifiers = append(qualifiers, "client_redirect")
	}
	if transition&transitionServerRedirectFlag != 0 {
		qualifiers = append(qualifiers, "server_redirect")
	}
	return qualifiers
}
