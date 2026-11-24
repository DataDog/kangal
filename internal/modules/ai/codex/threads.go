// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package codex

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/safefile"
)

const (
	threadsTable = "threads"

	// stagedDatabaseName is the name of the staged copy. SQLite finds the
	// staged sidecar files by this name plus the sidecar suffix.
	stagedDatabaseName = "state.sqlite"
)

// stagedFiles are the files of one SQLite database: the database and its
// sidecars. key names the per-file SHA-1 and length keys of a record (ACQ-3).
var stagedFiles = []struct{ suffix, key string }{
	{"", "database"}, {"-wal", "wal"}, {"-shm", "shm"}, {"-journal", "journal"},
}

// threadTimeColumns are the columns of the threads table that hold a Unix
// time. The module converts each one that holds an integer. The first one with
// a valid time in eventTimeColumns sets the event time of the row.
var threadTimeColumns = []struct {
	column       string
	milliseconds bool
}{
	{"created_at", false}, {"created_at_ms", true},
	{"updated_at", false}, {"updated_at_ms", true},
	{"archived_at", false},
}

var eventTimeColumns = []string{"updated_at_ms", "updated_at", "created_at_ms", "created_at"}

// collectDatabase reads the threads table of one state database from a
// private copy (ACQ-3). The module never opens the live database. staged is
// true when Kangal tried to copy the database and its sidecars. A database
// that Kangal copied gets one state_database record, also when the read of
// the copy fails.
func (s *transcriptsScan) collectDatabase(codexDir *os.File, name, path string) (staged bool, err error) {
	fi, ok, err := s.lstat(codexDir, name, path)
	if err != nil || !ok {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, s.exclude(path, "not a regular file")
	}
	staging, err := os.MkdirTemp("", "kangal-codex-threads-")
	if err != nil {
		return false, s.fail(path, "stage", err)
	}
	defer func() { _ = os.RemoveAll(staging) }()
	copies, opened, links, err := stageDatabase(s.ctx, codexDir, name, fi, staging)
	for _, link := range links {
		if exclErr := s.excludeSymlink(codexDir, link.Name(), filepath.Join(filepath.Dir(path), link.Name()), link); exclErr != nil {
			return true, exclErr
		}
	}
	if err != nil {
		return true, s.failRead(path, "stage", err, copies)
	}
	log.Debug().Str("db", path).Msg(transcriptsName + ": staged the state database")

	rows, rowErr, emitErr := s.readThreads(path, staging, copies)
	if emitErr != nil {
		return true, emitErr
	}
	if rowErr != nil && collection.CancelledFailure(s.ctx, rowErr) {
		return true, context.Cause(s.ctx)
	}
	if rowErr == nil {
		s.st.Add("state_databases_count", 1)
	}
	return true, s.emitDatabase(path, opened, copies, rows, rowErr)
}

// emitDatabase emits the state_database record of one copied database, after
// its thread records. opened is the fstat of the database at the copy. A
// failed read of the threads table makes the record partial: the rows of the
// table are not all in the output.
func (s *transcriptsScan) emitDatabase(path string, opened fs.FileInfo, copies map[string]any, rows int, readErr error) error {
	data := map[string]any{"record_kind": stateDatabaseKind, "source_type": stateDatabaseType, "database_path": path}
	// opened is the fstat of the descriptor that Kangal copied. A whole
	// copy gives database_sha1, which is also the sha1 of the object.
	digest, _ := copies["database_sha1"].(string)
	data["file"] = collection.FileObjectFromInfo(path, collection.FileSourceFstat, opened, collection.FileObjectOptions{SHA1: digest})
	mtime := opened.ModTime().UTC()
	for k, v := range copies {
		data[k] = v
	}
	if readErr == nil {
		data["row_count"] = rows
	} else {
		data["read_error"] = readErr.Error()
		data["evidence_partial"] = true
		s.st.Add("read_errors", 1)
		s.st.Issue(collection.Issue{Kind: "read", Path: path, Error: readErr.Error(), Account: s.username})
	}
	s.st.Add("state_databases_emitted", 1)
	return s.st.Emit(newTranscriptsRecord(s.env, s.username, path, mtime,
		"state database file modification time; last write to the database file, not to its -wal file", data))
}

// failRead records a failed database. A cancelled run is no source failure
// (OUT-7): it returns the cancel cause.
// copies are the SHA-1 and the length keys of the staged copy, or nil.
func (s *transcriptsScan) failRead(path, stage string, err error, copies map[string]any) error {
	if collection.CancelledFailure(s.ctx, err) {
		return context.Cause(s.ctx)
	}
	return s.st.Fail(collection.Failure{Source: path, Path: path, Stage: stage, Err: err, Username: s.username, Fields: copies})
}

// stageDatabase copies the database and each sidecar into dir. It opens every
// source relative to the directory descriptor without following a link, and
// checks it against its Lstat. It copies the bytes that the file had at the
// open, and returns the SHA-1 and the length of each copy, and the fstat of
// the database at the open. A sidecar that is a symbolic link is not followed
// and not copied: links returns its Lstat, and sidecars_not_used names it. A file that cannot be copied fails the
// acquisition: SQLite can miss rows without it. The copy of the other files
// continues, so copies and links describe every file also after a failure,
// and err names each file that failed.
func stageDatabase(ctx context.Context, codexDir *os.File, name string, baseline fs.FileInfo, dir string) (copies map[string]any, database fs.FileInfo, links []fs.FileInfo, err error) {
	copies = map[string]any{}
	var notUsed []string
	var errs []error
	for _, file := range stagedFiles {
		source := name + file.suffix
		info := baseline
		if file.suffix != "" {
			var lstatErr error
			info, lstatErr = safefile.LstatAt(codexDir, source)
			if errors.Is(lstatErr, fs.ErrNotExist) {
				continue
			}
			if lstatErr != nil {
				errs = append(errs, lstatErr)
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				links = append(links, info)
				notUsed = append(notUsed, file.key)
				continue
			}
		}
		in, opened, openErr := safefile.OpenRegularAt(codexDir, source, info)
		if openErr != nil {
			errs = append(errs, openErr)
			continue
		}
		if file.suffix == "" {
			database = opened
		}
		sum, length, copyErr := copyStaged(ctx, in, filepath.Join(dir, stagedDatabaseName+file.suffix), opened.Size())
		_ = in.Close()
		if ctx.Err() != nil {
			return copies, database, links, context.Cause(ctx)
		}
		if copyErr != nil {
			errs = append(errs, fmt.Errorf("copy %s: %w", source, copyErr))
			continue
		}
		copies[file.key+"_sha1"], copies[file.key+"_original_length"] = sum, int(length)
	}
	if len(notUsed) > 0 {
		copies["sidecars_not_used"] = notUsed
	}
	return copies, database, links, errors.Join(errs...)
}

// copyStaged copies size bytes of in to a new file. size is the length at the
// open, so a database that grows during the copy gives a consistent file.
func copyStaged(ctx context.Context, in io.Reader, dest string, size int64) (string, int64, error) {
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", 0, err
	}
	// SHA-1 identifies the copied bytes, as for every module. no-dd-sa:datadog/go-weakhash
	hash := sha1.New()
	n, err := io.Copy(io.MultiWriter(out, hash), &contextReader{ctx: ctx, r: io.LimitReader(in, size)})
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil && n != size {
		err = fmt.Errorf("the file has %d bytes, fewer than the %d bytes that it had at the open", n, size)
	}
	return hex.EncodeToString(hash.Sum(nil)), n, err
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, context.Cause(c.ctx)
	}
	return c.r.Read(p)
}

// readThreads emits one record for each row of the threads table of the
// staged copy, and returns the number of rows. rowErr is a database failure;
// emitErr is a sink failure or a cancellation, which stops the module.
func (s *transcriptsScan) readThreads(path, staging string, staged map[string]any) (rows int, rowErr, emitErr error) {
	dsn := (&url.URL{Scheme: "file", Path: filepath.Join(staging, stagedDatabaseName), RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, err, nil
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	columns, err := threadColumns(s.ctx, db)
	if err != nil {
		return 0, err, nil
	}
	selected := make([]string, len(columns))
	for i, column := range columns {
		// A unary plus keeps the stored value and removes the declared column
		// type, which would make the driver convert a date or time column.
		selected[i] = "+" + quoteIdentifier(column) + " AS " + quoteIdentifier(column)
	}
	result, err := db.QueryContext(s.ctx, "SELECT "+strings.Join(selected, ",")+" FROM "+quoteIdentifier(threadsTable))
	if err != nil {
		return 0, err, nil
	}
	defer result.Close()

	values := make([]any, len(columns))
	targets := make([]any, len(columns))
	for i := range targets {
		targets[i] = &values[i]
	}
	for result.Next() {
		if err := result.Scan(targets...); err != nil {
			return rows, err, nil
		}
		if emitErr := s.emitThread(path, columns, values, staged); emitErr != nil {
			return rows, nil, emitErr
		}
		rows++
	}
	return rows, result.Err(), nil
}

// threadColumns lists every column of the threads table, also generated
// ones. It fails when the table does not exist.
func threadColumns(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_xinfo("+quoteIdentifier(threadsTable)+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var cid, notNull, pk, hidden int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &pk, &hidden); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		return nil, errors.New("the database has no " + threadsTable + " table")
	}
	return columns, nil
}

// quoteIdentifier quotes a SQLite identifier: it doubles each double quote.
func quoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// emitThread emits the record of one row. The row keeps every column under
// thread, as SQLite returned it. A value that JSON cannot carry gets a
// stand-in in thread, and its details go in thread_values (FIELD).
func (s *transcriptsScan) emitThread(path string, columns []string, values []any, staged map[string]any) error {
	row := make(map[string]any, len(columns))
	standIns := map[string]any{}
	for i, column := range columns {
		row[column] = threadValue(values[i], "/"+pointerEscaper.Replace(column), standIns)
	}
	data := map[string]any{"record_kind": threadKind, "source_type": stateDatabaseType, "thread": row}
	if len(standIns) > 0 {
		data["thread_values"] = standIns
	}
	for k, v := range staged {
		data[k] = v
	}
	source := make(map[string]any, len(columns))
	for i, column := range columns {
		source[column] = values[i]
	}
	times := map[string]time.Time{}
	for _, tc := range threadTimeColumns {
		value, present := row[tc.column]
		if !present || value == nil {
			continue
		}
		seconds, isInt := value.(int64)
		if !isInt {
			// The value stays in thread and in _raw (OUT-2). A NaN or an
			// infinite number is out of range.
			data[tc.column+"_raw"], data[tc.column+"_error"] = value, "the value is not an integer"
			if f, isFloat := source[tc.column].(float64); isFloat && (math.IsNaN(f) || math.IsInf(f, 0)) {
				data[tc.column+"_error"] = outOfRangeText
			}
			continue
		}
		raw := seconds
		if tc.milliseconds {
			seconds = floorDiv(seconds, 1000)
		}
		if seconds < minTranscriptsUnixSeconds || seconds > maxTranscriptsUnixSeconds {
			data[tc.column+"_raw"], data[tc.column+"_error"] = raw, outOfRangeText
			continue
		}
		t := time.Unix(seconds, 0).UTC()
		if tc.milliseconds {
			t = time.UnixMilli(raw).UTC()
		}
		times[tc.column] = t
		data[tc.column+"_time"], data[tc.column+"_raw"] = formatUTC(t), raw
	}
	eventTime, desc := s.env.collectedAt, "collection_time (threads row has no usable time)"
	for _, column := range eventTimeColumns {
		if t, ok := times[column]; ok {
			eventTime, desc = t, "threads table "+column+" (derived store, not the rollout line time)"
			break
		}
	}
	s.st.Add("threads_emitted", 1)
	return s.st.Emit(newTranscriptsRecord(s.env, s.username, path, eventTime, desc, data))
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

var pointerEscaper = strings.NewReplacer("~", "~0", "/", "~1") // RFC 6901

// threadValue returns the value as a JSON-encodable one. Bytes, and text that
// is not valid UTF-8, become base64. A NaN or an infinite number becomes its
// text. The details of each stand-in go in standIns under the JSON Pointer of
// the column.
func threadValue(v any, pointer string, standIns map[string]any) any {
	switch v := v.(type) {
	case []byte:
		return bytesStandIn(v, pointer, standIns)
	case string:
		if !utf8.ValidString(v) {
			return bytesStandIn([]byte(v), pointer, standIns)
		}
		return v
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			standIns[pointer] = map[string]any{"value_type": "float", "error": outOfRangeText}
			return strconv.FormatFloat(v, 'g', -1, 64)
		}
		return v
	default:
		return v
	}
}

func bytesStandIn(b []byte, pointer string, standIns map[string]any) string {
	sum := sha1.Sum(b)
	standIns[pointer] = map[string]any{"value_type": "bytes", "sha1": hex.EncodeToString(sum[:]), "original_length": len(b)}
	return base64.StdEncoding.EncodeToString(b)
}
