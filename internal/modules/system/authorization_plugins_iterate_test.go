// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// authIterateDriver is a database/sql driver for one test. The dangling
// mapping count returns 0. The mechanism query returns one good row and then
// the iteration error, like a page that SQLite cannot read.
type authIterateDriver struct{ iterErr error }

func (d authIterateDriver) Open(string) (driver.Conn, error) { return authIterateConn(d), nil }

type authIterateConn authIterateDriver

func (c authIterateConn) Prepare(query string) (driver.Stmt, error) {
	return authIterateStmt{query: query, iterErr: c.iterErr}, nil
}
func (authIterateConn) Close() error              { return nil }
func (authIterateConn) Begin() (driver.Tx, error) { return nil, errors.New("not supported") }

type authIterateStmt struct {
	query   string
	iterErr error
}

func (authIterateStmt) Close() error  { return nil }
func (authIterateStmt) NumInput() int { return -1 }
func (authIterateStmt) Exec([]driver.Value) (driver.Result, error) {
	return nil, errors.New("not supported")
}
func (s authIterateStmt) Query([]driver.Value) (driver.Rows, error) {
	if strings.Contains(s.query, "COUNT(*)") {
		return &authIterateRows{columns: []string{"count"}, rows: [][]driver.Value{{int64(0)}}, end: io.EOF}, nil
	}
	return &authIterateRows{
		columns: []string{"r_id", "m_id", "name", "created", "modified", "plugin", "param", "privileged", "ord"},
		rows:    [][]driver.Value{{int64(1), int64(1), "aaa.good", float64(0), float64(0), "GoodAuth", "login", int64(1), int64(0)}},
		end:     s.iterErr,
	}, nil
}

type authIterateRows struct {
	columns []string
	rows    [][]driver.Value
	end     error
}

func (r *authIterateRows) Columns() []string { return r.columns }
func (r *authIterateRows) Close() error      { return nil }
func (r *authIterateRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return r.end
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

var registerAuthIterateDriver sync.Once

const authIterateDriverName = "kangal_auth_iterate_test"

// An auth.db iteration that stops after some rows keeps the rows read and
// records the iteration error, so the status is partial.
func TestAuthPlugins_AuthDBIterationErrorAfterRowsIsPartial(t *testing.T) {
	registerAuthIterateDriver.Do(func() {
		sql.Register(authIterateDriverName, authIterateDriver{iterErr: errors.New("database disk image is malformed")})
	})
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "GoodAuth")
	path := filepath.Join(t.TempDir(), "auth.db")
	if err := os.WriteFile(path, []byte("synthetic auth.db snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubEUID(t, 0)
	useAuthDB(t, path)
	old := authDBDriver
	authDBDriver = authIterateDriverName
	t.Cleanup(func() { authDBDriver = old })

	records := collectAuthPlugins(t)
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	good := pluginByName(t, records, "GoodAuth.bundle")
	if good.Data["join_state"] != joinReferenced {
		t.Errorf("GoodAuth join_state = %v, want %v (the rows read before the error stay)", good.Data["join_state"], joinReferenced)
	}
	status := statusRecord(t, records)
	if got := authSourceError(status, path); got != "iterate: database disk image is malformed" {
		t.Errorf("source_errors[auth.db] = %q, want the iteration error", got)
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true: rows after the error are not read", status.Data["partial"])
	}
	if !strings.Contains(status.Data["note"].(string), "iteration failed after 1 rows") {
		t.Errorf("note = %v, want the iteration caveat", status.Data["note"])
	}
}
