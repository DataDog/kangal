// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package browser

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// TestGetTableColumnsQuotesTableName checks that a table name from the
// database does not run as SQL, also when it has a double quote.
func TestGetTableColumnsQuotesTableName(t *testing.T) {
	for _, tc := range []struct{ name, prefix string }{
		{name: "plain", prefix: "x"},
		{name: "double quote", prefix: `x"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			evil := filepath.Join(dir, "evil")
			table := tc.prefix + "); ATTACH DATABASE '" + evil + "' AS a; CREATE TABLE a.t(v); --"
			db, err := sql.Open("sqlite", filepath.Join(dir, "db.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
			if _, err := db.Exec(`CREATE TABLE ` + quoted + `(v TEXT)`); err != nil {
				t.Fatal(err)
			}
			cols, err := GetTableColumns(t.Context(), db, table)
			if _, statErr := os.Lstat(evil); statErr == nil {
				t.Fatalf("the table name ran as SQL: %s exists", evil)
			}
			if err != nil || len(cols) != 1 || cols[0].Name != "v" {
				t.Fatalf("GetTableColumns = %v, %v, want the one column v", cols, err)
			}
		})
	}
}
