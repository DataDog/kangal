# SQLite Database Modules

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a zero-plan module that reads this source format.

Imports: `database/sql`, `os`, `slices`. The module file already blank-imports
the SQLite driver (`kangal-implement-module` step 9).

```go
// exampleWriteDB creates a SQLite fixture with the real schema and rows, and
// closes it before the module reads it.
func exampleWriteDB(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open(%q) error = %v", path, err)
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close() // The Exec error is the one to report.
			t.Fatalf("Exec(%q) error = %v", stmt, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close(%q) error = %v", path, err)
	}
}

func TestExampleStreamEmitsDatabaseRows(t *testing.T) {
	dir := exampleTempDir(t)
	dbDir := filepath.Join(dir, "<relative/path/to/artifact>")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", dbDir, err)
	}
	dbPath := filepath.Join(dbDir, "<database_name>.db")
	exampleWriteDB(t, dbPath,
		`CREATE TABLE <table>(<col1> <type>, <col2> <type>)`,
		`INSERT INTO <table>(<col1>, <col2>) VALUES(<val1>, <val2>)`,
	)
	m := exampleModule{fixtureRoot: dir} // the module's ACQ-8 seam
	recs, err := exampleStreamRecords(t, m, newExampleRun(t, m))
	if err != nil {
		t.Fatalf("Stream(%s) error = %v", dbPath, err)
	}
	// Artifact records first, then exactly one terminal status (OUT-4).
	if got, want := exampleKinds(recs), []string{"<record_kind>", "collection_status"}; !slices.Equal(got, want) {
		t.Fatalf("Stream(%s) record kinds = %v, want %v", dbPath, got, want)
	}
	exampleVerifyRecord(t, dbPath, recs[0], dbPath, "<source field and meaning, OUT-2>")
	// Source columns keep their spelling under one Kangal-named key (FIELD).
	row, _ := recs[0].Data["<container>"].(map[string]any)
	if got, want := row["<col1>"], any(<val1>); got != want {
		t.Errorf("Stream(%s) <container>[%q] = %v, want %v", dbPath, "<col1>", got, want)
	}
}
```
