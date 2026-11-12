# SQLite Databases

Template for [`kangal-implement-module`](../SKILL.md) step 9.
Load it only for a module that reads this source format.

Follow [ACQ-3](../../../references/kangal-module-conventions.md#acq-3-sqlite); `stageDownloads` in
[chrome/downloads.go](../../../../internal/modules/browser/chrome/downloads.go) is the
reference (not a cross-package API). Records carry `<file>_sha1` and
`<file>_original_length` for each staged file (ACQ-3). Then scan every column
dynamically; a BLOB and a NaN/±Inf `REAL` get stand-ins under the
[FIELD](../../../references/kangal-module-conventions.md#field-field-naming) stand-in rule.
Uses `database/sql`; the module file also blank-imports the driver
(`_ "modernc.org/sqlite"`, as in
[system/kernel_extensions.go](../../../../internal/modules/system/kernel_extensions.go)).

```go
// scanExampleRow reads every column of the current row under its source name
// (ACQ-3). values collects the row's <container>_values entries.
func scanExampleRow(rows *sql.Rows, values map[string]any) (map[string]any, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("read columns: %w", err)
	}
	cells := make([]any, len(columns))
	targets := make([]any, len(columns))
	for i := range cells {
		targets[i] = &cells[i]
	}
	if err := rows.Scan(targets...); err != nil {
		return nil, fmt.Errorf("scan row: %w", err)
	}
	row := make(map[string]any, len(columns))
	for i, column := range columns {
		row[column] = walkExampleValues(cells[i], "/"+examplePointerEscaper.Replace(column), values)
	}
	return row, nil
}
```
