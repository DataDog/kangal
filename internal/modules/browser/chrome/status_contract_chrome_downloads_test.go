// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestChromeDownloadsStatusContract(t *testing.T) {
	// t.TempDir is below the /var symlink; the module does not follow it.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := downloadsModule{homes: []string{home}}
	rec := statustest.Completed(t, "chrome_downloads", m, newTestCollectionRun(t, m))
	if rec.Data["partial"] != false || rec.Data["records_emitted"] != 0 {
		t.Errorf("status = %v, want an empty run that is not partial", rec.Data)
	}
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeDownloadsStatusSourceErrors(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,1);`)
	status := collectStatus(t, m)
	// The two companion tables are absent: two schema issues, no source error.
	if status["partial"] != true || status["source_issue_count"] != 2 || status["source_errors"] != nil || status["downloads_emitted"] != 1 {
		t.Errorf("status = %v, want partial, source_issue_count 2 and no source_errors", status)
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 2 || issues[0]["kind"] != "unsupported_schema" || issues[0]["path"] != path {
		t.Errorf("source_issues = %v, want two unsupported_schema issues for %s", issues, path)
	}
}

func TestChromeDownloadsStatusSourceFailure(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
	writeFile(t, path, "not a database")
	failures := errorRecords(t, m)
	if len(failures) != 1 || failures[0].Data["source"] != path || !strings.HasPrefix(failures[0].Data["error"].(string), "sqlite_integrity: ") {
		t.Fatalf("collection_error records = %v, want one sqlite_integrity failure for %s", failures, path)
	}
	status := collectStatus(t, m)
	if status["partial"] != true || sourceErrorFor(status, path) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, path)
	}
}
