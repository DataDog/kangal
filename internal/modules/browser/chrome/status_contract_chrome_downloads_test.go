// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestChromeDownloadsStatusContract(t *testing.T) {
	m := downloadsModule{homes: []string{t.TempDir()}}
	statustest.Completed(t, "chrome_downloads", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeDownloadsStatusSourceErrors(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,1);`)
	status := collectStatus(t, m)
	errs, _ := status["source_errors"].(map[string]string)
	if status["partial"] != true || status["source_read_errors"] != 2 || errs[path] == "" {
		t.Errorf("status = %v, want partial, source_read_errors 2 and a source_errors entry for %s", status, path)
	}
}
