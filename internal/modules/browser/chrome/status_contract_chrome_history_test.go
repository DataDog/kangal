// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestChromeHistoryStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := module{}
	statustest.Completed(t, "chrome_history", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeHistoryStatusSourceFailure(t *testing.T) {
	home := t.TempDir()
	broken := filepath.Join(writeChromeProfile(t, home, "Default", map[string]any{}), "History")
	writeFile(t, broken, "not a database")
	writeChromeProfile(t, home, "Profile 1", map[string]any{})
	useChromeHomes(t, home)

	failures := errorRecords(t, module{})
	if len(failures) != 1 || failures[0].SourcePath != broken || failures[0].Data["source"] != broken || !strings.HasPrefix(failures[0].Data["error"].(string), "query: ") {
		t.Fatalf("collection_error records = %v, want one query failure for %s", failures, broken)
	}
	status := collectStatus(t, module{})
	if status["partial"] != true || sourceErrorFor(status, broken) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, broken)
	}
	if status["artifacts_excluded"] != 1 || status["profiles_count"] != 2 || status["visits_emitted"] != 0 {
		t.Errorf("status counters = %v", status)
	}
}

func TestChromeHistorySidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	history := filepath.Join(profile, "History")
	writeFile(t, history, "not a database")
	target := filepath.Join(home, "elsewhere")
	writeFile(t, target, "journal")
	if err := os.Symlink(target, history+"-journal"); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	status := collectStatus(t, module{})
	issues, _ := status["source_issues"].([]map[string]any)
	var found bool
	for _, issue := range issues {
		found = found || (issue["kind"] == "sidecar_copy" && issue["path"] == history+"-journal")
	}
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || !found {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and a sidecar_copy issue", status)
	}
}
