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

func TestChromeCookiesStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := cookiesModule{}
	statustest.Completed(t, "chrome_cookies", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeCookiesStatusSourceFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	broken := filepath.Join(profile, "Cookies")
	writeFile(t, broken, "not a database")
	useChromeHomes(t, home)

	failures := errorRecords(t, cookiesModule{})
	if len(failures) != 1 || failures[0].SourcePath != broken || failures[0].Data["source"] != broken || !strings.HasPrefix(failures[0].Data["error"].(string), "query: ") {
		t.Fatalf("collection_error records = %v, want one query failure for %s", failures, broken)
	}
	status := collectStatus(t, cookiesModule{})
	if status["partial"] != true || sourceErrorFor(status, broken) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, broken)
	}
	// Extension Cookies and Safe Browsing Cookies are absent.
	if status["artifacts_excluded"] != 2 || status["profiles_excluded"] != 0 || status["profiles_count"] != 1 || status["cookies_emitted"] != 0 {
		t.Errorf("status counters = %v", status)
	}
}

func TestChromeCookiesSidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	cookies := filepath.Join(profile, "Cookies")
	writeFile(t, cookies, "not a database")
	target := filepath.Join(home, "elsewhere")
	writeFile(t, target, "wal")
	if err := os.Symlink(target, cookies+"-wal"); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	status := collectStatus(t, cookiesModule{})
	issues, _ := status["source_issues"].([]map[string]any)
	var found bool
	for _, issue := range issues {
		found = found || (issue["kind"] == "sidecar_copy" && issue["path"] == cookies+"-wal")
	}
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || !found {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and a sidecar_copy issue", status)
	}
}
