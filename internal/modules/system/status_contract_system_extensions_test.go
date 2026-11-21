// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestStatusContract_SystemExtensions(t *testing.T) {
	m := systemExtensionsModule{}
	t.Run("completed", func(t *testing.T) {
		setRoots(t, t.TempDir())
		st := statustest.Completed(t, "system_extensions", m, newSystemTestRun(m, systemExtensionsTestHandles))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		setRoots(t, t.TempDir())
		statustest.SinkFailure(t, m, newSystemTestRun(m, systemExtensionsTestHandles), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		setRoots(t, t.TempDir())
		statustest.Cancelled(t, m, newSystemTestRun(m, systemExtensionsTestHandles))
		statustest.RejectAfterCancel(t, m, newSystemTestRun(m, systemExtensionsTestHandles))
	})
}

// TestSystemExtensionsUnreadableDatabaseIsFailedSource checks that a db.plist
// that cannot be read (no bytes kept) is a failed source with one
// collection_error record, and that no database_file record is written.
func TestSystemExtensionsUnreadableDatabaseIsFailedSource(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 0000 does not block file reads")
	}
	root := t.TempDir()
	dbPath := filepath.Join(root, systemExtensionsDBFile)
	if err := os.WriteFile(dbPath, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	recs := collectExtensions(t, root)
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if got := recordsOfKind(recs, systemExtensionKindFile); len(got) != 0 {
		t.Errorf("database_file records = %v, want none when no bytes are read", got)
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["path"] != dbPath {
		t.Fatalf("collection_error records = %v, want one for %s", errRecs, dbPath)
	}
	if msg, _ := errRecs[0].Data["error"].(string); !strings.HasPrefix(msg, "read: ") {
		t.Errorf("error = %q, want the read stage", msg)
	}
	st := recs[len(recs)-1]
	if st.Data["build_errors"] != 1 || st.Data["partial"] != true {
		t.Errorf("build_errors/partial = %v/%v, want 1/true", st.Data["build_errors"], st.Data["partial"])
	}
}
