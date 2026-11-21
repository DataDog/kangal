// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func TestStatusContract_KernelExtensions(t *testing.T) {
	m := kextModule{}
	t.Run("completed", func(t *testing.T) {
		silenceExternalCmds(t)
		st := statustest.Completed(t, "kernel_extensions", m, newSystemTestRun(m, kernelExtensionsTestHandles))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		silenceExternalCmds(t)
		statustest.SinkFailure(t, m, newSystemTestRun(m, kernelExtensionsTestHandles), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		silenceExternalCmds(t)
		statustest.Cancelled(t, m, newSystemTestRun(m, kernelExtensionsTestHandles))
		statustest.RejectAfterCancel(t, m, newSystemTestRun(m, kernelExtensionsTestHandles))
	})
}

// TestKernelExtensionsUnreadableDirectoryIsFailedSource checks that a scan
// directory that cannot be read gives a source error and a collection_error
// record. An absent directory is only excluded.
func TestKernelExtensionsUnreadableDirectoryIsFailedSource(t *testing.T) {
	silenceExternalCmds(t)
	notDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "absent")
	setKextScanDirs(t, []string{notDir, absent})

	recs, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream = %v, want nil", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["path"] != notDir {
		t.Fatalf("collection_error records = %v, want one for %s", errRecs, notDir)
	}
	st := recs[len(recs)-1]
	if errs, _ := st.Data["source_errors"].(map[string]string); errs[notDir] == "" {
		t.Errorf("source_errors = %#v, want an entry for %s", st.Data["source_errors"], notDir)
	}
	if got := st.Data["directories_excluded"]; got != 1 {
		t.Errorf("directories_excluded = %v, want 1", got)
	}
	if st.Data["partial"] != true {
		t.Errorf("partial = %v, want true", st.Data["partial"])
	}
}

// TestKernelExtensionsPolicyDatabaseFailureIsFailedSource checks that a
// KextPolicy database that cannot be queried gives one collection_error
// record for each failed table and a source error under the database path.
func TestKernelExtensionsPolicyDatabaseFailureIsFailedSource(t *testing.T) {
	silenceExternalCmds(t)
	db := filepath.Join(t.TempDir(), "KextPolicy")
	if err := os.WriteFile(db, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	injectKextPolicyDB(t, db)
	setKextScanDirs(t, []string{t.TempDir()})

	recs, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream = %v, want nil", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 2 {
		t.Fatalf("collection_error records = %v, want one for each KextPolicy table", errRecs)
	}
	for i, prefix := range []string{"kext_policy: ", "kext_policy_mdm: "} {
		rec := errRecs[i]
		if rec.Data["source"] != db || rec.Data["path"] != db || !strings.HasPrefix(fmt.Sprint(rec.Data["error"]), prefix) {
			t.Errorf("collection_error %d = %v, want source and path %s and an error that starts with %q", i, rec.Data, db, prefix)
		}
	}
	st := recs[len(recs)-1]
	if errs, _ := st.Data["source_errors"].(map[string]string); errs[db] == "" {
		t.Errorf("source_errors = %#v, want an entry for %s", st.Data["source_errors"], db)
	}
	if st.Data["partial"] != true {
		t.Errorf("partial = %v, want true", st.Data["partial"])
	}
}

// TestKernelExtensionsStatPlaceholderIsEvidencePartial checks that the
// placeholder record of a kext bundle that cannot be examined says that its
// evidence is partial.
func TestKernelExtensionsStatPlaceholderIsEvidencePartial(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "com.example.Gone.kext")
	var got []types.Record
	called, err := emitKextRecord(t.Context(), missing, missing, nil, kextCollectCtx{}, func(rec types.Record) error {
		got = append(got, rec)
		return nil
	})
	if err != nil || !called {
		t.Fatalf("emitKextRecord = (%v, %v), want (true, nil)", called, err)
	}
	if len(got) != 1 {
		t.Fatalf("records = %d, want 1", len(got))
	}
	if got[0].Data["stat_error"] == nil || got[0].Data["evidence_partial"] != true {
		t.Errorf("placeholder data = %v, want stat_error and evidence_partial true", got[0].Data)
	}
}
