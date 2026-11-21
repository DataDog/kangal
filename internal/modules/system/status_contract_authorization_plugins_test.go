// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func TestStatusContract_AuthorizationPlugins(t *testing.T) {
	m := authPluginsModule{}
	t.Run("completed", func(t *testing.T) {
		useFixtureDirs(t)
		st := statustest.Completed(t, "authorization_plugins", m, newSystemTestRun(m, defaultAuthHandles()))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		useFixtureDirs(t)
		statustest.SinkFailure(t, m, newSystemTestRun(m, defaultAuthHandles()), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		useFixtureDirs(t)
		statustest.Cancelled(t, m, newSystemTestRun(m, defaultAuthHandles()))
		statustest.RejectAfterCancel(t, m, newSystemTestRun(m, defaultAuthHandles()))
	})
}

// useAuthTestStatus gives w a status whose callback appends to records.
func useAuthTestStatus(w *authPluginsWalk, records *[]types.Record) {
	w.st = collection.NewStatus(collection.StatusEnvelope{Module: authModuleName, Category: authPluginsCategory},
		func(r types.Record) error {
			*records = append(*records, r)
			return nil
		})
	w.fn = w.st.Emit
}

// finishAuthTestStatus writes the module fields and the status record of w.
func finishAuthTestStatus(t *testing.T, w *authPluginsWalk) {
	t.Helper()
	w.addStatus()
	if err := w.st.Finish(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
}

// authSourceError returns the source_errors text of source.
func authSourceError(status types.Record, source string) string {
	errs, _ := status.Data["source_errors"].(map[string]string)
	return errs[source]
}

// authPartialRows returns the data of each partial_mapping_row record. ok is
// true when there is at least one.
func authPartialRows(records []types.Record) (rows []map[string]any, ok bool) {
	for _, rec := range recordsOfKind(records, authPartialRowKind) {
		rows = append(rows, rec.Data)
	}
	return rows, len(rows) > 0
}
