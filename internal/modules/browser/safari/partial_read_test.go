// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/types"
)

// TestPlistFailureKeepsBytesOfPartialRead checks that a read that stops
// after some bytes is a failed source, and that the record of the file
// keeps the bytes read with evidence_partial (R16).
func TestPlistFailureKeepsBytesOfPartialRead(t *testing.T) {
	var recs []types.Record
	r := newSafariRun(t.Context(), nil, downloadsModuleName, "h", func(rec types.Record) error {
		recs = append(recs, rec)
		return nil
	})
	readErr := &fs.PathError{Op: "read", Path: "/p", Err: errors.New("I/O error")}
	err := r.plistFailure("/p", browser.KeepReadBytes([]byte("<plist"), readErr), func(add func(map[string]any)) error {
		data := map[string]any{}
		add(data)
		return r.st.Emit(types.Record{Module: downloadsModuleName, Data: data})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("records = %v, want a collection_error and the file record", recs)
	}
	data := recs[1].Data
	if data["plist_base64"] != "PHBsaXN0" || data["plist_original_length"] != 6 || data["evidence_partial"] != true {
		t.Errorf("file record = %v, want the bytes read and evidence_partial", data)
	}
}
