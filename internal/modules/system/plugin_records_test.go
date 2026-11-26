// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// newPluginRecordStatus returns a Status that sends every record to fn.
func newPluginRecordStatus(fn func(types.Record) error) *collection.Status {
	return collection.NewStatus(collection.StatusEnvelope{Module: "plugin", Category: "system"}, fn)
}

func pluginTestReconstructData(t *testing.T, records []types.Record, parent types.Record) map[string]any {
	t.Helper()
	var raw []byte
	for _, record := range records {
		if record.Data["record_kind"] != "evidence_chunk" || record.Data["evidence_id"] != parent.Data["evidence_id"] {
			continue
		}
		part, err := base64.StdEncoding.DecodeString(record.Data["data_base64"].(string))
		if err != nil {
			t.Fatalf("decode data_base64 of chunk %v for evidence %v: %v", record.Data["chunk_index"], parent.Data["evidence_id"], err)
		}
		raw = append(raw, part...)
	}
	digest := sha256.Sum256(raw)
	if parent.Data["evidence_sha256"] != hex.EncodeToString(digest[:]) || parent.Data["evidence_bytes"] != len(raw) {
		t.Fatalf("parent evidence_sha256 = %v, want %v; evidence_bytes = %v, want %d", parent.Data["evidence_sha256"], hex.EncodeToString(digest[:]), parent.Data["evidence_bytes"], len(raw))
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPluginRecordChunksPreserveCompleteData(t *testing.T) {
	for _, kind := range []string{"raw", "decoded", "command"} {
		t.Run(kind, func(t *testing.T) {
			data := map[string]any{"record_kind": "bundle", "scope": "builtin", "evidence_partial": true}
			switch kind {
			case "raw":
				data["info_plist_raw"] = binaryDataMap(bytes.Repeat([]byte("malformed"), pluginPlistLimit/9))
			case "decoded":
				data["info_plist"] = map[string]any{"record_type": "source-native value", "record_kind": "source-native kind", "unknown": []any{strings.Repeat("<value>", pluginRecordLimit/4), map[string]any{"nested": "kept"}}}
			case "command":
				data["record_kind"] = "loaded_module_report"
				data["stdout"] = map[string]any{"text": strings.Repeat("module\n", pluginRecordLimit/3)}
			}
			record := types.Record{Module: "plugin", Category: "system", CollectionID: "chunk-test", SourcePath: "/Library/test.bundle", Data: data}
			original, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			var parent types.Record
			var restored []byte
			calls := 0
			st := newPluginRecordStatus(func(r types.Record) error {
				line, encodeErr := r.JSONLine()
				if encodeErr != nil {
					t.Errorf("kind %s: encode chunk record %d: %v", kind, calls, encodeErr)
				}
				if len(line) > pluginRecordLimit {
					t.Errorf("kind %s: chunk record %d encodes to %d bytes, want ≤ %d", kind, calls, len(line), pluginRecordLimit)
				}
				if r.CollectionID != record.CollectionID || r.SourcePath != record.SourcePath || r.Module != record.Module || r.Collected != record.Collected {
					t.Errorf("kind %s: chunk %d envelope: collection_id = %v, want %v; source_path = %v, want %v; module = %v, want %v; collected = %v, want %v", kind, calls, r.CollectionID, record.CollectionID, r.SourcePath, record.SourcePath, r.Module, record.Module, r.Collected, record.Collected)
				}
				var encoded struct {
					Data map[string]any `json:"data"`
				}
				if err := json.Unmarshal(line, &encoded); err != nil {
					t.Fatalf("decode emitted JSON: %v", err)
				}
				if _, exists := encoded.Data["record_type"]; exists {
					t.Fatal("emitted data contains legacy record_type")
				}
				if calls > 0 && (encoded.Data["record_kind"] != "evidence_chunk" || encoded.Data["original_record_kind"] != data["record_kind"]) {
					t.Fatalf("chunk discriminator = %v, original kind = %v; want evidence_chunk and %v", encoded.Data["record_kind"], encoded.Data["original_record_kind"], data["record_kind"])
				}
				if _, exists := encoded.Data["original_record_type"]; exists {
					t.Fatal("emitted data contains legacy original_record_type")
				}
				if calls == 0 {
					parent = r
					if r.Data["evidence_chunked"] != true || r.Data["record_kind"] != data["record_kind"] || r.Data["evidence_partial"] != true {
						t.Errorf("kind %s: parent evidence_chunked = %v, want true; record_kind = %v, want %v; evidence_partial = %v, want true", kind, r.Data["evidence_chunked"], r.Data["record_kind"], data["record_kind"], r.Data["evidence_partial"])
					}
				} else {
					if _, exists := r.Data["evidence_partial"]; exists {
						t.Errorf("kind %s: chunk %d has evidence_partial; only the parent has it", kind, calls)
					}
					if r.Data["chunk_index"] != calls-1 || r.Data["chunk_offset"] != len(restored) || r.Data["evidence_id"] != parent.Data["evidence_id"] {
						t.Errorf("kind %s: chunk %d: chunk_index = %v, want %d; chunk_offset = %v, want %d; evidence_id = %v, want %v", kind, calls, r.Data["chunk_index"], calls-1, r.Data["chunk_offset"], len(restored), r.Data["evidence_id"], parent.Data["evidence_id"])
					}
					part, decodeErr := base64.StdEncoding.DecodeString(r.Data["data_base64"].(string))
					if decodeErr != nil {
						t.Errorf("kind %s: decode chunk %d base64: %v", kind, calls, decodeErr)
					}
					if len(part) != r.Data["data_length"] || len(original) != r.Data["data_total_length"] {
						t.Errorf("kind %s: chunk %d: data_length = %v, want %d; data_total_length = %v, want %d", kind, calls, r.Data["data_length"], len(part), r.Data["data_total_length"], len(original))
					}
					restored = append(restored, part...)
				}
				calls++
				return nil
			})
			err = emitPluginRecord(t.Context(), st, record)
			chunks := calls - 1
			if err != nil || chunks < 2 {
				t.Errorf("kind %s: chunks = %d, callbacks = %d, err = %v; want chunks ≥ 2, no error", kind, chunks, calls, err)
			}
			if !bytes.Equal(original, restored) || parent.Data["evidence_bytes"] != len(original) || parent.Data["evidence_chunks"] != chunks {
				t.Errorf("kind %s: restored %d of %d bytes; evidence_bytes = %v, want %d; evidence_chunks = %v, want %d", kind, len(restored), len(original), parent.Data["evidence_bytes"], len(original), parent.Data["evidence_chunks"], chunks)
			}
			digest := sha256.Sum256(restored)
			if parent.Data["evidence_sha256"] != hex.EncodeToString(digest[:]) {
				t.Errorf("kind %s: evidence_sha256 = %v, want %v", kind, parent.Data["evidence_sha256"], hex.EncodeToString(digest[:]))
			}
		})
	}
}

func TestPluginRecordChunksStopOnFailureOrCancellation(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run(map[bool]string{false: "callback", true: "cancel"}[cancel], func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			callbackErr := errors.New("output failed")
			r := types.Record{Data: map[string]any{"record_kind": "bundle", "payload": strings.Repeat("x", 2*pluginRecordLimit)}}
			calls := 0
			st := newPluginRecordStatus(func(types.Record) error {
				calls++
				if calls == 2 && cancel {
					stop()
				}
				if calls == 3 && !cancel {
					return callbackErr
				}
				return nil
			})
			err := emitPluginRecord(ctx, st, r)
			if cancel {
				if calls != 2 || !errors.Is(err, context.Canceled) {
					t.Errorf("cancel case: calls = %d, want 2; err = %v, want context.Canceled", calls, err)
				}
			} else {
				var sinkErr *collection.SinkError
				if calls != 3 || !errors.As(err, &sinkErr) || !errors.Is(err, callbackErr) {
					t.Errorf("callback case: calls = %d, want 3; err = %v, want a *collection.SinkError that wraps %v", calls, err, callbackErr)
				}
			}
		})
	}
}

// A small record is emitted once also after cancellation, and the
// rejection of the production callback is returned.
func TestPluginRecordSmallRecordAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := types.Record{Data: map[string]any{"record_kind": "bundle", "scope": "builtin"}}
	calls := 0
	st := newPluginRecordStatus(func(record types.Record) error {
		calls++
		if record.Data["evidence_chunked"] != nil || record.Data["scope"] != "builtin" {
			t.Errorf("small record = %#v, want it unchanged", record.Data)
		}
		// The production callback rejects every emit after cancellation.
		return ctx.Err()
	})
	err := emitPluginRecord(ctx, st, r)
	if calls != 1 {
		t.Errorf("callback calls = %d, want one attempt", calls)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// A chunked record with incomplete evidence counts one time in
// evidence_partial_emitted, and the status is partial.
func TestPluginRecordChunkedPartialCountsOnce(t *testing.T) {
	var records []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: "plugin", Category: "system"}, func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	r := types.Record{Module: "plugin", Category: "system", Tool: "kangal", Data: map[string]any{"record_kind": "bundle", "evidence_partial": true, "payload": strings.Repeat("x", 2*pluginRecordLimit)}}
	if err := emitPluginRecord(t.Context(), st, r); err != nil {
		t.Fatalf("emitPluginRecord: %v", err)
	}
	if err := st.Finish(t.Context(), nil); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	status := records[len(records)-1].Data
	if len(records) < 4 || status[collection.EvidencePartialCounter] != 1 || status["partial"] != true {
		t.Fatalf("records = %d, evidence_partial_emitted = %v, partial = %v; want ≥ 4, 1, true", len(records), status[collection.EvidencePartialCounter], status["partial"])
	}
}
