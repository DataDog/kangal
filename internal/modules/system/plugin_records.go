// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

const (
	pluginRecordLimit = 920 << 10
	pluginChunkBytes  = 192 << 10
)

// emitPluginRecord emits record through st and keeps each output record
// below the log intake limit. A large Data map goes completely into linked
// JSON byte chunks. st counts each chunk in chunks_emitted. The chunk parent
// keeps the evidence_partial value of record. After a callback error, the
// error is a *collection.SinkError.
func emitPluginRecord(ctx context.Context, st *collection.Status, record types.Record) error {
	chunks, _, err := emitPluginRecordLegacy(ctx, record, st.Emit)
	st.Add("chunks_emitted", chunks)
	return err
}

// emitPluginRecordLegacy keeps each output record below the log intake limit. Large
// Data maps are retained completely in linked JSON byte chunks. The return
// count covers successful chunk callbacks, not bundle or report records.
// On cancellation the module makes one best-effort status attempt; the
// production callback rejects post-cancel emits, so delivery is not guaranteed.
//
// Deprecated: use emitPluginRecord with a collection.Status. Remove this
// shim when the last caller moves.
func emitPluginRecordLegacy(ctx context.Context, record types.Record, emit func(types.Record) error) (chunks int, callbackFailed bool, err error) {
	encoded, err := record.JSONLine()
	if err != nil {
		return 0, false, fmt.Errorf("encode plugin evidence: %w", err)
	}
	if len(encoded) <= pluginRecordLimit {
		err := emit(record)
		return 0, err != nil, err
	}
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	data, err := json.Marshal(record.Data)
	if err != nil {
		return 0, false, fmt.Errorf("encode plugin evidence data: %w", err)
	}
	idHash, dataHash := sha256.Sum256(encoded), sha256.Sum256(data)
	id, digest := hex.EncodeToString(idHash[:]), hex.EncodeToString(dataHash[:])
	count := (len(data) + pluginChunkBytes - 1) / pluginChunkBytes
	kind, scope := record.Data["record_kind"], record.Data["scope"]
	parent := record
	parent.Data = map[string]any{
		"record_kind": kind, "scope": scope, "evidence_chunked": true,
		"evidence_id": id, "evidence_sha256": digest, "evidence_bytes": len(data),
		"evidence_chunks": count, "evidence_encoding": "json;base64",
	}
	// The parent keeps evidence_partial, so that st.Emit counts a chunked
	// record with incomplete evidence one time. The chunks do not have it.
	if partial, ok := record.Data["evidence_partial"]; ok {
		parent.Data["evidence_partial"] = partial
	}
	if failed, err := emitBoundedRecord(parent, emit); err != nil {
		return 0, failed, err
	}
	for offset := 0; offset < len(data); offset += pluginChunkBytes {
		if err := ctx.Err(); err != nil {
			return chunks, false, err
		}
		end := min(offset+pluginChunkBytes, len(data))
		child := record
		child.Data = map[string]any{
			"record_kind": "evidence_chunk", "original_record_kind": kind, "scope": scope,
			"evidence_id": id, "evidence_sha256": digest,
			"chunk_index": offset / pluginChunkBytes, "chunk_offset": offset, "chunk_count": count,
			"data_base64": base64.StdEncoding.EncodeToString(data[offset:end]),
			"data_length": end - offset, "data_total_length": len(data),
		}
		if failed, err := emitBoundedRecord(child, emit); err != nil {
			return chunks, failed, err
		}
		chunks++
	}
	return chunks, false, nil
}

func emitBoundedRecord(record types.Record, emit func(types.Record) error) (bool, error) {
	encoded, err := record.JSONLine()
	if err != nil {
		return false, fmt.Errorf("encode bounded plugin evidence: %w", err)
	}
	if len(encoded) > pluginRecordLimit {
		return false, fmt.Errorf("bounded plugin evidence is %d bytes, exceeds %d bytes", len(encoded), pluginRecordLimit)
	}
	err = emit(record)
	return err != nil, err
}
