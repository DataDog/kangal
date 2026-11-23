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
// error is a *collection.SinkError. A small record is emitted also when ctx
// is done; the production callback rejects it then.
func emitPluginRecord(ctx context.Context, st *collection.Status, record types.Record) (err error) {
	chunks := 0
	defer func() { st.Add("chunks_emitted", chunks) }()
	encoded, err := record.JSONLine()
	if err != nil {
		return fmt.Errorf("encode plugin evidence: %w", err)
	}
	if len(encoded) <= pluginRecordLimit {
		return st.Emit(record)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := json.Marshal(record.Data)
	if err != nil {
		return fmt.Errorf("encode plugin evidence data: %w", err)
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
	if err := emitBoundedRecord(st, parent); err != nil {
		return err
	}
	for offset := 0; offset < len(data); offset += pluginChunkBytes {
		if err := ctx.Err(); err != nil {
			return err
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
		if err := emitBoundedRecord(st, child); err != nil {
			return err
		}
		chunks++
	}
	return nil
}

// emitBoundedRecord emits one parent or chunk record through st. The record
// must encode within pluginRecordLimit.
func emitBoundedRecord(st *collection.Status, record types.Record) error {
	encoded, err := record.JSONLine()
	if err != nil {
		return fmt.Errorf("encode bounded plugin evidence: %w", err)
	}
	if len(encoded) > pluginRecordLimit {
		return fmt.Errorf("bounded plugin evidence is %d bytes, exceeds %d bytes", len(encoded), pluginRecordLimit)
	}
	return st.Emit(record)
}
