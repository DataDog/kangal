// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/types"
	"github.com/google/uuid"
)

const (
	maxEventBytes   = 920 << 10 // BOUNDS
	eventChunkBytes = 192 << 10 // BOUNDS
	maxHeaderBytes  = 4 << 10   // BOUNDS
)

// writeRecordLines splits large records into linked events. The chunks keep
// the full JSON record, including its header. The limit includes the newline.
func writeRecordLines(ctx context.Context, record types.Record, write func([]byte) error) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	encoded, err := record.JSONLine()
	if err != nil {
		return fmt.Errorf("encode output record: %w", err)
	}
	if len(encoded)+1 <= maxEventBytes {
		return write(encoded)
	}
	digest := sha1.Sum(encoded)
	hash := hex.EncodeToString(digest[:])
	id := uuid.NewString()
	count := (len(encoded) + eventChunkBytes - 1) / eventChunkBytes
	header := record
	header.Data = nil
	shortened := false
	for _, field := range []*string{&header.Module, &header.Category, &header.CollectionID, &header.Hostname, &header.Username, &header.EventTimeDesc, &header.SourcePath, &header.Tool, &header.ToolVersion, &header.LogLevel, &header.LogMessage} {
		if len(*field) > maxHeaderBytes {
			end := maxHeaderBytes
			for !utf8.ValidString((*field)[:end]) && end > 0 {
				end--
			}
			*field = (*field)[:end]
			shortened = true
		}
	}
	send := func(data map[string]any) error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if shortened {
			data["header_truncated"] = true
		}
		child := header
		child.Data = data
		line, err := child.JSONLine()
		if err != nil {
			return fmt.Errorf("encode output chunk: %w", err)
		}
		if len(line)+1 > maxEventBytes {
			return fmt.Errorf("output chunk is %d bytes, above %d bytes", len(line)+1, maxEventBytes)
		}
		return write(line)
	}
	if err := send(map[string]any{
		"record_kind": "evidence_manifest", "evidence_chunked": true, "evidence_id": id,
		"record_sha1": hash, "record_original_length": len(encoded), "record_chunk_count": count, "record_encoding": "json;base64",
	}); err != nil {
		return err
	}
	for offset := 0; offset < len(encoded); offset += eventChunkBytes {
		end := min(offset+eventChunkBytes, len(encoded))
		if err := send(map[string]any{
			"record_kind": "evidence_chunk", "evidence_chunked": true, "evidence_id": id,
			"record_sha1": hash, "record_original_length": len(encoded), "record_chunk_index": offset / eventChunkBytes,
			"record_chunk_count": count, "record_encoding": "json;base64",
			"record_base64": base64.StdEncoding.EncodeToString(encoded[offset:end]),
		}); err != nil {
			return err
		}
	}
	return nil
}
