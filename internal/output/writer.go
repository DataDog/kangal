// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"io"

	"github.com/DataDog/kangal/internal/types"
)

// Writer is implemented by output backends.
type Writer interface {
	Write(context.Context, types.Record) error
	Close() error
}

// LogWriterProvider is optionally implemented by writers that can provide
// an io.Writer for sending debug logs.
type LogWriterProvider interface {
	LogWriter() io.Writer
}

// BufferedLogFlusher is optionally implemented by log writers that buffer
// logs until the connection is established.
type BufferedLogFlusher interface {
	Flush() error
}

// EarlyConnector is optionally implemented by writers that can establish
// their connection early (before the first write).
type EarlyConnector interface {
	Connect(ctx context.Context) error
}

// Config selects an output destination and controls file compression.
// NoCompression has no effect when TCPAddr is set.
type Config struct {
	OutPath       string
	TCPAddr       string
	NoCompression bool
}

// NewWriter returns the writer for the requested output destination. Records
// are always serialized as JSONL; only the destination varies. A non-empty
// TCPAddr streams uncompressed records to that endpoint. Otherwise records go
// to OutPath when it is set, and to a timestamped per-module directory when it
// is empty. File output is gzip-compressed unless NoCompression is true.
func NewWriter(config Config) (Writer, error) {
	if config.TCPAddr != "" {
		return newTCPWriter(config.TCPAddr)
	}
	compress := !config.NoCompression
	if config.OutPath == "" {
		return newMultiWriter(compress)
	}
	return newJSONWriter(config.OutPath, compress)
}
