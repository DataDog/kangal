// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"io"
	"time"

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

// Config selects an output destination and controls file compression and the
// final archive. NoCompression has no effect when TCPAddr is set. NoArchive,
// SplitSize, Hostname and StartedAt apply only to the timestamped multi-file
// directory (OutPath and TCPAddr both empty).
type Config struct {
	OutPath       string
	TCPAddr       string
	NoCompression bool
	// NoArchive keeps the timestamped directory instead of packing it into
	// <dir>.tar when the writer closes.
	NoArchive bool
	// SplitSize, when above 0, cuts the archive into parts of this many bytes.
	SplitSize int64
	// Hostname gives the host part of the timestamped directory name. The
	// writer uses a file-safe form of it (see baseDirName). If no permitted
	// character remains, the name has no host part.
	Hostname string
	// StartedAt gives the timestamp of the directory name. If it is zero, the
	// writer uses the current time.
	StartedAt time.Time
}

// NewWriter returns the writer for the requested output destination. Records
// are always serialized as JSONL; only the destination varies. A non-empty
// TCPAddr streams uncompressed records to that endpoint. Otherwise records go
// to OutPath when it is set, and to a timestamped per-module directory when it
// is empty. File output is gzip-compressed unless NoCompression is true. On
// Close, the timestamped directory is packed into one uncompressed tar archive
// and removed, unless NoArchive is true.
func NewWriter(config Config) (Writer, error) {
	if config.TCPAddr != "" {
		return newTCPWriter(config.TCPAddr)
	}
	compress := !config.NoCompression
	if config.OutPath == "" {
		return newMultiWriter(config.Hostname, config.StartedAt, compress, !config.NoArchive, config.SplitSize)
	}
	return newJSONWriter(config.OutPath, compress)
}
