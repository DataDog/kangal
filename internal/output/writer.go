// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"errors"
	"io"
	"os"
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

// Uploader sends one finished output file to remote storage. Upload reads f
// from offset 0 and does not close it. It returns a nil error only after the
// remote side accepted the whole file.
type Uploader interface {
	Upload(ctx context.Context, f *os.File) (UploadResult, error)
}

// UploadResult describes one upload that the remote side accepted.
type UploadResult struct {
	// SHA1 is the hex SHA-1 of the uploaded bytes.
	SHA1 string
	// Checksum is the checksum that Kangal computed for the uploaded bytes,
	// and RemoteChecksum is the checksum that the remote side returned. An
	// empty RemoteChecksum means that the remote side returned none.
	Checksum       string
	RemoteChecksum string
	// Verified reports whether the remote side also proved that it stored
	// the same bytes.
	Verified bool
}

// Outcome names one output file or directory that a writer finished, so the
// CLI can tell the user where the output is.
type Outcome struct {
	// Path is the output file or directory.
	Path string
	// Upload is set when the remote side accepted an upload of Path.
	Upload *UploadResult
	// Deleted reports that the writer deleted Path after a verified upload.
	Deleted bool
	// DeleteError is the reason why the writer did not delete Path after a
	// verified upload, for example because another file replaced it.
	DeleteError string
}

// OutcomeReporter is optionally implemented by writers that report output
// files, directories or uploads to the user. Call Outcomes after Close
// returns, not at the same time.
type OutcomeReporter interface {
	Outcomes() []Outcome
}

var (
	_ OutcomeReporter = (*multiWriter)(nil)
	_ OutcomeReporter = (*uploadedFileWriter)(nil)
)

// Config selects an output destination and controls file compression and the
// final archive. NoCompression has no effect when TCPAddr is set. NoArchive,
// SplitSize, Hostname and StartedAt apply only to the timestamped multi-file
// directory (OutPath and TCPAddr both empty). Uploader and KeepLocal apply to
// file output: the OutPath file, or the multi-file archive.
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
	// Uploader, when set, sends the finished output file to remote storage
	// when the writer closes: the OutPath file, or in the multi-file mode the
	// archive, which must be one file (SplitSize 0, NoArchive false).
	Uploader Uploader
	// KeepLocal keeps the uploaded file. Without it, the writer deletes the
	// file after a verified upload. A failed or unverified upload always
	// keeps it.
	KeepLocal bool
}

// NewWriter returns the writer for the requested output destination. Records
// are always serialized as JSONL; only the destination varies. A non-empty
// TCPAddr streams uncompressed records to that endpoint. Otherwise records go
// to OutPath when it is set, and to a timestamped per-module directory when it
// is empty. File output is gzip-compressed unless NoCompression is true. On
// Close, the timestamped directory is packed into one uncompressed tar archive
// and removed, unless NoArchive is true.
func NewWriter(config Config) (Writer, error) {
	if config.Uploader != nil && (config.TCPAddr != "" || (config.OutPath == "" && (config.NoArchive || config.SplitSize > 0))) {
		return nil, errors.New("upload needs one output file; it cannot be used with TCPAddr, or with NoArchive or SplitSize in the multi-file mode")
	}
	if config.TCPAddr != "" {
		return newTCPWriter(config.TCPAddr)
	}
	compress := !config.NoCompression
	if config.OutPath == "" {
		mw, err := newMultiWriter(config.Hostname, config.StartedAt, compress, !config.NoArchive, config.SplitSize)
		if err != nil {
			return nil, err
		}
		mw.uploader = config.Uploader
		mw.keepLocal = config.KeepLocal
		return mw, nil
	}
	if config.Uploader != nil {
		return newUploadedFileWriter(config.OutPath, compress, config.Uploader, config.KeepLocal)
	}
	return newJSONWriter(config.OutPath, compress)
}
