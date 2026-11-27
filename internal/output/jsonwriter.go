// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/DataDog/kangal/internal/types"
)

// jsonBufferSize batches NDJSON records to avoid a write syscall per record
// while bounding the data held in userspace until the next flush.
const jsonBufferSize = 64 * 1024

// jsonCompressionLevel favors collection throughput and bounded endpoint CPU.
// JSON's repeated field names still provide useful compression at this level.
const jsonCompressionLevel = gzip.BestSpeed

type jsonWriter struct {
	mu                      sync.Mutex
	w                       *bufio.Writer
	compressor              *gzip.Writer
	compressed              *bufio.Writer // batches gzip output for out; nil without compression
	compressionErr          error         // Terminal member-close failure; reject later writes.
	compressorDirty         bool
	compressedMemberWritten bool
	out                     io.WriteCloser
}

var _ Writer = (*jsonWriter)(nil)

func newJSONWriter(path string, compress bool) (*jsonWriter, error) {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("create output file %s: %w", path, err)
	}
	return newJSONWriterTo(out, compress)
}

// newJSONWriterTo writes records to out. Close closes out.
func newJSONWriterTo(out io.WriteCloser, compress bool) (*jsonWriter, error) {
	var destination io.Writer = out
	var compressor *gzip.Writer
	var compressed *bufio.Writer
	if compress {
		// Gzip writes small blocks; the lower buffer batches them into out.
		compressed = bufio.NewWriterSize(out, jsonBufferSize)
		var err error
		compressor, err = gzip.NewWriterLevel(compressed, jsonCompressionLevel)
		if err != nil {
			return nil, errors.Join(err, out.Close())
		}
		destination = compressor
	}

	return &jsonWriter{
		w:          bufio.NewWriterSize(destination, jsonBufferSize),
		compressor: compressor,
		compressed: compressed,
		out:        out,
	}, nil
}

func (j *jsonWriter) Write(ctx context.Context, r types.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.compressionErr != nil {
		return j.compressionErr
	}
	// Set this before the write because a large record can flush the buffer
	// and send bytes to the compressor before the write returns.
	if j.compressor != nil {
		j.compressorDirty = true
	}
	return writeRecordLines(ctx, r, func(line []byte) error {
		if _, err := j.w.Write(line); err != nil {
			return err
		}
		return j.w.WriteByte('\n')
	})
}

func (j *jsonWriter) Flush() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.compressionErr != nil {
		return j.compressionErr
	}

	bufferErr := j.w.Flush()
	if j.compressor == nil || !j.compressorDirty {
		return bufferErr
	}

	compressionErr := j.closeMember()
	j.compressionErr = compressionErr
	if compressionErr == nil {
		j.compressorDirty = false
		j.compressedMemberWritten = true
		// Reset starts another RFC 1952 member on the next write. Standard gzip
		// readers concatenate members, and every explicit flush point remains
		// a complete, recoverable stream. Reset after every clean compressor
		// close so its state does not depend on the buffer's error state.
		j.compressor.Reset(j.compressed)
	}
	return errors.Join(bufferErr, compressionErr)
}

// closeMember ends the current gzip member and writes it to out. A failed
// compressor close writes nothing more.
func (j *jsonWriter) closeMember() error {
	if err := j.compressor.Close(); err != nil {
		return err
	}
	return j.compressed.Flush()
}

func (j *jsonWriter) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	var bufferErr error
	compressionErr := j.compressionErr
	if compressionErr == nil {
		bufferErr = j.w.Flush()
	}
	// A compressed destination must remain a valid gzip stream even when no
	// records were written.
	if compressionErr == nil && j.compressor != nil && (j.compressorDirty || !j.compressedMemberWritten) {
		compressionErr = j.closeMember()
		if compressionErr == nil {
			j.compressorDirty = false
			j.compressedMemberWritten = true
		}
	}
	j.compressionErr = compressionErr
	var outputErr error
	if j.out != nil {
		outputErr = j.out.Close()
	}
	return errors.Join(bufferErr, compressionErr, outputErr)
}
