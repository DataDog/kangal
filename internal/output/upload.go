// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rs/zerolog/log"
)

// uploadPart sends part to uploader. It reads part.file, the file that
// Kangal wrote and kept open, never a file at the same path. It deletes the
// local file only after a verified upload, and only without keepLocal.
func uploadPart(uploader Uploader, part archivePart, keepLocal bool) error {
	// Close has no context, and Kangal does not handle signals; an
	// interrupt stops the process as for the other steps of Close.
	verified, err := uploader.Upload(context.Background(), part.file)
	if err != nil {
		return fmt.Errorf("uploading %s (kept): %w", part.path, err)
	}
	if keepLocal {
		return nil
	}
	if !verified {
		// Delete local evidence only when the remote copy is proved equal.
		log.Warn().Str("output_file", part.path).Msg("upload not verified; local file kept")
		return nil
	}
	if err := removePart(part); err != nil {
		return fmt.Errorf("upload succeeded; removing local file: %w", err)
	}
	log.Info().Str("output_file", part.path).Msg("local file deleted after upload")
	return nil
}

// removePart deletes part only when the path still names the file that
// Kangal wrote. part.file is still open, so no other file can have the same
// identity.
func removePart(part archivePart) error {
	info, err := os.Lstat(part.path)
	if err != nil {
		return err
	}
	if !part.is(info) {
		return fmt.Errorf("%s is not the file that Kangal created; not deleted", part.path)
	}
	// A swap between Lstat and Remove can still delete the replacement file.
	// macOS cannot unlink by descriptor; the uploaded copy is safe already.
	return os.Remove(part.path)
}

// uploadedFileWriter is a single-file (OutPath) writer that uploads the file
// when it closes. It keeps the file open from creation through the upload,
// for the same reason as archiveDir with keepOpen.
type uploadedFileWriter struct {
	*jsonWriter
	file      *os.File
	uploader  Uploader
	keepLocal bool
}

// keepOpen lets jsonWriter close its destination without closing the file.
type keepOpen struct{ io.Writer }

func (keepOpen) Close() error { return nil }

func newUploadedFileWriter(path string, compress bool, uploader Uploader, keepLocal bool) (*uploadedFileWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("create output file %s: %w", path, err)
	}
	jw, err := newJSONWriterTo(keepOpen{f}, compress)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return &uploadedFileWriter{jsonWriter: jw, file: f, uploader: uploader, keepLocal: keepLocal}, nil
}

// Close finishes the file, then uploads it. A file that did not finish
// cleanly is kept and not uploaded.
func (u *uploadedFileWriter) Close() error {
	defer u.file.Close()
	path := u.file.Name()
	if err := u.jsonWriter.Close(); err != nil {
		return errors.Join(err, fmt.Errorf("upload skipped; output kept at %s", path))
	}
	if err := u.file.Sync(); err != nil {
		return fmt.Errorf("upload skipped; output kept at %s: %w", path, err)
	}
	info, err := u.file.Stat()
	if err != nil {
		return fmt.Errorf("upload skipped; output kept at %s: %w", path, err)
	}
	return uploadPart(u.uploader, archivePart{path: path, info: info, file: u.file}, u.keepLocal)
}
