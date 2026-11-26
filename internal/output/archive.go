// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// maxArchiveParts bounds split archives to three-digit suffixes so that a
// shell glob (`cat <dir>.tar.*`) joins the parts in the correct order.
const maxArchiveParts = 999

// archivePart is one archive file and its identity when archiveDir finished
// it. With keepOpen, file stays open for reading: an upload reads the file
// that archiveDir wrote, and while it is open the file system cannot give its
// identity to another file. Later steps compare the identity, so they do not
// delete a file that another process put at the same path.
type archivePart struct {
	path string
	info fs.FileInfo
	file *os.File // open only with keepOpen; the caller closes it
}

// closeArchiveParts closes the files that archiveDir kept open.
func closeArchiveParts(parts []archivePart) {
	for _, part := range parts {
		if part.file != nil {
			_ = part.file.Close()
		}
	}
}

// is reports whether info describes the same file, with the same size.
func (p archivePart) is(info fs.FileInfo) bool {
	return os.SameFile(info, p.info) && info.Size() == p.info.Size()
}

// archiveDir packs dir into one uncompressed tar archive next to it, then
// removes dir. The member files are already compressed (or are plain by
// request), so the archive only bundles them into one file for upload.
//
// When splitSize is 0, the archive is <dir>.tar. Otherwise the tar stream is
// cut into parts of exactly splitSize bytes (the last part can be smaller),
// named <dir>.tar.001, <dir>.tar.002, and so on. `cat <dir>.tar.* | tar -x`
// restores dir.
//
// Member names are relative to the parent of dir, so extraction recreates
// dir itself. If any step before the archive is complete fails, archiveDir
// removes the partial archive files and keeps dir. If only the removal of dir
// fails, the archive is complete and archiveDir returns its parts with the
// error. With keepOpen, the returned parts hold open files (see archivePart).
func archiveDir(dir string, splitSize int64, keepOpen bool) ([]archivePart, error) {
	if splitSize < 0 {
		return nil, fmt.Errorf("archive %s: split size %d is negative", dir, splitSize)
	}
	dir = filepath.Clean(dir)
	dest := &partWriter{base: dir + ".tar", splitSize: splitSize, keepOpen: keepOpen}
	if err := writeArchive(dest, dir); err != nil {
		return nil, errors.Join(fmt.Errorf("archive %s: %w", dir, err), dest.abort())
	}

	parts := dest.parts
	if err := os.RemoveAll(dir); err != nil {
		// The archive is complete; report the leftover directory but keep
		// the archive, because it holds the same evidence.
		return parts, fmt.Errorf("archive %s: remove source directory after archiving: %w", dir, err)
	}
	return parts, nil
}

// writeArchive writes the complete tar stream for dir to dest and closes dest.
func writeArchive(dest *partWriter, dir string) error {
	tw := tar.NewWriter(dest)
	if err := writeTarTree(tw, dir); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("finish tar stream: %w", err)
	}
	if err := dest.Close(); err != nil {
		return err
	}
	// File syncs do not make the new directory entries durable. Sync the
	// parent directory too, because the source directory is removed next.
	return syncDir(filepath.Dir(dest.base))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open archive directory for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("sync archive directory %s: %w", dir, err)
	}
	return nil
}

// writeTarTree writes dir and everything under it to tw in lexical order.
// Only directories and regular files are expected in Kangal output; any other
// entry type fails the archive instead of being dropped silently.
func writeTarTree(tw *tar.Writer, dir string) error {
	parent := filepath.Dir(dir)
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("%s: unsupported file type %s", path, info.Mode().Type())
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return fmt.Errorf("%s: build tar header: %w", path, err)
		}
		rel, err := filepath.Rel(parent, path)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			header.Name += "/"
		}
		if err := tw.WriteHeader(header); err != nil {
			return fmt.Errorf("%s: write tar header: %w", path, err)
		}
		if info.IsDir() {
			return nil
		}
		return copyFileToTar(tw, path)
	})
}

// copyFileToTar copies one member's content. tar.Writer rejects content that
// is longer or shorter than the header size, so a file that changed after its
// header was written fails the archive.
func copyFileToTar(tw *tar.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(tw, f)
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("%s: copy into tar: %w", path, copyErr)
	}
	return closeErr
}

// partWriter writes a byte stream to one file, or, when splitSize is above 0,
// to numbered parts of splitSize bytes each. Parts are opened only when there
// are bytes to write, so a stream that ends on a part boundary does not leave
// an empty last part. Files are created exclusively with mode 0600 and synced
// before they are closed, because the source directory is removed after the
// archive is complete. writeArchive then syncs the parent directory.
type partWriter struct {
	base      string
	splitSize int64
	current   *os.File
	written   int64         // bytes in the current part
	parts     []archivePart // closeCurrent sets each info with the final size
	keepOpen  bool          // keep finished parts open for reading
}

func (p *partWriter) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		if p.current == nil || (p.splitSize > 0 && p.written == p.splitSize) {
			if err := p.nextPart(); err != nil {
				return total, err
			}
		}
		chunk := b
		if p.splitSize > 0 {
			if room := p.splitSize - p.written; int64(len(chunk)) > room {
				chunk = chunk[:room]
			}
		}
		n, err := p.current.Write(chunk)
		total += n
		p.written += int64(n)
		b = b[n:]
		if err != nil {
			return total, fmt.Errorf("write %s: %w", p.current.Name(), err)
		}
	}
	return total, nil
}

func (p *partWriter) nextPart() error {
	if err := p.closeCurrent(); err != nil {
		return err
	}
	path := p.base
	if p.splitSize > 0 {
		if len(p.parts) == maxArchiveParts {
			return fmt.Errorf("split size %d bytes needs more than %d parts; use a larger split size", p.splitSize, maxArchiveParts)
		}
		path = fmt.Sprintf("%s.%03d", p.base, len(p.parts)+1)
	}
	mode := os.O_WRONLY
	if p.keepOpen {
		mode = os.O_RDWR
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|mode, 0600)
	if err != nil {
		return fmt.Errorf("create archive file: %w", err)
	}
	p.current = f
	p.written = 0
	p.parts = append(p.parts, archivePart{path: path})
	return nil
}

func (p *partWriter) closeCurrent() error {
	if p.current == nil {
		return nil
	}
	f := p.current
	p.current = nil
	syncErr := f.Sync()
	// Record the identity with the final size of the part.
	info, statErr := f.Stat()
	part := &p.parts[len(p.parts)-1]
	part.info = info
	var closeErr error
	if p.keepOpen && syncErr == nil && statErr == nil {
		part.file = f
	} else {
		closeErr = f.Close()
	}
	if err := errors.Join(syncErr, statErr, closeErr); err != nil {
		return fmt.Errorf("finish %s: %w", f.Name(), err)
	}
	return nil
}

// Close finishes the last part. A stream with no bytes still creates the
// unsplit archive file, so the caller always gets at least one path.
func (p *partWriter) Close() error {
	if len(p.parts) == 0 {
		if err := p.nextPart(); err != nil {
			return err
		}
	}
	return p.closeCurrent()
}

// abort closes and removes every file that this writer created.
func (p *partWriter) abort() error {
	var errs error
	if p.current != nil {
		errs = errors.Join(errs, p.current.Close())
		p.current = nil
	}
	closeArchiveParts(p.parts)
	for _, part := range p.parts {
		if err := os.Remove(part.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = errors.Join(errs, fmt.Errorf("remove partial archive: %w", err))
		}
	}
	p.parts = nil
	return errs
}
