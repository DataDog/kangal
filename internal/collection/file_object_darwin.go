// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package collection

import (
	"io/fs"
	"syscall"
)

// FileObjectFromInfo returns the file metadata object for info, the result
// of an Lstat, Fstatat or Fstat. source names that stat (one of the
// FileSource constants). A nil info gives a not_observed object. An info
// without a stat structure gives only mode, object type, size and
// modification time.
func FileObjectFromInfo(path, source string, info fs.FileInfo, options FileObjectOptions) map[string]any {
	if info == nil {
		return FileObjectNotObserved(path)
	}
	return FileObject(path, source, FilesystemMetadataFromInfo(source, info), options)
}

// FilesystemMetadataFromInfo returns the metadata of info. Every stat field
// is available when info carries a syscall.Stat_t; the Darwin write
// generation is never available from a stat.
func FilesystemMetadataFromInfo(source string, info fs.FileInfo) FilesystemMetadata {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return filesystemMetadataFromFileInfo(source, info)
	}
	identity := FileIdentity{
		Device: uint64(stat.Dev), Inode: stat.Ino, Generation: stat.Gen, Mode: uint32(stat.Mode),
		LinkCount: uint64(stat.Nlink), UID: stat.Uid, GID: stat.Gid, Size: stat.Size, Flags: stat.Flags,
		ATimeSec: stat.Atimespec.Sec, ATimeNsec: stat.Atimespec.Nsec,
		MTimeSec: stat.Mtimespec.Sec, MTimeNsec: stat.Mtimespec.Nsec,
		CTimeSec: stat.Ctimespec.Sec, CTimeNsec: stat.Ctimespec.Nsec,
		BTimeSec: stat.Birthtimespec.Sec, BTimeNsec: stat.Birthtimespec.Nsec,
	}
	available := filesystemMetadataAllFields &^ (FilesystemMetadataWriteGeneration | FilesystemMetadataObjectType)
	metadata, _ := NewFilesystemMetadata(source, identity, 0, 0, available)
	return metadata
}
