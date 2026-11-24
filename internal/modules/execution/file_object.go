// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package execution

import (
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

// statFileFields are the file object fields that one stat structure gives.
// A stat has no Darwin write generation, and the object type comes from the
// type bits of the mode.
const statFileFields = collection.FilesystemMetadataDevice |
	collection.FilesystemMetadataInode |
	collection.FilesystemMetadataStatGeneration |
	collection.FilesystemMetadataAccessMask |
	collection.FilesystemMetadataMode |
	collection.FilesystemMetadataLinkCount |
	collection.FilesystemMetadataUID |
	collection.FilesystemMetadataGID |
	collection.FilesystemMetadataLogicalSize |
	collection.FilesystemMetadataFlags |
	collection.FilesystemMetadataAccessTime |
	collection.FilesystemMetadataModificationTime |
	collection.FilesystemMetadataChangeTime |
	collection.FilesystemMetadataBirthTime

// fileIdentityFromUnixStat returns the identity of one unix stat structure.
func fileIdentityFromUnixStat(stat unix.Stat_t) collection.FileIdentity {
	return collection.FileIdentity{
		Device: uint64(stat.Dev), Inode: stat.Ino, Generation: stat.Gen, Mode: uint32(stat.Mode), LinkCount: uint64(stat.Nlink),
		UID: stat.Uid, GID: stat.Gid, Size: stat.Size, Flags: stat.Flags,
		ATimeSec: stat.Atim.Sec, ATimeNsec: stat.Atim.Nsec, MTimeSec: stat.Mtim.Sec, MTimeNsec: stat.Mtim.Nsec,
		CTimeSec: stat.Ctim.Sec, CTimeNsec: stat.Ctim.Nsec, BTimeSec: stat.Btim.Sec, BTimeNsec: stat.Btim.Nsec,
	}
}

// fileObjectFromIdentity returns the shared file metadata object of an
// identity that one stat structure gave. source is the collection.FileSource
// constant of that stat.
func fileObjectFromIdentity(path, source string, identity collection.FileIdentity, options collection.FileObjectOptions) map[string]any {
	metadata, err := collection.NewFilesystemMetadata(source, identity, 0, 0, statFileFields)
	if err != nil {
		// The field set is fixed and valid, so this does not occur. Keep
		// the path and do not invent stat values.
		return collection.FileObjectNotObserved(path)
	}
	return collection.FileObject(path, source, metadata, options)
}
