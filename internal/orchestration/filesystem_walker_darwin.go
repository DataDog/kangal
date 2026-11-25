// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

const (
	filesystemBulkBufferBytes            = 64 << 10
	filesystemBulkFixedBytes             = 148
	filesystemBulkFallbackMetadataSource = "getattrlistbulk+fstatat"

	filesystemAttrDirLinkCount    = 0x00000001
	filesystemAttrDirDataLength   = 0x00000020
	filesystemAttrDirMountStatus  = 0x00000004
	filesystemDirectoryMountPoint = 0x00000001
	filesystemFlagFirmlink        = 0x00800000

	filesystemVnodeNone      = 0
	filesystemVnodeRegular   = 1
	filesystemVnodeDirectory = 2
	filesystemVnodeBlock     = 3
	filesystemVnodeCharacter = 4
	filesystemVnodeSymlink   = 5
	filesystemVnodeSocket    = 6
	filesystemVnodeFIFO      = 7
)

const filesystemBulkCommonAttributes = unix.ATTR_CMN_RETURNED_ATTRS |
	unix.ATTR_CMN_ERROR |
	unix.ATTR_CMN_NAME |
	unix.ATTR_CMN_DEVID |
	unix.ATTR_CMN_OBJTYPE |
	unix.ATTR_CMN_CRTIME |
	unix.ATTR_CMN_MODTIME |
	unix.ATTR_CMN_CHGTIME |
	unix.ATTR_CMN_ACCTIME |
	unix.ATTR_CMN_OWNERID |
	unix.ATTR_CMN_GRPID |
	unix.ATTR_CMN_ACCESSMASK |
	unix.ATTR_CMN_FLAGS |
	unix.ATTR_CMN_GEN_COUNT |
	unix.ATTR_CMN_FILEID

const (
	filesystemBulkDirectoryAttributes = filesystemAttrDirLinkCount | filesystemAttrDirMountStatus | filesystemAttrDirDataLength
	filesystemBulkFileAttributes      = unix.ATTR_FILE_LINKCOUNT | unix.ATTR_FILE_DATALENGTH
	filesystemBulkOptions             = unix.FSOPT_PACK_INVAL_ATTRS | unix.FSOPT_ATTR_CMN_EXTENDED | unix.FSOPT_RETURN_REALDEV
)

type filesystemBulkDirEntry struct {
	// Traversal identity is separate from the unchanged bulk evidence. Firmlinks
	// and mount points describe the underlying entry in a bulk listing, but an
	// open reaches their target. Only these transitions need a discovery stat.
	transition       bool
	targetIdentity   *filesystemDirectoryID
	name             string
	entryType        fs.FileMode
	metadata         collection.FilesystemMetadata
	observationError string
}

func (e filesystemBulkDirEntry) Name() string               { return e.name }
func (e filesystemBulkDirEntry) IsDir() bool                { return e.entryType.IsDir() }
func (e filesystemBulkDirEntry) Type() fs.FileMode          { return e.entryType.Type() }
func (e filesystemBulkDirEntry) Info() (fs.FileInfo, error) { return nil, errors.ErrUnsupported }

func (e filesystemBulkDirEntry) filesystemMetadata() collection.FilesystemMetadata {
	return e.metadata
}

func (e filesystemBulkDirEntry) filesystemObservationError() string {
	return e.observationError
}

type filesystemBulkReader func(
	directoryFD int,
	commonAttributes uint32,
	directoryAttributes uint32,
	fileAttributes uint32,
	buffer []byte,
	options uint64,
) (int, error)

// filesystemBulkFramingError means the current syscall batch cannot be framed
// past recordIndex. A successful getattrlistbulk call already advanced the
// directory offset, so the caller can report this batch loss and request the
// next batch. It must not try to recover later records from the same buffer.
type filesystemBulkFramingError struct {
	recordIndex int
	err         error
}

func (e *filesystemBulkFramingError) Error() string {
	return fmt.Sprintf("record %d %v", e.recordIndex, e.err)
}

func (e *filesystemBulkFramingError) Unwrap() error { return e.err }

func newFilesystemBulkFramingError(recordIndex int, format string, args ...any) error {
	return &filesystemBulkFramingError{
		recordIndex: recordIndex,
		err:         fmt.Errorf(format, args...),
	}
}

// filesystemClassificationError marks an entry-level failure that prevented
// the walker from deciding whether it can descend. The entry still carries all
// valid bulk metadata and must be delivered exactly once as partial evidence.
type filesystemClassificationError struct{ err error }

func (e *filesystemClassificationError) Error() string { return e.err.Error() }
func (e *filesystemClassificationError) Unwrap() error { return e.err }

func closeFilesystemDirectory(fd int, path string) error {
	// Never retry close: Darwin releases the descriptor before close returns
	// EINTR.
	if err := unix.Close(fd); err != nil && err != unix.EINTR {
		return fmt.Errorf("close filesystem directory %q: %w", path, err)
	}
	return nil
}

// classifyFilesystemBulkEntry uses the open parent descriptor only when the
// bulk result cannot classify an entry. AT_SYMLINK_NOFOLLOW keeps this
// discovery fallback on the directory entry itself.
func classifyFilesystemBulkEntry(ctx context.Context, directoryFD int, entry filesystemBulkDirEntry) (filesystemBulkDirEntry, error) {
	// A native transition marker itself identifies a directory. Its target is
	// observed separately, only if a selected interest can descend into it.
	if entry.transition {
		entry.entryType = fs.ModeDir
		return entry, nil
	}
	objectType, objectTypeAvailable := entry.metadata.ObjectType()
	if objectTypeAvailable && filesystemUnixTypeFromVnode(objectType) != 0 {
		return entry, nil
	}
	if !objectTypeAvailable && entry.IsDir() {
		// The returned directory attribute group supplied an unambiguous
		// classification without an object-type value.
		return entry, nil
	}

	var stat unix.Stat_t
	if err := filesystemFstatat(ctx, directoryFD, entry.Name(), &stat); err != nil {
		classificationErr := fmt.Errorf("fstatat entry classification for %q: %w", entry.Name(), err)
		return filesystemBulkEntryClassificationError(entry, classificationErr)
	}
	if err := validateFilesystemEntryIdentity(entry, stat, "fstatat"); err != nil {
		classificationErr := fmt.Errorf("fstatat entry classification for %q: %w", entry.Name(), err)
		return filesystemBulkEntryClassificationError(entry, classificationErr)
	}
	entryType := filesystemModeFromUnix(stat.Mode)
	metadata, err := filesystemMetadataWithFstatatClassification(entry.metadata, stat)
	if err != nil {
		metadataErr := fmt.Errorf("create fstatat-classified metadata for %q: %w", entry.Name(), err)
		return filesystemBulkEntryClassificationError(entry, metadataErr)
	}
	entry.entryType = entryType
	entry.metadata = metadata
	return entry, nil
}

func filesystemBulkEntryClassificationError(
	entry filesystemBulkDirEntry,
	classificationErr error,
) (filesystemBulkDirEntry, error) {
	reportedErr := classificationErr
	if entry.observationError != "" {
		reportedErr = fmt.Errorf("%s; %w", entry.observationError, classificationErr)
	}
	entry.observationError = joinFilesystemObservationError(
		entry.observationError,
		classificationErr.Error(),
	)
	return entry, &filesystemClassificationError{err: reportedErr}
}

func validateFilesystemBulkIdentity(metadata collection.FilesystemMetadata, stat unix.Stat_t, operation string) error {
	identity := metadata.Identity()
	if !metadata.Has(collection.FilesystemMetadataInode) {
		return fmt.Errorf("entry identity cannot be validated between getattrlistbulk and %s: bulk inode unavailable", operation)
	}
	if identity.Inode != stat.Ino {
		return fmt.Errorf(
			"entry identity changed between getattrlistbulk and %s: inode changed from %d to %d",
			operation,
			identity.Inode,
			stat.Ino,
		)
	}
	// getattrlistbulk uses FSOPT_RETURN_REALDEV, so its ATTR_CMN_DEVID is the
	// physical backing-volume device. fstatat can return the logical APFS
	// volume-group device in stat.st_dev. Those raw values are not comparable.
	// Keep the bulk device as evidence and use the inode, observed through the
	// same open parent directory, as the comparable fallback identity.
	return nil
}

// filesystemMetadataWithFstatatClassification preserves every valid bulk
// value and adds the type information recovered by the classification
// fallback. The combined source keeps the two observations explicit.
func filesystemMetadataWithFstatatClassification(
	metadata collection.FilesystemMetadata,
	stat unix.Stat_t,
) (collection.FilesystemMetadata, error) {
	objectType := filesystemVnodeFromUnixMode(stat.Mode)
	if objectType == filesystemVnodeNone {
		return collection.FilesystemMetadata{}, fmt.Errorf(
			"fstatat mode has no supported object type: %#o",
			uint32(stat.Mode)&uint32(unix.S_IFMT),
		)
	}

	var available collection.FilesystemMetadataField
	for _, field := range metadata.AvailableFields() {
		available |= field
	}

	accessMask, accessMaskAvailable := metadata.AccessMask()
	identity := metadata.Identity()
	available |= collection.FilesystemMetadataObjectType
	if accessMaskAvailable {
		identity.Mode = uint32(stat.Mode)&uint32(unix.S_IFMT) | accessMask
		available |= collection.FilesystemMetadataMode
	}

	writeGeneration, _ := metadata.WriteGeneration()
	return collection.NewFilesystemMetadataWithAccessMask(
		filesystemBulkFallbackMetadataSource,
		identity,
		objectType,
		accessMask,
		writeGeneration,
		available,
	)
}

func joinFilesystemObservationError(existing, added string) string {
	if existing == "" {
		return added
	}
	return existing + "; " + added
}

func normalizeFilesystemWalkCallbackError(path string, pathIsDirectory bool, err error) error {
	if err == nil || pathIsDirectory && errors.Is(err, filepath.SkipDir) {
		return nil
	}
	if errors.Is(err, filepath.SkipDir) {
		return fmt.Errorf("filesystem callback returned SkipDir for non-directory %q", path)
	}
	return err
}

func parseFilesystemBulkEntries(buffer []byte, entryCount int) ([]filesystemBulkDirEntry, error) {
	if entryCount <= 0 {
		return nil, fmt.Errorf("entry count must be positive")
	}
	entries := make([]filesystemBulkDirEntry, 0, min(entryCount, len(buffer)/filesystemBulkFixedBytes))
	var recordErrors []error
	err := visitFilesystemBulkEntries(buffer, entryCount, func(entry filesystemBulkDirEntry) error {
		entries = append(entries, entry)
		return nil
	}, func(err error) error {
		recordErrors = append(recordErrors, err)
		return nil
	})
	if err != nil {
		return entries, err
	}
	return entries, errors.Join(recordErrors...)
}

func visitFilesystemBulkEntries(
	buffer []byte,
	entryCount int,
	fn func(filesystemBulkDirEntry) error,
	onRecordError func(error) error,
) error {
	if entryCount <= 0 {
		return fmt.Errorf("entry count must be positive")
	}
	offset := 0
	for index := 0; index < entryCount; index++ {
		if len(buffer)-offset < 4 {
			return newFilesystemBulkFramingError(index, "has no length field")
		}
		recordLength := int(binary.LittleEndian.Uint32(buffer[offset : offset+4]))
		if recordLength < filesystemBulkFixedBytes {
			return newFilesystemBulkFramingError(
				index,
				"length %d is smaller than fixed data length %d",
				recordLength,
				filesystemBulkFixedBytes,
			)
		}
		if recordLength > len(buffer)-offset {
			return newFilesystemBulkFramingError(
				index,
				"length %d exceeds remaining buffer length %d",
				recordLength,
				len(buffer)-offset,
			)
		}
		if recordLength%8 != 0 {
			return newFilesystemBulkFramingError(index, "length %d is not eight-byte aligned", recordLength)
		}
		entry, err := parseFilesystemBulkEntry(buffer[offset : offset+recordLength])
		if err != nil {
			recordErr := fmt.Errorf("record %d: %w", index, err)
			if onRecordError == nil {
				return recordErr
			}
			if err := onRecordError(recordErr); err != nil {
				return err
			}
			offset += recordLength
			continue
		}
		if err := fn(entry); err != nil {
			return err
		}
		offset += recordLength
	}
	return nil
}

func parseFilesystemBulkEntry(record []byte) (filesystemBulkDirEntry, error) {
	if len(record) < filesystemBulkFixedBytes {
		return filesystemBulkDirEntry{}, fmt.Errorf("record length %d is smaller than fixed data length %d", len(record), filesystemBulkFixedBytes)
	}

	returnedCommon := binary.LittleEndian.Uint32(record[4:8])
	returnedDirectory := binary.LittleEndian.Uint32(record[12:16])
	returnedFile := binary.LittleEndian.Uint32(record[16:20])
	if returnedCommon&unix.ATTR_CMN_RETURNED_ATTRS == 0 {
		return filesystemBulkDirEntry{}, fmt.Errorf("returned attributes field is not marked as available")
	}
	if returnedCommon&unix.ATTR_CMN_NAME == 0 {
		return filesystemBulkDirEntry{}, fmt.Errorf("required name attribute is unavailable")
	}

	name, err := parseFilesystemBulkName(record)
	if err != nil {
		return filesystemBulkDirEntry{}, err
	}

	entryErrorCode := binary.LittleEndian.Uint32(record[24:28])
	var observationError string
	if returnedCommon&unix.ATTR_CMN_ERROR != 0 && entryErrorCode != 0 {
		observationError = fmt.Sprintf("getattrlistbulk entry metadata: %v", unix.Errno(entryErrorCode))
	}

	identity := collection.FileIdentity{}
	var available collection.FilesystemMetadataField
	if returnedCommon&unix.ATTR_CMN_DEVID != 0 {
		identity.Device = uint64(int64(int32(binary.LittleEndian.Uint32(record[36:40]))))
		available |= collection.FilesystemMetadataDevice
	}
	objectType := binary.LittleEndian.Uint32(record[40:44])
	if returnedCommon&unix.ATTR_CMN_OBJTYPE != 0 {
		available |= collection.FilesystemMetadataObjectType
	}
	if returnedCommon&unix.ATTR_CMN_CRTIME != 0 {
		identity.BTimeSec, identity.BTimeNsec = filesystemBulkTimespec(record[44:60])
		available |= collection.FilesystemMetadataBirthTime
	}
	if returnedCommon&unix.ATTR_CMN_MODTIME != 0 {
		identity.MTimeSec, identity.MTimeNsec = filesystemBulkTimespec(record[60:76])
		available |= collection.FilesystemMetadataModificationTime
	}
	if returnedCommon&unix.ATTR_CMN_CHGTIME != 0 {
		identity.CTimeSec, identity.CTimeNsec = filesystemBulkTimespec(record[76:92])
		available |= collection.FilesystemMetadataChangeTime
	}
	if returnedCommon&unix.ATTR_CMN_ACCTIME != 0 {
		identity.ATimeSec, identity.ATimeNsec = filesystemBulkTimespec(record[92:108])
		available |= collection.FilesystemMetadataAccessTime
	}
	if returnedCommon&unix.ATTR_CMN_OWNERID != 0 {
		identity.UID = binary.LittleEndian.Uint32(record[108:112])
		available |= collection.FilesystemMetadataUID
	}
	if returnedCommon&unix.ATTR_CMN_GRPID != 0 {
		identity.GID = binary.LittleEndian.Uint32(record[112:116])
		available |= collection.FilesystemMetadataGID
	}
	accessMask := binary.LittleEndian.Uint32(record[116:120]) &^ uint32(unix.S_IFMT)
	if returnedCommon&unix.ATTR_CMN_ACCESSMASK != 0 {
		available |= collection.FilesystemMetadataAccessMask
		unixType := filesystemUnixTypeFromVnode(objectType)
		if returnedCommon&unix.ATTR_CMN_OBJTYPE != 0 && unixType != 0 {
			identity.Mode = accessMask&^uint32(unix.S_IFMT) | unixType
			available |= collection.FilesystemMetadataMode
		}
	}
	if returnedCommon&unix.ATTR_CMN_FLAGS != 0 {
		identity.Flags = binary.LittleEndian.Uint32(record[120:124])
		available |= collection.FilesystemMetadataFlags
	}
	writeGeneration := binary.LittleEndian.Uint32(record[124:128])
	if returnedCommon&unix.ATTR_CMN_GEN_COUNT != 0 && writeGeneration != 0 {
		available |= collection.FilesystemMetadataWriteGeneration
	}
	if returnedCommon&unix.ATTR_CMN_FILEID != 0 {
		identity.Inode = binary.LittleEndian.Uint64(record[128:136])
		available |= collection.FilesystemMetadataInode
	}

	objectTypeReturned := returnedCommon&unix.ATTR_CMN_OBJTYPE != 0
	directoryValuesReturned := returnedDirectory&filesystemBulkDirectoryAttributes != 0
	fileValuesReturned := returnedFile&filesystemBulkFileAttributes != 0
	linkCountReturned := returnedDirectory&filesystemAttrDirLinkCount != 0 ||
		returnedFile&unix.ATTR_FILE_LINKCOUNT != 0
	dataLengthReturned := returnedDirectory&filesystemAttrDirDataLength != 0 ||
		returnedFile&unix.ATTR_FILE_DATALENGTH != 0
	// Directory and file groups have different packed sizes. Even an unavailable
	// mount-status field occupies four bytes in the requested directory group.
	directoryLayout := objectTypeReturned && objectType == filesystemVnodeDirectory || directoryValuesReturned && !fileValuesReturned
	dataLengthOffset := 140
	var mountPoint bool
	if directoryLayout {
		if len(record) < filesystemBulkFixedBytes+4 {
			return filesystemBulkDirEntry{}, fmt.Errorf("directory record is smaller than fixed data length")
		}
		dataLengthOffset += 4
		if 28+int(int32(binary.LittleEndian.Uint32(record[28:32]))) < filesystemBulkFixedBytes+4 {
			return filesystemBulkDirEntry{}, fmt.Errorf("name overlaps directory attribute data")
		}
		mountPoint = returnedDirectory&filesystemAttrDirMountStatus != 0 &&
			binary.LittleEndian.Uint32(record[140:144])&filesystemDirectoryMountPoint != 0
	}
	if linkCountReturned {
		identity.LinkCount = uint64(binary.LittleEndian.Uint32(record[136:140]))
		available |= collection.FilesystemMetadataLinkCount
	}
	if dataLengthReturned {
		identity.Size = int64(binary.LittleEndian.Uint64(record[dataLengthOffset : dataLengthOffset+8]))
		available |= collection.FilesystemMetadataLogicalSize
	}

	unixType := filesystemUnixTypeFromVnode(objectType)
	entryType := filesystemModeFromVnode(objectType)
	if !objectTypeReturned {
		entryType = fs.ModeIrregular
		if directoryValuesReturned && !fileValuesReturned {
			// The returned directory group is authoritative and unambiguous even
			// when the common object-type value is unavailable.
			entryType = fs.ModeDir
		}
		observationError = joinFilesystemObservationError(
			observationError,
			"getattrlistbulk entry metadata: object type unavailable",
		)
	} else if unixType == 0 {
		observationError = joinFilesystemObservationError(
			observationError,
			fmt.Sprintf("getattrlistbulk entry metadata: object type %d has no known vnode mapping", objectType),
		)
	}
	metadata, err := collection.NewFilesystemMetadataWithAccessMask(
		"getattrlistbulk",
		identity,
		objectType,
		accessMask,
		writeGeneration,
		available,
	)
	if err != nil {
		return filesystemBulkDirEntry{}, fmt.Errorf("create metadata: %w", err)
	}
	return filesystemBulkDirEntry{
		transition:       mountPoint || available&collection.FilesystemMetadataFlags != 0 && identity.Flags&filesystemFlagFirmlink != 0,
		name:             name,
		entryType:        entryType,
		metadata:         metadata,
		observationError: observationError,
	}, nil
}

func parseFilesystemBulkName(record []byte) (string, error) {
	nameOffset := int(int32(binary.LittleEndian.Uint32(record[28:32])))
	nameLength := int(binary.LittleEndian.Uint32(record[32:36]))
	nameStart := 28 + nameOffset
	if nameOffset < 0 || nameStart < filesystemBulkFixedBytes || nameStart > len(record) {
		return "", fmt.Errorf("name offset %d is outside record data", nameOffset)
	}
	if nameLength <= 1 || nameLength > len(record)-nameStart {
		return "", fmt.Errorf("name length %d is outside record data", nameLength)
	}
	nameBytes := record[nameStart : nameStart+nameLength]
	if nameBytes[len(nameBytes)-1] != 0 {
		return "", fmt.Errorf("name is not NUL-terminated")
	}
	name := string(nameBytes[:len(nameBytes)-1])
	if strings.IndexByte(name, 0) >= 0 {
		return "", fmt.Errorf("name contains an embedded NUL")
	}
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
		return "", fmt.Errorf("invalid directory entry name %q", name)
	}
	return name, nil
}

func filesystemBulkTimespec(data []byte) (int64, int64) {
	return int64(binary.LittleEndian.Uint64(data[:8])), int64(binary.LittleEndian.Uint64(data[8:16]))
}

func filesystemModeFromVnode(objectType uint32) fs.FileMode {
	switch objectType {
	case filesystemVnodeRegular:
		return 0
	case filesystemVnodeDirectory:
		return fs.ModeDir
	case filesystemVnodeBlock:
		return fs.ModeDevice
	case filesystemVnodeCharacter:
		return fs.ModeDevice | fs.ModeCharDevice
	case filesystemVnodeSymlink:
		return fs.ModeSymlink
	case filesystemVnodeSocket:
		return fs.ModeSocket
	case filesystemVnodeFIFO:
		return fs.ModeNamedPipe
	default:
		return fs.ModeIrregular
	}
}

func filesystemUnixTypeFromVnode(objectType uint32) uint32 {
	switch objectType {
	case filesystemVnodeRegular:
		return unix.S_IFREG
	case filesystemVnodeDirectory:
		return unix.S_IFDIR
	case filesystemVnodeBlock:
		return unix.S_IFBLK
	case filesystemVnodeCharacter:
		return unix.S_IFCHR
	case filesystemVnodeSymlink:
		return unix.S_IFLNK
	case filesystemVnodeSocket:
		return unix.S_IFSOCK
	case filesystemVnodeFIFO:
		return unix.S_IFIFO
	default:
		return 0
	}
}

func filesystemMetadataFromStat(stat unix.Stat_t, source string) (collection.FilesystemMetadata, error) {
	identity := fileIdentityFromStat(stat)
	objectType := filesystemVnodeFromUnixMode(stat.Mode)
	available := collection.FilesystemMetadataDevice |
		collection.FilesystemMetadataInode |
		collection.FilesystemMetadataStatGeneration |
		collection.FilesystemMetadataObjectType |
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
	return collection.NewFilesystemMetadataWithAccessMask(
		source,
		identity,
		objectType,
		uint32(stat.Mode)&^uint32(unix.S_IFMT),
		0,
		available,
	)
}

func filesystemVnodeFromUnixMode(mode uint16) uint32 {
	switch uint32(mode) & unix.S_IFMT {
	case unix.S_IFREG:
		return filesystemVnodeRegular
	case unix.S_IFDIR:
		return filesystemVnodeDirectory
	case unix.S_IFBLK:
		return filesystemVnodeBlock
	case unix.S_IFCHR:
		return filesystemVnodeCharacter
	case unix.S_IFLNK:
		return filesystemVnodeSymlink
	case unix.S_IFSOCK:
		return filesystemVnodeSocket
	case unix.S_IFIFO:
		return filesystemVnodeFIFO
	default:
		return filesystemVnodeNone
	}
}
