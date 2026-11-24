// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"io/fs"
	"os/user"
	"strconv"
	"sync"
	"time"
)

// File object sources. The source tells which stat produced the facts in a
// file object.
const (
	// FileSourceFstat is an fstat of the descriptor that Kangal read.
	FileSourceFstat = "fstat"
	// FileSourceFstatat is an fstatat relative to an open directory, with no
	// read of the file.
	FileSourceFstatat = "fstatat"
	// FileSourceLstat is an lstat of the path, with no read of the file or a
	// read that Kangal compared to this lstat.
	FileSourceLstat = "lstat"
	// FileSourceStat is a stat of the path that follows symbolic links, such
	// as os.Stat. The facts describe the file at the end of the link chain.
	FileSourceStat = "stat"
	// FileSourceWalker is the shared filesystem walker.
	FileSourceWalker = "walker"
	// FileSourceNotObserved means that no stat is available. Every stat key
	// of the object is null.
	FileSourceNotObserved = "not_observed"
)

// FileObjectOptions holds the facts of a file object that do not come from
// the stat.
type FileObjectOptions struct {
	// SHA1 is the lowercase hexadecimal SHA-1 of the content. The object has
	// a sha1 key only when it is not empty.
	SHA1 string
	// SymlinkTarget is the readlink text of a symbolic link. Only a symlink
	// object uses it.
	SymlinkTarget string
	// SymlinkTargetError is the readlink failure of a symbolic link. Only a
	// symlink object uses it.
	SymlinkTargetError string
}

// symlink_target_error values that are not a readlink error text.
const (
	// SymlinkTargetChangedAfterLstat is the symlink_target_error of a link
	// that was not the same link after the readlink.
	SymlinkTargetChangedAfterLstat = "changed after lstat"
	// SymlinkTargetNotRead is the symlink_target_error of a link whose text
	// the module does not read.
	SymlinkTargetNotRead = "not read"
)

// SymlinkTargetErrorText returns the symlink_target_error of a readlink
// that safefile.ReadlinkSame or safefile.ReadlinkSameAt returned: "changed
// after lstat" when changed is not nil, otherwise the readlink error text.
// It is empty when the readlink succeeded.
func SymlinkTargetErrorText(readlinkErr, changed error) string {
	switch {
	case changed != nil:
		return SymlinkTargetChangedAfterLstat
	case readlinkErr != nil:
		return readlinkErr.Error()
	default:
		return ""
	}
}

const fileObjectCapacity = 28

// FileObject returns the file metadata object for one stat result. Every key
// of the object is present; an unavailable value is nil. path is the path
// that Kangal observed and source is one of the FileSource constants.
func FileObject(path, source string, metadata FilesystemMetadata, options FileObjectOptions) map[string]any {
	return fileObject(path, source, metadata, options, nil)
}

// FileObjectNotObserved returns the file object of a path that has no stat.
func FileObjectNotObserved(path string) map[string]any {
	return fileObject(path, FileSourceNotObserved, FilesystemMetadata{}, FileObjectOptions{}, nil)
}

// fileObject builds the object. typeHint, when not nil, gives the object type
// when the metadata has neither an object type nor a mode.
func fileObject(path, source string, m FilesystemMetadata, options FileObjectOptions, typeHint *fs.FileMode) map[string]any {
	data := make(map[string]any, fileObjectCapacity)
	data["path"] = nilIfEmpty(path)
	data["source"] = source

	objectType := fileObjectType(m, typeHint)
	if objectType == "" {
		data["object_type"] = nil
	} else {
		data["object_type"] = objectType
	}
	setField := func(field FilesystemMetadataField, key string, value any) {
		if m.Has(field) {
			data[key] = value
		} else {
			data[key] = nil
		}
	}
	setField(FilesystemMetadataMode, "mode", m.identity.Mode)
	setField(FilesystemMetadataAccessMask, "access_mask", m.accessMask)
	setField(FilesystemMetadataUID, "uid", m.identity.UID)
	setField(FilesystemMetadataGID, "gid", m.identity.GID)
	data["owner_user"], data["owner_group"] = nil, nil
	if m.Has(FilesystemMetadataUID) {
		if name, ok := OwnerUserName(m.identity.UID); ok {
			data["owner_user"] = name
		}
	}
	if m.Has(FilesystemMetadataGID) {
		if name, ok := OwnerGroupName(m.identity.GID); ok {
			data["owner_group"] = name
		}
	}
	setField(FilesystemMetadataDevice, "device", m.identity.Device)
	setField(FilesystemMetadataInode, "inode", m.identity.Inode)
	setField(FilesystemMetadataLinkCount, "link_count", m.identity.LinkCount)
	setField(FilesystemMetadataLogicalSize, "logical_size", m.identity.Size)
	setField(FilesystemMetadataFlags, "flags", m.identity.Flags)
	setField(FilesystemMetadataStatGeneration, "stat_generation", m.identity.Generation)
	setField(FilesystemMetadataWriteGeneration, "write_generation", m.writeGeneration)

	setFileTime(data, "modified", m.Has(FilesystemMetadataModificationTime), m.identity.MTimeSec, m.identity.MTimeNsec)
	setFileTime(data, "changed", m.Has(FilesystemMetadataChangeTime), m.identity.CTimeSec, m.identity.CTimeNsec)
	setFileTime(data, "accessed", m.Has(FilesystemMetadataAccessTime), m.identity.ATimeSec, m.identity.ATimeNsec)
	// A volume with no birth time gives {0, 0}.
	birthAvailable := m.Has(FilesystemMetadataBirthTime) && (m.identity.BTimeSec != 0 || m.identity.BTimeNsec != 0)
	setFileTime(data, "birth", birthAvailable, m.identity.BTimeSec, m.identity.BTimeNsec)

	if objectType == "symlink" {
		data["symlink_target"] = nilIfEmpty(options.SymlinkTarget)
		if options.SymlinkTargetError != "" {
			data["symlink_target_error"] = options.SymlinkTargetError
		}
	}
	if options.SHA1 != "" {
		data["sha1"] = options.SHA1
	}
	return data
}

func nilIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// setFileTime writes <name>_time and <name>_time_raw. _raw is "<sec>.<nsec>"
// with nine nanosecond digits. A time outside the years 0-9999 in UTC keeps
// _raw, has a null _time and adds <name>_time_error (OUT-2).
func setFileTime(data map[string]any, name string, available bool, sec, nsec int64) {
	timeKey, rawKey := name+"_time", name+"_time_raw"
	if !available {
		data[timeKey], data[rawKey] = nil, nil
		return
	}
	data[rawKey] = fileTimeRaw(sec, nsec)
	t := time.Unix(sec, nsec).UTC()
	if year := t.Year(); year < 0 || year > 9999 {
		data[timeKey] = nil
		data[name+"_time_error"] = "out of range"
		return
	}
	data[timeKey] = t.Format(time.RFC3339Nano)
}

// SetTimeField sets <name>_time and <name>_time_raw in data in the form of
// the file object times, for a time that a module derives from stat times:
// _raw is the exact "<sec>.<nsec, 9 digits>" and _time is RFC 3339 UTC. A
// time outside the years 0-9999 has a null _time and <name>_time_error.
func SetTimeField(data map[string]any, name string, t time.Time) {
	setFileTime(data, name, true, t.Unix(), int64(t.Nanosecond()))
}

// fileTimeRaw returns the timespec as a signed decimal number of seconds. A
// time before 1970 with a fraction, such as {-2, 500000000}, is -1.5 seconds
// and gives "-1.500000000".
func fileTimeRaw(sec, nsec int64) string {
	buffer := make([]byte, 0, 32)
	if nsec < 0 || nsec >= 1_000_000_000 {
		// A timespec nanosecond value is in [0, 1e9). Keep any other value
		// exactly as the source gave it.
		buffer = strconv.AppendInt(buffer, sec, 10)
		buffer = append(buffer, '.')
		return string(strconv.AppendInt(buffer, nsec, 10))
	}
	if sec < 0 && nsec > 0 {
		// sec + nsec/1e9 is -((-sec-1) + (1e9-nsec)/1e9).
		buffer = append(buffer, '-')
		buffer = strconv.AppendUint(buffer, uint64(-(sec + 1)), 10)
		nsec = 1_000_000_000 - nsec
	} else {
		buffer = strconv.AppendInt(buffer, sec, 10)
	}
	buffer = append(buffer, '.')
	digits := strconv.AppendInt(make([]byte, 0, 20), nsec, 10)
	for range 9 - len(digits) {
		buffer = append(buffer, '0')
	}
	return string(append(buffer, digits...))
}

// Darwin vnode types (sys/vnode.h).
const (
	fileVnodeRegular   = 1
	fileVnodeDirectory = 2
	fileVnodeBlock     = 3
	fileVnodeCharacter = 4
	fileVnodeSymlink   = 5
	fileVnodeSocket    = 6
	fileVnodeFIFO      = 7
)

// Unix file type bits of st_mode.
const (
	fileModeFIFO      = 0o010000
	fileModeCharacter = 0o020000
	fileModeDirectory = 0o040000
	fileModeBlock     = 0o060000
	fileModeRegular   = 0o100000
	fileModeSymlink   = 0o120000
	fileModeSocket    = 0o140000
)

func fileObjectType(m FilesystemMetadata, typeHint *fs.FileMode) string {
	if objectType, ok := m.ObjectType(); ok {
		switch objectType {
		case fileVnodeRegular:
			return "regular"
		case fileVnodeDirectory:
			return "directory"
		case fileVnodeBlock:
			return "block_device"
		case fileVnodeCharacter:
			return "char_device"
		case fileVnodeSymlink:
			return "symlink"
		case fileVnodeSocket:
			return "socket"
		case fileVnodeFIFO:
			return "fifo"
		default:
			return "other"
		}
	}
	if m.Has(FilesystemMetadataMode) {
		switch m.identity.Mode & filesystemUnixTypeMask {
		case fileModeRegular:
			return "regular"
		case fileModeDirectory:
			return "directory"
		case fileModeBlock:
			return "block_device"
		case fileModeCharacter:
			return "char_device"
		case fileModeSymlink:
			return "symlink"
		case fileModeSocket:
			return "socket"
		case fileModeFIFO:
			return "fifo"
		default:
			return "other"
		}
	}
	if typeHint != nil {
		return fileModeObjectType(*typeHint)
	}
	return ""
}

func fileModeObjectType(mode fs.FileMode) string {
	switch {
	case mode&fs.ModeSymlink != 0:
		return "symlink"
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeNamedPipe != 0:
		return "fifo"
	case mode&fs.ModeSocket != 0:
		return "socket"
	case mode&fs.ModeCharDevice != 0:
		return "char_device"
	case mode&fs.ModeDevice != 0:
		return "block_device"
	case mode.IsRegular():
		return "regular"
	default:
		return "other"
	}
}

// unixModeFromFileMode returns the st_mode value of a Go file mode: the type
// bits, the permission bits and the setuid, setgid and sticky bits.
func unixModeFromFileMode(mode fs.FileMode) uint32 {
	out := uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		out |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		out |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		out |= 0o1000
	}
	switch fileModeObjectType(mode) {
	case "regular":
		out |= fileModeRegular
	case "directory":
		out |= fileModeDirectory
	case "symlink":
		out |= fileModeSymlink
	case "fifo":
		out |= fileModeFIFO
	case "socket":
		out |= fileModeSocket
	case "char_device":
		out |= fileModeCharacter
	case "block_device":
		out |= fileModeBlock
	}
	return out
}

// filesystemMetadataFromFileInfo returns the metadata that a Go file
// information value carries without a stat structure: mode, object type,
// size and modification time.
func filesystemMetadataFromFileInfo(source string, info fs.FileInfo) FilesystemMetadata {
	mode := unixModeFromFileMode(info.Mode())
	mtime := info.ModTime()
	identity := FileIdentity{
		Mode:      mode,
		Size:      info.Size(),
		MTimeSec:  mtime.Unix(),
		MTimeNsec: int64(mtime.Nanosecond()),
	}
	available := FilesystemMetadataMode | FilesystemMetadataAccessMask | FilesystemMetadataLogicalSize
	if !mtime.IsZero() {
		available |= FilesystemMetadataModificationTime
	}
	metadata, _ := NewFilesystemMetadata(source, identity, 0, 0, available)
	return metadata
}

// The owner-name cache lives for the process. One Kangal process is one
// collection run, so the cache is per run.
var (
	lookupOwnerUser = func(uid uint32) (string, error) {
		entry, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return "", err
		}
		return entry.Username, nil
	}
	lookupOwnerGroup = func(gid uint32) (string, error) {
		entry, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
		if err != nil {
			return "", err
		}
		return entry.Name, nil
	}
	ownerUserNames  sync.Map // uint32 -> ownerName
	ownerGroupNames sync.Map // uint32 -> ownerName
)

type ownerName struct {
	name string
	ok   bool
}

// OwnerUserName returns the account name of uid from a cached lookup. ok is
// false when the lookup failed; the name is then an unavailable enrichment,
// not a partial record.
func OwnerUserName(uid uint32) (string, bool) {
	return cachedOwnerName(&ownerUserNames, uid, lookupOwnerUser)
}

// OwnerGroupName returns the group name of gid from a cached lookup. ok is
// false when the lookup failed.
func OwnerGroupName(gid uint32) (string, bool) {
	return cachedOwnerName(&ownerGroupNames, gid, lookupOwnerGroup)
}

func cachedOwnerName(cache *sync.Map, id uint32, lookup func(uint32) (string, error)) (string, bool) {
	if value, ok := cache.Load(id); ok {
		entry := value.(ownerName)
		return entry.name, entry.ok
	}
	name, err := lookup(id)
	entry := ownerName{name: name, ok: err == nil && name != ""}
	actual, _ := cache.LoadOrStore(id, entry)
	stored := actual.(ownerName)
	return stored.name, stored.ok
}

func resetOwnerNameCache() {
	ownerUserNames.Clear()
	ownerGroupNames.Clear()
}
