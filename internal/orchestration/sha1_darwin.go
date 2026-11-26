// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
)

const (
	defaultSHA1CacheEntries = 4096
	sha1ReadBufferBytes     = 64 << 10
)

var errSHA1ServiceClosed = errors.New("shared SHA-1 service is closed")

// fileVersion is deliberately path-independent so hard links to the same file
// generation can share work. Access time is excluded because reading the file
// may update it.
type fileVersion struct {
	device     uint64
	inode      uint64
	generation uint32
	mode       uint32
	linkCount  uint64
	uid        uint32
	gid        uint32
	size       int64
	flags      uint32

	mtimeSec  int64
	mtimeNsec int64
	ctimeSec  int64
	ctimeNsec int64
	btimeSec  int64
	btimeNsec int64
}

type sha1Call struct {
	done       chan struct{}
	leaderPath string
	waiters    int
	digest     string
	err        error
}

// fileSHA1Service owns only compact collection-scoped state. The caller that
// wins an in-flight key performs the read synchronously; the service never
// starts a worker or waits for another module permit.
type fileSHA1Service struct {
	mu sync.Mutex

	cache      map[fileVersion]string
	cacheOrder []fileVersion
	cacheNext  int
	cacheLimit int
	inFlight   map[fileVersion]*sha1Call
	closed     bool

	hash func(context.Context, *os.File) (string, int64, error)
}

func newFileSHA1Service(cacheLimit int) *fileSHA1Service {
	if cacheLimit < 0 {
		cacheLimit = 0
	}
	return &fileSHA1Service{
		cache:      make(map[fileVersion]string),
		cacheLimit: cacheLimit,
		inFlight:   make(map[fileVersion]*sha1Call),
		hash:       streamFileSHA1,
	}
}

func newSHA1Resource(ctx context.Context) (io.Closer, collection.RunOption, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	service := newFileSHA1Service(defaultSHA1CacheEntries)
	option, err := collection.WithSHA1Handle(service)
	if err != nil {
		return nil, nil, fmt.Errorf("install shared SHA-1 service: %w", err)
	}
	return service, option, nil
}

// Observe obtains a stable, non-symlink reference without reading file bytes.
func (s *fileSHA1Service) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	if err := ctx.Err(); err != nil {
		return collection.FileReference{}, err
	}
	if err := s.checkOpen(); err != nil {
		return collection.FileReference{}, err
	}

	opened, reference, err := openVerifiedFile(ctx, path, collection.FileIdentity{})
	if err != nil {
		return reference, err
	}
	if err := opened.validateAndClose(ctx, "observation"); err != nil {
		return reference, err
	}
	return reference.Clone(), nil
}

// Digest returns a verified whole-file SHA-1. Every request validates its own
// path, including cache hits and callers waiting on an equivalent hard link.
func (s *fileSHA1Service) Digest(ctx context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	reference = reference.Clone()
	if reference.OriginalPath == "" {
		reference.OriginalPath = reference.Path
	}
	if err := validateDigestReference(reference); err != nil {
		return collection.SHA1Result{}, err
	}

	for {
		if err := ctx.Err(); err != nil {
			return collection.SHA1Result{}, err
		}
		if err := s.checkOpen(); err != nil {
			return collection.SHA1Result{}, err
		}

		opened, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
		if err != nil {
			return collection.SHA1Result{}, err
		}
		key := newFileVersion(reference.Identity)

		digest, call, leader, err := s.lookupOrJoin(key, reference.Path)
		if err != nil {
			return collection.SHA1Result{}, errors.Join(err, opened.close())
		}
		if digest != "" {
			if err := opened.validateAndClose(ctx, "cache-hit"); err != nil {
				return collection.SHA1Result{}, err
			}
			return collection.SHA1Result{Digest: digest, Reference: reference.Clone()}, nil
		}
		if !leader {
			if err := opened.close(); err != nil {
				return collection.SHA1Result{}, fmt.Errorf("close file before waiting for shared SHA-1: %w", err)
			}
			select {
			case <-ctx.Done():
				return collection.SHA1Result{}, ctx.Err()
			case <-call.done:
			}
			if call.err != nil {
				// A cancelled leader must not poison an active waiter, and an
				// error tied to one hard-link path must not leak into another
				// caller's evidence. Such waiters retry through their own path.
				if ctx.Err() == nil && (reference.Path != call.leaderPath || errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded)) {
					continue
				}
				return collection.SHA1Result{}, call.err
			}
			// Reopen after the leader completes so this caller's own path is
			// validated at fan-out time, including when it names a hard link.
			verified, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
			if err != nil {
				return collection.SHA1Result{}, err
			}
			if err := verified.validateAndClose(ctx, "in-flight-result"); err != nil {
				return collection.SHA1Result{}, err
			}
			return collection.SHA1Result{Digest: call.digest, Reference: reference.Clone()}, nil
		}

		digest, bytesRead, hashErr := s.hash(ctx, opened.file)
		if hashErr != nil {
			hashErr = fmt.Errorf("hash %q with SHA-1: %w", reference.Path, hashErr)
		}
		if hashErr == nil && bytesRead != reference.Identity.Size {
			hashErr = &collection.FileIntegrityError{
				Path:     reference.Path,
				Stage:    "read",
				Expected: reference.Identity,
				Observed: reference.Identity,
				Issues:   []string{fmt.Sprintf("size_read_mismatch: expected %d bytes, read %d", reference.Identity.Size, bytesRead)},
			}
		}
		if validateErr := opened.validateAndClose(ctx, "post-read"); validateErr != nil {
			hashErr = errors.Join(hashErr, validateErr)
		}
		if hashErr == nil {
			hashErr = revalidateFullPath(ctx, reference.Path, reference.Identity, "post-read-full-path")
		}
		if hashErr == nil {
			hashErr = ctx.Err()
		}

		s.complete(key, call, digest, hashErr)
		if hashErr != nil {
			return collection.SHA1Result{}, hashErr
		}
		return collection.SHA1Result{Digest: digest, Reference: reference.Clone()}, nil
	}
}

func (s *fileSHA1Service) checkOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSHA1ServiceClosed
	}
	return nil
}

func (s *fileSHA1Service) lookupOrJoin(key fileVersion, path string) (string, *sha1Call, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", nil, false, errSHA1ServiceClosed
	}
	if digest, ok := s.cache[key]; ok {
		return digest, nil, false, nil
	}
	if call, ok := s.inFlight[key]; ok {
		call.waiters++
		return "", call, false, nil
	}
	call := &sha1Call{done: make(chan struct{}), leaderPath: path}
	s.inFlight[key] = call
	return "", call, true, nil
}

func (s *fileSHA1Service) complete(key fileVersion, call *sha1Call, digest string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	call.digest = digest
	call.err = err
	delete(s.inFlight, key)
	if err == nil && !s.closed {
		s.cacheDigest(key, digest)
	}
	close(call.done)
}

func (s *fileSHA1Service) cacheDigest(key fileVersion, digest string) {
	if s.cacheLimit == 0 {
		return
	}
	if _, ok := s.cache[key]; ok {
		s.cache[key] = digest
		return
	}
	if len(s.cacheOrder) < s.cacheLimit {
		s.cacheOrder = append(s.cacheOrder, key)
	} else {
		delete(s.cache, s.cacheOrder[s.cacheNext])
		s.cacheOrder[s.cacheNext] = key
		s.cacheNext = (s.cacheNext + 1) % s.cacheLimit
	}
	s.cache[key] = digest
}

// Close releases bounded completed state. In-flight calls retain only their
// own completion object until their admitted callers return.
func (s *fileSHA1Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	clear(s.cache)
	s.cacheOrder = nil
	s.cacheNext = 0
	return nil
}

type verifiedFile struct {
	file     *os.File
	parent   *os.File
	base     string
	path     string
	expected collection.FileIdentity
}

func openVerifiedFile(ctx context.Context, path string, expected collection.FileIdentity) (*verifiedFile, collection.FileReference, error) {
	parent, base, cleaned, err := openVerifiedParent(ctx, path, expected)
	if err != nil {
		return nil, collection.FileReference{}, err
	}
	originalPath := path
	reference := collection.FileReference{Path: cleaned, OriginalPath: originalPath}

	var before unix.Stat_t
	if err := verifiedFstatat(ctx, int(parent.Fd()), base, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		closeErr := parent.Close()
		return nil, reference, errors.Join(fileStatIntegrityError(cleaned, "pre-open", expected, err), closeErr)
	}
	beforeIdentity := fileIdentityFromStat(before)
	reference.Identity = beforeIdentity

	switch uint32(before.Mode) & uint32(unix.S_IFMT) {
	case uint32(unix.S_IFLNK):
		target, readlinkErr := readlinkAt(ctx, parent, base)
		reference.SymlinkTarget = target
		closeErr := parent.Close()
		return nil, reference, errors.Join(&collection.FileSymlinkError{
			Path:          cleaned,
			Component:     cleaned,
			Target:        target,
			Identity:      beforeIdentity,
			ReadlinkError: readlinkErr,
		}, readlinkErr, closeErr)
	case uint32(unix.S_IFREG):
	default:
		closeErr := parent.Close()
		return nil, reference, errors.Join(&collection.FileIntegrityError{
			Path:     cleaned,
			Stage:    "pre-open",
			Expected: expected,
			Observed: beforeIdentity,
			Issues:   []string{"not_regular_file"},
		}, closeErr)
	}

	if !expected.IsZero() {
		if issues := fileIdentityIssues(expected, beforeIdentity); len(issues) > 0 {
			closeErr := parent.Close()
			return nil, reference, errors.Join(&collection.FileIntegrityError{
				Path:     cleaned,
				Stage:    "pre-open",
				Expected: expected,
				Observed: beforeIdentity,
				Issues:   issues,
			}, closeErr)
		}
	}

	fd, err := verifiedOpenat(ctx, int(parent.Fd()), base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		closeErr := parent.Close()
		if errors.Is(err, unix.ELOOP) {
			return nil, reference, errors.Join(&collection.FileSymlinkError{
				Path:      cleaned,
				Component: cleaned,
				Identity:  beforeIdentity,
			}, err, closeErr)
		}
		return nil, reference, errors.Join(fileStatIntegrityError(cleaned, "open", beforeIdentity, err), closeErr)
	}
	file := os.NewFile(uintptr(fd), cleaned)
	if file == nil {
		_ = unix.Close(fd)
		closeErr := parent.Close()
		return nil, reference, errors.Join(errors.New("create file from opened descriptor"), closeErr)
	}

	var openedStat unix.Stat_t
	if err := verifiedFstat(ctx, fd, &openedStat); err != nil {
		return nil, reference, errors.Join(fileStatIntegrityError(cleaned, "open", beforeIdentity, err), file.Close(), parent.Close())
	}
	openedIdentity := fileIdentityFromStat(openedStat)
	if issues := fileIdentityIssues(beforeIdentity, openedIdentity); len(issues) > 0 {
		return nil, reference, errors.Join(&collection.FileIntegrityError{
			Path:     cleaned,
			Stage:    "open",
			Expected: beforeIdentity,
			Observed: openedIdentity,
			Issues:   issues,
		}, file.Close(), parent.Close())
	}

	reference.Identity = openedIdentity
	return &verifiedFile{
		file:     file,
		parent:   parent,
		base:     base,
		path:     cleaned,
		expected: openedIdentity,
	}, reference, nil
}

func (f *verifiedFile) validateAndClose(ctx context.Context, stage string) error {
	if f == nil {
		return nil
	}
	var validationErr error
	var descriptorStat unix.Stat_t
	if err := verifiedFstat(ctx, int(f.file.Fd()), &descriptorStat); err != nil {
		validationErr = fileStatIntegrityError(f.path, stage, f.expected, err)
	} else if observed := fileIdentityFromStat(descriptorStat); len(fileIdentityIssues(f.expected, observed)) > 0 {
		validationErr = &collection.FileIntegrityError{
			Path:     f.path,
			Stage:    stage,
			Expected: f.expected,
			Observed: observed,
			Issues:   fileIdentityIssues(f.expected, observed),
		}
	}

	var pathStat unix.Stat_t
	if err := verifiedFstatat(ctx, int(f.parent.Fd()), f.base, &pathStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		validationErr = errors.Join(validationErr, fileStatIntegrityError(f.path, stage+"-path", f.expected, err))
	} else if observed := fileIdentityFromStat(pathStat); len(fileIdentityIssues(f.expected, observed)) > 0 {
		validationErr = errors.Join(validationErr, &collection.FileIntegrityError{
			Path:     f.path,
			Stage:    stage + "-path",
			Expected: f.expected,
			Observed: observed,
			Issues:   fileIdentityIssues(f.expected, observed),
		})
	}

	return errors.Join(validationErr, f.close())
}

func (f *verifiedFile) close() error {
	if f == nil {
		return nil
	}
	return errors.Join(f.file.Close(), f.parent.Close())
}

// revalidateFullPath starts again at the filesystem root so an ancestor
// directory replacement cannot leave a digest attached to a path that now
// resolves to a different file. It retains no directory chain or file bytes.
func revalidateFullPath(ctx context.Context, path string, expected collection.FileIdentity, stage string) error {
	opened, reference, err := openVerifiedFile(ctx, path, expected)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		var integrityErr *collection.FileIntegrityError
		if !errors.As(err, &integrityErr) {
			var symlinkErr *collection.FileSymlinkError
			if errors.As(err, &symlinkErr) {
				return fmt.Errorf("revalidate full path for %q during %s: %w", path, stage, err)
			}
			issue := "path_revalidation_failed"
			if errors.Is(err, unix.ENOENT) {
				issue = "path_missing"
			}
			return &collection.FileIntegrityError{
				Path:     path,
				Stage:    stage,
				Expected: expected,
				Observed: reference.Identity,
				Issues:   []string{issue},
				Err:      err,
			}
		}
		observed := integrityErr.Observed
		if observed.IsZero() {
			observed = reference.Identity
		}
		issues := append([]string(nil), integrityErr.Issues...)
		if len(issues) == 0 {
			issues = []string{"path_revalidation_failed"}
		}
		return &collection.FileIntegrityError{
			Path:     path,
			Stage:    stage,
			Expected: expected,
			Observed: observed,
			Issues:   issues,
			Err:      err,
		}
	}
	return opened.validateAndClose(ctx, stage)
}

func openVerifiedParent(ctx context.Context, path string, expected collection.FileIdentity) (*os.File, string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", "", err
	}
	if path == "" {
		return nil, "", "", errors.New("file path must not be empty")
	}
	if !filepath.IsAbs(path) {
		return nil, "", "", fmt.Errorf("file path %q must be absolute", path)
	}
	cleaned := filepath.Clean(path)
	if path != cleaned {
		return nil, "", "", fmt.Errorf("file path %q must be canonical; use %q", path, cleaned)
	}
	if cleaned == string(filepath.Separator) {
		return nil, "", "", fmt.Errorf("file path %q must name a file", path)
	}
	components := strings.Split(strings.TrimPrefix(cleaned, string(filepath.Separator)), string(filepath.Separator))
	base := components[len(components)-1]

	rootFD, err := verifiedOpen(ctx, string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, "", "", fmt.Errorf("open filesystem root: %w", err)
	}
	current := os.NewFile(uintptr(rootFD), string(filepath.Separator))
	if current == nil {
		_ = unix.Close(rootFD)
		return nil, "", "", errors.New("create filesystem root descriptor")
	}
	currentPath := string(filepath.Separator)

	for _, component := range components[:len(components)-1] {
		if err := ctx.Err(); err != nil {
			return nil, "", "", errors.Join(err, current.Close())
		}
		componentPath := filepath.Join(currentPath, component)
		var before unix.Stat_t
		if err := verifiedFstatat(ctx, int(current.Fd()), component, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, "", "", errors.Join(pathTraversalError(cleaned, componentPath, "stat", expected, err), current.Close())
		}
		identity := fileIdentityFromStat(before)
		modeType := uint32(before.Mode) & uint32(unix.S_IFMT)
		if modeType == uint32(unix.S_IFLNK) {
			target, readlinkErr := readlinkAt(ctx, current, component)
			return nil, "", "", errors.Join(&collection.FileSymlinkError{
				Path:          cleaned,
				Component:     componentPath,
				Target:        target,
				Identity:      identity,
				ReadlinkError: readlinkErr,
			}, readlinkErr, current.Close())
		}
		if modeType != uint32(unix.S_IFDIR) {
			return nil, "", "", errors.Join(&collection.FileIntegrityError{
				Path:     cleaned,
				Stage:    "path-traversal",
				Observed: identity,
				Issues:   []string{"non_directory_component: " + componentPath},
			}, current.Close())
		}

		nextFD, err := verifiedOpenat(ctx, int(current.Fd()), component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
		if err != nil {
			return nil, "", "", errors.Join(pathTraversalError(cleaned, componentPath, "open", expected, err), current.Close())
		}
		next := os.NewFile(uintptr(nextFD), componentPath)
		if next == nil {
			_ = unix.Close(nextFD)
			return nil, "", "", errors.Join(fmt.Errorf("create descriptor for path component %q", componentPath), current.Close())
		}
		var after unix.Stat_t
		if err := verifiedFstat(ctx, nextFD, &after); err != nil {
			return nil, "", "", errors.Join(fmt.Errorf("stat opened path component %q: %w", componentPath, err), next.Close(), current.Close())
		}
		if issues := directoryIdentityIssues(identity, fileIdentityFromStat(after)); len(issues) > 0 {
			return nil, "", "", errors.Join(&collection.FileIntegrityError{
				Path:     cleaned,
				Stage:    "path-traversal",
				Expected: identity,
				Observed: fileIdentityFromStat(after),
				Issues:   issues,
			}, next.Close(), current.Close())
		}
		if err := current.Close(); err != nil {
			return nil, "", "", errors.Join(fmt.Errorf("close path component %q: %w", currentPath, err), next.Close())
		}
		current = next
		currentPath = componentPath
	}

	return current, base, cleaned, nil
}

// pathTraversalError turns a changed previously observed path into typed
// integrity evidence while leaving initial observation failures operational.
func pathTraversalError(path, componentPath, operation string, expected collection.FileIdentity, err error) error {
	wrapped := fmt.Errorf("%s path component %q: %w", operation, componentPath, err)
	if expected.IsZero() {
		return wrapped
	}
	issue := "path_traversal_failed"
	if errors.Is(err, unix.ENOENT) {
		issue = "path_missing"
	}
	return &collection.FileIntegrityError{
		Path:     path,
		Stage:    "path-traversal",
		Expected: expected,
		Issues:   []string{issue},
		Err:      wrapped,
	}
}

func readlinkAt(ctx context.Context, parent *os.File, name string) (string, error) {
	buffer := make([]byte, 256)
	for len(buffer) <= 64<<10 {
		count, err := verifiedReadlinkat(ctx, int(parent.Fd()), name, buffer)
		if err != nil {
			return "", fmt.Errorf("read symlink %q: %w", name, err)
		}
		if count < len(buffer) {
			return string(buffer[:count]), nil
		}
		buffer = make([]byte, len(buffer)*2)
	}
	return "", fmt.Errorf("symlink target for %q exceeds 64 KiB", name)
}

// verifiedInterrupt is a test seam for the system calls of the verified file
// and directory opens of the shared SHA-1, bundle, code-signing and
// notarization providers. Go sends SIGURG to preempt goroutines, and Darwin
// can then end one of their system calls with EINTR. Each call repeats after EINTR (sysretry). A test
// can set verifiedInterrupt. If it returns true for a call name and its name
// argument, that call returns EINTR and the system call does not run. The call
// names are "open", "openat", "fstat", "fstatat" and "readlinkat". For fstat,
// the name argument is "". The seam is nil in production, and it never changes
// the repeat.
var verifiedInterrupt func(call, name string) bool

func verifiedInterrupted(call, name string) bool {
	return verifiedInterrupt != nil && verifiedInterrupt(call, name)
}

// verifiedOpen opens path with flags and repeats after EINTR.
func verifiedOpen(ctx context.Context, path string, flags int) (int, error) {
	open := func() (int, error) {
		if verifiedInterrupted("open", path) {
			return -1, unix.EINTR
		}
		return unix.Open(path, flags, 0)
	}
	fd, err := open()
	if err == unix.EINTR {
		return sysretry.AgainValue(ctx, open)
	}
	return fd, err
}

// verifiedOpenat opens name below dirfd with flags and repeats after EINTR.
func verifiedOpenat(ctx context.Context, dirfd int, name string, flags int) (int, error) {
	openat := func() (int, error) {
		if verifiedInterrupted("openat", name) {
			return -1, unix.EINTR
		}
		return unix.Openat(dirfd, name, flags, 0)
	}
	fd, err := openat()
	if err == unix.EINTR {
		return sysretry.AgainValue(ctx, openat)
	}
	return fd, err
}

// verifiedFstat is fstat that repeats after EINTR.
func verifiedFstat(ctx context.Context, fd int, stat *unix.Stat_t) error {
	fstat := func() error {
		if verifiedInterrupted("fstat", "") {
			return unix.EINTR
		}
		return unix.Fstat(fd, stat)
	}
	err := fstat()
	if err == unix.EINTR {
		return sysretry.Again(ctx, fstat)
	}
	return err
}

// verifiedFstatat is fstatat that repeats after EINTR.
func verifiedFstatat(ctx context.Context, dirfd int, name string, stat *unix.Stat_t, flags int) error {
	fstatat := func() error {
		if verifiedInterrupted("fstatat", name) {
			return unix.EINTR
		}
		return unix.Fstatat(dirfd, name, stat, flags)
	}
	err := fstatat()
	if err == unix.EINTR {
		return sysretry.Again(ctx, fstatat)
	}
	return err
}

// verifiedReadlinkat is readlinkat that repeats after EINTR.
func verifiedReadlinkat(ctx context.Context, dirfd int, name string, buffer []byte) (int, error) {
	readlinkat := func() (int, error) {
		if verifiedInterrupted("readlinkat", name) {
			return -1, unix.EINTR
		}
		return unix.Readlinkat(dirfd, name, buffer)
	}
	count, err := readlinkat()
	if err == unix.EINTR {
		return sysretry.AgainValue(ctx, readlinkat)
	}
	return count, err
}

func fileIdentityFromStat(stat unix.Stat_t) collection.FileIdentity {
	return collection.FileIdentity{
		Device:     uint64(stat.Dev),
		Inode:      stat.Ino,
		Generation: stat.Gen,
		Mode:       uint32(stat.Mode),
		LinkCount:  uint64(stat.Nlink),
		UID:        stat.Uid,
		GID:        stat.Gid,
		Size:       stat.Size,
		Flags:      stat.Flags,
		ATimeSec:   stat.Atim.Sec,
		ATimeNsec:  stat.Atim.Nsec,
		MTimeSec:   stat.Mtim.Sec,
		MTimeNsec:  stat.Mtim.Nsec,
		CTimeSec:   stat.Ctim.Sec,
		CTimeNsec:  stat.Ctim.Nsec,
		BTimeSec:   stat.Btim.Sec,
		BTimeNsec:  stat.Btim.Nsec,
	}
}

func newFileVersion(identity collection.FileIdentity) fileVersion {
	return fileVersion{
		device:     identity.Device,
		inode:      identity.Inode,
		generation: identity.Generation,
		mode:       identity.Mode,
		linkCount:  identity.LinkCount,
		uid:        identity.UID,
		gid:        identity.GID,
		size:       identity.Size,
		flags:      identity.Flags,
		mtimeSec:   identity.MTimeSec,
		mtimeNsec:  identity.MTimeNsec,
		ctimeSec:   identity.CTimeSec,
		ctimeNsec:  identity.CTimeNsec,
		btimeSec:   identity.BTimeSec,
		btimeNsec:  identity.BTimeNsec,
	}
}

func fileIdentityIssues(expected, observed collection.FileIdentity) []string {
	checks := []struct {
		changed bool
		issue   string
	}{
		{expected.Device != observed.Device, "device_changed"},
		{expected.Inode != observed.Inode, "inode_changed"},
		{expected.Generation != observed.Generation, "generation_changed"},
		{expected.Mode != observed.Mode, "mode_changed"},
		{expected.LinkCount != observed.LinkCount, "link_count_changed"},
		{expected.UID != observed.UID, "uid_changed"},
		{expected.GID != observed.GID, "gid_changed"},
		{expected.Size != observed.Size, "size_changed"},
		{expected.Flags != observed.Flags, "flags_changed"},
		{expected.MTimeSec != observed.MTimeSec || expected.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{expected.CTimeSec != observed.CTimeSec || expected.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{expected.BTimeSec != observed.BTimeSec || expected.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	issues := make([]string, 0, len(checks))
	for _, check := range checks {
		if check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func directoryIdentityIssues(expected, observed collection.FileIdentity) []string {
	checks := []struct {
		changed bool
		issue   string
	}{
		{expected.Device != observed.Device, "directory_device_changed"},
		{expected.Inode != observed.Inode, "directory_inode_changed"},
		{expected.Mode != observed.Mode, "directory_mode_changed"},
		{expected.UID != observed.UID, "directory_uid_changed"},
		{expected.GID != observed.GID, "directory_gid_changed"},
	}
	issues := make([]string, 0, len(checks))
	for _, check := range checks {
		if check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func fileStatIntegrityError(path, stage string, expected collection.FileIdentity, err error) error {
	issue := "stat_error"
	if errors.Is(err, unix.ENOENT) {
		issue = "path_missing"
	}
	return &collection.FileIntegrityError{
		Path:     path,
		Stage:    stage,
		Expected: expected,
		Issues:   []string{issue},
		Err:      err,
	}
}

func validateDigestReference(reference collection.FileReference) error {
	if reference.Path == "" {
		return errors.New("SHA-1 file reference path must not be empty")
	}
	if len(reference.IntegrityIssues) > 0 {
		return &collection.FileIntegrityError{
			Path:     reference.Path,
			Stage:    "reference",
			Expected: reference.Identity,
			Observed: reference.Identity,
			Issues:   append([]string(nil), reference.IntegrityIssues...),
		}
	}
	if reference.Identity.IsZero() {
		return fmt.Errorf("SHA-1 file reference for %q has no observed identity", reference.Path)
	}
	return nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

func streamFileSHA1(ctx context.Context, file *os.File) (string, int64, error) {
	hasher := sha1.New() // #nosec G505 -- SHA-1 is the required forensic correlation digest.
	buffer := make([]byte, sha1ReadBufferBytes)
	written, err := io.CopyBuffer(hasher, contextReader{ctx: ctx, reader: file}, buffer)
	if err != nil {
		return "", written, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), written, nil
}
