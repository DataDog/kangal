// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package sysretry repeats a system call that a signal interrupted (EINTR).
// Go sends SIGURG to preempt goroutines, and Darwin can then end an open, a
// stat, a readlink, a getfsstat or a getattrlistbulk call with EINTR.
//
// Each helper makes the first call inline. Only after EINTR does it loop:
// before each repeat it checks the context and the limit. The success path
// costs one error compare. A helper never repeats close: Darwin releases the
// descriptor before close returns EINTR.
package sysretry

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"
)

// Limit is the largest number of times that a helper repeats one call after
// EINTR. A call that gets EINTR every time runs Limit+1 times, and the caller
// gets EINTR.
const Limit = 100

// stopped tells if ctx stopped. A nil ctx never stops.
func stopped(ctx context.Context) bool {
	return ctx != nil && context.Cause(ctx) != nil
}

// interrupted tells if err is EINTR, also when err wraps it.
func interrupted(err error) bool {
	return errors.Is(err, unix.EINTR)
}

// Again repeats call after a first call that returned EINTR. It stops when
// call returns another result, after Limit repeats, or when ctx stops. ctx
// can be nil. It returns the last result, EINTR when no repeat ran.
func Again(ctx context.Context, call func() error) error {
	var err error = unix.EINTR
	for attempt := 0; interrupted(err) && attempt < Limit && !stopped(ctx); attempt++ {
		err = call()
	}
	return err
}

// AgainValue is Again for a call that also returns a value, for example a
// descriptor or a count. It returns the zero value with EINTR when no repeat
// ran.
func AgainValue[T any](ctx context.Context, call func() (T, error)) (T, error) {
	var value T
	var err error = unix.EINTR
	for attempt := 0; interrupted(err) && attempt < Limit && !stopped(ctx); attempt++ {
		value, err = call()
	}
	return value, err
}

// AgainErrno is Again for a cgo call that returns an errno, 0 on success.
func AgainErrno(ctx context.Context, call func() unix.Errno) unix.Errno {
	code := unix.EINTR
	for attempt := 0; code == unix.EINTR && attempt < Limit && !stopped(ctx); attempt++ {
		code = call()
	}
	return code
}

// Open is unix.Open with the EINTR repeat. ctx can be nil.
func Open(ctx context.Context, path string, flags int, mode uint32) (int, error) {
	fd, err := unix.Open(path, flags, mode)
	if err == unix.EINTR {
		return AgainValue(ctx, func() (int, error) { return unix.Open(path, flags, mode) })
	}
	return fd, err
}

// Openat is unix.Openat with the EINTR repeat. ctx can be nil.
func Openat(ctx context.Context, dirfd int, path string, flags int, mode uint32) (int, error) {
	fd, err := unix.Openat(dirfd, path, flags, mode)
	if err == unix.EINTR {
		return AgainValue(ctx, func() (int, error) { return unix.Openat(dirfd, path, flags, mode) })
	}
	return fd, err
}

// Fstat is unix.Fstat with the EINTR repeat. ctx can be nil.
func Fstat(ctx context.Context, fd int, stat *unix.Stat_t) error {
	err := unix.Fstat(fd, stat)
	if err == unix.EINTR {
		return Again(ctx, func() error { return unix.Fstat(fd, stat) })
	}
	return err
}

// Fstatat is unix.Fstatat with the EINTR repeat. ctx can be nil.
func Fstatat(ctx context.Context, dirfd int, path string, stat *unix.Stat_t, flags int) error {
	err := unix.Fstatat(dirfd, path, stat, flags)
	if err == unix.EINTR {
		return Again(ctx, func() error { return unix.Fstatat(dirfd, path, stat, flags) })
	}
	return err
}

// Lstat is unix.Lstat with the EINTR repeat. ctx can be nil.
func Lstat(ctx context.Context, path string, stat *unix.Stat_t) error {
	err := unix.Lstat(path, stat)
	if err == unix.EINTR {
		return Again(ctx, func() error { return unix.Lstat(path, stat) })
	}
	return err
}

// Readlinkat is unix.Readlinkat with the EINTR repeat. ctx can be nil.
func Readlinkat(ctx context.Context, dirfd int, path string, buffer []byte) (int, error) {
	count, err := unix.Readlinkat(dirfd, path, buffer)
	if err == unix.EINTR {
		return AgainValue(ctx, func() (int, error) { return unix.Readlinkat(dirfd, path, buffer) })
	}
	return count, err
}

// Getfsstat is unix.Getfsstat with the EINTR repeat. ctx can be nil.
func Getfsstat(ctx context.Context, buffer []unix.Statfs_t, flags int) (int, error) {
	count, err := unix.Getfsstat(buffer, flags)
	if err == unix.EINTR {
		return AgainValue(ctx, func() (int, error) { return unix.Getfsstat(buffer, flags) })
	}
	return count, err
}
