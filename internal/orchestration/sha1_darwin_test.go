// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

const sha1TestTimeout = 5 * time.Second

type sha1DigestOutcome struct {
	result collection.SHA1Result
	err    error
}

func TestFileSHA1ServiceDigestsKnownContent(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
		want    string
	}{
		{
			name:    "known",
			content: []byte("abc"),
			want:    "a9993e364706816aba3e25717850c26c9cd0d89d",
		},
		{
			name: "empty",
			want: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := newSHA1TestService(t, 1)
			path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "artifact", tt.content)

			reference := observeSHA1TestFile(t, service, path)
			if reference.Identity.IsZero() {
				t.Fatal("Observe() identity is zero, want observed Darwin file identity")
			}
			if reference.Path != path || reference.OriginalPath != path {
				t.Fatalf("Observe() paths = (%q, %q), want (%q, %q)", reference.Path, reference.OriginalPath, path, path)
			}

			result := digestSHA1TestFile(t, service, reference)
			if result.Digest != tt.want {
				t.Errorf("Digest() = %q, want %q", result.Digest, tt.want)
			}
			if result.Reference.Path != path || result.Reference.OriginalPath != path {
				t.Errorf("Digest() reference paths = (%q, %q), want (%q, %q)", result.Reference.Path, result.Reference.OriginalPath, path, path)
			}
		})
	}
}

func TestFileSHA1ServiceCacheHitAvoidsSecondRead(t *testing.T) {
	service := newSHA1TestService(t, 2)
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "cached", []byte("cache me"))
	reference := observeSHA1TestFile(t, service, path)

	var reads atomic.Int64
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		reads.Add(1)
		return streamFileSHA1(ctx, file)
	}

	first := digestSHA1TestFile(t, service, reference)
	second := digestSHA1TestFile(t, service, reference)
	if second.Digest != first.Digest {
		t.Errorf("second digest = %q, want cached digest %q", second.Digest, first.Digest)
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("file reads = %d, want 1 after cache hit", got)
	}
}

func TestFileSHA1ServiceCoalescesConcurrentRequests(t *testing.T) {
	// Disable completed-result caching so a single read proves every other
	// concurrently released caller joined the in-flight request.
	service := newSHA1TestService(t, 0)
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "coalesced", []byte("one shared read"))
	reference := observeSHA1TestFile(t, service, path)

	var reads atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	var releaseOnce sync.Once
	releaseHash := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHash)
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		reads.Add(1)
		enteredOnce.Do(func() { close(entered) })
		select {
		case <-release:
			return streamFileSHA1(ctx, file)
		case <-ctx.Done():
			return "", 0, ctx.Err()
		}
	}

	const callers = 12
	start := make(chan struct{})
	invoked := make(chan struct{}, callers)
	outcomes := make(chan sha1DigestOutcome, callers)
	for range callers {
		go func() {
			<-start
			invoked <- struct{}{}
			result, err := service.Digest(t.Context(), reference)
			outcomes <- sha1DigestOutcome{result: result, err: err}
		}()
	}
	close(start)
	for range callers {
		awaitSHA1Signal(t, invoked, "concurrent Digest invocation")
	}
	awaitSHA1Signal(t, entered, "shared SHA-1 read")

	awaitSHA1Waiters(t, service, newFileVersion(reference.Identity), callers-1, "all concurrent SHA-1 waiters")
	releaseHash()

	var wantDigest string
	for range callers {
		outcome := awaitSHA1Outcome(t, outcomes, "concurrent Digest result")
		if outcome.err != nil {
			t.Fatalf("concurrent Digest() error = %v, want nil", outcome.err)
		}
		if wantDigest == "" {
			wantDigest = outcome.result.Digest
		}
		if outcome.result.Digest != wantDigest {
			t.Errorf("concurrent Digest() = %q, want %q", outcome.result.Digest, wantDigest)
		}
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("concurrent file reads = %d, want 1 coalesced read", got)
	}
}

func TestFileSHA1ServiceSharesHardLinkDigest(t *testing.T) {
	service := newSHA1TestService(t, 2)
	dir := resolvedSHA1TempDir(t)
	firstPath := writeSHA1TestFile(t, dir, "first", []byte("same inode"))
	secondPath := filepath.Join(dir, "second")
	if err := os.Link(firstPath, secondPath); err != nil {
		t.Fatalf("os.Link(%q, %q) error = %v", firstPath, secondPath, err)
	}

	firstReference := observeSHA1TestFile(t, service, firstPath)
	secondReference := observeSHA1TestFile(t, service, secondPath)
	if firstReference.Identity.Device != secondReference.Identity.Device || firstReference.Identity.Inode != secondReference.Identity.Inode {
		t.Fatalf("hard-link identities differ: first=%+v second=%+v", firstReference.Identity, secondReference.Identity)
	}

	var reads atomic.Int64
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		reads.Add(1)
		return streamFileSHA1(ctx, file)
	}
	first := digestSHA1TestFile(t, service, firstReference)
	second := digestSHA1TestFile(t, service, secondReference)

	if second.Digest != first.Digest {
		t.Errorf("hard-link digest = %q, want %q", second.Digest, first.Digest)
	}
	if second.Reference.Path != secondPath || second.Reference.OriginalPath != secondPath {
		t.Errorf("hard-link cache hit leaked first path: %+v", second.Reference)
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("hard-link file reads = %d, want 1", got)
	}
}

func TestFileSHA1ServiceDoesNotLeakLeaderPathErrorToHardLinkWaiter(t *testing.T) {
	service := newSHA1TestService(t, 0)
	dir := resolvedSHA1TempDir(t)
	leaderPath := writeSHA1TestFile(t, dir, "leader", []byte("abc"))
	waiterPath := filepath.Join(dir, "waiter")
	if err := os.Link(leaderPath, waiterPath); err != nil {
		t.Fatalf("os.Link(%q, %q) error = %v", leaderPath, waiterPath, err)
	}
	leaderReference := observeSHA1TestFile(t, service, leaderPath)
	waiterReference := observeSHA1TestFile(t, service, waiterPath)

	var reads atomic.Int64
	readEntered := make(chan struct{})
	releaseRead := make(chan struct{})
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		if reads.Add(1) == 1 {
			close(readEntered)
			select {
			case <-releaseRead:
			case <-ctx.Done():
				return "", 0, ctx.Err()
			}
		}
		return streamFileSHA1(ctx, file)
	}

	leaderOutcome := make(chan sha1DigestOutcome, 1)
	go func() {
		result, err := service.Digest(t.Context(), leaderReference)
		leaderOutcome <- sha1DigestOutcome{result: result, err: err}
	}()
	awaitSHA1Signal(t, readEntered, "leader hard-link read")

	waiterInvoked := make(chan struct{})
	waiterOutcome := make(chan sha1DigestOutcome, 1)
	go func() {
		close(waiterInvoked)
		result, err := service.Digest(t.Context(), waiterReference)
		waiterOutcome <- sha1DigestOutcome{result: result, err: err}
	}()
	awaitSHA1Signal(t, waiterInvoked, "hard-link waiter invocation")
	awaitSHA1Waiters(t, service, newFileVersion(leaderReference.Identity), 1, "hard-link waiter")

	movedPath := filepath.Join(dir, "leader-moved")
	if err := os.Rename(leaderPath, movedPath); err != nil {
		t.Fatalf("os.Rename(%q, %q) error = %v", leaderPath, movedPath, err)
	}
	close(releaseRead)

	leader := awaitSHA1Outcome(t, leaderOutcome, "renamed leader result")
	assertSHA1IntegrityIssue(t, leader.err, "post-read", "ctime_changed")
	waiter := awaitSHA1Outcome(t, waiterOutcome, "stable hard-link waiter result")
	var waiterIntegrityErr *collection.FileIntegrityError
	if !errors.As(waiter.err, &waiterIntegrityErr) {
		t.Fatalf("hard-link waiter error = %T %v, want its own *collection.FileIntegrityError", waiter.err, waiter.err)
	}
	if waiterIntegrityErr.Path != waiterPath || waiterIntegrityErr.Stage != "pre-open" {
		t.Errorf("hard-link waiter error = %+v, want caller path %q at pre-open", waiterIntegrityErr, waiterPath)
	}
	if !slices.Contains(waiterIntegrityErr.Issues, "ctime_changed") {
		t.Errorf("hard-link waiter issues = %v, want ctime_changed after rename", waiterIntegrityErr.Issues)
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("physical reads = %d, want waiter revalidation to reject stale identity before rereading", got)
	}
}

func TestFileSHA1ServiceRejectsStaleAndMutatedFiles(t *testing.T) {
	t.Run("cached reference becomes stale before open", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "stale", []byte("before"))
		reference := observeSHA1TestFile(t, service, path)
		digestSHA1TestFile(t, service, reference)
		if err := os.WriteFile(path, []byte("after with a different size"), 0o600); err != nil {
			t.Fatalf("mutate %q: %v", path, err)
		}

		_, err := service.Digest(t.Context(), reference)
		assertSHA1IntegrityIssue(t, err, "pre-open", "size_changed")
	})

	t.Run("same-size rewrite changes the file version", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "same-size", []byte("before"))
		reference := observeSHA1TestFile(t, service, path)
		digestSHA1TestFile(t, service, reference)
		if err := os.WriteFile(path, []byte("after!"), 0o600); err != nil {
			t.Fatalf("rewrite %q: %v", path, err)
		}

		_, err := service.Digest(t.Context(), reference)
		var integrityErr *collection.FileIntegrityError
		if !errors.As(err, &integrityErr) {
			t.Fatalf("Digest() error = %T %v, want *collection.FileIntegrityError", err, err)
		}
		if integrityErr.Stage != "pre-open" {
			t.Errorf("integrity stage = %q, want pre-open", integrityErr.Stage)
		}
		if !slices.Contains(integrityErr.Issues, "mtime_changed") && !slices.Contains(integrityErr.Issues, "ctime_changed") {
			t.Errorf("same-size rewrite issues = %v, want mtime_changed or ctime_changed", integrityErr.Issues)
		}
	})

	t.Run("mutation during read", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "mutated", []byte("before"))
		reference := observeSHA1TestFile(t, service, path)
		service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
			digest, count, err := streamFileSHA1(ctx, file)
			if err != nil {
				return digest, count, err
			}
			if err := os.WriteFile(path, []byte("changed after the read completed"), 0o600); err != nil {
				return "", count, err
			}
			return digest, count, nil
		}

		_, err := service.Digest(t.Context(), reference)
		assertSHA1IntegrityIssue(t, err, "post-read", "size_changed")
	})

	t.Run("ancestor directory replacement during read", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		root := resolvedSHA1TempDir(t)
		currentDir := filepath.Join(root, "current")
		replacementDir := filepath.Join(root, "replacement")
		if err := os.Mkdir(currentDir, 0o700); err != nil {
			t.Fatalf("os.Mkdir(%q) error = %v", currentDir, err)
		}
		if err := os.Mkdir(replacementDir, 0o700); err != nil {
			t.Fatalf("os.Mkdir(%q) error = %v", replacementDir, err)
		}
		path := writeSHA1TestFile(t, currentDir, "artifact", []byte("old bytes"))
		writeSHA1TestFile(t, replacementDir, "artifact", []byte("new bytes"))
		reference := observeSHA1TestFile(t, service, path)

		service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
			digest, count, err := streamFileSHA1(ctx, file)
			if err != nil {
				return digest, count, err
			}
			movedDir := filepath.Join(root, "moved")
			if err := os.Rename(currentDir, movedDir); err != nil {
				return "", count, err
			}
			if err := os.Rename(replacementDir, currentDir); err != nil {
				return "", count, err
			}
			return digest, count, nil
		}

		_, err := service.Digest(t.Context(), reference)
		assertSHA1IntegrityIssue(t, err, "post-read-full-path", "inode_changed")
		service.mu.Lock()
		cacheLength := len(service.cache)
		service.mu.Unlock()
		if cacheLength != 0 {
			t.Errorf("cache entries after ancestor replacement = %d, want 0", cacheLength)
		}
	})

	t.Run("ancestor directory removal during read", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		root := resolvedSHA1TempDir(t)
		currentDir := filepath.Join(root, "current")
		if err := os.Mkdir(currentDir, 0o700); err != nil {
			t.Fatalf("os.Mkdir(%q) error = %v", currentDir, err)
		}
		path := writeSHA1TestFile(t, currentDir, "artifact", []byte("old bytes"))
		reference := observeSHA1TestFile(t, service, path)

		service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
			digest, count, err := streamFileSHA1(ctx, file)
			if err != nil {
				return digest, count, err
			}
			if err := os.Rename(currentDir, filepath.Join(root, "moved")); err != nil {
				return "", count, err
			}
			return digest, count, nil
		}

		_, err := service.Digest(t.Context(), reference)
		assertSHA1IntegrityIssue(t, err, "post-read-full-path", "path_missing")
		service.mu.Lock()
		cacheLength := len(service.cache)
		service.mu.Unlock()
		if cacheLength != 0 {
			t.Errorf("cache entries after ancestor removal = %d, want 0", cacheLength)
		}
	})
}

func TestFileSHA1ServiceReportsMissingAncestorBeforeDigest(t *testing.T) {
	service := newSHA1TestService(t, 1)
	root := resolvedSHA1TempDir(t)
	currentDir := filepath.Join(root, "current")
	if err := os.Mkdir(currentDir, 0o700); err != nil {
		t.Fatalf("os.Mkdir(%q) error = %v", currentDir, err)
	}
	path := writeSHA1TestFile(t, currentDir, "artifact", []byte("observed bytes"))
	reference := observeSHA1TestFile(t, service, path)

	var reads atomic.Int64
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		reads.Add(1)
		return streamFileSHA1(ctx, file)
	}
	if err := os.Rename(currentDir, filepath.Join(root, "moved")); err != nil {
		t.Fatalf("os.Rename(%q) error = %v", currentDir, err)
	}

	_, err := service.Digest(t.Context(), reference)
	assertSHA1IntegrityIssue(t, err, "path-traversal", "path_missing")
	var integrityErr *collection.FileIntegrityError
	if !errors.As(err, &integrityErr) {
		t.Fatalf("Digest() error = %T %v, want *collection.FileIntegrityError", err, err)
	}
	if integrityErr.Path != path || integrityErr.Expected != reference.Identity {
		t.Errorf("integrity error path/identity = (%q, %+v), want (%q, %+v)", integrityErr.Path, integrityErr.Expected, path, reference.Identity)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Digest() error = %v, want wrapped os.ErrNotExist", err)
	}
	if got := reads.Load(); got != 0 {
		t.Errorf("file reads after ancestor removal = %d, want 0", got)
	}
	service.mu.Lock()
	cacheLength := len(service.cache)
	inFlightLength := len(service.inFlight)
	service.mu.Unlock()
	if cacheLength != 0 {
		t.Errorf("cache entries after ancestor removal = %d, want 0", cacheLength)
	}
	if inFlightLength != 0 {
		t.Errorf("in-flight entries after ancestor removal = %d, want 0", inFlightLength)
	}
}

func TestPathTraversalError(t *testing.T) {
	expected := collection.FileIdentity{Device: 1, Inode: 2}
	tests := []struct {
		name      string
		operation string
		expected  collection.FileIdentity
		cause     error
		wantTyped bool
		wantIssue string
	}{
		{name: "stat missing after observation", operation: "stat", expected: expected, cause: unix.ENOENT, wantTyped: true, wantIssue: "path_missing"},
		{name: "open missing after observation", operation: "open", expected: expected, cause: unix.ENOENT, wantTyped: true, wantIssue: "path_missing"},
		{name: "other open failure after observation", operation: "open", expected: expected, cause: unix.EACCES, wantTyped: true, wantIssue: "path_traversal_failed"},
		{name: "missing during initial observation", operation: "stat", cause: unix.ENOENT},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := pathTraversalError("/root/component/artifact", "/root/component", tt.operation, tt.expected, tt.cause)
			if !errors.Is(err, tt.cause) {
				t.Errorf("pathTraversalError() = %v, want wrapped %v", err, tt.cause)
			}
			var integrityErr *collection.FileIntegrityError
			if got := errors.As(err, &integrityErr); got != tt.wantTyped {
				t.Fatalf("pathTraversalError() typed = %t, want %t: %v", got, tt.wantTyped, err)
			}
			if !tt.wantTyped {
				return
			}
			if integrityErr.Path != "/root/component/artifact" || integrityErr.Stage != "path-traversal" || integrityErr.Expected != tt.expected {
				t.Errorf("integrity error = %+v, want path, stage, and expected identity preserved", integrityErr)
			}
			if !slices.Contains(integrityErr.Issues, tt.wantIssue) {
				t.Errorf("integrity issues = %v, want %q", integrityErr.Issues, tt.wantIssue)
			}
		})
	}
}

func TestFileSHA1ServiceDoesNotCacheErrors(t *testing.T) {
	service := newSHA1TestService(t, 1)
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "retry-error", []byte("eventual success"))
	reference := observeSHA1TestFile(t, service, path)

	errRead := errors.New("injected read failure")
	var reads atomic.Int64
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		if reads.Add(1) == 1 {
			return "", 0, errRead
		}
		return streamFileSHA1(ctx, file)
	}

	if _, err := service.Digest(t.Context(), reference); !errors.Is(err, errRead) {
		t.Fatalf("first Digest() error = %v, want injected read failure", err)
	}
	result := digestSHA1TestFile(t, service, reference)
	if result.Digest != "e641f1d1afd963d7e79901c338f6e3019095fa59" {
		t.Errorf("retry Digest() = %q, want SHA-1 of eventual success", result.Digest)
	}
	if got := reads.Load(); got != 2 {
		t.Errorf("file reads = %d, want failed read plus successful retry", got)
	}
}

func TestFileSHA1ServiceRejectsSymlinks(t *testing.T) {
	t.Run("final component", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		dir := resolvedSHA1TempDir(t)
		target := writeSHA1TestFile(t, dir, "target", []byte("target bytes"))
		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("os.Symlink(%q, %q) error = %v", target, link, err)
		}

		reference, err := service.Observe(t.Context(), link)
		var symlinkErr *collection.FileSymlinkError
		if !errors.As(err, &symlinkErr) {
			t.Fatalf("Observe(final symlink) error = %T %v, want *collection.FileSymlinkError", err, err)
		}
		if symlinkErr.Component != link || symlinkErr.Target != target {
			t.Errorf("symlink error = %+v, want component %q and target %q", symlinkErr, link, target)
		}
		if reference.SymlinkTarget != target || reference.Identity.IsZero() {
			t.Errorf("symlink reference = %+v, want target and lstat identity evidence", reference)
		}
	})

	t.Run("intermediate component", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		dir := resolvedSHA1TempDir(t)
		realDir := filepath.Join(dir, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatalf("os.Mkdir(%q) error = %v", realDir, err)
		}
		writeSHA1TestFile(t, realDir, "artifact", []byte("target bytes"))
		linkDir := filepath.Join(dir, "linked")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("os.Symlink(%q, %q) error = %v", realDir, linkDir, err)
		}
		path := filepath.Join(linkDir, "artifact")
		var linkStat unix.Stat_t
		if err := unix.Lstat(linkDir, &linkStat); err != nil {
			t.Fatalf("unix.Lstat(%q) error = %v", linkDir, err)
		}

		reference, err := service.Observe(t.Context(), path)
		var symlinkErr *collection.FileSymlinkError
		if !errors.As(err, &symlinkErr) {
			t.Fatalf("Observe(intermediate symlink) error = %T %v, want *collection.FileSymlinkError", err, err)
		}
		if symlinkErr.Path != path || symlinkErr.Component != linkDir || symlinkErr.Target != realDir {
			t.Errorf("intermediate symlink error = %+v, want path %q, component %q, target %q", symlinkErr, path, linkDir, realDir)
		}
		// Callers depend on this contract: an ancestor refusal leaves the
		// reference empty and carries the link identity only in the error.
		if reference.Path != "" || !reference.Identity.IsZero() {
			t.Errorf("intermediate symlink reference = %+v, want an empty reference", reference)
		}
		if symlinkErr.Identity.Inode != uint64(linkStat.Ino) || symlinkErr.Identity.Mode != uint32(linkStat.Mode) {
			t.Errorf("intermediate symlink identity = inode %d mode %o, want the link's lstat inode %d mode %o", symlinkErr.Identity.Inode, symlinkErr.Identity.Mode, linkStat.Ino, linkStat.Mode)
		}
	})

	t.Run("resolved path retains discovery evidence", func(t *testing.T) {
		service := newSHA1TestService(t, 1)
		dir := resolvedSHA1TempDir(t)
		target := writeSHA1TestFile(t, dir, "resolved-target", []byte("resolved bytes"))
		discovered := filepath.Join(dir, "discovered-link")
		if err := os.Symlink(target, discovered); err != nil {
			t.Fatalf("os.Symlink(%q, %q) error = %v", target, discovered, err)
		}

		reference := observeSHA1TestFile(t, service, target)
		reference.OriginalPath = discovered
		reference.SymlinkTarget = target
		result := digestSHA1TestFile(t, service, reference)
		if result.Reference.Path != target || result.Reference.OriginalPath != discovered || result.Reference.SymlinkTarget != target {
			t.Errorf("Digest() reference = %+v, want verified target path with retained symlink evidence", result.Reference)
		}
	})
}

func TestFileSHA1ServiceRejectsNonRegularFile(t *testing.T) {
	service := newSHA1TestService(t, 1)
	dir := resolvedSHA1TempDir(t)
	nonregular := filepath.Join(dir, "directory")
	if err := os.Mkdir(nonregular, 0o700); err != nil {
		t.Fatalf("os.Mkdir(%q) error = %v", nonregular, err)
	}

	_, err := service.Observe(t.Context(), nonregular)
	assertSHA1IntegrityIssue(t, err, "pre-open", "not_regular_file")
}

func TestFileSHA1ServiceRejectsNonCanonicalPaths(t *testing.T) {
	service := newSHA1TestService(t, 1)
	dir := resolvedSHA1TempDir(t)
	path := writeSHA1TestFile(t, dir, "artifact", []byte("content"))

	tests := []struct {
		name string
		path string
	}{
		{name: "trailing slash", path: path + string(filepath.Separator)},
		{name: "parent traversal", path: dir + "/linked/../artifact"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := service.Observe(t.Context(), tt.path)
			if err == nil || !strings.Contains(err.Error(), "must be canonical") {
				t.Fatalf("Observe(%q) error = %v, want non-canonical-path error", tt.path, err)
			}
		})
	}
}

func TestFileSHA1ServiceHonorsPreCancelledContexts(t *testing.T) {
	service := newSHA1TestService(t, 1)
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "cancelled", []byte("content"))
	reference := observeSHA1TestFile(t, service, path)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := service.Observe(ctx, path); !errors.Is(err, context.Canceled) {
		t.Errorf("Observe(cancelled) error = %v, want context.Canceled", err)
	}
	if _, err := service.Digest(ctx, reference); !errors.Is(err, context.Canceled) {
		t.Errorf("Digest(cancelled) error = %v, want context.Canceled", err)
	}
}

func TestFileSHA1ServiceWaiterCancellationDoesNotStopLeader(t *testing.T) {
	service := newSHA1TestService(t, 0)
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "waiter", []byte("leader survives"))
	reference := observeSHA1TestFile(t, service, path)

	var reads atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHash := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHash)
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		reads.Add(1)
		close(entered)
		select {
		case <-release:
			return streamFileSHA1(ctx, file)
		case <-ctx.Done():
			return "", 0, ctx.Err()
		}
	}

	leaderOutcome := make(chan sha1DigestOutcome, 1)
	go func() {
		result, err := service.Digest(t.Context(), reference)
		leaderOutcome <- sha1DigestOutcome{result: result, err: err}
	}()
	awaitSHA1Signal(t, entered, "leader SHA-1 read")

	waiterCtx, cancelWaiter := context.WithCancel(t.Context())
	waiterInvoked := make(chan struct{})
	waiterOutcome := make(chan sha1DigestOutcome, 1)
	go func() {
		close(waiterInvoked)
		result, err := service.Digest(waiterCtx, reference)
		waiterOutcome <- sha1DigestOutcome{result: result, err: err}
	}()
	awaitSHA1Signal(t, waiterInvoked, "waiter Digest invocation")
	awaitSHA1Waiters(t, service, newFileVersion(reference.Identity), 1, "cancelled waiter")
	cancelWaiter()

	waiter := awaitSHA1Outcome(t, waiterOutcome, "cancelled waiter")
	if !errors.Is(waiter.err, context.Canceled) {
		t.Fatalf("waiter Digest() error = %v, want context.Canceled", waiter.err)
	}
	select {
	case outcome := <-leaderOutcome:
		t.Fatalf("leader completed before release: result=%+v error=%v", outcome.result, outcome.err)
	default:
	}

	releaseHash()
	leader := awaitSHA1Outcome(t, leaderOutcome, "leader Digest result")
	if leader.err != nil {
		t.Fatalf("leader Digest() error = %v, want nil", leader.err)
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("file reads = %d, want one unaffected leader read", got)
	}
}

func TestFileSHA1ServiceWaiterRetriesAfterCancelledLeader(t *testing.T) {
	service := newSHA1TestService(t, 0)
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "retry", []byte("retry bytes"))
	reference := observeSHA1TestFile(t, service, path)

	var reads atomic.Int64
	firstEntered := make(chan struct{})
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		if reads.Add(1) == 1 {
			close(firstEntered)
			<-ctx.Done()
			return "", 0, ctx.Err()
		}
		return streamFileSHA1(ctx, file)
	}

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leaderOutcome := make(chan sha1DigestOutcome, 1)
	go func() {
		result, err := service.Digest(leaderCtx, reference)
		leaderOutcome <- sha1DigestOutcome{result: result, err: err}
	}()
	awaitSHA1Signal(t, firstEntered, "cancelled leader SHA-1 read")

	waiterInvoked := make(chan struct{})
	waiterOutcome := make(chan sha1DigestOutcome, 1)
	go func() {
		close(waiterInvoked)
		result, err := service.Digest(t.Context(), reference)
		waiterOutcome <- sha1DigestOutcome{result: result, err: err}
	}()
	awaitSHA1Signal(t, waiterInvoked, "retrying waiter Digest invocation")
	awaitSHA1Waiters(t, service, newFileVersion(reference.Identity), 1, "retrying waiter")
	cancelLeader()

	leader := awaitSHA1Outcome(t, leaderOutcome, "cancelled leader result")
	if !errors.Is(leader.err, context.Canceled) {
		t.Fatalf("leader Digest() error = %v, want context.Canceled", leader.err)
	}
	waiter := awaitSHA1Outcome(t, waiterOutcome, "retrying waiter result")
	if waiter.err != nil {
		t.Fatalf("waiter Digest() error = %v, want successful retry", waiter.err)
	}
	if waiter.result.Digest != "a80629a9ac25c17ab8b1989091f180c2e01daf9d" {
		t.Errorf("retry digest = %q, want SHA-1 of retry bytes", waiter.result.Digest)
	}
	if got := reads.Load(); got != 2 {
		t.Errorf("file reads = %d, want cancelled leader plus one retry", got)
	}
}

func TestFileSHA1ServiceBoundsCacheAndCloses(t *testing.T) {
	service := newSHA1TestService(t, 2)
	dir := resolvedSHA1TempDir(t)
	var reads atomic.Int64
	service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
		reads.Add(1)
		return streamFileSHA1(ctx, file)
	}

	references := make([]collection.FileReference, 0, 3)
	for i, content := range [][]byte{[]byte("one"), []byte("two"), []byte("three")} {
		path := writeSHA1TestFile(t, dir, string(rune('a'+i)), content)
		reference := observeSHA1TestFile(t, service, path)
		references = append(references, reference)
		digestSHA1TestFile(t, service, reference)
	}

	firstKey := newFileVersion(references[0].Identity)
	service.mu.Lock()
	cacheLength := len(service.cache)
	orderLength := len(service.cacheOrder)
	_, firstCached := service.cache[firstKey]
	service.mu.Unlock()
	if cacheLength != 2 || orderLength != 2 {
		t.Fatalf("bounded cache sizes = (%d, %d), want (2, 2)", cacheLength, orderLength)
	}
	if firstCached {
		t.Error("oldest digest remains cached after capacity rollover")
	}

	digestSHA1TestFile(t, service, references[0])
	if got := reads.Load(); got != 4 {
		t.Errorf("file reads after evicted digest = %d, want 4", got)
	}

	if err := service.Close(); err != nil {
		t.Fatalf("Close() error = %v, want nil", err)
	}
	if err := service.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}
	service.mu.Lock()
	closed := service.closed
	cacheLength = len(service.cache)
	cacheOrderNil := service.cacheOrder == nil
	service.mu.Unlock()
	if !closed || cacheLength != 0 || !cacheOrderNil {
		t.Errorf("closed service state = closed:%t cache:%d order_nil:%t, want true, 0, true", closed, cacheLength, cacheOrderNil)
	}
	if _, err := service.Observe(t.Context(), references[0].Path); !errors.Is(err, errSHA1ServiceClosed) {
		t.Errorf("Observe() after Close error = %v, want errSHA1ServiceClosed", err)
	}
	if _, err := service.Digest(t.Context(), references[0]); !errors.Is(err, errSHA1ServiceClosed) {
		t.Errorf("Digest() after Close error = %v, want errSHA1ServiceClosed", err)
	}
}

func TestNewSHA1ResourceInstallsProductionHandle(t *testing.T) {
	t.Run("default provider", func(t *testing.T) {
		factory := defaultResourceProviders().sha1
		if factory == nil {
			t.Fatal("default SHA-1 resource factory = nil")
		}
		closer, option, err := factory(t.Context(), newSecurityToolLimiter(defaultSecurityToolConcurrency))
		if err != nil {
			t.Fatalf("default SHA-1 resource factory error = %v, want nil", err)
		}
		if closer == nil || option == nil {
			t.Fatalf("default SHA-1 resource = (%#v, %#v), want closer and RunOption", closer, option)
		}
		t.Cleanup(func() {
			if err := closer.Close(); err != nil {
				t.Errorf("factory closer Close() error = %v", err)
			}
		})

		service, ok := closer.(*fileSHA1Service)
		if !ok {
			t.Fatalf("factory closer type = %T, want *fileSHA1Service", closer)
		}
		plansOption, err := collection.WithModulePlans(map[string]collection.ModulePlan{
			"consumer": {Lazy: []collection.LazyService{collection.LazyServiceSHA1}},
		})
		if err != nil {
			t.Fatalf("WithModulePlans() error = %v, want nil", err)
		}
		run := collection.NewRun(collection.Snapshot{}, plansOption, option)
		handle, err := run.SHA1("consumer")
		if err != nil {
			t.Fatalf("Run.SHA1() error = %v, want nil", err)
		}
		if handle != service {
			t.Errorf("Run.SHA1() handle = %T %p, want factory service %p", handle, handle, service)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		closer, option, err := newSHA1Resource(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("newSHA1Resource(cancelled) error = %v, want context.Canceled", err)
		}
		if closer != nil || option != nil {
			t.Errorf("newSHA1Resource(cancelled) = (%#v, %#v), want nil resources", closer, option)
		}
	})
}

func newSHA1TestService(t *testing.T, cacheLimit int) *fileSHA1Service {
	t.Helper()
	service := newFileSHA1Service(cacheLimit)
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Errorf("fileSHA1Service.Close() error = %v", err)
		}
	})
	return service
}

func resolvedSHA1TempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve TempDir() symlinks: %v", err)
	}
	return dir
}

func writeSHA1TestFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("os.WriteFile(%q) error = %v", path, err)
	}
	return path
}

func observeSHA1TestFile(t *testing.T, service *fileSHA1Service, path string) collection.FileReference {
	t.Helper()
	reference, err := service.Observe(t.Context(), path)
	if err != nil {
		t.Fatalf("Observe(%q) error = %v, want nil", path, err)
	}
	return reference
}

func digestSHA1TestFile(t *testing.T, service *fileSHA1Service, reference collection.FileReference) collection.SHA1Result {
	t.Helper()
	result, err := service.Digest(t.Context(), reference)
	if err != nil {
		t.Fatalf("Digest(%q) error = %v, want nil", reference.Path, err)
	}
	return result
}

func assertSHA1IntegrityIssue(t *testing.T, err error, stage, issue string) {
	t.Helper()
	var integrityErr *collection.FileIntegrityError
	if !errors.As(err, &integrityErr) {
		t.Fatalf("error = %T %v, want *collection.FileIntegrityError", err, err)
	}
	if integrityErr.Stage != stage {
		t.Errorf("integrity stage = %q, want %q", integrityErr.Stage, stage)
	}
	if !slices.Contains(integrityErr.Issues, issue) {
		t.Errorf("integrity issues = %v, want %q", integrityErr.Issues, issue)
	}
}

func awaitSHA1Signal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	timer := time.NewTimer(sha1TestTimeout)
	defer timer.Stop()
	select {
	case <-signal:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", description)
	}
}

func awaitSHA1Waiters(t *testing.T, service *fileSHA1Service, key fileVersion, want int, description string) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(sha1TestTimeout)
	defer timer.Stop()

	for {
		service.mu.Lock()
		call := service.inFlight[key]
		got := 0
		if call != nil {
			got = call.waiters
		}
		service.mu.Unlock()
		if got >= want {
			return
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			t.Fatalf("timed out waiting for %s to join: got %d waiters, want at least %d", description, got, want)
		}
	}
}

func awaitSHA1Outcome(t *testing.T, outcomes <-chan sha1DigestOutcome, description string) sha1DigestOutcome {
	t.Helper()
	timer := time.NewTimer(sha1TestTimeout)
	defer timer.Stop()
	select {
	case outcome := <-outcomes:
		return outcome
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", description)
		return sha1DigestOutcome{}
	}
}
