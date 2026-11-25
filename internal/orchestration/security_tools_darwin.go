// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

const (
	defaultSecurityToolConcurrency = 4
	securityToolOutputBytes        = 64 << 10
	maxCachedSecurityResultBytes   = 8 << 10
	cachedAuthorityOverheadBytes   = 32
	securityToolWaitDelay          = 500 * time.Millisecond
)

var errSecurityServiceClosed = errors.New("shared Darwin security service is closed")
var errSecurityToolOutputTruncated = errors.New("security tool output exceeded the collection limit")

type securityToolLimiter struct {
	tokens chan struct{}
}

func newSecurityToolLimiter(limit int) *securityToolLimiter {
	if limit < 1 {
		limit = 1
	}
	return &securityToolLimiter{tokens: make(chan struct{}, limit)}
}

func (l *securityToolLimiter) acquire(ctx context.Context) error {
	return l.acquireUntil(ctx, nil)
}

func (l *securityToolLimiter) acquireUntil(ctx context.Context, closed <-chan struct{}) error {
	select {
	case l.tokens <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-closed:
		return errSecurityServiceClosed
	}
}

func (l *securityToolLimiter) release() {
	<-l.tokens
}

type securityCommandOutput struct {
	text      string
	truncated bool
}

type securityCommandRunner func(context.Context, string, ...string) (securityCommandOutput, error)

type boundedCommandBuffer struct {
	mu        sync.Mutex
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedCommandBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	original := len(p)
	remaining := b.limit - b.buffer.Len()
	if remaining <= 0 {
		b.truncated = b.truncated || original > 0
		return original, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.buffer.Write(p)
	return original, nil
}

func (b *boundedCommandBuffer) output() securityCommandOutput {
	b.mu.Lock()
	defer b.mu.Unlock()
	return securityCommandOutput{text: b.buffer.String(), truncated: b.truncated}
}

func runSecurityCommand(ctx context.Context, executable string, args ...string) (securityCommandOutput, error) {
	buffer := &boundedCommandBuffer{limit: securityToolOutputBytes}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdout = buffer
	cmd.Stderr = buffer
	cmd.WaitDelay = securityToolWaitDelay
	cmd.Dir = string(filepath.Separator)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"LANG=C",
		"LC_ALL=C",
	}
	err := cmd.Run()
	output := buffer.output()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return output, context.Cause(ctx)
	}
	return output, err
}

type securityToolError struct {
	tool      string
	path      string
	output    string
	truncated bool
	err       error
}

func (e *securityToolError) Error() string {
	message := fmt.Sprintf("%s assessment for %q: %v", e.tool, e.path, e.err)
	if output := strings.TrimSpace(e.output); output != "" {
		message += ": " + output
	}
	if e.truncated {
		message += " (output truncated)"
	}
	return message
}

func (e *securityToolError) Unwrap() error { return e.err }

func commandAssessmentError(tool, path string, output securityCommandOutput, err error) error {
	if err == nil {
		return nil
	}
	return &securityToolError{
		tool:      tool,
		path:      path,
		output:    output.text,
		truncated: output.truncated,
		err:       err,
	}
}

func validateSecurityToolPath(path string) error {
	if strings.ContainsAny(path, "\r\n") {
		return fmt.Errorf("security assessment path %q contains a line break", path)
	}
	return nil
}

func validateFileForSecurityTool(ctx context.Context, reference collection.FileReference, stage string) error {
	if err := validateDigestReference(reference); err != nil {
		return err
	}
	if err := validateSecurityToolPath(reference.Path); err != nil {
		return err
	}
	opened, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
	if err != nil {
		return err
	}
	if err := opened.validateAndClose(ctx, stage); err != nil {
		return err
	}
	return revalidateFullPath(ctx, reference.Path, reference.Identity, stage+"-full-path")
}

type verifiedDirectory struct {
	dir      *os.File
	parent   *os.File
	base     string
	path     string
	expected collection.FileIdentity
}

func openVerifiedDirectory(ctx context.Context, path string, expected collection.FileIdentity) (*verifiedDirectory, collection.FileIdentity, error) {
	parent, base, cleaned, err := openVerifiedParent(ctx, path, expected)
	if err != nil {
		return nil, collection.FileIdentity{}, err
	}
	var before unix.Stat_t
	if err := verifiedFstatat(ctx, int(parent.Fd()), base, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, collection.FileIdentity{}, errors.Join(fileStatIntegrityError(cleaned, "directory-pre-open", expected, err), parent.Close())
	}
	identity := fileIdentityFromStat(before)
	modeType := uint32(before.Mode) & uint32(unix.S_IFMT)
	if modeType == uint32(unix.S_IFLNK) {
		target, readlinkErr := readlinkAt(ctx, parent, base)
		return nil, identity, errors.Join(&collection.FileSymlinkError{Path: cleaned, Component: cleaned, Target: target, Identity: identity, ReadlinkError: readlinkErr}, readlinkErr, parent.Close())
	}
	if modeType != uint32(unix.S_IFDIR) {
		return nil, identity, errors.Join(&collection.FileIntegrityError{Path: cleaned, Stage: "directory-pre-open", Expected: expected, Observed: identity, Issues: []string{"not_directory"}}, parent.Close())
	}
	if !expected.IsZero() {
		if issues := fileIdentityIssues(expected, identity); len(issues) > 0 {
			return nil, identity, errors.Join(&collection.FileIntegrityError{Path: cleaned, Stage: "directory-pre-open", Expected: expected, Observed: identity, Issues: issues}, parent.Close())
		}
	}
	fd, err := verifiedOpenat(ctx, int(parent.Fd()), base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, identity, errors.Join(fileStatIntegrityError(cleaned, "directory-open", identity, err), parent.Close())
	}
	dir := os.NewFile(uintptr(fd), cleaned)
	if dir == nil {
		_ = unix.Close(fd)
		return nil, identity, errors.Join(errors.New("create directory from opened descriptor"), parent.Close())
	}
	var opened unix.Stat_t
	if err := verifiedFstat(ctx, fd, &opened); err != nil {
		return nil, identity, errors.Join(fileStatIntegrityError(cleaned, "directory-open", identity, err), dir.Close(), parent.Close())
	}
	openedIdentity := fileIdentityFromStat(opened)
	if issues := fileIdentityIssues(identity, openedIdentity); len(issues) > 0 {
		return nil, identity, errors.Join(&collection.FileIntegrityError{Path: cleaned, Stage: "directory-open", Expected: identity, Observed: openedIdentity, Issues: issues}, dir.Close(), parent.Close())
	}
	return &verifiedDirectory{dir: dir, parent: parent, base: base, path: cleaned, expected: openedIdentity}, openedIdentity, nil
}

func (d *verifiedDirectory) validateAndClose(ctx context.Context, stage string) error {
	if d == nil {
		return nil
	}
	var validationErr error
	var descriptor unix.Stat_t
	if err := verifiedFstat(ctx, int(d.dir.Fd()), &descriptor); err != nil {
		validationErr = fileStatIntegrityError(d.path, stage, d.expected, err)
	} else if observed := fileIdentityFromStat(descriptor); len(fileIdentityIssues(d.expected, observed)) > 0 {
		validationErr = &collection.FileIntegrityError{Path: d.path, Stage: stage, Expected: d.expected, Observed: observed, Issues: fileIdentityIssues(d.expected, observed)}
	}
	var pathStat unix.Stat_t
	if err := verifiedFstatat(ctx, int(d.parent.Fd()), d.base, &pathStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		validationErr = errors.Join(validationErr, fileStatIntegrityError(d.path, stage+"-path", d.expected, err))
	} else if observed := fileIdentityFromStat(pathStat); len(fileIdentityIssues(d.expected, observed)) > 0 {
		validationErr = errors.Join(validationErr, &collection.FileIntegrityError{Path: d.path, Stage: stage + "-path", Expected: d.expected, Observed: observed, Issues: fileIdentityIssues(d.expected, observed)})
	}
	return errors.Join(validationErr, d.dir.Close(), d.parent.Close())
}

func validateBundleDirectory(ctx context.Context, path, stage string) (collection.FileIdentity, error) {
	if err := validateSecurityToolPath(path); err != nil {
		return collection.FileIdentity{}, err
	}
	opened, identity, err := openVerifiedDirectory(ctx, path, collection.FileIdentity{})
	if err != nil {
		return identity, err
	}
	if err := opened.validateAndClose(ctx, stage); err != nil {
		return identity, err
	}
	return identity, revalidateFullDirectory(ctx, path, identity, stage+"-full-path")
}

func revalidateFullDirectory(ctx context.Context, path string, expected collection.FileIdentity, stage string) error {
	opened, observed, err := openVerifiedDirectory(ctx, path, expected)
	if err != nil {
		return directoryRevalidationError(ctx.Err(), path, expected, observed, stage, err)
	}
	return opened.validateAndClose(ctx, stage)
}

func directoryRevalidationError(ctxErr error, path string, expected, observed collection.FileIdentity, stage string, err error) error {
	var integrityErr *collection.FileIntegrityError
	var symlinkErr *collection.FileSymlinkError
	hasIntegrityEvidence := errors.As(err, &integrityErr) || errors.As(err, &symlinkErr)
	if ctxErr != nil {
		if !hasIntegrityEvidence {
			return errors.Join(ctxErr, err)
		}
		err = errors.Join(ctxErr, err)
	}
	if integrityErr != nil {
		return &collection.FileIntegrityError{Path: path, Stage: stage, Expected: expected, Observed: observed, Issues: append([]string(nil), integrityErr.Issues...), Err: err}
	}
	return &collection.FileIntegrityError{Path: path, Stage: stage, Expected: expected, Observed: observed, Issues: []string{"path_revalidation_failed"}, Err: err}
}

func errorIsNonCacheableEnrichmentError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errSecurityToolOutputTruncated) {
		return true
	}
	var integrityErr *collection.FileIntegrityError
	var symlinkErr *collection.FileSymlinkError
	return errors.As(err, &integrityErr) || errors.As(err, &symlinkErr)
}

type processExitError interface {
	error
	ExitCode() int
}

// errorIsStableSecurityAssessment reports whether err is a completed tool
// verdict rather than an operational failure that a later request can retry.
func errorIsStableSecurityAssessment(err error) bool {
	if err == nil {
		return true
	}
	toolErr, ok := err.(*securityToolError)
	if !ok {
		return false
	}
	var exitErr processExitError
	return errors.As(toolErr.err, &exitErr) && exitErr.ExitCode() >= 0
}
