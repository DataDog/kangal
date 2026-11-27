// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
)

type testProcessExitError struct {
	code int
}

func (e testProcessExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.code)
}

func (e testProcessExitError) ExitCode() int {
	return e.code
}

func TestParseCodeSignOutput(t *testing.T) {
	result := parseCodeSignOutput(strings.Join([]string{
		"Identifier=com.example.tool",
		"Authority=Developer ID Application: Example (TEAM123456)",
		"Authority=Developer ID Certification Authority",
		"Authority=Apple Root CA",
		"TeamIdentifier=TEAM123456",
	}, "\n"))
	if !result.Signed {
		t.Fatal("Signed = false, want true")
	}
	if result.Identifier != "com.example.tool" || result.TeamID != "TEAM123456" {
		t.Fatalf("result identity = (%q, %q), want com.example.tool and TEAM123456", result.Identifier, result.TeamID)
	}
	wantAuthorities := []string{
		"Developer ID Application: Example (TEAM123456)",
		"Developer ID Certification Authority",
		"Apple Root CA",
	}
	if !reflect.DeepEqual(result.Authorities, wantAuthorities) {
		t.Fatalf("Authorities = %#v, want %#v", result.Authorities, wantAuthorities)
	}
}

func TestParseCodeSignOutputRejectsSentinelIdentityValues(t *testing.T) {
	result := parseCodeSignOutput("Authority=(unavailable)\nTeamIdentifier=not set\n")
	if result.Signed || len(result.Authorities) != 0 || result.TeamID != "" {
		t.Fatalf("result = %#v, want no CA signature and no team ID", result)
	}
}

func TestParseCodeSignOutputDetectsAdhoc(t *testing.T) {
	result := parseCodeSignOutput(strings.Join([]string{
		"Identifier=com.test.adhoc",
		"TeamIdentifier=not set",
		"Signature=adhoc",
	}, "\n"))
	if !result.Adhoc {
		t.Fatal("Adhoc = false, want true for Signature=adhoc")
	}
	if result.Signed {
		t.Fatal("Signed = true, want false: adhoc has no authority chain")
	}
}

func TestParseCodeSignOutputRejectsConflictingSignatures(t *testing.T) {
	for _, output := range []string{
		"Authority=Apple Software Signing\nSignature=adhoc\n",
		"Signature=adhoc\nSignature size=4567\n",
		"Signature=adhoc\nSignature=adhoc\n",
	} {
		result := parseCodeSignOutput(output)
		if result.Error == "" || result.Adhoc || result.Signed {
			t.Errorf("parseCodeSignOutput(%q) = %#v, want an error without signing verdicts", output, result)
		}
	}
}

func TestParseNotarizationOutputRequiresExactSourceLine(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string
	}{
		{name: "exact", text: "source=Notarized Developer ID\n", want: "Notarized Developer ID"},
		{name: "indented exact", text: "  source=Mac App Store  \n", want: "Mac App Store"},
		{name: "path injection", text: "/tmp/source=Notarized Developer ID: rejected\n", want: ""},
		{name: "embedded", text: "origin source=Notarized Developer ID\n", want: ""},
		{name: "wrong field case", text: "SOURCE=Notarized Developer ID\n", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := parseNotarizationOutput(test.text).Source; got != test.want {
				t.Fatalf("Source = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNotarizationSourceRequiresCanonicalValue(t *testing.T) {
	for _, source := range []string{"notarized developer id", "Notarized Developer ID ", "mac app store", "Developer ID"} {
		if notarizationSource(source) {
			t.Errorf("notarizationSource(%q) = true, want false", source)
		}
	}
}

func TestCodeSignCachesCommandResultsAndStableExitErrors(t *testing.T) {
	service := newCodeSignService(2, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("unsigned"))
	var calls atomic.Int32
	service.run = func(_ context.Context, executable string, args ...string) (securityCommandOutput, error) {
		calls.Add(1)
		if executable != codeSignExecutable {
			t.Fatalf("executable = %q, want %q", executable, codeSignExecutable)
		}
		wantArgs := []string{"--display", "--verbose=4", reference.Path}
		if !reflect.DeepEqual(args, wantArgs) {
			t.Fatalf("args = %#v, want %#v", args, wantArgs)
		}
		return securityCommandOutput{text: reference.Path + ": code object is not signed at all"}, testProcessExitError{code: 1}
	}

	for range 2 {
		result, err := service.Inspect(t.Context(), reference)
		if err == nil || result.Error == "" || result.Signed || result.Source != codeSignSource {
			t.Fatalf("Inspect() = (%#v, %v), want cached unsigned command error", result, err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("runner calls = %d, want 1", got)
	}
}

func TestStableSecurityAssessmentRequiresAnUnjoinedToolVerdict(t *testing.T) {
	stable := commandAssessmentError("codesign", "/candidate", securityCommandOutput{}, testProcessExitError{code: 1})
	if !errorIsStableSecurityAssessment(stable) {
		t.Fatal("completed tool verdict is not stable")
	}
	if errorIsStableSecurityAssessment(errors.Join(stable, errors.New("close descriptor"))) {
		t.Fatal("tool verdict joined with an operational error is stable")
	}
}

func TestTransientSecurityToolErrorsAreNotCached(t *testing.T) {
	t.Run("codesign", func(t *testing.T) {
		service := newCodeSignService(2, newSecurityToolLimiter(1))
		t.Cleanup(func() { _ = service.Close() })
		reference := enrichmentTestReference(t, []byte("signed"))
		transientErr := errors.New("temporary codesign failure")
		var calls atomic.Int32
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			if calls.Add(1) == 1 {
				return securityCommandOutput{text: "temporary failure"}, transientErr
			}
			return securityCommandOutput{text: "Authority=Example\nIdentifier=example\n"}, nil
		}

		first, err := service.Inspect(t.Context(), reference)
		if !errors.Is(err, transientErr) || first.Error == "" {
			t.Fatalf("first Inspect() = (%#v, %v), want transient command error", first, err)
		}
		for range 2 {
			result, err := service.Inspect(t.Context(), reference)
			if err != nil || !result.Signed {
				t.Fatalf("retry Inspect() = (%#v, %v), want cached success", result, err)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("runner calls = %d, want transient failure plus one cached success", got)
		}
	})

	t.Run("spctl", func(t *testing.T) {
		service := newNotarizationService(2, newSecurityToolLimiter(1))
		t.Cleanup(func() { _ = service.Close() })
		reference := enrichmentTestReference(t, []byte("candidate"))
		transientErr := errors.New("temporary spctl failure")
		var calls atomic.Int32
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			if calls.Add(1) == 1 {
				return securityCommandOutput{text: "temporary failure"}, transientErr
			}
			return securityCommandOutput{text: "source=Notarized Developer ID\n"}, nil
		}

		first, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
		if !errors.Is(err, transientErr) || first.Error == "" {
			t.Fatalf("first Assess() = (%#v, %v), want transient command error", first, err)
		}
		for range 2 {
			result, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
			if err != nil || !result.Notarized {
				t.Fatalf("retry Assess() = (%#v, %v), want cached success", result, err)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("runner calls = %d, want transient failure plus one cached success", got)
		}
	})
}

func TestCodeSignTimeoutIsNotCachedAndWaiterRetries(t *testing.T) {
	service := newCodeSignService(2, newSecurityToolLimiter(1))
	service.timeout = 30 * time.Millisecond
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("signed"))
	firstEntered := make(chan struct{})
	var calls atomic.Int32
	service.run = func(ctx context.Context, _ string, _ ...string) (securityCommandOutput, error) {
		if calls.Add(1) == 1 {
			close(firstEntered)
			<-ctx.Done()
			return securityCommandOutput{}, ctx.Err()
		}
		return securityCommandOutput{text: "Authority=Example\nIdentifier=example\n"}, nil
	}

	leaderResult := make(chan error, 1)
	go func() {
		_, err := service.Inspect(t.Context(), reference)
		leaderResult <- err
	}()
	<-firstEntered
	waiterResult := make(chan struct {
		result collection.CodeSignResult
		err    error
	}, 1)
	go func() {
		result, err := service.Inspect(t.Context(), reference)
		waiterResult <- struct {
			result collection.CodeSignResult
			err    error
		}{result: result, err: err}
	}()
	waitForCodeSignWaiters(t, service, codeSignKey{version: newFileVersion(reference.Identity), path: reference.Path}, 1)

	if err := <-leaderResult; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("leader Inspect() error = %v, want context.DeadlineExceeded", err)
	}
	waiter := <-waiterResult
	if waiter.err != nil || !waiter.result.Signed {
		t.Fatalf("waiter Inspect() = (%#v, %v), want successful retry", waiter.result, waiter.err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("runner calls = %d, want timeout plus retry", got)
	}
}

func TestNotarizationTimeoutIsNotCached(t *testing.T) {
	service := newNotarizationService(2, newSecurityToolLimiter(1))
	service.timeout = 10 * time.Millisecond
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("candidate"))
	var calls atomic.Int32
	service.run = func(ctx context.Context, _ string, _ ...string) (securityCommandOutput, error) {
		if calls.Add(1) == 1 {
			<-ctx.Done()
			return securityCommandOutput{}, ctx.Err()
		}
		return securityCommandOutput{text: "source=Notarized Developer ID\n"}, nil
	}

	if _, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first Assess() error = %v, want context.DeadlineExceeded", err)
	}
	result, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
	if err != nil || !result.Notarized {
		t.Fatalf("second Assess() = (%#v, %v), want successful retry", result, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("runner calls = %d, want timeout plus retry", got)
	}
}

func TestTruncatedSecurityToolOutputIsPartialAndNotCached(t *testing.T) {
	t.Run("codesign", func(t *testing.T) {
		service := newCodeSignService(2, newSecurityToolLimiter(1))
		t.Cleanup(func() { _ = service.Close() })
		reference := enrichmentTestReference(t, []byte("signed"))
		var calls atomic.Int32
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			calls.Add(1)
			return securityCommandOutput{text: "Authority=Example\nIdentifier=example\n", truncated: true}, nil
		}
		for range 2 {
			result, err := service.Inspect(t.Context(), reference)
			if !errors.Is(err, errSecurityToolOutputTruncated) || !result.Signed || result.Identifier != "example" || result.Error == "" {
				t.Fatalf("Inspect() = (%#v, %v), want partial result and truncation error", result, err)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("runner calls = %d, want 2 uncached truncated calls", got)
		}
	})

	t.Run("spctl", func(t *testing.T) {
		service := newNotarizationService(2, newSecurityToolLimiter(1))
		t.Cleanup(func() { _ = service.Close() })
		reference := enrichmentTestReference(t, []byte("candidate"))
		var calls atomic.Int32
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			calls.Add(1)
			return securityCommandOutput{text: "source=Notarized Developer ID\n", truncated: true}, nil
		}
		for range 2 {
			result, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
			if !errors.Is(err, errSecurityToolOutputTruncated) || result.Notarized || result.Source != "Notarized Developer ID" || result.Error == "" {
				t.Fatalf("Assess() = (%#v, %v), want partial result and truncation error", result, err)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("runner calls = %d, want 2 uncached truncated calls", got)
		}
	})
}

func TestOversizedCodeSignResultIsNotCached(t *testing.T) {
	service := newCodeSignService(2, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("signed"))
	authority := strings.Repeat("A", maxCachedSecurityResultBytes+1)
	var calls atomic.Int32
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		calls.Add(1)
		return securityCommandOutput{text: "Authority=" + authority + "\n"}, nil
	}
	for range 2 {
		result, err := service.Inspect(t.Context(), reference)
		if err != nil || len(result.Authorities) != 1 {
			t.Fatalf("Inspect() = (%#v, %v), want complete uncached result", result, err)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("runner calls = %d, want 2 for an oversized result", got)
	}
}

func TestManyCodeSignAuthoritiesAreNotCached(t *testing.T) {
	service := newCodeSignService(2, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("signed"))
	const authorityCount = 4000
	var calls atomic.Int32
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		calls.Add(1)
		return securityCommandOutput{text: strings.Repeat("Authority=A\n", authorityCount)}, nil
	}
	for range 2 {
		result, err := service.Inspect(t.Context(), reference)
		if err != nil || len(result.Authorities) != authorityCount {
			t.Fatalf("Inspect() = (%d authorities, %v), want complete uncached result", len(result.Authorities), err)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("runner calls = %d, want 2 for an allocation-heavy result", got)
	}
}

func TestCodeSignCoalescesBeforeLimiterAcquisition(t *testing.T) {
	limiter := newSecurityToolLimiter(1)
	if err := limiter.acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	service := newCodeSignService(0, limiter)
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("signed"))
	var calls atomic.Int32
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		calls.Add(1)
		return securityCommandOutput{text: "Authority=Example\nIdentifier=example\n"}, nil
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := service.Inspect(t.Context(), reference)
			results <- err
		}()
	}
	close(start)
	waitForCodeSignWaiters(t, service, codeSignKey{version: newFileVersion(reference.Identity), path: reference.Path}, 1)
	if got := calls.Load(); got != 0 {
		t.Fatalf("runner calls while limiter held = %d, want 0", got)
	}
	limiter.release()
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("Inspect() error = %v", err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("runner calls = %d, want 1", got)
	}
}

func TestCodeSignMutationIsNotCached(t *testing.T) {
	service := newCodeSignService(2, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("before"))
	var calls atomic.Int32
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		calls.Add(1)
		if err := os.WriteFile(reference.Path, []byte("after!"), 0o755); err != nil {
			t.Fatalf("mutate target: %v", err)
		}
		return securityCommandOutput{text: "Authority=Example\n"}, nil
	}
	_, err := service.Inspect(t.Context(), reference)
	var integrityErr *collection.FileIntegrityError
	if !errors.As(err, &integrityErr) {
		t.Fatalf("Inspect() error = %v, want FileIntegrityError", err)
	}
	service.mu.Lock()
	cacheEntries := len(service.cache)
	service.mu.Unlock()
	if cacheEntries != 0 || calls.Load() != 1 {
		t.Fatalf("cache entries/calls = %d/%d, want 0/1", cacheEntries, calls.Load())
	}
}

func TestCodeSignBundleRejectsMultilineExecutableMetadata(t *testing.T) {
	binary, err := os.ReadFile("/bin/ls")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		executable string
		wantErr    bool
	}{
		{name: "ordinary", executable: "sample"},
		{name: "multiline", executable: "sample\nSignature=adhoc\ncopy", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle, executable := enrichmentTestAppBundle(t, map[string]any{
				"CFBundleExecutable":  tc.executable,
				"CFBundlePackageType": "APPL",
				"CFBundleIdentifier":  "com.example.sample",
			})
			if err := os.WriteFile(executable, binary, 0o755); err != nil {
				t.Fatal(err)
			}
			service := newCodeSignService(0, nil)
			t.Cleanup(func() { _ = service.Close() })
			// Inspect a copied signed binary with the real runner; never execute it.
			result, err := service.InspectBundle(t.Context(), bundle)
			if (err != nil) != tc.wantErr {
				t.Fatalf("InspectBundle() = %#v, %v, want error %t", result, err, tc.wantErr)
			}
			if result.Adhoc {
				t.Errorf("Adhoc = true for unchanged /bin/ls bytes: %#v", result)
			}
			if tc.wantErr && (result.Error == "" || result.Error != err.Error()) {
				t.Errorf("inspection error is not durable: result.Error = %q, err = %v", result.Error, err)
			}
		})
	}
}

func TestCodeSignBundleDoesNotUseCompletedCache(t *testing.T) {
	service := newCodeSignService(2, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	bundle := enrichmentTestBundleDir(t)
	var calls atomic.Int32
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		calls.Add(1)
		return securityCommandOutput{text: "Authority=Example\n"}, nil
	}
	for range 2 {
		if _, err := service.InspectBundle(t.Context(), bundle); err != nil {
			t.Fatalf("InspectBundle() error = %v", err)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("bundle runner calls = %d, want 2", got)
	}
}

func TestBundleSecurityCommandsDoNotCoalesceByPath(t *testing.T) {
	t.Run("codesign", func(t *testing.T) {
		service := newCodeSignService(0, newSecurityToolLimiter(2))
		t.Cleanup(func() { _ = service.Close() })
		bundle := enrichmentTestBundleDir(t)
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			entered <- struct{}{}
			<-release
			return securityCommandOutput{text: "Authority=Example\n"}, nil
		}
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := service.InspectBundle(t.Context(), bundle)
				errs <- err
			}()
		}
		for range 2 {
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("concurrent codesign bundle call did not enter the runner")
			}
		}
		close(release)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatalf("InspectBundle() error = %v", err)
			}
		}
	})

	t.Run("spctl", func(t *testing.T) {
		service := newNotarizationService(0, newSecurityToolLimiter(2))
		t.Cleanup(func() { _ = service.Close() })
		bundle := enrichmentTestBundleDir(t)
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			entered <- struct{}{}
			<-release
			return securityCommandOutput{text: "source=Notarized Developer ID\n"}, nil
		}
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := service.AssessBundle(t.Context(), bundle, collection.NotarizationAssessmentExecute)
				errs <- err
			}()
		}
		for range 2 {
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("concurrent spctl bundle call did not enter the runner")
			}
		}
		close(release)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatalf("AssessBundle() error = %v", err)
			}
		}
	})
}

func TestNotarizationCommandContractAndAssessmentKey(t *testing.T) {
	service := newNotarizationService(4, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("candidate"))
	var calls atomic.Int32
	var mu sync.Mutex
	var gotArgs [][]string
	service.run = func(_ context.Context, executable string, args ...string) (securityCommandOutput, error) {
		calls.Add(1)
		if executable != notarizationExecutable {
			t.Fatalf("executable = %q, want %q", executable, notarizationExecutable)
		}
		mu.Lock()
		gotArgs = append(gotArgs, append([]string(nil), args...))
		mu.Unlock()
		return securityCommandOutput{text: "source=Notarized Developer ID\n"}, nil
	}

	for _, assessment := range []collection.NotarizationAssessment{
		collection.NotarizationAssessmentExecute,
		collection.NotarizationAssessmentExecute,
		collection.NotarizationAssessmentKext,
	} {
		result, err := service.Assess(t.Context(), reference, assessment)
		if err != nil || !result.Notarized {
			t.Fatalf("Assess(%s) = (%#v, %v), want notarized", assessment, result, err)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("runner calls = %d, want 2 assessment-specific calls", got)
	}
	for _, args := range gotArgs {
		if !containsAdjacentArgs(args, "--ignore-cache", "--no-cache") {
			t.Fatalf("spctl args = %#v, want --ignore-cache followed by --no-cache", args)
		}
		if args[len(args)-1] != reference.Path {
			t.Fatalf("spctl target = %q, want %q", args[len(args)-1], reference.Path)
		}
	}
}

func TestNotarizationDoesNotTrustSourceOnCommandFailure(t *testing.T) {
	service := newNotarizationService(1, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	reference := enrichmentTestReference(t, []byte("candidate"))
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		return securityCommandOutput{text: "source=Notarized Developer ID\n"}, testProcessExitError{code: 3}
	}
	result, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
	if err == nil || result.Notarized || result.Source != "Notarized Developer ID" || result.Error == "" {
		t.Fatalf("Assess() = (%#v, %v), want sourced but rejected assessment", result, err)
	}
}

func TestNotarizationAssessmentStates(t *testing.T) {
	tests := []struct {
		name           string
		bundle         bool
		output         securityCommandOutput
		runErr         error
		wantStatus     string
		wantNotarized  bool
		wantDiagnostic string
	}{
		{
			name:          "notarized bundle",
			bundle:        true,
			output:        securityCommandOutput{text: "accepted\nsource=Notarized Developer ID\n"},
			wantStatus:    "notarized",
			wantNotarized: true,
		},
		{
			name:           "confirmed bundle rejection",
			bundle:         true,
			output:         securityCommandOutput{text: "rejected\nsource=Unnotarized Developer ID\n"},
			runErr:         testProcessExitError{code: 3},
			wantStatus:     "not_notarized",
			wantDiagnostic: "rejected",
		},
		{
			name:           "unsupported executable",
			output:         securityCommandOutput{text: "rejected (the code is valid but does not seem to be an app)\n"},
			runErr:         testProcessExitError{code: 3},
			wantStatus:     "unsupported_target",
			wantDiagnostic: "does not seem to be an app",
		},
		{
			name:           "spctl execution error",
			bundle:         true,
			runErr:         errors.New("start spctl: executable not found"),
			wantStatus:     "assessment_error",
			wantDiagnostic: "executable not found",
		},
		{
			name:           "indeterminate output keeps diagnostic",
			bundle:         true,
			output:         securityCommandOutput{text: "accepted\nsource=Developer ID\n"},
			wantStatus:     "indeterminate",
			wantDiagnostic: "accepted",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := newNotarizationService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
				return test.output, test.runErr
			}

			var result collection.NotarizationResult
			var err error
			if test.bundle {
				target := enrichmentTestBundleDir(t)
				result, err = service.AssessBundle(t.Context(), target, collection.NotarizationAssessmentExecute)
				if result.AssessmentTarget != target {
					t.Errorf("AssessmentTarget = %q, want %q", result.AssessmentTarget, target)
				}
			} else {
				reference := enrichmentTestReference(t, []byte("signed executable"))
				result, err = service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
				if result.AssessmentTarget != reference.Path {
					t.Errorf("AssessmentTarget = %q, want %q", result.AssessmentTarget, reference.Path)
				}
			}

			if result.AssessmentStatus != test.wantStatus || result.Notarized != test.wantNotarized {
				t.Errorf("result = %#v, want status %q and notarized %v", result, test.wantStatus, test.wantNotarized)
			}
			if test.runErr == nil && err != nil {
				t.Fatalf("assessment error = %v, want nil", err)
			}
			if test.runErr != nil && err == nil {
				t.Fatal("assessment error = nil, want diagnostic error")
			}
			if test.wantDiagnostic != "" && !strings.Contains(result.Error, test.wantDiagnostic) {
				t.Errorf("result.Error = %q, want text %q", result.Error, test.wantDiagnostic)
			}
		})
	}
}

func TestSecurityServicesShareLimiter(t *testing.T) {
	limiter := newSecurityToolLimiter(1)
	codeSign := newCodeSignService(0, limiter)
	notarization := newNotarizationService(0, limiter)
	t.Cleanup(func() {
		_ = codeSign.Close()
		_ = notarization.Close()
	})
	firstReference := enrichmentTestReference(t, []byte("first"))
	secondReference := enrichmentTestReference(t, []byte("second"))
	entered := make(chan string, 2)
	release := make(chan struct{})
	codeSign.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		entered <- "codesign"
		<-release
		return securityCommandOutput{text: "Authority=Example\n"}, nil
	}
	notarization.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		entered <- "spctl"
		<-release
		return securityCommandOutput{text: "source=Notarized Developer ID\n"}, nil
	}

	errs := make(chan error, 2)
	go func() {
		_, err := codeSign.Inspect(t.Context(), firstReference)
		errs <- err
	}()
	first := <-entered
	go func() {
		_, err := notarization.Assess(t.Context(), secondReference, collection.NotarizationAssessmentExecute)
		errs <- err
	}()
	select {
	case second := <-entered:
		t.Fatalf("%s entered while %s held the shared limiter", second, first)
	case <-time.After(25 * time.Millisecond):
	}
	release <- struct{}{}
	second := <-entered
	if second == first {
		t.Fatalf("second tool = %q, want the other shared-limiter consumer", second)
	}
	release <- struct{}{}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("assessment error = %v", err)
		}
	}
}

func TestResourceInstantiationSharesLimiterOnlyWithinExecution(t *testing.T) {
	plan := &Plan{
		lazyServices: []collection.LazyService{
			collection.LazyServiceCodeSign,
			collection.LazyServiceNotarization,
		},
		providers: defaultResourceProviders(),
	}
	snapshot := collection.NewSnapshot("test", time.Unix(0, 0), "host")
	first, err := plan.instantiateResources(t.Context(), snapshot)
	if err != nil {
		t.Fatalf("first instantiateResources() error = %v", err)
	}
	t.Cleanup(func() { _ = first.close() })
	second, err := plan.instantiateResources(t.Context(), snapshot)
	if err != nil {
		t.Fatalf("second instantiateResources() error = %v", err)
	}
	t.Cleanup(func() { _ = second.close() })

	firstCodeSign := first.lazy[0].closer.(*codeSignService)
	firstNotarization := first.lazy[1].closer.(*notarizationService)
	secondCodeSign := second.lazy[0].closer.(*codeSignService)
	secondNotarization := second.lazy[1].closer.(*notarizationService)
	if firstCodeSign.limiter != firstNotarization.limiter {
		t.Fatal("codesign and spctl do not share the limiter within one execution")
	}
	if secondCodeSign.limiter != secondNotarization.limiter {
		t.Fatal("codesign and spctl do not share the limiter within the second execution")
	}
	if firstCodeSign.limiter == secondCodeSign.limiter {
		t.Fatal("two resource instantiations share one security-tool limiter")
	}
	if got := cap(firstCodeSign.limiter.tokens); got != defaultSecurityToolConcurrency {
		t.Fatalf("security-tool limiter capacity = %d, want %d", got, defaultSecurityToolConcurrency)
	}
}

func TestBundleMetadataReadsOnceCachesExecutableNameAndReobservesExecutable(t *testing.T) {
	bundle, executablePath := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	var reads atomic.Int32
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		reads.Add(1)
		return readCore(ctx, path, reference)
	}

	first, err := service.Metadata(t.Context(), bundle)
	if err != nil {
		t.Fatalf("Metadata(first) error = %v", err)
	}
	if first.ExecutableReference.Path != executablePath || first.ExecutableReference.Identity.IsZero() {
		t.Fatalf("Metadata(first) executable reference = %#v, want observed %q", first.ExecutableReference, executablePath)
	}

	if err := os.WriteFile(executablePath, []byte("replacement executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	second, err := service.Metadata(t.Context(), bundle)
	if err != nil {
		t.Fatalf("Metadata(second) error = %v", err)
	}
	if reads.Load() != 1 {
		t.Fatalf("Info.plist reads = %d, want 1", reads.Load())
	}
	if first.ExecutableReference.Identity == second.ExecutableReference.Identity {
		t.Fatal("executable reference was retained in the Info.plist cache")
	}
}

func TestBundleMetadataResolvesExecutableWhenOtherKeysHaveUnexpectedTypes(t *testing.T) {
	info := map[string]any{
		"CFBundleExecutable":         "Example",
		"CFBundleIdentifier":         []any{"com.example.app"},
		"CFBundleName":               map[string]any{"en": "Example"},
		"CFBundleVersion":            42,
		"CFBundleShortVersionString": 4.2,
		"CFBundlePackageType":        true,
	}
	for _, tc := range []struct {
		name   string
		format int
	}{
		{name: "xml", format: plist.XMLFormat},
		{name: "binary", format: plist.BinaryFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle, executablePath := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
			raw, err := plist.Marshal(info, tc.format)
			if err != nil {
				t.Fatalf("marshal Info.plist: %v", err)
			}
			if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), raw, 0o644); err != nil {
				t.Fatalf("write Info.plist: %v", err)
			}
			service := newBundleService(1)
			t.Cleanup(func() { _ = service.Close() })

			result, err := service.Metadata(t.Context(), bundle)
			if err != nil {
				t.Fatalf("Metadata() error = %v, want executable resolution", err)
			}
			if result.ExecutableReference.Path != executablePath || result.ExecutableReference.Identity.IsZero() {
				t.Fatalf("Metadata() executable reference = %#v, want observed %q", result.ExecutableReference, executablePath)
			}
		})
	}
}

func TestBundleMetadataContainsPlistDecoderPanic(t *testing.T) {
	// malformed is the base64 encoding of a hand-assembled binary plist whose
	// data object declares an extended length of 0xffffffffffffffff bytes. The
	// pinned decoder panics on it (see TestSharedPluginDecoderPanicContained in
	// the system module).
	const malformed = "YnBsaXN0MDBPA///////////CAAAAAAAAAEBAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAS"
	raw, err := base64.StdEncoding.DecodeString(malformed)
	if err != nil {
		t.Fatalf("decode malformed fixture: %v", err)
	}
	bundle, _ := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), raw, 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	var reads atomic.Int32
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		reads.Add(1)
		return readCore(ctx, path, reference)
	}

	for call := 1; call <= 2; call++ {
		result, err := service.Metadata(t.Context(), bundle)
		var stableErr *stableBundleMetadataError
		if !errors.As(err, &stableErr) || !strings.Contains(err.Error(), "plist decoder panic") {
			t.Fatalf("Metadata() call %d = (%#v, %v), want stable plist decoder panic error", call, result, err)
		}
		if want := (collection.BundleMetadata{Error: err.Error()}); !reflect.DeepEqual(result, want) {
			t.Fatalf("Metadata() call %d result = %#v, want %#v", call, result, want)
		}
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("Info.plist reads = %d, want one cached decoder failure", got)
	}
}

func writeBundleMetadataFixture(t *testing.T, bundle, identifier string) {
	t.Helper()
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatal(err)
	}
	var raw strings.Builder
	if err := plist.NewEncoder(&raw).Encode(map[string]any{
		"CFBundleIdentifier": identifier,
		"CFBundleExecutable": "Swap",
	}); err != nil {
		t.Fatalf("encode Info.plist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte(raw.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(macOS, "Swap"), []byte("executable "+identifier), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestBundleMetadataRejectsBundleSwapBeforeExecutableResolution verifies the
// preflight bundle-directory identity is not discarded: swapping the bundle
// directory between the Info.plist read and executable resolution must
// surface as an integrity error, never as an executable name from one
// generation combined with an executable reference from another.
func TestBundleMetadataRejectsBundleSwapBeforeExecutableResolution(t *testing.T) {
	root := enrichmentResolvedTempDir(t)
	bundle := filepath.Join(root, "Swap.app")
	writeBundleMetadataFixture(t, bundle, "com.example.generation-a")
	replacement := filepath.Join(root, "Replacement.app")
	writeBundleMetadataFixture(t, replacement, "com.example.generation-b")

	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		executable, err := readCore(ctx, path, reference)
		// Swap the bundle directory after the leader read the Info.plist but
		// before Metadata resolves the executable.
		if moveErr := os.Rename(bundle, filepath.Join(root, "GenerationA.app")); moveErr == nil {
			_ = os.Rename(replacement, bundle)
		}
		return executable, err
	}

	result, err := service.Metadata(t.Context(), bundle)
	if err == nil {
		t.Fatal("Metadata succeeded after the bundle directory was swapped, want integrity error")
	}
	var integrityErr *collection.FileIntegrityError
	if !errors.As(err, &integrityErr) {
		t.Fatalf("Metadata error = %v, want *collection.FileIntegrityError", err)
	}
	if !result.ExecutableReference.Identity.IsZero() {
		t.Fatal("mixed-generation executable reference was returned, want zero reference")
	}
}

// TestDecodeBundleExecutableDoesNotRetainPlist verifies that the returned name
// does not keep the decoder's copy of a large binary plist alive. Binary plist
// ASCII strings are zero-copy views of that copy unless they are cloned. The
// test measures the whole process heap, so it must not run in parallel.
func TestDecodeBundleExecutableDoesNotRetainPlist(t *testing.T) {
	const (
		want      = "UniqueBundleExecutable"
		decodes   = 16
		padding   = 1 << 20
		maxGrowth = decodes * padding / 2
	)
	raw, err := plist.Marshal(map[string]any{
		"CFBundleExecutable": want,
		"IgnoredPadding":     strings.Repeat("p", padding),
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatalf("marshal binary plist: %v", err)
	}

	names := make([]string, 0, decodes)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range decodes {
		name, err := decodeBundleExecutable(raw)
		if err != nil || name != want {
			t.Fatalf("decodeBundleExecutable() = (%q, %v), want (%q, nil)", name, err, want)
		}
		names = append(names, name)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(names)
	runtime.KeepAlive(raw)
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > maxGrowth {
		t.Fatalf("%d decoded names retain %d heap bytes, want at most %d", decodes, grown, maxGrowth)
	}
}

func TestBundleMetadataReadsLargeInfoPlistWhole(t *testing.T) {
	// The padding makes Info.plist larger than the old 4 MiB read limit.
	bundle, executablePath := enrichmentTestAppBundle(t, map[string]any{
		"CFBundleExecutable": "Example",
		"Padding":            strings.Repeat("p", 5<<20),
	})
	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })

	result, err := service.Metadata(t.Context(), bundle)
	if err != nil {
		t.Fatalf("Metadata() error = %v, want nil for a large Info.plist", err)
	}
	if result.ExecutableReference.Path != executablePath {
		t.Fatalf("Metadata() executable path = %q, want %q", result.ExecutableReference.Path, executablePath)
	}
}

func TestBundleMetadataDoesNotCacheOversizedExecutableName(t *testing.T) {
	bundle, _ := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	oversized := strings.Repeat("x", maxCachedBundleResultBytes+1)
	raw, err := plist.Marshal(map[string]any{"CFBundleExecutable": oversized}, plist.XMLFormat)
	if err != nil {
		t.Fatalf("marshal Info.plist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), raw, 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	var reads atomic.Int32
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		reads.Add(1)
		executable, err := readCore(ctx, path, reference)
		if executable != oversized || err != nil {
			t.Errorf("readCore() = (%d-byte name, %v), want (%d-byte name, nil)", len(executable), err, len(oversized))
		}
		return executable, err
	}
	for range 2 {
		// macOS rejects a file name longer than 255 bytes, so executable
		// observation fails after each uncached Info.plist read.
		if _, err := service.Metadata(t.Context(), bundle); err == nil {
			t.Fatal("Metadata() error = nil, want executable observation error")
		}
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("Info.plist reads = %d, want 2 for an oversized executable name", got)
	}
}

func TestBundleMetadataCachesDeterministicMalformedInfoPlist(t *testing.T) {
	bundle, _ := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	infoPath := filepath.Join(bundle, "Contents", "Info.plist")
	if err := os.WriteFile(infoPath, []byte("not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	var reads atomic.Int32
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		reads.Add(1)
		return readCore(ctx, path, reference)
	}

	for call := 1; call <= 2; call++ {
		result, err := service.Metadata(t.Context(), bundle)
		if err == nil || !strings.Contains(result.Error, "decode bundle Info.plist") {
			t.Fatalf("Metadata() call %d = (%#v, %v), want malformed plist error", call, result, err)
		}
		var stableErr *stableBundleMetadataError
		if !errors.As(err, &stableErr) {
			t.Fatalf("Metadata() call %d error = %v, want stableBundleMetadataError", call, err)
		}
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("Info.plist reads = %d, want one cached deterministic failure", got)
	}
}

func TestBundleMetadataDoesNotCacheTransientReadFailure(t *testing.T) {
	bundle, executablePath := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	service := newBundleService(2)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	transientErr := errors.New("temporary Info.plist read failure")
	var reads atomic.Int32
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		if reads.Add(1) == 1 {
			return "", transientErr
		}
		return readCore(ctx, path, reference)
	}

	first, err := service.Metadata(t.Context(), bundle)
	if !errors.Is(err, transientErr) || first.Error == "" {
		t.Fatalf("first Metadata() = (%#v, %v), want transient read error", first, err)
	}
	for range 2 {
		result, err := service.Metadata(t.Context(), bundle)
		if err != nil || result.ExecutableReference.Path != executablePath {
			t.Fatalf("retry Metadata() = (%#v, %v), want cached success", result, err)
		}
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("Info.plist reads = %d, want transient failure plus one cached success", got)
	}
}

func TestBundleMetadataRejectsUnsafeExecutableName(t *testing.T) {
	for _, executable := range []string{"../outside", "subdir/tool", `subdir\tool`, ".", "..", "line\nbreak"} {
		t.Run(strings.NewReplacer("/", "_", "\\", "_").Replace(executable), func(t *testing.T) {
			bundle, _ := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": executable})
			service := newBundleService(1)
			t.Cleanup(func() { _ = service.Close() })
			result, err := service.Metadata(t.Context(), bundle)
			if err == nil || !strings.Contains(result.Error, "unsafe CFBundleExecutable") {
				t.Fatalf("Metadata() = (%#v, %v), want unsafe executable error", result, err)
			}
			if !result.ExecutableReference.Identity.IsZero() {
				t.Fatalf("ExecutableReference = %#v, want zero", result.ExecutableReference)
			}
		})
	}
}

func TestBundleMetadataPreservesTypedSymlinkFailure(t *testing.T) {
	bundle, executablePath := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	outside := enrichmentTestReference(t, []byte("outside"))
	if err := os.Remove(executablePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside.Path, executablePath); err != nil {
		t.Fatal(err)
	}
	service := newBundleService(1)
	t.Cleanup(func() { _ = service.Close() })
	result, err := service.Metadata(t.Context(), bundle)
	var symlinkErr *collection.FileSymlinkError
	if !errors.As(err, &symlinkErr) {
		t.Fatalf("Metadata() = (%#v, %v), want FileSymlinkError", result, err)
	}
	if symlinkErr.Path != executablePath || result.Error == "" {
		t.Fatalf("Metadata() = (%#v, %v), want executable path and error evidence", result, err)
	}
}

func TestDirectoryRevalidationPreservesIntegrityEvidenceDuringCancellation(t *testing.T) {
	expected := collection.FileIdentity{Device: 1, Inode: 2}
	observed := collection.FileIdentity{Device: 1, Inode: 3}
	integrityCause := &collection.FileIntegrityError{
		Path:     "/Applications/Example.app",
		Stage:    "directory-pre-open",
		Expected: expected,
		Observed: observed,
		Issues:   []string{"inode_changed"},
	}
	err := directoryRevalidationError(
		context.Canceled,
		"/Applications/Example.app",
		expected,
		observed,
		"bundle-post-command-full-path",
		integrityCause,
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("revalidation error = %v, want context cancellation", err)
	}
	var integrityErr *collection.FileIntegrityError
	if !errors.As(err, &integrityErr) {
		t.Fatalf("revalidation error = %v, want FileIntegrityError", err)
	}
	if integrityErr.Stage != "bundle-post-command-full-path" || !reflect.DeepEqual(integrityErr.Issues, []string{"inode_changed"}) {
		t.Fatalf("FileIntegrityError = %#v, want wrapped post-command integrity evidence", integrityErr)
	}

	pureCancellation := directoryRevalidationError(
		context.Canceled,
		"/Applications/Example.app",
		expected,
		collection.FileIdentity{},
		"bundle-post-command-full-path",
		context.Canceled,
	)
	if !errors.Is(pureCancellation, context.Canceled) {
		t.Fatalf("pure cancellation error = %v, want context cancellation", pureCancellation)
	}
	if errors.As(pureCancellation, &integrityErr) {
		t.Fatalf("pure cancellation error = %v, must not synthesize integrity evidence", pureCancellation)
	}
}

func TestBundleMetadataCoalescesConcurrentReads(t *testing.T) {
	bundle, executablePath := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
	service := newBundleService(0)
	t.Cleanup(func() { _ = service.Close() })
	readCore := service.readCore
	entered := make(chan struct{})
	release := make(chan struct{})
	var reads atomic.Int32
	service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
		reads.Add(1)
		close(entered)
		<-release
		return readCore(ctx, path, reference)
	}

	type metadataResult struct {
		metadata collection.BundleMetadata
		err      error
	}
	results := make(chan metadataResult, 2)
	for range 2 {
		go func() {
			metadata, err := service.Metadata(t.Context(), bundle)
			results <- metadataResult{metadata: metadata, err: err}
		}()
	}
	<-entered
	waitForBundleWaiters(t, service, 1)
	close(release)
	for range 2 {
		result := <-results
		if result.err != nil || result.metadata.ExecutableReference.Path != executablePath {
			t.Fatalf("Metadata() = (%#v, %v), want executable %q", result.metadata, result.err, executablePath)
		}
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("Info.plist reads = %d, want 1", got)
	}
}

func TestEnrichmentServicesCloseAndBoundCaches(t *testing.T) {
	codeSign := newCodeSignService(1, newSecurityToolLimiter(1))
	codeSign.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		return securityCommandOutput{text: "Authority=Example\n"}, nil
	}
	for _, content := range [][]byte{[]byte("one"), []byte("two")} {
		if _, err := codeSign.Inspect(t.Context(), enrichmentTestReference(t, content)); err != nil {
			t.Fatal(err)
		}
	}
	codeSign.mu.Lock()
	cacheEntries := len(codeSign.cache)
	codeSign.mu.Unlock()
	if cacheEntries != 1 {
		t.Fatalf("code-sign cache entries = %d, want 1", cacheEntries)
	}
	if err := codeSign.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := codeSign.Inspect(t.Context(), enrichmentTestReference(t, []byte("closed"))); !errors.Is(err, errSecurityServiceClosed) {
		t.Fatalf("Inspect() after Close error = %v, want errSecurityServiceClosed", err)
	}
}

func TestEnrichmentServicesRejectEveryMethodAfterClose(t *testing.T) {
	codeSign := newCodeSignService(1, newSecurityToolLimiter(1))
	var codeSignCalls atomic.Int32
	codeSign.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		codeSignCalls.Add(1)
		return securityCommandOutput{}, nil
	}
	if err := codeSign.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := codeSign.Inspect(t.Context(), collection.FileReference{}); !errors.Is(err, errSecurityServiceClosed) {
		t.Fatalf("Inspect() after Close error = %v, want errSecurityServiceClosed", err)
	}
	if _, err := codeSign.InspectBundle(t.Context(), "relative.app"); !errors.Is(err, errSecurityServiceClosed) {
		t.Fatalf("InspectBundle() after Close error = %v, want errSecurityServiceClosed", err)
	}
	if codeSignCalls.Load() != 0 {
		t.Fatalf("codesign runner calls after Close = %d, want 0", codeSignCalls.Load())
	}

	notarization := newNotarizationService(1, newSecurityToolLimiter(1))
	var notarizationCalls atomic.Int32
	notarization.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		notarizationCalls.Add(1)
		return securityCommandOutput{}, nil
	}
	if err := notarization.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := notarization.Assess(t.Context(), collection.FileReference{}, collection.NotarizationAssessmentExecute); !errors.Is(err, errSecurityServiceClosed) {
		t.Fatalf("Assess() after Close error = %v, want errSecurityServiceClosed", err)
	}
	if _, err := notarization.AssessBundle(t.Context(), "relative.app", collection.NotarizationAssessmentExecute); !errors.Is(err, errSecurityServiceClosed) {
		t.Fatalf("AssessBundle() after Close error = %v, want errSecurityServiceClosed", err)
	}
	if notarizationCalls.Load() != 0 {
		t.Fatalf("spctl runner calls after Close = %d, want 0", notarizationCalls.Load())
	}

	bundle := newBundleService(1)
	var bundleReads atomic.Int32
	bundle.readCore = func(context.Context, string, collection.FileReference) (string, error) {
		bundleReads.Add(1)
		return "", nil
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Metadata(t.Context(), "relative.app"); !errors.Is(err, errSecurityServiceClosed) {
		t.Fatalf("Metadata() after Close error = %v, want errSecurityServiceClosed", err)
	}
	if bundleReads.Load() != 0 {
		t.Fatalf("Info.plist reads after Close = %d, want 0", bundleReads.Load())
	}
}

func TestCloseUnblocksActiveCoalescedWaiters(t *testing.T) {
	t.Run("codesign", func(t *testing.T) {
		service := newCodeSignService(0, newSecurityToolLimiter(1))
		reference := enrichmentTestReference(t, []byte("signed"))
		entered := make(chan struct{})
		release := make(chan struct{})
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			close(entered)
			<-release
			return securityCommandOutput{text: "Authority=Example\n"}, nil
		}
		leader := make(chan error, 1)
		go func() {
			_, err := service.Inspect(t.Context(), reference)
			leader <- err
		}()
		<-entered
		waiter := make(chan error, 1)
		go func() {
			_, err := service.Inspect(t.Context(), reference)
			waiter <- err
		}()
		waitForCodeSignWaiters(t, service, codeSignKey{version: newFileVersion(reference.Identity), path: reference.Path}, 1)
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
		assertClosedWaiter(t, waiter)
		close(release)
		if err := <-leader; err != nil {
			t.Fatalf("leader error = %v, want nil", err)
		}
	})

	t.Run("spctl", func(t *testing.T) {
		service := newNotarizationService(0, newSecurityToolLimiter(1))
		reference := enrichmentTestReference(t, []byte("candidate"))
		entered := make(chan struct{})
		release := make(chan struct{})
		service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
			close(entered)
			<-release
			return securityCommandOutput{text: "source=Notarized Developer ID\n"}, nil
		}
		leader := make(chan error, 1)
		go func() {
			_, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
			leader <- err
		}()
		<-entered
		waiter := make(chan error, 1)
		go func() {
			_, err := service.Assess(t.Context(), reference, collection.NotarizationAssessmentExecute)
			waiter <- err
		}()
		waitForNotarizationWaiters(t, service, notarizationKey{
			version:    newFileVersion(reference.Identity),
			path:       reference.Path,
			assessment: collection.NotarizationAssessmentExecute,
		}, 1)
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
		assertClosedWaiter(t, waiter)
		close(release)
		if err := <-leader; err != nil {
			t.Fatalf("leader error = %v, want nil", err)
		}
	})

	t.Run("bundle metadata", func(t *testing.T) {
		bundle, _ := enrichmentTestAppBundle(t, map[string]any{"CFBundleExecutable": "Example"})
		service := newBundleService(0)
		readCore := service.readCore
		entered := make(chan struct{})
		release := make(chan struct{})
		service.readCore = func(ctx context.Context, path string, reference collection.FileReference) (string, error) {
			close(entered)
			<-release
			return readCore(ctx, path, reference)
		}
		leader := make(chan error, 1)
		go func() {
			_, err := service.Metadata(t.Context(), bundle)
			leader <- err
		}()
		<-entered
		waiter := make(chan error, 1)
		go func() {
			_, err := service.Metadata(t.Context(), bundle)
			waiter <- err
		}()
		waitForBundleWaiters(t, service, 1)
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
		assertClosedWaiter(t, waiter)
		close(release)
		if err := <-leader; err != nil {
			t.Fatalf("leader error = %v, want nil", err)
		}
	})
}

func TestBoundedCommandBuffer(t *testing.T) {
	buffer := &boundedCommandBuffer{limit: 4}
	if n, err := buffer.Write([]byte("abcdefgh")); err != nil || n != 8 {
		t.Fatalf("Write() = (%d, %v), want (8, nil)", n, err)
	}
	output := buffer.output()
	if output.text != "abcd" || !output.truncated {
		t.Fatalf("output = %#v, want bounded truncated text", output)
	}
}

func containsAdjacentArgs(args []string, first, second string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == first && args[i+1] == second {
			return true
		}
	}
	return false
}

func enrichmentTestReference(t *testing.T, content []byte) collection.FileReference {
	t.Helper()
	dir := enrichmentResolvedTempDir(t)
	path := filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+time.Now().Format("150405.000000000"))
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}
	service := newFileSHA1Service(0)
	t.Cleanup(func() { _ = service.Close() })
	reference, err := service.Observe(t.Context(), path)
	if err != nil {
		t.Fatalf("Observe(%q): %v", path, err)
	}
	return reference
}

func enrichmentTestBundleDir(t *testing.T) string {
	t.Helper()
	path := filepath.Join(enrichmentResolvedTempDir(t), "Example.bundle")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func enrichmentTestAppBundle(t *testing.T, info map[string]any) (string, string) {
	t.Helper()
	bundle := filepath.Join(enrichmentResolvedTempDir(t), "Example.app")
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatal(err)
	}
	var raw strings.Builder
	if err := plist.NewEncoder(&raw).Encode(info); err != nil {
		t.Fatalf("encode Info.plist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte(raw.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	executable, _ := info["CFBundleExecutable"].(string)
	executablePath := filepath.Join(macOS, executable)
	if validateBundleExecutableName(executable) == nil {
		if err := os.WriteFile(executablePath, []byte("executable"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bundle, executablePath
}

func enrichmentResolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	return dir
}

func waitForCodeSignWaiters(t *testing.T, service *codeSignService, key codeSignKey, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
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
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("code-sign waiters did not reach %d", want)
}

func waitForNotarizationWaiters(t *testing.T, service *notarizationService, key notarizationKey, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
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
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("notarization waiters did not reach %d", want)
}

func waitForBundleWaiters(t *testing.T, service *bundleService, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		service.mu.Lock()
		got := 0
		for _, call := range service.inFlight {
			got += call.waiters
		}
		service.mu.Unlock()
		if got >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("bundle waiters did not reach %d", want)
}

func assertClosedWaiter(t *testing.T, waiter <-chan error) {
	t.Helper()
	select {
	case err := <-waiter:
		if !errors.Is(err, errSecurityServiceClosed) {
			t.Fatalf("waiter error = %v, want errSecurityServiceClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiter remained blocked after Close")
	}
}

// TestKextNotarizationInstallAssessment uses the spctl output of macOS 26.
// spctl has no kext assessment type, so a kext uses the install type.
func TestKextNotarizationInstallAssessment(t *testing.T) {
	tests := []struct {
		name          string
		output        string
		exit          int
		wantStatus    string
		wantNotarized bool
		wantSource    string
		wantErr       bool
	}{
		{name: "notarized", output: "%s: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: HighPoint Technologies, Inc (DX6G69M9N2)\n", wantStatus: "notarized", wantNotarized: true, wantSource: "Notarized Developer ID"},
		{name: "Developer ID not notarized", output: "%s: rejected\nsource=Developer ID\norigin=Developer ID Application: Example (TEAM123456)\n", exit: 3, wantStatus: "not_notarized", wantSource: "Developer ID"},
		{name: "Apple platform", output: "%s: rejected\norigin=macOS Software Signing\n", exit: 3, wantStatus: "apple_platform"},
		{name: "unsigned", output: "%s: rejected\nsource=no usable signature\n", exit: 3, wantStatus: "unsigned", wantSource: "no usable signature"},
		{name: "ad hoc", output: "%s: rejected\n", exit: 3, wantStatus: "assessment_error", wantErr: true},
		{name: "Developer ID with exit 0", output: "%s: accepted\nsource=Developer ID\n", wantStatus: "indeterminate", wantSource: "Developer ID"},
		{name: "Apple origin with exit 0", output: "%s: accepted\norigin=macOS Software Signing\n", wantStatus: "indeterminate"},
		{name: "missing target", output: "%s: No such file or directory\n", exit: 1, wantStatus: "assessment_error", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := newNotarizationService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			target := enrichmentTestBundleDir(t)
			output := fmt.Sprintf(test.output, target)
			var gotArgs []string
			service.run = func(_ context.Context, _ string, args ...string) (securityCommandOutput, error) {
				gotArgs = args
				if test.exit != 0 {
					return securityCommandOutput{text: output}, testProcessExitError{code: test.exit}
				}
				return securityCommandOutput{text: output}, nil
			}
			result, err := service.AssessBundle(t.Context(), target, collection.NotarizationAssessmentKext)
			wantArgs := []string{"--assess", "--type", "install", "-vv", "--ignore-cache", "--no-cache", target}
			if !reflect.DeepEqual(gotArgs, wantArgs) {
				t.Fatalf("spctl args = %#v, want %#v", gotArgs, wantArgs)
			}
			if result.AssessmentStatus != test.wantStatus || result.Notarized != test.wantNotarized || result.Source != test.wantSource || (err != nil) != test.wantErr {
				t.Fatalf("result = %#v, error = %v; want status %q notarized %v source %q error %v", result, err, test.wantStatus, test.wantNotarized, test.wantSource, test.wantErr)
			}
			if result.Output != output {
				t.Fatalf("Output = %q, want the raw spctl output %q", result.Output, output)
			}
		})
	}
}

// TestCodeSignReportsUnsigned checks that only the codesign diagnostic for a
// target without a signature sets Unsigned.
func TestCodeSignReportsUnsigned(t *testing.T) {
	tests := []struct {
		name   string
		output string
		exit   int
		want   bool
	}{
		{name: "not signed", output: "%s: code object is not signed at all\n", exit: 1, want: true},
		{name: "missing", output: "%s: No such file or directory\n", exit: 1},
		{name: "signed", output: "Authority=Developer ID Application: Example (TEAM123456)\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bundle := enrichmentTestBundleDir(t)
			service := newCodeSignService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			output := test.output
			if strings.Contains(output, "%s") {
				output = fmt.Sprintf(output, bundle)
			}
			service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
				if test.exit != 0 {
					return securityCommandOutput{text: output}, testProcessExitError{code: test.exit}
				}
				return securityCommandOutput{text: output}, nil
			}
			result, _ := service.InspectBundle(t.Context(), bundle)
			if result.Unsigned != test.want {
				t.Fatalf("Unsigned = %v, want %v: %+v", result.Unsigned, test.want, result)
			}
		})
	}
}
