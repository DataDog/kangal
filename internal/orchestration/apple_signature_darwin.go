// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/DataDog/kangal/internal/collection"
)

// VerifyAppleBundle verifies the signature before testing the Apple anchor.
// Bundle calls use the shared command gate but cannot cache by directory alone.
func (s *codeSignService) VerifyAppleBundle(ctx context.Context, path string) (collection.AppleSignatureResult, error) {
	result := collection.AppleSignatureResult{Status: "unknown", Source: "codesign --verify; codesign --verify -R=anchor apple"}
	if err := s.ensureOpen(); err != nil {
		return result, err
	}
	identity, err := validateBundleDirectory(ctx, path, "apple-signature-preflight")
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.acquire(ctx); err != nil {
		result.Error = err.Error()
		return result, err
	}
	defer s.limiter.release()
	opened, _, err := openVerifiedDirectory(ctx, path, identity)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	result, commandErr := s.verifyAppleCommands(ctx, path, result)
	validationErr := opened.validateAndClose(ctx, "apple-signature-post-command")
	if validationErr == nil {
		validationErr = revalidateFullDirectory(ctx, path, identity, "apple-signature-post-command-full-path")
	}
	if validationErr != nil {
		result.Status, result.SignatureValid, result.AppleAnchor = "unknown", nil, nil
		commandErr = errors.Join(commandErr, validationErr)
	}
	if commandErr != nil {
		result.Error = commandErr.Error()
	}
	return result, commandErr
}

// VerifyAppleFile is the regular-file form of VerifyAppleBundle. The file
// identity is checked before and after the commands, as for Inspect.
func (s *codeSignService) VerifyAppleFile(ctx context.Context, reference collection.FileReference) (collection.AppleSignatureResult, error) {
	reference = reference.Clone()
	result := collection.AppleSignatureResult{Status: "unknown", Source: "codesign --verify; codesign --verify -R=anchor apple"}
	if err := s.ensureOpen(); err != nil {
		return result, err
	}
	if err := validateFileForSecurityTool(ctx, reference, "apple-signature-file-preflight"); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.acquire(ctx); err != nil {
		result.Error = err.Error()
		return result, err
	}
	defer s.limiter.release()
	opened, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	result, commandErr := s.verifyAppleCommands(ctx, reference.Path, result)
	validationErr := opened.validateAndClose(ctx, "apple-signature-file-post-command")
	if validationErr == nil {
		validationErr = revalidateFullPath(ctx, reference.Path, reference.Identity, "apple-signature-file-post-command-full-path")
	}
	if validationErr != nil {
		result.Status, result.SignatureValid, result.AppleAnchor = "unknown", nil, nil
		commandErr = errors.Join(commandErr, validationErr)
	}
	if commandErr != nil {
		result.Error = commandErr.Error()
	}
	return result, commandErr
}

func (s *codeSignService) verifyAppleCommands(ctx context.Context, path string, result collection.AppleSignatureResult) (collection.AppleSignatureResult, error) {
	timeout := s.timeout
	if timeout <= 0 {
		timeout = codeSignTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	output, err := s.run(callCtx, codeSignExecutable, "--verify", path)
	if callCtx.Err() != nil {
		return result, commandAssessmentError("codesign", path, output, callCtx.Err())
	}
	if output.truncated {
		result.Diagnostic = output.text
		return result, fmt.Errorf("Apple signature verification: %w", errors.Join(errSecurityToolOutputTruncated, err))
	}
	if err != nil {
		result.Diagnostic = output.text
		switch appleSignatureDiagnostic(path, output.text) {
		case "code object is not signed at all":
			result.Status, result.SignatureValid = "unsigned", boolPointer(false)
			return result, nil
		case "invalid signature (code or signature have been modified)", "a sealed resource is missing or invalid":
			result.Status, result.SignatureValid = "invalid", boolPointer(false)
			return result, nil
		default:
			return result, commandAssessmentError("codesign", path, output, err)
		}
	}
	result.SignatureValid = boolPointer(true)
	output, err = s.run(callCtx, codeSignExecutable, "--verify", "-R=anchor apple", path)
	if callCtx.Err() != nil {
		return result, commandAssessmentError("codesign", path, output, callCtx.Err())
	}
	if output.truncated {
		result.Diagnostic = output.text
		return result, fmt.Errorf("Apple anchor verification: %w", errors.Join(errSecurityToolOutputTruncated, err))
	}
	if err == nil {
		result.Status, result.AppleAnchor = "apple", boolPointer(true)
		return result, nil
	}
	result.Diagnostic = output.text
	if appleSignatureDiagnostic(path, output.text) == "does not satisfy specified requirement(s)" {
		result.Status, result.AppleAnchor = "non_apple", boolPointer(false)
		return result, nil
	}
	return result, commandAssessmentError("codesign", path, output, err)
}

// Parse only the tool's target-prefixed diagnostic, never a substring in a
// path, a nested-resource line, or an unexpected multi-line error.
func appleSignatureDiagnostic(path, output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], path+": ") {
		return ""
	}
	return strings.TrimPrefix(lines[0], path+": ")
}

func boolPointer(value bool) *bool { return &value }
