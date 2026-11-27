// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

// TestVerifyAppleSignatureOneRun uses the codesign output of macOS 26: one
// codesign --verify -R=anchor apple run gives both answers.
func TestVerifyAppleSignatureOneRun(t *testing.T) {
	tests := []struct {
		name, output string
		exit         int
		want         string
		valid, apple *bool
		wantErr      bool
	}{
		{name: "Apple", want: "apple", valid: boolPointer(true), apple: boolPointer(true)},
		{name: "valid non Apple on macOS 26", output: "test-requirement: code failed to satisfy specified code requirement(s)\n", exit: 3, want: "non_apple", valid: boolPointer(true), apple: boolPointer(false)},
		{name: "valid non Apple on earlier macOS", output: "%s: does not satisfy specified requirement(s)\n", exit: 3, want: "non_apple", valid: boolPointer(true), apple: boolPointer(false)},
		{name: "requirement text with exit 1", output: "test-requirement: code failed to satisfy specified code requirement(s)\n", exit: 1, want: "unknown", wantErr: true},
		{name: "unsigned", output: "%s: code object is not signed at all\n", exit: 1, want: "unsigned", valid: boolPointer(false)},
		{name: "invalid", output: "%s: invalid signature (code or signature have been modified)\n", exit: 1, want: "invalid", valid: boolPointer(false)},
		{name: "tool error", output: "%s: No such file or directory\n", exit: 1, want: "unknown", wantErr: true},
	}
	for _, test := range tests {
		for _, form := range []string{"file", "bundle"} {
			t.Run(test.name+" "+form, func(t *testing.T) {
				service := newCodeSignService(0, newSecurityToolLimiter(1))
				t.Cleanup(func() { _ = service.Close() })
				var path string
				verify := func() (collection.AppleSignatureResult, error) {
					return service.VerifyAppleBundle(t.Context(), path)
				}
				if form == "file" {
					reference := enrichmentTestReference(t, []byte("module"))
					path = reference.Path
					verify = func() (collection.AppleSignatureResult, error) {
						return service.VerifyAppleFile(t.Context(), reference)
					}
				} else {
					path = enrichmentTestBundleDir(t)
				}
				output := test.output
				if strings.Contains(output, "%s") {
					output = fmt.Sprintf(output, path)
				}
				var calls [][]string
				service.run = func(_ context.Context, executable string, args ...string) (securityCommandOutput, error) {
					calls = append(calls, args)
					if test.exit != 0 {
						return securityCommandOutput{text: output}, testProcessExitError{code: test.exit}
					}
					return securityCommandOutput{text: output}, nil
				}
				result, err := verify()
				wantCalls := [][]string{{"--verify", "-R=anchor apple", path}}
				if !reflect.DeepEqual(calls, wantCalls) {
					t.Fatalf("codesign calls = %#v, want %#v", calls, wantCalls)
				}
				if result.Status != test.want || !reflect.DeepEqual(result.SignatureValid, test.valid) || !reflect.DeepEqual(result.AppleAnchor, test.apple) || (err != nil) != test.wantErr {
					t.Fatalf("result=%+v error=%v", result, err)
				}
				if result.Source != "codesign --verify -R=anchor apple" {
					t.Fatalf("Source = %q", result.Source)
				}
				if test.exit != 0 && result.Diagnostic != output {
					t.Fatalf("Diagnostic = %q, want the codesign output %q", result.Diagnostic, output)
				}
			})
		}
	}
}

func TestVerifyAppleBundleUnknownEvidence(t *testing.T) {
	for _, kind := range []string{"truncated", "unprefixed", "multiple lines", "cancelled", "replacement"} {
		t.Run(kind, func(t *testing.T) {
			bundle := enrichmentTestBundleDir(t)
			service := newCodeSignService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
				calls++
				switch kind {
				case "truncated":
					return securityCommandOutput{text: bundle + ": code object is not signed at all", truncated: true}, errors.New("exit")
				case "unprefixed":
					return securityCommandOutput{text: "code object is not signed at all"}, errors.New("exit")
				case "multiple lines":
					return securityCommandOutput{text: bundle + ": code object is not signed at all\nextra diagnostic"}, errors.New("exit")
				case "cancelled":
					cancel()
					return securityCommandOutput{}, ctx.Err()
				case "replacement":
					if calls == 1 {
						if err := os.Rename(bundle, bundle+"-old"); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(bundle, 0o700); err != nil {
							t.Fatal(err)
						}
					}
				}
				return securityCommandOutput{}, nil
			}
			result, err := service.VerifyAppleBundle(ctx, bundle)
			if err == nil || result.Status != "unknown" || result.AppleAnchor != nil {
				t.Fatalf("result=%+v error=%v", result, err)
			}
			if kind == "replacement" && result.SignatureValid != nil {
				t.Fatal("replacement retained verification")
			}
		})
	}
}

func TestVerifyAppleBundleRejectsSymlink(t *testing.T) {
	service := newCodeSignService(0, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	target := enrichmentTestBundleDir(t)
	link := filepath.Join(t.TempDir(), "linked.bundle")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		t.Fatal("unsafe source reached command")
		return securityCommandOutput{}, nil
	}
	result, err := service.VerifyAppleBundle(t.Context(), link)
	var symlinkErr *collection.FileSymlinkError
	if !errors.As(err, &symlinkErr) || result.Status != "unknown" {
		t.Fatalf("result=%+v error=%v", result, err)
	}
}

func TestVerifyAppleBundleRetainsTruncatedDiagnostic(t *testing.T) {
	bundle := enrichmentTestBundleDir(t)
	service := newCodeSignService(0, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	diagnostic := bundle + ": retained diagnostic prefix"
	commandErr := testProcessExitError{code: 3}
	calls := 0
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		calls++
		return securityCommandOutput{text: diagnostic, truncated: true}, commandErr
	}
	result, err := service.VerifyAppleBundle(t.Context(), bundle)
	if !errors.Is(err, errSecurityToolOutputTruncated) || !errors.Is(err, commandErr) || result.Error == "" || result.Diagnostic != diagnostic {
		t.Fatalf("truncated diagnostic lost: result=%+v error=%v", result, err)
	}
	if result.Status != "unknown" || result.AppleAnchor != nil || result.SignatureValid != nil || calls != 1 {
		t.Fatalf("truncated output classified: result=%+v calls=%d", result, calls)
	}
}

func TestVerifyAppleFileReplacementIsUnknown(t *testing.T) {
	reference := enrichmentTestReference(t, []byte("module"))
	service := newCodeSignService(0, newSecurityToolLimiter(1))
	t.Cleanup(func() { _ = service.Close() })
	service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
		if err := os.Rename(reference.Path, reference.Path+"-old"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(reference.Path, []byte("planted"), 0o755); err != nil {
			t.Fatal(err)
		}
		return securityCommandOutput{}, nil
	}
	result, err := service.VerifyAppleFile(t.Context(), reference)
	if err == nil || result.Status != "unknown" || result.SignatureValid != nil || result.AppleAnchor != nil || result.Error == "" {
		t.Fatalf("result=%+v error=%v", result, err)
	}
}
