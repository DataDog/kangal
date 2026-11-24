// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

func TestVerifyAppleBundleStates(t *testing.T) {
	tests := []struct {
		name, first, second, want string
		firstErr, secondErr       bool
		valid, apple              *bool
		calls                     int
		wantErr                   bool
	}{
		{name: "Apple", want: "apple", valid: boolPointer(true), apple: boolPointer(true), calls: 2},
		{name: "valid non Apple", second: "does not satisfy specified requirement(s)", secondErr: true, want: "non_apple", valid: boolPointer(true), apple: boolPointer(false), calls: 2},
		{name: "unsigned", first: "code object is not signed at all", firstErr: true, want: "unsigned", valid: boolPointer(false), calls: 1},
		{name: "invalid", first: "invalid signature (code or signature have been modified)", firstErr: true, want: "invalid", valid: boolPointer(false), calls: 1},
		{name: "tool error", first: "Permission denied", firstErr: true, want: "unknown", calls: 1, wantErr: true},
		{name: "anchor error", second: "Permission denied", secondErr: true, want: "unknown", valid: boolPointer(true), calls: 2, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bundle := enrichmentTestBundleDir(t)
			service := newCodeSignService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			calls := 0
			service.run = func(_ context.Context, executable string, args ...string) (securityCommandOutput, error) {
				calls++
				expected := []string{"--verify", bundle}
				if calls == 2 {
					expected = []string{"--verify", "-R=anchor apple", bundle}
				}
				if executable != codeSignExecutable || !reflect.DeepEqual(args, expected) {
					t.Fatalf("command = %s %#v", executable, args)
				}
				text, failed := test.first, test.firstErr
				if calls == 2 {
					text, failed = test.second, test.secondErr
				}
				if text != "" {
					text = bundle + ": " + text
				}
				if failed {
					return securityCommandOutput{text: text}, errors.New("exit status 1")
				}
				return securityCommandOutput{text: text}, nil
			}
			result, err := service.VerifyAppleBundle(t.Context(), bundle)
			if result.Status != test.want || !reflect.DeepEqual(result.SignatureValid, test.valid) || !reflect.DeepEqual(result.AppleAnchor, test.apple) || calls != test.calls || (err != nil) != test.wantErr {
				t.Fatalf("result=%+v calls=%d error=%v", result, calls, err)
			}
		})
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
	for _, stage := range []int{1, 2} {
		name := "signature"
		if stage == 2 {
			name = "anchor"
		}
		t.Run(name, func(t *testing.T) {
			bundle := enrichmentTestBundleDir(t)
			service := newCodeSignService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			diagnostic := bundle + ": retained diagnostic prefix"
			commandErr := errors.New("exit status 1")
			calls := 0
			service.run = func(context.Context, string, ...string) (securityCommandOutput, error) {
				calls++
				if calls == stage {
					return securityCommandOutput{text: diagnostic, truncated: true}, commandErr
				}
				return securityCommandOutput{}, nil
			}
			result, err := service.VerifyAppleBundle(t.Context(), bundle)
			if !errors.Is(err, errSecurityToolOutputTruncated) || !errors.Is(err, commandErr) || result.Error == "" || result.Diagnostic != diagnostic {
				t.Fatalf("truncated diagnostic lost: result=%+v error=%v", result, err)
			}
			var valid *bool
			if stage == 2 {
				valid = boolPointer(true)
			}
			if result.Status != "unknown" || result.AppleAnchor != nil || !reflect.DeepEqual(result.SignatureValid, valid) || calls != stage {
				t.Fatalf("truncated output classified: result=%+v calls=%d", result, calls)
			}
		})
	}
}

func TestVerifyAppleFileStates(t *testing.T) {
	tests := []struct {
		name, second, want string
		secondErr          bool
		apple              *bool
	}{
		{name: "Apple", want: "apple", apple: boolPointer(true)},
		{name: "self-signed leaf", second: "does not satisfy specified requirement(s)", secondErr: true, want: "non_apple", apple: boolPointer(false)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reference := enrichmentTestReference(t, []byte("module"))
			service := newCodeSignService(0, newSecurityToolLimiter(1))
			t.Cleanup(func() { _ = service.Close() })
			calls := 0
			service.run = func(_ context.Context, executable string, args ...string) (securityCommandOutput, error) {
				calls++
				expected := []string{"--verify", reference.Path}
				if calls == 2 {
					expected = []string{"--verify", "-R=anchor apple", reference.Path}
				}
				if executable != codeSignExecutable || !reflect.DeepEqual(args, expected) {
					t.Fatalf("command = %s %#v", executable, args)
				}
				if calls == 2 && test.secondErr {
					return securityCommandOutput{text: reference.Path + ": " + test.second}, errors.New("exit status 1")
				}
				return securityCommandOutput{}, nil
			}
			result, err := service.VerifyAppleFile(t.Context(), reference)
			if err != nil || result.Status != test.want || !reflect.DeepEqual(result.SignatureValid, boolPointer(true)) || !reflect.DeepEqual(result.AppleAnchor, test.apple) || calls != 2 {
				t.Fatalf("result=%+v calls=%d error=%v", result, calls, err)
			}
		})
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
