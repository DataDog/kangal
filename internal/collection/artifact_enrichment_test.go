// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"testing"
)

type testCodeSignHandle struct{}

func (*testCodeSignHandle) Inspect(ctx context.Context, _ FileReference) (CodeSignResult, error) {
	if err := ctx.Err(); err != nil {
		return CodeSignResult{}, err
	}
	return CodeSignResult{Signed: true}, nil
}

func (*testCodeSignHandle) InspectBundle(ctx context.Context, _ string) (CodeSignResult, error) {
	if err := ctx.Err(); err != nil {
		return CodeSignResult{}, err
	}
	return CodeSignResult{Signed: true}, nil
}

type testNotarizationHandle struct{}

func (*testNotarizationHandle) Assess(ctx context.Context, _ FileReference, _ NotarizationAssessment) (NotarizationResult, error) {
	if err := ctx.Err(); err != nil {
		return NotarizationResult{}, err
	}
	return NotarizationResult{Notarized: true}, nil
}

func (*testNotarizationHandle) AssessBundle(ctx context.Context, _ string, _ NotarizationAssessment) (NotarizationResult, error) {
	if err := ctx.Err(); err != nil {
		return NotarizationResult{}, err
	}
	return NotarizationResult{Notarized: true}, nil
}

type testBundleHandle struct{}

func (*testBundleHandle) Metadata(ctx context.Context, _ string) (BundleMetadata, error) {
	if err := ctx.Err(); err != nil {
		return BundleMetadata{}, err
	}
	return BundleMetadata{}, nil
}

func TestArtifactHandleOptionsRejectNil(t *testing.T) {
	var typedNilCodeSign *testCodeSignHandle
	var typedNilNotarization *testNotarizationHandle
	var typedNilBundle *testBundleHandle

	tests := []struct {
		name    string
		build   func() (RunOption, error)
		wantErr string
	}{
		{
			name:    "nil code signing",
			build:   func() (RunOption, error) { return WithCodeSignHandle(nil) },
			wantErr: "code-signing handle must not be nil",
		},
		{
			name:    "typed nil code signing",
			build:   func() (RunOption, error) { return WithCodeSignHandle(typedNilCodeSign) },
			wantErr: "code-signing handle must not be nil",
		},
		{
			name:    "nil notarization",
			build:   func() (RunOption, error) { return WithNotarizationHandle(nil) },
			wantErr: "notarization handle must not be nil",
		},
		{
			name:    "typed nil notarization",
			build:   func() (RunOption, error) { return WithNotarizationHandle(typedNilNotarization) },
			wantErr: "notarization handle must not be nil",
		},
		{
			name:    "nil bundle",
			build:   func() (RunOption, error) { return WithBundleHandle(nil) },
			wantErr: "bundle handle must not be nil",
		},
		{
			name:    "typed nil bundle",
			build:   func() (RunOption, error) { return WithBundleHandle(typedNilBundle) },
			wantErr: "bundle handle must not be nil",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option, err := tt.build()
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("handle option error = %v, want %q", err, tt.wantErr)
			}
			if option != nil {
				t.Errorf("handle option = %#v, want nil", option)
			}
		})
	}
}

func TestRunReturnsDeclaredArtifactHandles(t *testing.T) {
	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"declared": {Lazy: []LazyService{
			LazyServiceCodeSign,
			LazyServiceNotarization,
			LazyServiceBundle,
		}},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}

	codeSign := &testCodeSignHandle{}
	codeSignOption, err := WithCodeSignHandle(codeSign)
	if err != nil {
		t.Fatalf("WithCodeSignHandle() error = %v, want nil", err)
	}
	notarization := &testNotarizationHandle{}
	notarizationOption, err := WithNotarizationHandle(notarization)
	if err != nil {
		t.Fatalf("WithNotarizationHandle() error = %v, want nil", err)
	}
	bundle := &testBundleHandle{}
	bundleOption, err := WithBundleHandle(bundle)
	if err != nil {
		t.Fatalf("WithBundleHandle() error = %v, want nil", err)
	}

	run := NewRun(Snapshot{}, plansOption, codeSignOption, notarizationOption, bundleOption)

	gotCodeSign, err := run.CodeSign("declared")
	if err != nil {
		t.Fatalf("CodeSign(declared) error = %v, want nil", err)
	}
	if gotCodeSign != codeSign {
		t.Errorf("CodeSign(declared) = %#v, want %#v", gotCodeSign, codeSign)
	}
	gotNotarization, err := run.Notarization("declared")
	if err != nil {
		t.Fatalf("Notarization(declared) error = %v, want nil", err)
	}
	if gotNotarization != notarization {
		t.Errorf("Notarization(declared) = %#v, want %#v", gotNotarization, notarization)
	}
	gotBundle, err := run.Bundle("declared")
	if err != nil {
		t.Fatalf("Bundle(declared) error = %v, want nil", err)
	}
	if gotBundle != bundle {
		t.Errorf("Bundle(declared) = %#v, want %#v", gotBundle, bundle)
	}
}

func TestRunArtifactHandlesRejectInvalidAccess(t *testing.T) {
	type accessor func(*Run, string) (any, error)
	tests := []struct {
		name        string
		service     LazyService
		option      RunOption
		access      accessor
		unavailable string
	}{
		{
			name:    "code signing",
			service: LazyServiceCodeSign,
			option:  mustCodeSignOption(t, &testCodeSignHandle{}),
			access: func(run *Run, moduleName string) (any, error) {
				return run.CodeSign(moduleName)
			},
			unavailable: "shared codesign service is unavailable",
		},
		{
			name:    "notarization",
			service: LazyServiceNotarization,
			option:  mustNotarizationOption(t, &testNotarizationHandle{}),
			access: func(run *Run, moduleName string) (any, error) {
				return run.Notarization(moduleName)
			},
			unavailable: "shared notarization service is unavailable",
		},
		{
			name:    "bundle",
			service: LazyServiceBundle,
			option:  mustBundleOption(t, &testBundleHandle{}),
			access: func(run *Run, moduleName string) (any, error) {
				return run.Bundle(moduleName)
			},
			unavailable: "shared bundle service is unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plansOption, err := WithModulePlans(map[string]ModulePlan{
				"declared":   {Lazy: []LazyService{tt.service}},
				"undeclared": {},
			})
			if err != nil {
				t.Fatalf("WithModulePlans() error = %v, want nil", err)
			}

			cases := []struct {
				name       string
				run        *Run
				moduleName string
				wantErr    string
			}{
				{
					name:       "nil run",
					moduleName: "declared",
					wantErr:    "collection run is required",
				},
				{
					name:       "unknown module",
					run:        NewRun(Snapshot{}, plansOption, tt.option),
					moduleName: "unknown",
					wantErr:    `module "unknown" is not selected for this run`,
				},
				{
					name:       "undeclared service",
					run:        NewRun(Snapshot{}, plansOption, tt.option),
					moduleName: "undeclared",
					wantErr:    `module "undeclared" did not declare lazy service ` + tt.service.String(),
				},
				{
					name:       "missing handle",
					run:        NewRun(Snapshot{}, plansOption),
					moduleName: "declared",
					wantErr:    tt.unavailable,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					got, err := tt.access(tc.run, tc.moduleName)
					if err == nil || err.Error() != tc.wantErr {
						t.Fatalf("artifact accessor error = %v, want %q", err, tc.wantErr)
					}
					if got != nil {
						t.Errorf("artifact accessor handle = %#v, want nil", got)
					}
				})
			}
		})
	}
}

func TestNotarizationAssessmentString(t *testing.T) {
	tests := []struct {
		assessment NotarizationAssessment
		want       string
	}{
		{assessment: NotarizationAssessmentExecute, want: "execute"},
		{assessment: NotarizationAssessmentKext, want: "kext"},
		{assessment: 255, want: "notarization_assessment(255)"},
	}

	for _, tt := range tests {
		if got := tt.assessment.String(); got != tt.want {
			t.Errorf("NotarizationAssessment(%d).String() = %q, want %q", tt.assessment, got, tt.want)
		}
	}
}

func TestArtifactResultsCloneIndependently(t *testing.T) {
	codeSign := CodeSignResult{
		Signed:      true,
		Authorities: []string{"leaf", "root"},
		Identifier:  "com.example.binary",
		TeamID:      "TEAMID1234",
		Source:      "codesign",
	}
	codeSignClone := codeSign.Clone()
	codeSign.Authorities[0] = "source mutation"
	codeSignClone.Authorities[1] = "clone mutation"
	if got := codeSignClone.Authorities[0]; got != "leaf" {
		t.Errorf("code-sign clone after source mutation = %q, want leaf", got)
	}
	if got := codeSign.Authorities[1]; got != "root" {
		t.Errorf("code-sign source after clone mutation = %q, want root", got)
	}

	notarization := NotarizationResult{Notarized: true, Source: "spctl"}
	if clone := notarization.Clone(); clone != notarization {
		t.Errorf("notarization Clone() = %+v, want %+v", clone, notarization)
	}
}

func mustCodeSignOption(t *testing.T, handle CodeSignHandle) RunOption {
	t.Helper()
	option, err := WithCodeSignHandle(handle)
	if err != nil {
		t.Fatalf("WithCodeSignHandle() error = %v, want nil", err)
	}
	return option
}

func mustNotarizationOption(t *testing.T, handle NotarizationHandle) RunOption {
	t.Helper()
	option, err := WithNotarizationHandle(handle)
	if err != nil {
		t.Fatalf("WithNotarizationHandle() error = %v, want nil", err)
	}
	return option
}

func mustBundleOption(t *testing.T, handle BundleHandle) RunOption {
	t.Helper()
	option, err := WithBundleHandle(handle)
	if err != nil {
		t.Fatalf("WithBundleHandle() error = %v, want nil", err)
	}
	return option
}

func (*testCodeSignHandle) VerifyAppleBundle(ctx context.Context, _ string) (AppleSignatureResult, error) {
	if err := ctx.Err(); err != nil {
		return AppleSignatureResult{}, err
	}
	return AppleSignatureResult{Status: "unknown"}, nil
}

func (*testCodeSignHandle) VerifyAppleFile(ctx context.Context, _ FileReference) (AppleSignatureResult, error) {
	if err := ctx.Err(); err != nil {
		return AppleSignatureResult{}, err
	}
	return AppleSignatureResult{Status: "unknown"}, nil
}
