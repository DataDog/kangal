// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"testing"
)

type testSHA1Handle struct{}

func (*testSHA1Handle) Observe(ctx context.Context, path string) (FileReference, error) {
	if err := ctx.Err(); err != nil {
		return FileReference{}, err
	}
	return FileReference{Path: path}, nil
}

func (*testSHA1Handle) Digest(ctx context.Context, reference FileReference) (SHA1Result, error) {
	if err := ctx.Err(); err != nil {
		return SHA1Result{}, err
	}
	return SHA1Result{Reference: reference.Clone()}, nil
}

func TestWithSHA1HandleRejectsNil(t *testing.T) {
	option, err := WithSHA1Handle(nil)
	if err == nil || err.Error() != "SHA-1 handle must not be nil" {
		t.Fatalf("WithSHA1Handle(nil) error = %v, want %q", err, "SHA-1 handle must not be nil")
	}
	if option != nil {
		t.Errorf("WithSHA1Handle(nil) option = %#v, want nil", option)
	}
}

func TestWithSHA1HandleRejectsTypedNil(t *testing.T) {
	var handle *testSHA1Handle
	option, err := WithSHA1Handle(handle)
	if err == nil || err.Error() != "SHA-1 handle must not be nil" {
		t.Fatalf("WithSHA1Handle(typed nil) error = %v, want nil-handle error", err)
	}
	if option != nil {
		t.Errorf("WithSHA1Handle(typed nil) option = %#v, want nil", option)
	}
}

func TestRunSHA1ReturnsDeclaredHandle(t *testing.T) {
	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"declared": {Lazy: []LazyService{LazyServiceSHA1}},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	handle := &testSHA1Handle{}
	handleOption, err := WithSHA1Handle(handle)
	if err != nil {
		t.Fatalf("WithSHA1Handle() error = %v, want nil", err)
	}
	run := NewRun(Snapshot{}, plansOption, handleOption)

	got, err := run.SHA1("declared")
	if err != nil {
		t.Fatalf("SHA1(declared) error = %v, want nil", err)
	}
	if got != handle {
		t.Fatalf("SHA1(declared) handle = %#v, want %#v", got, handle)
	}

	reference, err := got.Observe(t.Context(), "/tmp/artifact")
	if err != nil {
		t.Fatalf("declared handle Observe() error = %v, want nil", err)
	}
	if reference.Path != "/tmp/artifact" {
		t.Errorf("declared handle Observe() path = %q, want %q", reference.Path, "/tmp/artifact")
	}
}

func TestRunSHA1RejectsInvalidAccess(t *testing.T) {
	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"declared":   {Lazy: []LazyService{LazyServiceSHA1}},
		"undeclared": {},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	handleOption, err := WithSHA1Handle(&testSHA1Handle{})
	if err != nil {
		t.Fatalf("WithSHA1Handle() error = %v, want nil", err)
	}

	tests := []struct {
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
			run:        NewRun(Snapshot{}, plansOption, handleOption),
			moduleName: "unknown",
			wantErr:    `module "unknown" is not selected for this run`,
		},
		{
			name:       "undeclared service",
			run:        NewRun(Snapshot{}, plansOption, handleOption),
			moduleName: "undeclared",
			wantErr:    `module "undeclared" did not declare lazy service sha1`,
		},
		{
			name:       "missing handle",
			run:        NewRun(Snapshot{}, plansOption),
			moduleName: "declared",
			wantErr:    "shared sha1 service is unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.run.SHA1(tt.moduleName)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("SHA1(%q) error = %v, want %q", tt.moduleName, err, tt.wantErr)
			}
			if got != nil {
				t.Errorf("SHA1(%q) handle = %#v, want nil", tt.moduleName, got)
			}
		})
	}
}

func TestFileReferenceCloneIsIndependent(t *testing.T) {
	original := FileReference{
		Path:            "/resolved/file",
		OriginalPath:    "/discovered/file",
		SymlinkTarget:   "target",
		Identity:        FileIdentity{Device: 1, Inode: 2, Size: 3},
		IntegrityIssues: []string{"device", "size"},
	}
	clone := original.Clone()

	original.IntegrityIssues[0] = "source mutation"
	if got := clone.IntegrityIssues[0]; got != "device" {
		t.Errorf("clone issue after source mutation = %q, want %q", got, "device")
	}
	clone.IntegrityIssues[1] = "clone mutation"
	if got := original.IntegrityIssues[1]; got != "size" {
		t.Errorf("source issue after clone mutation = %q, want %q", got, "size")
	}
	if clone.Path != "/resolved/file" || clone.OriginalPath != "/discovered/file" || clone.SymlinkTarget != "target" {
		t.Errorf("clone path evidence = %+v, want copied path fields", clone)
	}
	if clone.Identity != (FileIdentity{Device: 1, Inode: 2, Size: 3}) {
		t.Errorf("clone identity = %+v, want copied identity", clone.Identity)
	}
}

func TestSHA1ResultCloneIsIndependent(t *testing.T) {
	original := SHA1Result{
		Digest: "1f8ac10f23c5b5bc1167bda84b833e5c057a77d2",
		Reference: FileReference{
			Path:            "/resolved/file",
			IntegrityIssues: []string{"before", "after"},
		},
	}
	clone := original.Clone()

	original.Reference.IntegrityIssues[0] = "source mutation"
	if got := clone.Reference.IntegrityIssues[0]; got != "before" {
		t.Errorf("clone issue after source mutation = %q, want %q", got, "before")
	}
	clone.Reference.IntegrityIssues[1] = "clone mutation"
	if got := original.Reference.IntegrityIssues[1]; got != "after" {
		t.Errorf("source issue after clone mutation = %q, want %q", got, "after")
	}
	if clone.Digest != original.Digest {
		t.Errorf("clone digest = %q, want %q", clone.Digest, original.Digest)
	}
}

func TestFileIdentityIsZero(t *testing.T) {
	tests := []struct {
		name     string
		identity FileIdentity
		want     bool
	}{
		{name: "zero", want: true},
		{name: "identity field", identity: FileIdentity{Inode: 1}},
		{name: "timestamp field", identity: FileIdentity{BTimeNsec: 1}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.identity.IsZero(); got != tt.want {
				t.Errorf("IsZero() = %t, want %t for %+v", got, tt.want, tt.identity)
			}
		})
	}
}

func TestFileIntegrityErrorFormatting(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "stage and issues",
			err: &FileIntegrityError{
				Path:   "/tmp/artifact",
				Stage:  "post-read",
				Issues: []string{"size changed", "mtime changed"},
			},
			want: `file integrity check failed during post-read for "/tmp/artifact": size changed, mtime changed`,
		},
		{
			name: "defaults",
			err:  &FileIntegrityError{Path: "/tmp/artifact"},
			want: `file integrity check failed during validation for "/tmp/artifact": identity mismatch`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFileSymlinkErrorFormatting(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "target",
			err: &FileSymlinkError{
				Path:      "/tmp/artifact",
				Component: "/tmp",
				Target:    "/private/tmp",
			},
			want: `refuse implicit symlink traversal for "/tmp/artifact" at "/tmp" -> "/private/tmp"`,
		},
		{
			name: "path component fallback",
			err:  &FileSymlinkError{Path: "/tmp/artifact"},
			want: `refuse implicit symlink traversal for "/tmp/artifact" at "/tmp/artifact"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
