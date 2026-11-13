// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

type dyldTestSHA1Handle struct{}

func (dyldTestSHA1Handle) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	if err := ctx.Err(); err != nil {
		return collection.FileReference{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return collection.FileReference{}, err
	}
	return collection.FileReference{
		Path:         path,
		OriginalPath: path,
		Identity: collection.FileIdentity{
			Device: 1,
			Inode:  1,
			Mode:   uint32(info.Mode()),
			Size:   info.Size(),
		},
	}, nil
}

func (dyldTestSHA1Handle) Digest(ctx context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	if err := ctx.Err(); err != nil {
		return collection.SHA1Result{}, err
	}
	content, err := os.ReadFile(reference.Path)
	if err != nil {
		return collection.SHA1Result{}, err
	}
	return collection.SHA1Result{
		Digest:    sha1Sum(content),
		Reference: reference.Clone(),
	}, nil
}

type dyldRecordingSHA1Handle struct {
	reference        collection.FileReference
	result           collection.SHA1Result
	observeErr       error
	digestErr        error
	observedPaths    []string
	digestReferences []collection.FileReference
}

var dyldEnvironmentTestHandles *systemTestEnrichmentHandles

func (h *dyldRecordingSHA1Handle) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	if err := ctx.Err(); err != nil {
		return collection.FileReference{}, err
	}
	h.observedPaths = append(h.observedPaths, path)
	return h.reference.Clone(), h.observeErr
}

func (h *dyldRecordingSHA1Handle) Digest(ctx context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	if err := ctx.Err(); err != nil {
		return collection.SHA1Result{}, err
	}
	h.digestReferences = append(h.digestReferences, reference.Clone())
	return h.result.Clone(), h.digestErr
}

func newDyldTestCollectionRun(t *testing.T, handles ...collection.SHA1Handle) *collection.Run {
	t.Helper()
	if len(handles) > 1 {
		t.Fatalf("newDyldTestCollectionRun() handles = %d, want at most 1", len(handles))
	}
	var sha1Handle collection.SHA1Handle = dyldTestSHA1Handle{}
	if len(handles) == 1 {
		sha1Handle = handles[0]
	}
	handleSet := dyldEnvironmentTestHandles
	if handleSet == nil {
		handleSet = newSystemTestEnrichmentHandles()
	}
	handleSet.SHA1 = sha1Handle
	return newSystemTestRun(dyldEnvironmentModule{}, handleSet)
}

func TestDyldEnvironmentPlan(t *testing.T) {
	want := collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
		collection.LazyServiceNotarization,
	}}
	if got := (dyldEnvironmentModule{}).Plan(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Plan() = %+v, want %+v", got, want)
	}
}

func TestDyldEnvironmentRequiresDeclaredSHA1HandleBeforeScanning(t *testing.T) {
	tests := []struct {
		name       string
		plan       collection.ModulePlan
		withHandle bool
		want       string
	}{
		{
			name: "missing handle",
			plan: collection.ModulePlan{Lazy: []collection.LazyService{
				collection.LazyServiceSHA1,
			}},
			want: "dyld_environment: acquire shared enrichment services: shared sha1 service is unavailable",
		},
		{
			name:       "undeclared service",
			withHandle: true,
			want:       `dyld_environment: acquire shared enrichment services: module "dyld_environment" did not declare lazy service sha1`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
				dyldEnvironmentModuleName: tt.plan,
			})
			if err != nil {
				t.Fatalf("WithModulePlans() error = %v, want nil", err)
			}
			options := []collection.RunOption{plans}
			if tt.withHandle {
				handle, err := collection.WithSHA1Handle(dyldTestSHA1Handle{})
				if err != nil {
					t.Fatalf("WithSHA1Handle() error = %v, want nil", err)
				}
				options = append(options, handle)
			}
			run := collection.NewRun(
				collection.NewSnapshot("test", time.Unix(0, 0).UTC(), "test-host"),
				options...,
			)

			err = (dyldEnvironmentModule{}).Stream(t.Context(), run, func(types.Record) error {
				t.Fatal("callback called without declared, available SHA-1 access")
				return nil
			})
			if err == nil || err.Error() != tt.want {
				t.Fatalf("Stream() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestDyldEnvironmentUsesSharedSHA1RequestFlow(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	dylibPath := writeDyldDylib(t, root, "shared-sha1.dylib", []byte("module must not hash this locally"))
	plistPath := filepath.Join(root, "com.example.shared-sha1.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.shared-sha1",
		"EnvironmentVariables": map[string]any{
			"DYLD_INSERT_LIBRARIES": dylibPath,
		},
	})
	overrides.launchdPlists = []string{plistPath}
	stubDyldSigning(&overrides, signedInfo{Signed: true}, notarizationInfo{Notarized: true})

	reference := collection.FileReference{
		Path:            "/sentinel/observed/path",
		OriginalPath:    "/sentinel/discovered/path",
		SymlinkTarget:   "sentinel-target",
		Identity:        collection.FileIdentity{Device: 11, Inode: 22, Size: 33},
		IntegrityIssues: []string{"sentinel-issue"},
	}
	handle := &dyldRecordingSHA1Handle{
		reference: reference,
		result: collection.SHA1Result{
			Digest:    "sentinel-shared-sha1",
			Reference: reference,
		},
	}
	recs := collectDyldEnvironmentWithSHA1(t, overrides, handle)

	wantPath := canonicalPath(dylibPath)
	if !reflect.DeepEqual(handle.observedPaths, []string{wantPath}) {
		t.Fatalf("Observe() paths = %#v, want [%q]", handle.observedPaths, wantPath)
	}
	if !reflect.DeepEqual(handle.digestReferences, []collection.FileReference{reference}) {
		t.Fatalf("Digest() references = %#v, want exact observed reference %#v", handle.digestReferences, reference)
	}
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	dylibs := mapSliceData(t, variables[0], "dylibs")
	if len(dylibs) != 1 {
		t.Fatalf("dylibs = %d, want 1: %#v", len(dylibs), dylibs)
	}
	if got := dylibs[0]["sha1"]; got != "sentinel-shared-sha1" {
		t.Errorf("dylib sha1 = %v, want shared-service result", got)
	}
}

func TestDyldEnvironmentNotarizationAssessesContainingBundle(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	bundle := filepath.Join(root, "Example.framework")
	binaryDir := filepath.Join(bundle, "Versions", "A")
	if err := os.MkdirAll(binaryDir, 0o755); err != nil {
		t.Fatalf("mkdir framework binary dir: %v", err)
	}
	dylibPath := writeDyldDylib(t, binaryDir, "Example", []byte("framework dylib"))
	plistPath := filepath.Join(root, "com.example.framework.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.framework",
		"EnvironmentVariables": map[string]any{
			"DYLD_INSERT_LIBRARIES": dylibPath,
		},
	})
	overrides.launchdPlists = []string{plistPath}
	dyldHandles := dyldEnvironmentTestHandles
	dyldHandles.CodeSign.FileResult = collection.CodeSignResult{Signed: true}
	dyldHandles.Notarization.BundleResult = collection.NotarizationResult{
		Notarized:        true,
		AssessmentStatus: "notarized",
		Source:           "Notarized Developer ID",
	}

	recs := collectDyldEnvironment(t, overrides)
	canonicalBundle := canonicalPath(bundle)
	if !reflect.DeepEqual(dyldHandles.Notarization.BundleCalls, []string{canonicalBundle}) || len(dyldHandles.Notarization.FileCalls) != 0 {
		t.Fatalf(
			"notarization calls = bundle %#v, file %#v; want bundle %q only",
			dyldHandles.Notarization.BundleCalls,
			dyldHandles.Notarization.FileCalls,
			canonicalBundle,
		)
	}
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	dylibs := mapSliceData(t, variables[0], "dylibs")
	if len(dylibs) != 1 {
		t.Fatalf("dylibs = %d, want 1: %#v", len(dylibs), dylibs)
	}
	notarization, ok := dylibs[0]["notarization"].(map[string]any)
	if !ok || notarization["notarized"] != true || notarization["assessment_target"] != canonicalBundle {
		t.Fatalf("notarization = %#v, want notarized bundle assessment for %q", dylibs[0]["notarization"], canonicalBundle)
	}
}

func TestDyldEnvironmentSurfacesSharedSHA1Errors(t *testing.T) {
	tests := []struct {
		name       string
		observeErr error
		digestErr  error
	}{
		{
			name:       "symlink observation",
			observeErr: &collection.FileSymlinkError{Path: "/artifact", Component: "/artifact", Target: "/target"},
		},
		{
			name:      "integrity digest",
			digestErr: &collection.FileIntegrityError{Path: "/artifact", Stage: "post-read", Issues: []string{"mtime_changed"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, overrides := prepareDyldEnvironmentTest(t)
			dylibPath := writeDyldDylib(t, root, "error.dylib", []byte("error evidence"))
			plistPath := filepath.Join(root, "com.example.error.plist")
			writeDyldPlist(t, plistPath, map[string]any{
				"Label": "com.example.error",
				"EnvironmentVariables": map[string]any{
					"DYLD_INSERT_LIBRARIES": dylibPath,
				},
			})
			overrides.launchdPlists = []string{plistPath}
			stubDyldSigning(&overrides, signedInfo{Signed: true}, notarizationInfo{Notarized: true})
			reference := collection.FileReference{
				Path:     "/sentinel/reference",
				Identity: collection.FileIdentity{Device: 1, Inode: 2, Size: 3},
			}
			handle := &dyldRecordingSHA1Handle{
				reference:  reference,
				result:     collection.SHA1Result{Digest: "must-not-be-emitted", Reference: reference},
				observeErr: tt.observeErr,
				digestErr:  tt.digestErr,
			}

			recs := collectDyldEnvironmentWithSHA1(t, overrides, handle)
			status := dyldStatusRecord(t, recs)
			if status.Data["partial"] != true || status.Data["checksum_errors"] != 1 {
				t.Errorf("status = %#v, want partial true and checksum_errors 1", status.Data)
			}
			variables := dyldVariableRecords(recs)
			if len(variables) != 1 {
				t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
			}
			dylibs := mapSliceData(t, variables[0], "dylibs")
			if len(dylibs) != 1 {
				t.Fatalf("dylibs = %d, want 1: %#v", len(dylibs), dylibs)
			}
			dylib := dylibs[0]
			wantErr := tt.observeErr
			if wantErr == nil {
				wantErr = tt.digestErr
			}
			if got := dylib["checksum_error"]; got != wantErr.Error() {
				t.Errorf("checksum_error = %v, want %q", got, wantErr.Error())
			}
			if _, ok := dylib["sha1"]; ok {
				t.Errorf("sha1 emitted after shared-service error: %#v", dylib)
			}
			wantDigestCalls := 1
			if tt.observeErr != nil {
				wantDigestCalls = 0
			}
			if got := len(handle.digestReferences); got != wantDigestCalls {
				t.Errorf("Digest() calls = %d, want %d after Observe error %v", got, wantDigestCalls, tt.observeErr)
			}
		})
	}
}

func TestDyldEnvironmentLaunchdInsertedLibraryVariable(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	dylibPath := writeDyldDylib(t, root, "payload.dylib", []byte("test dylib"))
	plistPath := filepath.Join(root, "com.example.agent.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.agent",
		"EnvironmentVariables": map[string]any{
			"DYLD_INSERT_LIBRARIES": dylibPath,
			"PATH":                  "/usr/bin",
		},
	})
	overrides.launchdPlists = []string{plistPath}
	stubDyldSigning(&overrides, signedInfo{Signed: true, TeamID: "TEAMID1234"}, notarizationInfo{Notarized: true})

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	rec := variables[0]
	verifyDyldRecordStructure(t, rec)
	if rec.Data["source_type"] != dyldSourceLaunchd {
		t.Errorf("source_type = %v, want %s", rec.Data["source_type"], dyldSourceLaunchd)
	}
	if rec.Data["variable"] != "DYLD_INSERT_LIBRARIES" {
		t.Errorf("variable = %v, want DYLD_INSERT_LIBRARIES", rec.Data["variable"])
	}
	if rec.Data["path_role"] != dyldRoleInsertedLibrary {
		t.Errorf("path_role = %v, want %s", rec.Data["path_role"], dyldRoleInsertedLibrary)
	}
	if rec.Data["anomalous"] != false {
		t.Errorf("anomalous = %v, want false", rec.Data["anomalous"])
	}
	env := mapData(t, rec, "environment_variables")
	if env["PATH"] != "/usr/bin" {
		t.Errorf("environment_variables[PATH] = %v, want /usr/bin", env["PATH"])
	}
	carrier := mapData(t, rec, "carrier")
	if carrier["launchd_label"] != "com.example.agent" {
		t.Errorf("carrier.launchd_label = %v, want com.example.agent", carrier["launchd_label"])
	}
	dylibs := mapSliceData(t, rec, "dylibs")
	if len(dylibs) != 1 {
		t.Fatalf("dylibs = %#v, want 1", dylibs)
	}
	if dylibs[0]["sha1"] != sha1Sum([]byte("test dylib")) {
		t.Errorf("dylib sha1 = %v, want %s", dylibs[0]["sha1"], sha1Sum([]byte("test dylib")))
	}
}

func TestDyldEnvironmentEmitsNonPathDyldVariable(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.pagein.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.pagein",
		"EnvironmentVariables": map[string]any{
			"DYLD_PAGEIN_LINKING": "0",
		},
	})
	overrides.launchdPlists = []string{plistPath}

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	rec := variables[0]
	if rec.Data["variable"] != "DYLD_PAGEIN_LINKING" {
		t.Errorf("variable = %v, want DYLD_PAGEIN_LINKING", rec.Data["variable"])
	}
	if rec.Data["path_role"] != dyldRoleNonPathVariable {
		t.Errorf("path_role = %v, want %s", rec.Data["path_role"], dyldRoleNonPathVariable)
	}
	if _, ok := rec.Data["parsed_paths"]; ok {
		t.Errorf("parsed_paths present for non-path DYLD variable: %#v", rec.Data["parsed_paths"])
	}
	if _, ok := rec.Data["path_separator"]; ok {
		t.Errorf("path_separator present for non-path DYLD variable: %#v", rec.Data["path_separator"])
	}
	status := dyldStatusRecord(t, recs)
	if status.Data["dyld_variables_found"] != 1 {
		t.Fatalf("status variables = %v, want 1", status.Data["dyld_variables_found"])
	}
	if status.Data["file_errors"] != nil {
		t.Fatalf("file_errors = %#v, want nil", status.Data["file_errors"])
	}
}

func TestDyldEnvironmentAppLSEnvironmentVariable(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	appRoot := filepath.Join(root, "apps")
	appPath := filepath.Join(appRoot, "Example.app")
	infoPath := filepath.Join(appPath, "Contents", "Info.plist")
	writeDyldPlist(t, infoPath, map[string]any{
		"CFBundleIdentifier": "com.example.app",
		"CFBundleExecutable": "Example",
		"LSEnvironment": map[string]any{
			"DYLD_LIBRARY_PATH": "/tmp/lib:/opt/example/lib",
		},
	})
	overrides.appRoots = []string{appRoot}

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	rec := variables[0]
	verifyDyldRecordStructure(t, rec)
	if rec.Data["source_type"] != dyldSourceAppLSEnvironment {
		t.Errorf("source_type = %v, want %s", rec.Data["source_type"], dyldSourceAppLSEnvironment)
	}
	if rec.Data["path_role"] != dyldRoleLibrarySearchPath {
		t.Errorf("path_role = %v, want %s", rec.Data["path_role"], dyldRoleLibrarySearchPath)
	}
	if _, ok := rec.Data["dylibs"]; ok {
		t.Errorf("dylibs = %#v, want absent for DYLD_LIBRARY_PATH", rec.Data["dylibs"])
	}
	paths := mapSliceData(t, rec, "parsed_paths")
	if len(paths) != 2 {
		t.Fatalf("parsed_paths = %#v, want 2", paths)
	}
	carrier := mapData(t, rec, "carrier")
	if carrier["bundle_id"] != "com.example.app" {
		t.Errorf("carrier.bundle_id = %v, want com.example.app", carrier["bundle_id"])
	}
}

func TestDyldEnvironmentDeepAppEntrySurfaced(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	appRoot := filepath.Join(root, "apps")
	deepDir := appRoot
	for i := 0; i < maxDyldAppWalkDepth; i++ {
		deepDir = filepath.Join(deepDir, "nested")
	}
	if err := os.MkdirAll(deepDir, 0o755); err != nil {
		t.Fatalf("mkdir deep app root: %v", err)
	}
	appEntry := filepath.Join(deepDir, "TooDeep.app")
	if err := os.WriteFile(appEntry, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("write deep app entry: %v", err)
	}
	overrides.appRoots = []string{appRoot}

	recs := collectDyldEnvironment(t, overrides)
	status := dyldStatusRecord(t, recs)
	fileErrors, ok := status.Data["file_errors"].([]map[string]any)
	if !ok {
		t.Fatalf("file_errors = %T, want []map[string]any", status.Data["file_errors"])
	}
	for _, entry := range fileErrors {
		if entry["path"] == appEntry {
			return
		}
	}
	t.Fatalf("file_errors = %#v, want entry for %s", fileErrors, appEntry)
}

func TestDyldEnvironmentEmptyValueIsEmitted(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.empty.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.empty",
		"EnvironmentVariables": map[string]any{
			"DYLD_INSERT_LIBRARIES": "",
		},
	})
	overrides.launchdPlists = []string{plistPath}

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	rec := variables[0]
	if rec.Data["variable"] != "DYLD_INSERT_LIBRARIES" {
		t.Errorf("variable = %v, want DYLD_INSERT_LIBRARIES", rec.Data["variable"])
	}
	if rec.Data["value"] != "" {
		t.Errorf("value = %v, want empty string", rec.Data["value"])
	}
	if rec.Data["anomalous"] != true {
		t.Errorf("anomalous = %v, want true", rec.Data["anomalous"])
	}
	reasons := stringSliceData(t, rec, "anomaly_reasons")
	if !slices.Contains(reasons, "empty_value") {
		t.Fatalf("anomaly_reasons = %#v, want empty_value", reasons)
	}
	paths := mapSliceData(t, rec, "parsed_paths")
	if got := paths[0]["resolution_error"]; got != "empty path" {
		t.Fatalf("parsed_paths[0].resolution_error = %v, want empty path", got)
	}
}

func TestDyldEnvironmentShellAssignments(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	dylibPath := writeDyldDylib(t, root, "unsigned.dylib", []byte("unsigned"))
	shellPath := filepath.Join(root, ".zshenv")
	if err := os.WriteFile(shellPath, []byte("export DYLD_INSERT_LIBRARIES='"+dylibPath+"'\ncmd && export DYLD_FALLBACK_LIBRARY_PATH=/tmp/fallback\ncmd || launchctl setenv DYLD_FALLBACK_FRAMEWORK_PATH /tmp/fallback-frameworks\nlaunchctl setenv DYLD_FRAMEWORK_PATH /tmp/frameworks\n"), 0o644); err != nil {
		t.Fatalf("write shell fixture: %v", err)
	}
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: root, Username: "tester"}}}
	}
	stubDyldSigning(&overrides, signedInfo{Signed: false}, notarizationInfo{Notarized: false})

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 4 {
		t.Fatalf("variables = %d, want 4: %#v", len(variables), variables)
	}
	inserted := findDyldVariable(t, variables, "DYLD_INSERT_LIBRARIES")
	if inserted.Data["source_type"] != dyldSourceShell {
		t.Fatalf("source_type = %v, want %s", inserted.Data["source_type"], dyldSourceShell)
	}
	if carrier, _ := inserted.Data["carrier"].(map[string]any); carrier["scope"] != "user" || carrier["home"] != root {
		t.Fatalf("carrier = %#v, want shell startup collector scope user and home %s", inserted.Data["carrier"], root)
	}
	if inserted.Data["anomalous"] != true {
		t.Fatalf("anomalous = %v, want true for unsigned inserted dylib", inserted.Data["anomalous"])
	}
	if inserted.Data["assignment"] != "DYLD_INSERT_LIBRARIES='"+dylibPath+"'" {
		t.Fatalf("assignment = %v, want DYLD_INSERT_LIBRARIES='%s'", inserted.Data["assignment"], dylibPath)
	}
	framework := findDyldVariable(t, variables, "DYLD_FRAMEWORK_PATH")
	if framework.Data["path_role"] != dyldRoleFrameworkSearchPath {
		t.Fatalf("framework path_role = %v, want %s", framework.Data["path_role"], dyldRoleFrameworkSearchPath)
	}
	fallback := findDyldVariable(t, variables, "DYLD_FALLBACK_LIBRARY_PATH")
	if fallback.Data["assignment"] != "DYLD_FALLBACK_LIBRARY_PATH=/tmp/fallback" {
		t.Fatalf("fallback assignment = %v, want DYLD_FALLBACK_LIBRARY_PATH=/tmp/fallback", fallback.Data["assignment"])
	}
	fallbackFramework := findDyldVariable(t, variables, "DYLD_FALLBACK_FRAMEWORK_PATH")
	if fallbackFramework.Data["assignment"] != "launchctl setenv DYLD_FALLBACK_FRAMEWORK_PATH /tmp/fallback-frameworks" {
		t.Fatalf("fallback framework assignment = %v, want launchctl setenv DYLD_FALLBACK_FRAMEWORK_PATH /tmp/fallback-frameworks", fallbackFramework.Data["assignment"])
	}
}

func TestDyldEnvironmentEmitsLaunchdVariables(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.agent.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.agent",
		"EnvironmentVariables": map[string]any{
			"DYLD_INSERT_LIBRARIES": "/tmp/old.dylib",
		},
	})
	overrides.launchdPlists = []string{plistPath}

	positiveRecs := collectDyldEnvironment(t, overrides)
	if variables := dyldVariableRecords(positiveRecs); len(variables) != 1 {
		t.Fatalf("positive control variables = %d, want 1: %#v", len(variables), variables)
	}
	dyldStatusRecord(t, positiveRecs)
}

func TestDyldEnvironmentMissingArtifactsEmitStatusOnly(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	recs := collectDyldEnvironment(t, overrides)
	if variables := dyldVariableRecords(recs); len(variables) != 0 {
		t.Fatalf("variables = %d, want 0", len(variables))
	}
	status := dyldStatusRecord(t, recs)
	if status.Data["source_type"] != dyldSourceStatus {
		t.Fatalf("status source_type = %v, want %s", status.Data["source_type"], dyldSourceStatus)
	}
	if status.Data["dyld_variables_found"] != 0 {
		t.Fatalf("status variables = %v, want 0", status.Data["dyld_variables_found"])
	}
	if status.Data["launchctl_variables_checked"] != 1 {
		t.Fatalf("launchctl_variables_checked = %v, want 1", status.Data["launchctl_variables_checked"])
	}
}

func TestDyldEnvironmentLaunchctlGUIScope(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	overrides.launchctlScopes = []dyldLaunchctlScope{
		{Name: "current_bootstrap"},
		{Name: "gui/501", UID: 501, Home: "/Users/alice", User: "alice"},
	}
	overrides.launchctlGetenv = func(_ context.Context, scope dyldLaunchctlScope, variable string) (string, error) {
		if variable != "DYLD_INSERT_LIBRARIES" {
			t.Errorf("variable = %v, want DYLD_INSERT_LIBRARIES", variable)
		}
		if scope.Name == "gui/501" {
			return "/tmp/gui.dylib", nil
		}
		return "", nil
	}

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	rec := variables[0]
	if rec.Data["source_type"] != dyldSourceLaunchctl {
		t.Errorf("source_type = %v, want %s", rec.Data["source_type"], dyldSourceLaunchctl)
	}
	if rec.Username != "alice" {
		t.Errorf("username = %q, want alice", rec.Username)
	}
	carrier := mapData(t, rec, "carrier")
	if carrier["scope"] != "gui/501" {
		t.Errorf("carrier.scope = %v, want gui/501", carrier["scope"])
	}
	if carrier["uid"] != uint64(501) {
		t.Errorf("carrier.uid = %v, want 501", carrier["uid"])
	}
	if carrier["home"] != "/Users/alice" {
		t.Errorf("carrier.home = %v, want /Users/alice", carrier["home"])
	}
	if carrier["home_user"] != "alice" {
		t.Errorf("carrier.home_user = %v, want alice", carrier["home_user"])
	}
	status := dyldStatusRecord(t, recs)
	if got := intData(t, status, "launchctl_variables_checked"); got != 1 {
		t.Errorf("launchctl_variables_checked = %d, want 1", got)
	}
	if got := intData(t, status, "launchctl_scopes_checked"); got != 2 {
		t.Errorf("launchctl_scopes_checked = %d, want 2", got)
	}
	if got := intData(t, status, "launchctl_getenv_calls"); got != 2 {
		t.Errorf("launchctl_getenv_calls = %d, want 2", got)
	}
	scopes := stringSliceData(t, status, "launchctl_scopes")
	if !slices.Equal(scopes, []string{"current_bootstrap", "gui/501"}) {
		t.Errorf("launchctl_scopes = %#v, want %#v", scopes, []string{"current_bootstrap", "gui/501"})
	}
}

func TestDyldEnvironmentLaunchctlUnavailableGUIScope(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	overrides.launchctlVariables = []string{"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH"}
	overrides.launchctlScopes = []dyldLaunchctlScope{
		{Name: "current_bootstrap"},
		{Name: "gui/501", UID: 501, Home: "/Users/alice", User: "alice"},
	}
	overrides.launchctlGetenv = func(_ context.Context, scope dyldLaunchctlScope, variable string) (string, error) {
		if scope.Name == "gui/501" {
			return "", errDyldLaunchctlScopeUnavailable
		}
		return "", nil
	}

	recs := collectDyldEnvironment(t, overrides)
	if variables := dyldVariableRecords(recs); len(variables) != 0 {
		t.Fatalf("variables = %d, want 0: %#v", len(variables), variables)
	}
	status := dyldStatusRecord(t, recs)
	if got := intData(t, status, "launchctl_variables_checked"); got != 2 {
		t.Errorf("launchctl_variables_checked = %d, want 2", got)
	}
	if got := intData(t, status, "launchctl_scopes_checked"); got != 2 {
		t.Errorf("launchctl_scopes_checked = %d, want 2", got)
	}
	if got := intData(t, status, "launchctl_getenv_calls"); got != 3 {
		t.Errorf("launchctl_getenv_calls = %d, want 3", got)
	}
	if got := intData(t, status, "launchctl_gui_scopes_unavailable"); got != 1 {
		t.Errorf("launchctl_gui_scopes_unavailable = %d, want 1", got)
	}
	if status.Data["file_errors"] != nil {
		t.Fatalf("file_errors = %#v, want nil", status.Data["file_errors"])
	}
}

func TestDyldEnvironmentMalformedPlistSurfacedWithRaw(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "bad.plist")
	raw := []byte("not a plist")
	if err := os.WriteFile(plistPath, raw, 0o644); err != nil {
		t.Fatalf("write malformed plist: %v", err)
	}
	overrides.launchdPlists = []string{plistPath}

	recs := collectDyldEnvironment(t, overrides)
	if variables := dyldVariableRecords(recs); len(variables) != 0 {
		t.Fatalf("variables = %d, want 0", len(variables))
	}
	status := dyldStatusRecord(t, recs)
	fileErrors, ok := status.Data["file_errors"].([]map[string]any)
	if !ok || len(fileErrors) == 0 {
		t.Fatalf("file_errors = %#v, want non-empty []map[string]any", status.Data["file_errors"])
	}
	if fileErrors[0]["path"] != plistPath {
		t.Fatalf("file error path = %v, want %s", fileErrors[0]["path"], plistPath)
	}
	if fileErrors[0]["raw_base64"] != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("file error raw_base64 = %v, want %s", fileErrors[0]["raw_base64"], base64.StdEncoding.EncodeToString(raw))
	}
	if fileErrors[0]["raw_sha1"] != sha1Sum(raw) {
		t.Fatalf("file error raw_sha1 = %v, want %s", fileErrors[0]["raw_sha1"], sha1Sum(raw))
	}
	if fileErrors[0]["raw_size"] != len(raw) {
		t.Fatalf("file error raw_size = %v, want %d", fileErrors[0]["raw_size"], len(raw))
	}
}

func TestDyldEnvironmentMalformedEnvironmentRawEmptyValuePreserved(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.empty-env.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label":                "com.example.empty-env",
		"EnvironmentVariables": "",
	})
	overrides.launchdPlists = []string{plistPath}

	recs := collectDyldEnvironment(t, overrides)
	status := dyldStatusRecord(t, recs)
	fileErrors, ok := status.Data["file_errors"].([]map[string]any)
	if !ok || len(fileErrors) == 0 {
		t.Fatalf("file_errors = %#v, want non-empty []map[string]any", status.Data["file_errors"])
	}
	if got, ok := fileErrors[0]["environment_variables_raw"]; !ok || got != "" {
		t.Fatalf("environment_variables_raw = %#v (present=%v), want present empty string", got, ok)
	}
}

func TestDyldEnvironmentToleratesRelaxedAppleXMLPlist(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.relaxed.plist")
	raw := []byte(`<?xml version=1.0 encoding=UTF-8?>
<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>
<plist version=1.0>
<dict>
	<key>Label</key>
	<string>com.example.relaxed</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>DYLD_LIBRARY_PATH</key>
		<string>/tmp/lib</string>
	</dict>
</dict>
</plist>`)
	if err := os.WriteFile(plistPath, raw, 0o644); err != nil {
		t.Fatalf("write relaxed plist: %v", err)
	}
	overrides.launchdPlists = []string{plistPath}

	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	rec := variables[0]
	if rec.Data["source_type"] != dyldSourceLaunchd {
		t.Fatalf("source_type = %v, want %s", rec.Data["source_type"], dyldSourceLaunchd)
	}
	if rec.Data["variable"] != "DYLD_LIBRARY_PATH" {
		t.Fatalf("variable = %v, want DYLD_LIBRARY_PATH", rec.Data["variable"])
	}
	status := dyldStatusRecord(t, recs)
	if status.Data["file_errors"] != nil {
		t.Fatalf("file_errors = %#v, want nil", status.Data["file_errors"])
	}
}

func TestDyldEnvironmentStreamStopsOnCallbackError(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.agent.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label": "com.example.agent",
		"EnvironmentVariables": map[string]any{
			"DYLD_LIBRARY_PATH": "/tmp/lib",
		},
	})
	overrides.launchdPlists = []string{plistPath}

	errStop := errors.New("stop")
	err := (dyldEnvironmentModule{overrides: overrides}).Stream(t.Context(), newDyldTestCollectionRun(t), func(types.Record) error {
		return errStop
	})
	if !errors.Is(err, errStop) {
		t.Fatalf("Stream error = %v, want %v", err, errStop)
	}
}

func TestDyldEnvironmentContextCancellation(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var recs []types.Record
	err := (dyldEnvironmentModule{overrides: overrides}).Stream(ctx, newDyldTestCollectionRun(t), func(record types.Record) error {
		recs = append(recs, record)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Collect error = %v, want context.Canceled", err)
	}
	if len(recs) != 0 {
		t.Fatalf("records = %d, want 0", len(recs))
	}
}

func TestParseDyldShellAssignments(t *testing.T) {
	content := []byte(`
export DYLD_INSERT_LIBRARIES="/tmp/a.dylib"
DYLD_LIBRARY_PATH=/tmp/lib
DYLD_VERSIONED_LIBRARY_PATH=/tmp/versioned
DYLD_PAGEIN_LINKING=0
cmd && export DYLD_FALLBACK_LIBRARY_PATH=/tmp/fallback
launchctl setenv DYLD_FRAMEWORK_PATH /tmp/frameworks
cmd || launchctl setenv DYLD_FALLBACK_FRAMEWORK_PATH /tmp/fallback-frameworks
launchctl setenv DYLD_VERSIONED_FRAMEWORK_PATH /tmp/versioned-frameworks
launchctl setenv DYLD_PRINT_STATISTICS 1
`)
	got := parseDyldShellAssignments(content)
	want := []dyldShellAssignment{
		{Variable: "DYLD_INSERT_LIBRARIES", Value: `"/tmp/a.dylib"`, Raw: `DYLD_INSERT_LIBRARIES="/tmp/a.dylib"`},
		{Variable: "DYLD_LIBRARY_PATH", Value: "/tmp/lib", Raw: "DYLD_LIBRARY_PATH=/tmp/lib"},
		{Variable: "DYLD_VERSIONED_LIBRARY_PATH", Value: "/tmp/versioned", Raw: "DYLD_VERSIONED_LIBRARY_PATH=/tmp/versioned"},
		{Variable: "DYLD_PAGEIN_LINKING", Value: "0", Raw: "DYLD_PAGEIN_LINKING=0"},
		{Variable: "DYLD_FALLBACK_LIBRARY_PATH", Value: "/tmp/fallback", Raw: "DYLD_FALLBACK_LIBRARY_PATH=/tmp/fallback"},
		{Variable: "DYLD_FRAMEWORK_PATH", Value: "/tmp/frameworks", Raw: "launchctl setenv DYLD_FRAMEWORK_PATH /tmp/frameworks"},
		{Variable: "DYLD_FALLBACK_FRAMEWORK_PATH", Value: "/tmp/fallback-frameworks", Raw: "launchctl setenv DYLD_FALLBACK_FRAMEWORK_PATH /tmp/fallback-frameworks"},
		{Variable: "DYLD_VERSIONED_FRAMEWORK_PATH", Value: "/tmp/versioned-frameworks", Raw: "launchctl setenv DYLD_VERSIONED_FRAMEWORK_PATH /tmp/versioned-frameworks"},
		{Variable: "DYLD_PRINT_STATISTICS", Value: "1", Raw: "launchctl setenv DYLD_PRINT_STATISTICS 1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("assignments = %#v, want %#v", got, want)
	}
}

func TestParseDyldPathsPreservesEmptySegments(t *testing.T) {
	got := pathsToMaps(parseDyldPaths(":/tmp/lib::/opt/lib:", ""))
	want := []map[string]any{
		{"raw": "", "resolution_error": "empty path"},
		{"raw": "/tmp/lib", "path": "/tmp/lib"},
		{"raw": "", "resolution_error": "empty path"},
		{"raw": "/opt/lib", "path": "/opt/lib"},
		{"raw": "", "resolution_error": "empty path"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %#v, want %#v", got, want)
	}
}

func prepareDyldEnvironmentTest(t *testing.T) (string, dyldEnvironmentScanOverrides) {
	t.Helper()
	previousHandles := dyldEnvironmentTestHandles
	dyldEnvironmentTestHandles = newSystemTestEnrichmentHandles()
	t.Cleanup(func() { dyldEnvironmentTestHandles = previousHandles })
	root := t.TempDir()
	appRoot := filepath.Join(root, "empty_apps")
	if err := os.MkdirAll(appRoot, 0o755); err != nil {
		t.Fatalf("mkdir app root: %v", err)
	}
	overrides := dyldEnvironmentScanOverrides{
		appRoots:            []string{appRoot},
		shellStartupTargets: func(context.Context) shellStartupTargets { return shellStartupTargets{} },
		launchdPlists:       []string{filepath.Join(root, "missing_launchd.plist")},
		launchctlVariables:  []string{"DYLD_INSERT_LIBRARIES"},
		launchctlGetenv:     func(context.Context, dyldLaunchctlScope, string) (string, error) { return "", nil },
	}

	return root, overrides
}

func stubDyldSigning(_ *dyldEnvironmentScanOverrides, signed signedInfo, notarized notarizationInfo) {
	if dyldEnvironmentTestHandles == nil {
		dyldEnvironmentTestHandles = newSystemTestEnrichmentHandles()
	}
	dyldEnvironmentTestHandles.CodeSign.FileResult = collection.CodeSignResult{
		Signed: signed.Signed, Authorities: signed.Authorities, Identifier: signed.Identifier,
		TeamID: signed.TeamID, Source: signed.Source, Error: signed.Error,
	}
	dyldEnvironmentTestHandles.Notarization.FileResult = collection.NotarizationResult{
		Notarized: notarized.Notarized, Source: notarized.Source, Error: notarized.Error,
	}
}

func writeDyldPlist(t *testing.T, path string, data map[string]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir plist dir: %v", err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create plist: %v", err)
	}
	if err := plist.NewEncoder(f).Encode(data); err != nil {
		_ = f.Close()
		t.Fatalf("encode plist: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close plist: %v", err)
	}
}

func writeDyldDylib(t *testing.T, root, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatalf("write dylib: %v", err)
	}
	return path
}

func collectDyldEnvironment(t *testing.T, overrides dyldEnvironmentScanOverrides) []types.Record {
	t.Helper()
	return collectDyldEnvironmentWithSHA1(t, overrides, dyldTestSHA1Handle{})
}

func collectDyldEnvironmentWithSHA1(t *testing.T, overrides dyldEnvironmentScanOverrides, handle collection.SHA1Handle) []types.Record {
	t.Helper()
	var recs []types.Record
	err := (dyldEnvironmentModule{overrides: overrides}).Stream(t.Context(), newDyldTestCollectionRun(t, handle), func(record types.Record) error {
		recs = append(recs, record)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	return recs
}

func dyldVariableRecords(recs []types.Record) []types.Record {
	var out []types.Record
	for _, rec := range recs {
		if rec.Data != nil && rec.Data["record_kind"] == dyldRecordKindVariable {
			out = append(out, rec)
		}
	}
	return out
}

func dyldStatusRecord(t *testing.T, recs []types.Record) types.Record {
	t.Helper()
	for _, rec := range recs {
		if rec.Data != nil && rec.Data["record_kind"] == dyldRecordKindStatus {
			return rec
		}
	}
	t.Fatalf("status record not found in %#v", recs)
	return types.Record{}
}

func findDyldVariable(t *testing.T, recs []types.Record, variable string) types.Record {
	t.Helper()
	for _, rec := range recs {
		if rec.Data["variable"] == variable {
			return rec
		}
	}
	t.Fatalf("variable record for %s not found in %#v", variable, recs)
	return types.Record{}
}

func mapData(t *testing.T, rec types.Record, key string) map[string]any {
	t.Helper()
	value, ok := rec.Data[key].(map[string]any)
	if !ok {
		t.Fatalf("%s = %T, want map[string]any", key, rec.Data[key])
	}
	return value
}

func mapSliceData(t *testing.T, rec types.Record, key string) []map[string]any {
	t.Helper()
	value, ok := rec.Data[key].([]map[string]any)
	if !ok {
		t.Fatalf("%s = %T, want []map[string]any", key, rec.Data[key])
	}
	return value
}

func stringSliceData(t *testing.T, rec types.Record, key string) []string {
	t.Helper()
	value, ok := rec.Data[key].([]string)
	if !ok {
		t.Fatalf("%s = %T, want []string", key, rec.Data[key])
	}
	return value
}

func intData(t *testing.T, rec types.Record, key string) int {
	t.Helper()
	value, ok := rec.Data[key].(int)
	if !ok {
		t.Fatalf("%s = %T, want int", key, rec.Data[key])
	}
	return value
}

func verifyDyldRecordStructure(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != dyldEnvironmentModuleName {
		t.Fatalf("module = %q, want %q", rec.Module, dyldEnvironmentModuleName)
	}
	if rec.Category != dyldEnvironmentCategory {
		t.Fatalf("category = %q, want %q", rec.Category, dyldEnvironmentCategory)
	}
	if rec.Hostname == "" {
		t.Fatal("hostname should not be empty")
	}
	if rec.Collected.IsZero() {
		t.Fatal("collected should not be zero")
	}
	if rec.Tool != "kangal" {
		t.Fatalf("tool = %q, want kangal", rec.Tool)
	}
	if rec.Data == nil {
		t.Fatal("data should not be nil")
	}
}

// Home discovery reaches the status record (ACQ-6): a dscl failure is a
// failed source with one collection_error record, and a home the directory
// service does not list names no user.
func TestDyldEnvironmentSurfacesHomeDiscovery(t *testing.T) {
	t.Run("dscl failure", func(t *testing.T) {
		_, overrides := prepareDyldEnvironmentTest(t)
		departed := t.TempDir()
		setHomeDiscoveryFixture(t, nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "exit status 1"}}, func() []userHome {
			return []userHome{{Home: departed, UID: 502}}
		})
		overrides.launchctlGetenv = func(_ context.Context, scope dyldLaunchctlScope, _ string) (string, error) {
			if scope.Name == "gui/502" {
				return "/tmp/departed.dylib", nil
			}
			return "", nil
		}
		recs := collectDyldEnvironment(t, overrides)
		var dsclErrors int
		for _, r := range recs {
			if r.Data["record_kind"] == "collection_error" && r.Data["source"] == "dscl" && r.Data["error"] == "exit status 1" {
				dsclErrors++
			}
		}
		if dsclErrors != 1 {
			t.Errorf("dscl collection_error records = %d, want 1", dsclErrors)
		}
		variables := dyldVariableRecords(recs)
		if len(variables) != 1 {
			t.Fatalf("variables = %d, want 1", len(variables))
		}
		carrier := mapData(t, variables[0], "carrier")
		if _, ok := carrier["home_user"]; ok || variables[0].Username != "" || carrier["home"] != departed {
			t.Errorf("carrier = %v, Username = %q, want the home and no user name", carrier, variables[0].Username)
		}
		status := dyldStatusRecord(t, recs)
		if status.Data["partial"] != true || !reflect.DeepEqual(status.Data["source_errors"], map[string]any{"dscl": "exit status 1"}) {
			t.Errorf("status partial/source_errors = %v/%v, want true and the dscl error", status.Data["partial"], status.Data["source_errors"])
		}
	})
	t.Run("listed and unlisted homes", func(t *testing.T) {
		_, overrides := prepareDyldEnvironmentTest(t)
		listed, departed := t.TempDir(), t.TempDir()
		setHomeDiscoveryFixture(t, []userHome{{Home: listed, UID: 501, Username: "alice"}}, nil, func() []userHome {
			return []userHome{{Home: departed, UID: 502}}
		})
		overrides.launchctlGetenv = func(_ context.Context, scope dyldLaunchctlScope, _ string) (string, error) {
			if scope.Name == "gui/501" {
				return "/tmp/listed.dylib", nil
			}
			return "", nil
		}
		recs := collectDyldEnvironment(t, overrides)
		variables := dyldVariableRecords(recs)
		if len(variables) != 1 || variables[0].Username != "alice" || mapData(t, variables[0], "carrier")["home_user"] != "alice" {
			t.Fatalf("variables = %+v, want one named by the RecordName alice", variables)
		}
		status := dyldStatusRecord(t, recs)
		want := []map[string]any{{"kind": "home_without_account", "path": departed, "error": ""}}
		if !reflect.DeepEqual(status.Data["source_issues"], want) {
			t.Errorf("source_issues = %v, want %v", status.Data["source_issues"], want)
		}
		if got, ok := status.Data["partial"]; !ok || got != false {
			t.Errorf("partial = %v (present %v), want false", got, ok)
		}
	})
	t.Run("discovery skipped by overrides", func(t *testing.T) {
		_, overrides := prepareDyldEnvironmentTest(t)
		overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "current_bootstrap"}}
		setHomeDiscoveryFixture(t, nil, nil, nil)
		homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
			t.Error("home discovery ran with every source overridden")
			return nil, nil
		}
		status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
		for _, key := range []string{"accounts_skipped", "homes_skipped"} {
			if got, ok := status.Data[key]; ok {
				t.Errorf("%s = %v, want absent: discovery did not run", key, got)
			}
		}
	})
	t.Run("nested shell scan omits the discovery counters", func(t *testing.T) {
		_, overrides := prepareDyldEnvironmentTest(t)
		overrides.shellStartupTargets = nil
		setHomeDiscoveryFixture(t, nil, []dsclDiscoveryIssue{{UIDRaw: "1002", Reason: "missing_home"}}, nil)
		status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
		if status.Data["accounts_skipped"] != 1 {
			t.Errorf("accounts_skipped = %v, want 1", status.Data["accounts_skipped"])
		}
		shell, ok := status.Data["shell_startup_status"].(map[string]any)
		if !ok {
			t.Fatalf("shell_startup_status = %v, want the nested status", status.Data["shell_startup_status"])
		}
		for _, key := range []string{"accounts_skipped", "homes_skipped"} {
			if got, ok := shell[key]; ok {
				t.Errorf("shell_startup_status %s = %v, want absent: dyld reports discovery", key, got)
			}
		}
	})
	t.Run("file error sets partial", func(t *testing.T) {
		root, overrides := prepareDyldEnvironmentTest(t)
		malformed := filepath.Join(root, "malformed.plist")
		if err := os.WriteFile(malformed, []byte("not a plist"), 0o600); err != nil {
			t.Fatal(err)
		}
		overrides.launchdPlists = []string{malformed}
		overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "current_bootstrap"}}
		status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
		if status.Data["file_errors"] == nil || status.Data["partial"] != true {
			t.Errorf("file_errors/partial = %v/%v, want a file error and partial true", status.Data["file_errors"], status.Data["partial"])
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		_, overrides := prepareDyldEnvironmentTest(t)
		overrides.launchdPlists = nil
		setHomeDiscoveryFixture(t, nil, nil, nil)
		ctx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("fixture cancellation cause")
		homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
			cancel(cause) // cancelled while dscl runs
			return nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}}
		}
		var recs []types.Record
		err := (dyldEnvironmentModule{overrides: overrides}).Stream(ctx, newDyldTestCollectionRun(t, dyldTestSHA1Handle{}), func(r types.Record) error {
			recs = append(recs, r)
			return nil
		})
		if !errors.Is(err, cause) || len(recs) != 0 {
			t.Fatalf("Stream = %+v, %v; want no record and the cause", recs, err)
		}
	})
}

// dyld's partial covers the failures it does not record as file errors: a
// capped dylib enrichment and a nested shell scan that truncated a file
// (OUT-4, D4).
func TestDyldEnvironmentPartialFromCapsAndNestedShellScan(t *testing.T) {
	t.Run("dylib enrichment cap", func(t *testing.T) {
		root, overrides := prepareDyldEnvironmentTest(t)
		paths := make([]string, maxDyldDylibEnrichments+1)
		for i := range paths {
			paths[i] = filepath.Join(root, fmt.Sprintf("missing%d.dylib", i))
		}
		plistPath := filepath.Join(root, "com.example.agent.plist")
		writeDyldPlist(t, plistPath, map[string]any{
			"Label":                "com.example.agent",
			"EnvironmentVariables": map[string]any{"DYLD_INSERT_LIBRARIES": strings.Join(paths, ":")},
		})
		overrides.launchdPlists = []string{plistPath}
		overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "current_bootstrap"}}
		status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
		if status.Data["dylib_enrichments_skipped"] != 1 || status.Data["file_errors"] != nil || status.Data["partial"] != true {
			t.Errorf("dylib_enrichments_skipped/file_errors/partial = %v/%v/%v, want 1, none and partial true",
				status.Data["dylib_enrichments_skipped"], status.Data["file_errors"], status.Data["partial"])
		}
	})
	t.Run("nested shell scan truncates a file", func(t *testing.T) {
		_, overrides := prepareDyldEnvironmentTest(t)
		overrides.shellStartupTargets = nil
		overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "current_bootstrap"}}
		home := t.TempDir()
		writeShellFile(t, filepath.Join(home, ".zshenv"), bytes.Repeat([]byte("A"), maxShellStartupFileBytes+1))
		setHomeDiscoveryFixture(t, []userHome{{Home: home, UID: 501, Username: "alice"}}, nil, nil)
		status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
		shell, ok := status.Data["shell_startup_status"].(map[string]any)
		if !ok || shell["truncated_files"] != 1 || shell["partial"] != true {
			t.Fatalf("shell_startup_status = %v, want one truncated file and partial true", status.Data["shell_startup_status"])
		}
		if status.Data["partial"] != true {
			t.Errorf("partial = %v, want true", status.Data["partial"])
		}
	})
	// dyld records today's shell failures as file errors itself; the nested
	// status's partial still covers a shell failure that leaves no record.
	t.Run("nested shell status partial alone", func(t *testing.T) {
		var status types.Record
		w := &dyldEnvironmentWalk{
			stats: &dyldEnvironmentStats{shellStartupStatus: map[string]any{"partial": true}},
			fn:    func(r types.Record) error { status = r; return nil },
		}
		if err := w.emitStatus(); err != nil {
			t.Fatal(err)
		}
		if status.Data["partial"] != true {
			t.Errorf("partial = %v, want true", status.Data["partial"])
		}
	})
}

// A launchd plist or app bundle in a home names the home's directory-service
// account, "" for a home with no account (ACQ-6): never the account that
// owns the file's UID today.
func TestDyldEnvironmentHomeAttribution(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	overrides.launchdPlists, overrides.appRoots = nil, nil
	oldAgentDirs, oldDaemonDirs, oldAppRoots := launchdAgentDirs, launchdDaemonDirs, dyldDefaultAppRoots
	t.Cleanup(func() {
		launchdAgentDirs, launchdDaemonDirs, dyldDefaultAppRoots = oldAgentDirs, oldDaemonDirs, oldAppRoots
	})
	launchdAgentDirs = func() []string { return nil }
	launchdDaemonDirs = func() []string { return nil }
	dyldDefaultAppRoots = nil
	base := t.TempDir()
	listed, departed := filepath.Join(base, "alice"), filepath.Join(base, "departed")
	for _, home := range []string{listed, departed} {
		writeDyldPlist(t, filepath.Join(home, "Library", "LaunchAgents", "com.example.agent.plist"), map[string]any{
			"Label":                "com.example.agent",
			"EnvironmentVariables": map[string]any{"DYLD_INSERT_LIBRARIES": "/tmp/agent.dylib"},
		})
		writeDyldPlist(t, filepath.Join(home, "Applications", "Example.app", "Contents", "Info.plist"), map[string]any{
			"CFBundleIdentifier": "com.example.app",
			"LSEnvironment":      map[string]any{"DYLD_INSERT_LIBRARIES": "/tmp/app.dylib"},
		})
	}
	setHomeDiscoveryFixture(t, []userHome{{Home: listed, UID: 501, Username: "alice"}}, nil, func() []userHome {
		return []userHome{{Home: departed, UID: 502}}
	})
	got := map[string]string{}
	for _, rec := range dyldVariableRecords(collectDyldEnvironment(t, overrides)) {
		got[rec.SourcePath] = rec.Username
	}
	want := map[string]string{
		filepath.Join(listed, "Library", "LaunchAgents", "com.example.agent.plist"):      "alice",
		filepath.Join(listed, "Applications", "Example.app", "Contents", "Info.plist"):   "alice",
		filepath.Join(departed, "Library", "LaunchAgents", "com.example.agent.plist"):    "",
		filepath.Join(departed, "Applications", "Example.app", "Contents", "Info.plist"): "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record usernames = %v, want %v", got, want)
	}
}

func TestDyldEnvironmentShellReferenceDepthStatus(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	home, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".bashrc")
	for i := 0; i <= maxShellStartupRefDepth; i++ {
		next := filepath.Join(home, fmt.Sprintf("depth%d", i+1))
		writeShellFile(t, path, []byte("source "+next+"\n"))
		path = next
	}
	writeShellFile(t, path, []byte("export DYLD_LIBRARY_PATH=/example\n"))
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "fixture"}}}
	}
	status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
	shell, ok := status.Data["shell_startup_status"].(map[string]any)
	if !ok || shell["references_skipped"] != 1 || shell["partial"] != true || status.Data["partial"] != true {
		t.Errorf("status = %#v, want one skipped reference and both partial flags true", status.Data)
	}
	if status.Data["file_errors"] != nil {
		t.Errorf("file_errors = %#v, want none", status.Data["file_errors"])
	}
}
