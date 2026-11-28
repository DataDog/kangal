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
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
	"howett.net/plist"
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

			var recs []types.Record
			err = (dyldEnvironmentModule{}).Stream(t.Context(), run, func(r types.Record) error {
				recs = append(recs, r)
				return nil
			})
			if err == nil || err.Error() != tt.want {
				t.Fatalf("Stream() error = %v, want %q", err, tt.want)
			}
			// Only the failed status record: no source is scanned.
			if len(recs) != 1 || recs[0].Data["termination"] != collection.TerminationFailed {
				t.Fatalf("records = %#v, want only the failed status record", recs)
			}
			if got := recs[0].Data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"enrichment_services": tt.want}) {
				t.Fatalf("source_errors = %#v, want the acquire error", got)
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
	if value, ok := dylibs[0]["sha1"]; ok {
		t.Errorf("dylib sha1 = %v, want the SHA-1 only in dylibs[].file", value)
	}
	file, _ := dylibs[0]["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "dylibs[].file", file, "sha1")
	if file["sha1"] != "sentinel-shared-sha1" || file["path"] != wantPath {
		t.Errorf("dylibs[].file = %#v, want the object of %s with the shared-service SHA-1", file, wantPath)
	}
	if file["source"] != "stat" {
		t.Errorf("dylibs[].file.source = %v, want stat (os.Stat follows links)", file["source"])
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

// dyldCancellingSHA1Handle cancels the run in Digest, like a checksum that
// the cancellation stops.
type dyldCancellingSHA1Handle struct {
	dyldRecordingSHA1Handle
	cancel context.CancelFunc
}

func (h *dyldCancellingSHA1Handle) Digest(ctx context.Context, _ collection.FileReference) (collection.SHA1Result, error) {
	h.cancel()
	return collection.SHA1Result{}, context.Cause(ctx)
}

// TestDyldEnvironmentCancelledChecksumIsNotIssue checks that a checksum
// that the cancellation stopped is not a failure (R12): no
// checksum_failed_count count and no issue.
func TestDyldEnvironmentCancelledChecksumIsNotIssue(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	dylibPath := writeDyldDylib(t, root, "cancel.dylib", []byte("cancel evidence"))
	plistPath := filepath.Join(root, "com.example.cancel.plist")
	writeDyldPlist(t, plistPath, map[string]any{
		"Label":                "com.example.cancel",
		"EnvironmentVariables": map[string]any{"DYLD_INSERT_LIBRARIES": dylibPath},
	})
	overrides.launchdPlists = []string{plistPath}
	stubDyldSigning(&overrides, signedInfo{Signed: true}, notarizationInfo{Notarized: true})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reference := collection.FileReference{Path: "/sentinel/reference", Identity: collection.FileIdentity{Device: 1, Inode: 2, Size: 3}}
	handle := &dyldCancellingSHA1Handle{dyldRecordingSHA1Handle: dyldRecordingSHA1Handle{reference: reference}, cancel: cancel}

	var recs []types.Record
	err := (dyldEnvironmentModule{overrides: overrides}).Stream(ctx, newDyldTestCollectionRun(t, handle), func(record types.Record) error {
		recs = append(recs, record)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream error = %v, want context.Canceled", err)
	}
	var status *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == collection.StatusRecordKind {
			status = &recs[i]
		}
	}
	if status == nil {
		t.Fatal("missing status record")
	}
	if status.Data["checksum_failed_count"] != 0 || status.Data["source_issue_count"] != 0 {
		t.Errorf("checksum_failed_count = %v, source_issue_count = %v, want 0 and 0 for a cancelled checksum",
			status.Data["checksum_failed_count"], status.Data["source_issue_count"])
	}
}

// A failed SHA-1 of an inserted dylib is enrichment (R20): the dylib keeps
// checksum_error, the status counts it in checksum_failed_count with an
// enrichment issue, and neither the record nor the status is partial.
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
			if status.Data["partial"] != false || status.Data["checksum_failed_count"] != 1 {
				t.Errorf("status = %#v, want partial false and checksum_failed_count 1", status.Data)
			}
			if _, ok := status.Data["checksum_errors"]; ok {
				t.Errorf("status has checksum_errors: %#v", status.Data)
			}
			var enrichment []map[string]any
			for _, issue := range dyldIssues(status) {
				if issue["kind"] == "enrichment" {
					enrichment = append(enrichment, issue)
				}
			}
			if len(enrichment) != 1 || len(dyldLossyIssues(status)) != 0 {
				t.Errorf("source_issues = %v, want one enrichment issue and no lossy issue", dyldIssues(status))
			}
			variables := dyldVariableRecords(recs)
			if len(variables) != 1 {
				t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
			}
			if _, ok := variables[0].Data["evidence_partial"]; ok {
				t.Errorf("variable record has evidence_partial after a checksum failure: %#v", variables[0].Data)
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
			if file, _ := dylib["file"].(map[string]any); file == nil {
				t.Errorf("dylib file = %#v, want the file metadata object", dylib["file"])
			} else if _, ok := file["sha1"]; ok {
				t.Errorf("file.sha1 emitted after shared-service error: %#v", file)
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
	dylibFile, _ := dylibs[0]["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "dylibs[].file", dylibFile, "sha1")
	if dylibFile["sha1"] != sha1Sum([]byte("test dylib")) {
		t.Errorf("dylibs[].file.sha1 = %v, want %s", dylibFile["sha1"], sha1Sum([]byte("test dylib")))
	}
	file := mapData(t, rec, "file")
	assertSystemFileObjectKeys(t, "file", file)
	if file["path"] != plistPath || file["source"] != "lstat" {
		t.Errorf("file = %#v, want the lstat object of %s", file, plistPath)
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
	if status.Data["dyld_variables_emitted"] != 1 {
		t.Fatalf("status variables = %v, want 1", status.Data["dyld_variables_emitted"])
	}
	if issues := dyldLossyIssues(status); len(issues) != 0 {
		t.Fatalf("source_issues = %#v, want none that loses evidence", issues)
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

// An app bundle deeper than the old 12-level limit is checked: the app walk
// does not follow symbolic links, so it needs no depth limit.
func TestDyldEnvironmentDeepAppBundleChecked(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	appRoot := filepath.Join(root, "apps")
	deepDir := appRoot
	for range 13 {
		deepDir = filepath.Join(deepDir, "nested")
	}
	writeDyldPlist(t, filepath.Join(deepDir, "Deep.app", "Contents", "Info.plist"), map[string]any{
		"CFBundleIdentifier": "com.example.deep",
		"LSEnvironment":      map[string]any{"DYLD_LIBRARY_PATH": "/tmp/lib"},
	})
	overrides.appRoots = []string{appRoot}

	recs := collectDyldEnvironment(t, overrides)
	if variables := dyldVariableRecords(recs); len(variables) != 1 {
		t.Fatalf("variables = %d, want 1: %#v", len(variables), variables)
	}
	status := dyldStatusRecord(t, recs)
	if _, ok := status.Data["app_depth_limit_skipped"]; ok || status.Data["partial"] != false {
		t.Fatalf("status = %#v, want no depth counter and partial false", status.Data)
	}
}

// A large shell startup file and a deep shell directory are read whole: a
// DYLD assignment at their end is found, and the run is not partial.
func TestDyldEnvironmentShellLargeAndDeepFilesChecked(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	home := t.TempDir()
	zshrc := filepath.Join(home, ".zshrc")
	writeShellFile(t, zshrc, append(bytes.Repeat([]byte("# pad\n"), (640<<10)/6+1), "export DYLD_INSERT_LIBRARIES=/large\n"...))
	deep := filepath.Join(home, userFishConfDir)
	for range 17 {
		deep = filepath.Join(deep, "d")
	}
	writeShellFile(t, filepath.Join(deep, "deep.fish"), []byte("export DYLD_INSERT_LIBRARIES=/deep\n"))
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "alice"}}}
	}
	recs := collectDyldEnvironment(t, overrides)
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	values := map[string]bool{}
	for _, rec := range dyldVariableRecords(recs) {
		values[fmt.Sprint(rec.Data["value"])] = true
	}
	if !values["/large"] || !values["/deep"] {
		t.Errorf("DYLD values = %v, want /large and /deep", values)
	}
	status := dyldStatusRecord(t, recs)
	for _, key := range []string{"shell_truncated_files_skipped", "shell_limit_skipped"} {
		if _, ok := status.Data[key]; ok {
			t.Errorf("status has %s", key)
		}
	}
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false", status.Data["partial"])
	}
}

// A shell startup file whose content the DYLD check cannot read is a failed
// source; its collection_error record keeps the account and the shell
// labels (R10).
func TestDyldEnvironmentShellFileFailureKeepsLabels(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not constrain root")
	}
	_, overrides := prepareDyldEnvironmentTest(t)
	home := t.TempDir()
	zshrc := filepath.Join(home, ".zshrc")
	writeShellFile(t, zshrc, []byte("export DYLD_INSERT_LIBRARIES=/x\n"))
	if err := os.Chmod(zshrc, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(zshrc, 0o644) })
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "alice"}}}
	}
	recs := collectDyldEnvironment(t, overrides)
	var failure *types.Record
	for i, rec := range dyldErrorRecords(recs) {
		if rec.Data["source"] == zshrc {
			failure = &dyldErrorRecords(recs)[i]
		}
	}
	if failure == nil {
		t.Fatalf("collection_error records = %#v, want one for %s", dyldErrorRecords(recs), zshrc)
	}
	want := map[string]any{
		"source_type":       dyldSourceShell,
		"shell_source_type": string(shellStartupSourceUserFile),
		"shell_record_kind": shellStartupKindFile,
		"shell_scope":       "user",
		"shell_family":      "zsh",
		"shell_load_phase":  phaseRC,
		"home":              home,
		"home_user":         "alice",
	}
	for key, value := range want {
		if failure.Data[key] != value {
			t.Errorf("%s = %v, want %v", key, failure.Data[key], value)
		}
	}
	if failure.Username != "alice" {
		t.Errorf("username = %q, want alice", failure.Username)
	}
	if _, ok := failure.Data["file"].(map[string]any); !ok {
		t.Errorf("file = %#v, want the file metadata", failure.Data["file"])
	}
}

// A nested record of a kind the DYLD check does not know is a failed source
// that keeps the nested source_type and record_kind (R10).
func TestDyldEnvironmentUnknownShellKindKeepsSourceType(t *testing.T) {
	var recs []types.Record
	w := &dyldEnvironmentWalk{
		stats: &dyldEnvironmentStats{},
		st: collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(r types.Record) error {
			recs = append(recs, r)
			return nil
		}),
	}
	r := types.Record{SourcePath: "/etc/zshrc", Username: "alice", Data: map[string]any{"record_kind": "future_kind", "source_type": "future_source", "scope": "system"}}
	if err := w.shellFileFailure(t.Context(), r, "inspect", errors.New("not inspected")); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Username != "alice" || recs[0].Data["shell_source_type"] != "future_source" || recs[0].Data["shell_record_kind"] != "future_kind" || recs[0].Data["shell_scope"] != "system" {
		t.Errorf("records = %#v, want one collection_error with the nested labels", recs)
	}
}

// A forwarded home failure of the nested shell startup scan keeps the
// account and unchecked_files (R10).
func TestDyldEnvironmentForwardedHomeFailureKeepsFields(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not constrain root")
	}
	_, overrides := prepareDyldEnvironmentTest(t)
	home := t.TempDir()
	if err := os.Chmod(home, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "alice"}}}
	}
	var forwarded *types.Record
	errs := dyldErrorRecords(collectDyldEnvironment(t, overrides))
	for i := range errs {
		if errs[i].Data["source"] == home {
			forwarded = &errs[i]
		}
	}
	if forwarded == nil {
		t.Fatalf("collection_error records = %#v, want one for %s", errs, home)
	}
	unchecked, _ := forwarded.Data["unchecked_files"].([]string)
	if forwarded.Username != "alice" || forwarded.Data["home_user"] != "alice" || !slices.Contains(unchecked, filepath.Join(home, ".zshrc")) {
		t.Errorf("forwarded home failure = %s %#v, want the account and unchecked_files", forwarded.Username, forwarded.Data)
	}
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
	if _, ok := status.Data["source_type"]; ok {
		t.Fatalf("status source_type = %v, want absent", status.Data["source_type"])
	}
	if status.Data["dyld_variables_emitted"] != 0 {
		t.Fatalf("status variables = %v, want 0", status.Data["dyld_variables_emitted"])
	}
	if status.Data["launchctl_variables_checked_count"] != 1 {
		t.Fatalf("launchctl_variables_checked = %v, want 1", status.Data["launchctl_variables_checked_count"])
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
	if got := intData(t, status, "launchctl_variables_checked_count"); got != 1 {
		t.Errorf("launchctl_variables_checked = %d, want 1", got)
	}
	if got := intData(t, status, "launchctl_scopes_checked_count"); got != 2 {
		t.Errorf("launchctl_scopes_checked = %d, want 2", got)
	}
	if got := intData(t, status, "launchctl_getenv_calls_count"); got != 2 {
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
	if got := intData(t, status, "launchctl_variables_checked_count"); got != 2 {
		t.Errorf("launchctl_variables_checked = %d, want 2", got)
	}
	if got := intData(t, status, "launchctl_scopes_checked_count"); got != 2 {
		t.Errorf("launchctl_scopes_checked = %d, want 2", got)
	}
	if got := intData(t, status, "launchctl_getenv_calls_count"); got != 3 {
		t.Errorf("launchctl_getenv_calls = %d, want 3", got)
	}
	if got := intData(t, status, "launchctl_gui_scopes_excluded"); got != 1 {
		t.Errorf("launchctl_gui_scopes_unavailable = %d, want 1", got)
	}
	if issues := dyldLossyIssues(status); len(issues) != 0 {
		t.Fatalf("source_issues = %#v, want none that loses evidence", issues)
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
	// The plist_error record keeps every byte, so the plist is a neutral
	// count, not partial (R4).
	status := dyldStatusRecord(t, recs)
	if issues := dyldLossyIssues(status); len(issues) != 0 {
		t.Fatalf("source_issues = %#v, want none", issues)
	}
	if status.Data["plist_unparsed_count"] != 1 || status.Data["partial"] != false {
		t.Fatalf("plist_unparsed_count/partial = %v/%v, want 1 and false", status.Data["plist_unparsed_count"], status.Data["partial"])
	}
	fileErrors := dyldRecordData(recs, "plist_error")
	if len(fileErrors) == 0 {
		t.Fatal("plist_error records = 0, want one for the malformed plist")
	}
	if fileErrors[0]["evidence_partial"] != nil {
		t.Fatalf("plist_error evidence_partial = %v, want absent", fileErrors[0]["evidence_partial"])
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
	file, _ := fileErrors[0]["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "plist_error file", file)
	if file["path"] != plistPath || file["logical_size"] != int64(len(raw)) {
		t.Fatalf("plist_error file = %#v, want the lstat object of %s", file, plistPath)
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
	// The malformed_environment record keeps the raw value: not partial (R4).
	if status := dyldStatusRecord(t, recs); status.Data["malformed_environment_emitted"] != 1 || status.Data["partial"] != false {
		t.Fatalf("malformed_environment_emitted/partial = %v/%v, want 1 and false", status.Data["malformed_environment_emitted"], status.Data["partial"])
	}
	fileErrors := dyldRecordData(recs, "malformed_environment")
	if len(fileErrors) == 0 {
		t.Fatal("malformed_environment records = 0, want one for the malformed environment")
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
	if issues := dyldLossyIssues(status); len(issues) != 0 {
		t.Fatalf("source_issues = %#v, want none that loses evidence", issues)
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
	if len(recs) != 1 || recs[0].Data["termination"] != collection.TerminationCancelled {
		t.Fatalf("records = %#v, want only the cancelled status record", recs)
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
	if err := statustest.Validate(recs); err != nil {
		t.Errorf("status record: %v", err)
	}
	for _, rec := range recs {
		if rec.Data != nil && rec.Data["record_kind"] == collection.StatusRecordKind {
			return rec
		}
	}
	t.Fatalf("status record not found in %#v", recs)
	return types.Record{}
}

// dyldErrorRecords returns the collection_error records.
func dyldErrorRecords(recs []types.Record) []types.Record {
	var out []types.Record
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			out = append(out, rec)
		}
	}
	return out
}

// dyldErrorData returns the data of each collection_error record.
func dyldErrorData(recs []types.Record) []map[string]any {
	return dyldRecordData(recs, collection.ErrorRecordKind)
}

// dyldRecordData returns the data of each record of kind.
func dyldRecordData(recs []types.Record, kind string) []map[string]any {
	var out []map[string]any
	for _, rec := range recs {
		if rec.Data["record_kind"] == kind {
			out = append(out, rec.Data)
		}
	}
	return out
}

// dyldLossyIssues returns the source_issues entries that lose evidence. The
// host's home discovery can add shared_home entries, which lose none.
func dyldLossyIssues(status types.Record) []map[string]any {
	var out []map[string]any
	for _, issue := range dyldIssues(status) {
		if kind, _ := issue["kind"].(string); !collection.IssueKeepsEvidence(kind) {
			out = append(out, issue)
		}
	}
	return out
}

// dyldIssues returns the source_issues of a status record.
func dyldIssues(status types.Record) []map[string]any {
	issues, _ := status.Data["source_issues"].([]map[string]any)
	return issues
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
			if r.Data["record_kind"] == "collection_error" && r.Data["source"] == "dscl" && r.Data["error"] == "exec: exit status 1" {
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
		if status.Data["partial"] != true || !reflect.DeepEqual(status.Data["source_errors"], map[string]string{"dscl": "exec: exit status 1"}) {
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
		for _, key := range []string{"accounts_excluded", "homes_excluded"} {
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
		if status.Data["accounts_excluded"] != 1 {
			t.Errorf("accounts_excluded = %v, want 1", status.Data["accounts_excluded"])
		}
		shell, ok := status.Data["shell_startup_status"].(map[string]any)
		if !ok {
			t.Fatalf("shell_startup_status = %v, want the nested status", status.Data["shell_startup_status"])
		}
		for _, key := range []string{"accounts_excluded", "homes_excluded"} {
			if got, ok := shell[key]; ok {
				t.Errorf("shell_startup_status %s = %v, want absent: dyld reports discovery", key, got)
			}
		}
	})
	t.Run("file error sets partial", func(t *testing.T) {
		root, overrides := prepareDyldEnvironmentTest(t)
		// A plist that is not a regular file gives no bytes: a failed
		// source.
		fifo := filepath.Join(root, "fifo.plist")
		if err := unix.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		overrides.launchdPlists = []string{fifo}
		overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "current_bootstrap"}}
		status := dyldStatusRecord(t, collectDyldEnvironment(t, overrides))
		sourceErrors, _ := status.Data["source_errors"].(map[string]string)
		if sourceErrors[fifo] == "" || status.Data["partial"] != true {
			t.Errorf("source_errors/partial = %v/%v, want an entry for %s and partial true", status.Data["source_errors"], status.Data["partial"], fifo)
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
		if !errors.Is(err, cause) || len(recs) != 1 || recs[0].Data["termination"] != collection.TerminationCancelled {
			t.Fatalf("Stream = %+v, %v; want only the cancelled status record and the cause", recs, err)
		}
		// R12: a cancelled dscl is not a source failure. Finish keeps the
		// custom cause under source_errors["context"].
		if got := recs[0].Data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"context": cause.Error()}) {
			t.Errorf("source_errors = %v, want only the cancel cause: a cancelled dscl is not a source failure", got)
		}
	})
}

// Every inserted dylib is enriched, also more than the old limit of 32.
func TestDyldEnvironmentPartialFromNestedShellScan(t *testing.T) {
	t.Run("every inserted dylib enriched", func(t *testing.T) {
		root, overrides := prepareDyldEnvironmentTest(t)
		paths := make([]string, 33)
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
		recs := collectDyldEnvironment(t, overrides)
		status := dyldStatusRecord(t, recs)
		if _, ok := status.Data["dylib_enrichments_capped_count"]; ok || status.Data["dylibs_enriched_count"] != len(paths) {
			t.Errorf("status = %#v, want dylibs_enriched_count %d and no capped count", status.Data, len(paths))
		}
		variables := dyldVariableRecords(recs)
		if len(variables) != 1 {
			t.Fatalf("variables = %d, want 1", len(variables))
		}
		if _, ok := variables[0].Data["dylib_enrichment_truncated"]; ok {
			t.Errorf("variable record = %#v, want no dylib_enrichment_truncated", variables[0].Data)
		}
		if got := len(mapSliceData(t, variables[0], "dylibs")); got != len(paths) {
			t.Errorf("dylibs = %d, want %d", got, len(paths))
		}
	})
	// dyld records the shell failures it sees as its own issues; the nested
	// status's partial still covers a shell failure that leaves no record.
	t.Run("nested shell status partial alone", func(t *testing.T) {
		var status types.Record
		w := &dyldEnvironmentWalk{
			stats: &dyldEnvironmentStats{shellStartupStatus: map[string]any{"partial": true, "references_skipped": 1}},
			st:    collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(r types.Record) error { status = r; return nil }),
		}
		w.addShellStartupPartial()
		w.addStatus()
		if err := w.st.Finish(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		issues := dyldIssues(status)
		if status.Data["partial"] != true || len(issues) != 1 || issues[0]["kind"] != "shell_startup_partial" {
			t.Errorf("partial = %v, source_issues = %v, want true and one shell_startup_partial issue", status.Data["partial"], issues)
		}
	})
	// A path-keyed source error names the path once in the issue text.
	t.Run("nested shell source error names the path once", func(t *testing.T) {
		var status types.Record
		const path = "/Users/alice/.zshrc"
		w := &dyldEnvironmentWalk{
			stats: &dyldEnvironmentStats{shellStartupStatus: map[string]any{
				"partial":       true,
				"source_errors": map[string]string{path: "read: permission denied"},
			}},
			st: collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(r types.Record) error { status = r; return nil }),
		}
		w.addShellStartupPartial()
		w.addStatus()
		if err := w.st.Finish(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		issues := dyldIssues(status)
		if len(issues) != 1 {
			t.Fatalf("source_issues = %v, want one", issues)
		}
		text, _ := issues[0]["error"].(string)
		if strings.Count(text, path) != 1 {
			t.Errorf("issue error = %q, want the path %s once", text, path)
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

// A collection_error record of the nested shell startup scan becomes a
// collection_error record of this module, with the same source and error
// (R1).
func TestDyldEnvironmentForwardsShellStartupErrors(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	home := t.TempDir()
	zshenv := filepath.Join(home, ".zshenv")
	// A .zshenv that links to a device fails the ZDOTDIR lookup.
	if err := os.Symlink("/dev/null", zshenv); err != nil {
		t.Fatal(err)
	}
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "alice"}}}
	}
	recs := collectDyldEnvironment(t, overrides)
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	errs := dyldErrorRecords(recs)
	var forwarded *types.Record
	for i := range errs {
		if text, _ := errs[i].Data["error"].(string); strings.HasPrefix(text, "zdotdir_lookup: ") {
			forwarded = &errs[i]
		}
	}
	if forwarded == nil {
		t.Fatalf("collection_error records = %#v, want a forwarded zdotdir_lookup record", errs)
	}
	if forwarded.Module != dyldEnvironmentModuleName || forwarded.Data["source"] != zshenv || forwarded.Data["path"] != zshenv {
		t.Errorf("forwarded record = %s %#v, want a dyld_environment record for %q", forwarded.Module, forwarded.Data, zshenv)
	}
	status := dyldStatusRecord(t, recs)
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors[zshenv] != forwarded.Data["error"] {
		t.Errorf("source_errors = %v, want the forwarded error under %s", sourceErrors, zshenv)
	}
	kinds := map[string]bool{}
	for _, issue := range dyldIssues(status) {
		kinds[issue["kind"].(string)] = true
	}
	for _, kind := range []string{"shell_startup_partial"} {
		if !kinds[kind] {
			t.Errorf("source_issues = %v, want a %s entry", status.Data["source_issues"], kind)
		}
	}
	if status.Data["partial"] != true || status.Data["error_records_emitted"] != len(errs) {
		t.Errorf("partial = %v, error_records_emitted = %v, want true and %d", status.Data["partial"], status.Data["error_records_emitted"], len(errs))
	}
}

// A source chain longer than the old 8-level limit is followed to its end.
func TestDyldEnvironmentShellReferenceChainFollowed(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	home, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".bashrc")
	for i := range 9 {
		next := filepath.Join(home, fmt.Sprintf("depth%d", i+1))
		writeShellFile(t, path, []byte("source "+next+"\n"))
		path = next
	}
	writeShellFile(t, path, []byte("export DYLD_LIBRARY_PATH=/example\n"))
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "fixture"}}}
	}
	recs := collectDyldEnvironment(t, overrides)
	if variables := dyldVariableRecords(recs); len(variables) != 1 || variables[0].SourcePath != path {
		t.Fatalf("variables = %#v, want one from %s", variables, path)
	}
	status := dyldStatusRecord(t, recs)
	shell, ok := status.Data["shell_startup_status"].(map[string]any)
	if !ok || shell["partial"] != false || status.Data["partial"] != false {
		t.Errorf("status = %#v, want both partial flags false", status.Data)
	}
	if errs := dyldErrorRecords(recs); len(errs) != 0 {
		t.Errorf("collection_error records = %#v, want none", errs)
	}
}

// A failed launchctl getenv call is a failed command source: one
// collection_error record under source_errors["launchctl"] (R1, R3).
func TestDyldEnvironmentLaunchctlFailureIsSourceFailure(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "gui/501", UID: 501, Home: "/Users/alice", User: "alice"}}
	overrides.launchctlGetenv = func(context.Context, dyldLaunchctlScope, string) (string, error) {
		return "", errors.New("exit status 1")
	}

	recs := collectDyldEnvironment(t, overrides)
	errs := dyldErrorData(recs)
	want := "launchctl gui/501 getenv DYLD_INSERT_LIBRARIES: exit status 1"
	if len(errs) != 1 || errs[0]["source"] != "launchctl" || errs[0]["error"] != want {
		t.Fatalf("collection_error records = %#v, want one launchctl record with %q", errs, want)
	}
	status := dyldStatusRecord(t, recs)
	if sourceErrors, _ := status.Data["source_errors"].(map[string]string); sourceErrors["launchctl"] != want || status.Data["partial"] != true {
		t.Errorf("source_errors/partial = %v/%v, want launchctl: %q and partial", status.Data["source_errors"], status.Data["partial"], want)
	}
}

// A path that the nested shell startup scan leaves out by design is an
// excluded_entry record of this module too (R6). It does not set partial.
func TestDyldEnvironmentForwardsShellStartupExclusions(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	etc := t.TempDir()
	if err := os.Symlink(filepath.Join(etc, "missing"), filepath.Join(etc, "profile.d")); err != nil {
		t.Fatal(err)
	}
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{SystemRoots: []string{etc}}
	}

	recs := collectDyldEnvironment(t, overrides)
	excluded := dyldRecordData(recs, collection.ExcludedRecordKind)
	if len(excluded) != 1 || excluded[0]["path"] != filepath.Join(etc, "profile.d") {
		t.Fatalf("excluded_entry records = %#v, want one for profile.d", excluded)
	}
	status := dyldStatusRecord(t, recs)
	if status.Data["shell_entries_excluded"] != 1 || status.Data["partial"] != false {
		t.Errorf("shell_entries_excluded/partial = %v/%v, want 1 and false", status.Data["shell_entries_excluded"], status.Data["partial"])
	}
}

// A shell startup file that is a symbolic link or not a regular file is not
// read by design. The nested record is complete, so it is not a failed
// source: a neutral counter, no collection_error and no partial. The target
// of the link is queued and checked.
func TestDyldEnvironmentShellSymlinkAndNonRegularAreNotFailures(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	home, other := t.TempDir(), t.TempDir()
	target := filepath.Join(other, "rc")
	writeShellFile(t, target, []byte("export DYLD_INSERT_LIBRARIES=/tmp/x.dylib\n"))
	if err := os.Symlink(target, filepath.Join(home, ".zshrc")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(home, ".zprofile"), 0o644); err != nil {
		t.Fatal(err)
	}
	overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
		return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "alice"}}}
	}

	recs := collectDyldEnvironment(t, overrides)
	if errs := dyldErrorRecords(recs); len(errs) != 0 {
		t.Fatalf("collection_error records = %#v, want none", errs)
	}
	if inserted := findDyldVariable(t, dyldVariableRecords(recs), "DYLD_INSERT_LIBRARIES"); inserted.SourcePath != target {
		t.Errorf("DYLD_INSERT_LIBRARIES source = %s, want the link target %s", inserted.SourcePath, target)
	}
	status := dyldStatusRecord(t, recs)
	if status.Data["shell_symlinks_count"] != 1 || status.Data["shell_non_regular_files_count"] != 1 {
		t.Errorf("shell_symlinks_count/shell_non_regular_files_count = %v/%v, want 1 and 1", status.Data["shell_symlinks_count"], status.Data["shell_non_regular_files_count"])
	}
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false: %#v", status.Data["partial"], status.Data)
	}
}

// TestDyldEnvironmentStatusContract checks the standard collection_status
// record on an empty fixture: no launchd plist, an empty app root, no shell
// startup target and no launchctl value.
func TestDyldEnvironmentStatusContract(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	m := dyldEnvironmentModule{overrides: overrides}
	statustest.Completed(t, "dyld_environment", m, newDyldTestCollectionRun(t))
	statustest.SinkFailure(t, m, newDyldTestCollectionRun(t), 1)
}

// TestDyldEnvironmentLaunchctlKeepsScopeOrderWithWorkers checks that the
// launchctl scopes are checked at the same time and that the records keep
// the scope order when the checks finish out of order.
func TestDyldEnvironmentLaunchctlKeepsScopeOrderWithWorkers(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	want := make([]string, 8)
	for i := range want {
		want[i] = fmt.Sprintf("item%d", i)
		overrides.launchctlScopes = append(overrides.launchctlScopes, dyldLaunchctlScope{Name: fmt.Sprintf("gui/%d", 501+i), UID: uint64(501 + i), User: want[i]})
	}
	var work outOfOrderWork
	overrides.launchctlGetenv = func(_ context.Context, scope dyldLaunchctlScope, _ string) (string, error) {
		work.delay(scope.User)
		return "/tmp/" + scope.User + ".dylib", nil
	}

	recs := collectDyldEnvironment(t, overrides)
	var users []string
	for _, rec := range dyldVariableRecords(recs) {
		users = append(users, rec.Username)
	}
	work.assertOrder(t, users, want)
	if got := intData(t, dyldStatusRecord(t, recs), "launchctl_scopes_checked_count"); got != 8 {
		t.Errorf("launchctl_scopes_checked = %d, want 8", got)
	}
}

// A nested shell startup record whose read failed after some bytes is a
// failed source: one collection_error, and the file is not counted as
// checked, although the record keeps the prefix in content_base64.
func TestDyldEnvironmentPartialShellReadIsFailure(t *testing.T) {
	var recs []types.Record
	w := &dyldEnvironmentWalk{
		stats: &dyldEnvironmentStats{},
		st: collection.NewStatus(collection.StatusEnvelope{Module: dyldEnvironmentModuleName}, func(r types.Record) error {
			recs = append(recs, r)
			return nil
		}),
	}
	r := types.Record{SourcePath: "/Users/alice/.zshrc", Username: "alice", Data: map[string]any{
		"record_kind": shellStartupKindFile, "source_type": "user_startup_file", "scope": "user",
		"read_error": "read /Users/alice/.zshrc: input/output error", "evidence_partial": true,
		"content_base64": base64.StdEncoding.EncodeToString([]byte("export DYLD_INSERT_LIBRARIES=/x\n")), "content_truncated": true,
	}}
	if err := w.inspectShellRecord(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if errs := dyldErrorRecords(recs); len(errs) != 1 || errs[0].Data["source"] != r.SourcePath {
		t.Fatalf("records = %#v, want one collection_error for %s", recs, r.SourcePath)
	}
	if w.stats.shellFilesChecked != 0 || len(dyldVariableRecords(recs)) != 0 {
		t.Errorf("shell files checked = %d, variables = %d, want 0 and 0", w.stats.shellFilesChecked, len(dyldVariableRecords(recs)))
	}
}

// A launchd EnvironmentVariables block with NaN and infinite reals still
// encodes: the reals become their text in environment_variables.
func TestDyldEnvironmentNaNEnvironmentEncodes(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "com.example.nan.plist")
	content := `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.nan</string>` +
		`<key>EnvironmentVariables</key><dict><key>DYLD_INSERT_LIBRARIES</key><string>/tmp/x.dylib</string>` +
		`<key>WEIGHT</key><real>nan</real><key>DYLD_PRINT_LIBRARIES</key><real>inf</real></dict></dict></plist>`
	if err := os.WriteFile(plistPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	overrides.launchdPlists = []string{plistPath}
	overrides.launchctlScopes = []dyldLaunchctlScope{{Name: "current_bootstrap"}}
	recs := collectDyldEnvironment(t, overrides)
	variables := dyldVariableRecords(recs)
	if len(variables) != 2 {
		t.Fatalf("variables = %d, want 2", len(variables))
	}
	for _, rec := range recs {
		if _, err := rec.JSONLine(); err != nil {
			t.Fatalf("record %v does not encode: %v", rec.Data["record_kind"], err)
		}
	}
	env, _ := variables[0].Data["environment_variables"].(map[string]any)
	if env["WEIGHT"] != "NaN" {
		t.Errorf("environment_variables = %v, want WEIGHT as NaN text", env)
	}
}

// An empty plist decodes as an empty dictionary: no plist_error record, and
// the status is not partial. No evidence is lost.
func TestDyldEnvironmentEmptyPlistNotPartial(t *testing.T) {
	root, overrides := prepareDyldEnvironmentTest(t)
	plistPath := filepath.Join(root, "empty.plist")
	if err := os.WriteFile(plistPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	overrides.launchdPlists = []string{plistPath}

	recs := collectDyldEnvironment(t, overrides)
	status := dyldStatusRecord(t, recs)
	if status.Data["plist_unparsed_count"] != 0 || status.Data["plist_read_errors"] != 0 || status.Data["partial"] != false {
		t.Fatalf("status = %v, want no unparsed or failed plist and partial false", status.Data)
	}
	if fileErrors := dyldRecordData(recs, "plist_error"); len(fileErrors) != 0 {
		t.Fatalf("plist_error records = %v, want none", fileErrors)
	}
}

// A GUI scope runs launchctl asuser with the absolute launchctl path, so PATH
// does not choose the inner tool.
func TestResolveLaunchctlEnvironmentVariableAsUserUsesAbsolutePath(t *testing.T) {
	oldCommand := launchctlCommand
	t.Cleanup(func() { launchctlCommand = oldCommand })
	var got []string
	launchctlCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		got = args
		return exec.CommandContext(ctx, "/usr/bin/true")
	}

	if _, err := resolveLaunchctlEnvironmentVariable(t.Context(), dyldLaunchctlScope{Name: "gui/501", UID: 501}, "DYLD_INSERT_LIBRARIES"); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	want := []string{"asuser", "501", "/bin/launchctl", "getenv", "DYLD_INSERT_LIBRARIES"}
	if !slices.Equal(got, want) {
		t.Fatalf("launchctl args = %q, want %q", got, want)
	}
}
