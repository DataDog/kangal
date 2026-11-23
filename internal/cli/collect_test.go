// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var (
	errTestStreamFailed = errors.New("test stream failed")
	errTestCloseFailed  = errors.New("test close failed")
)

const (
	gzipID1 = 0x1f
	gzipID2 = 0x8b
)

// decodeJSONL decodes newline-delimited JSON records from a byte slice.
func decodeJSONL(t *testing.T, data []byte) []types.Record {
	t.Helper()
	var records []types.Record
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var r types.Record
		if err := dec.Decode(&r); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode JSONL record: %v", err)
		}
		records = append(records, r)
	}
	return records
}

type collectTestModule struct {
	name   string
	plan   collection.ModulePlan
	stream func(context.Context, *collection.Run, func(types.Record) error) error
}

func (m collectTestModule) Name() string      { return m.name }
func (collectTestModule) Description() string { return "test module" }
func (collectTestModule) Category() string    { return "test" }
func (m collectTestModule) Plan() collection.ModulePlan {
	return m.plan
}
func (m collectTestModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
	if m.stream == nil {
		return nil
	}
	return m.stream(ctx, run, emit)
}

type streamErrorModule struct{}

func (streamErrorModule) Name() string        { return "test_stream_error" }
func (streamErrorModule) Description() string { return "test streaming module that returns an error" }
func (streamErrorModule) Category() string    { return "test" }
func (streamErrorModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}
func (streamErrorModule) Stream(_ context.Context, _ *collection.Run, fn func(types.Record) error) error {
	if err := fn(types.Record{
		Module:        "test_stream_error",
		Category:      "test",
		Collected:     time.Now().UTC(),
		EventTime:     time.Now().UTC(),
		EventTimeDesc: "test",
		Tool:          "kangal",
		Data:          map[string]any{"record_kind": "test_record"},
	}); err != nil {
		return err
	}
	return errTestStreamFailed
}

func TestCollectReturnsStreamErrorAfterDrainingRecords(t *testing.T) {
	registry.Register(streamErrorModule{})
	outPath := filepath.Join(t.TempDir(), "out.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath:       outPath,
		Modules:       []string{"test_stream_error"},
		NoCompression: true,
	}))

	err := cmd.RunE(&cmd, nil)
	if !errors.Is(err, errTestStreamFailed) {
		t.Fatalf("collect RunE error = %v, want %v", err, errTestStreamFailed)
	}
	out, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("read output: %v", readErr)
	}
	if !strings.Contains(string(out), `"module":"test_stream_error"`) {
		t.Fatalf("expected drained stream record in output, got %s", out)
	}
}

func TestCloseOutputWriterSurfacesFailureAfterCancellation(t *testing.T) {
	var logs bytes.Buffer
	originalLogger := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() {
		log.Logger = originalLogger
	})

	err := closeOutputWriter(context.Canceled, closeErrorWriter{}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("closeOutputWriter() error = %v, want context.Canceled", err)
	}
	if !errors.Is(err, errTestCloseFailed) {
		t.Errorf("closeOutputWriter() error = %v, want %v", err, errTestCloseFailed)
	}
	if !strings.Contains(logs.String(), errTestCloseFailed.Error()) {
		t.Fatalf("close failure was not logged after cancellation: %s", logs.String())
	}
}

// TestCloseOutputWriterLogsOutcomes checks that a run prints no result line,
// and that -v (Debug) still shows each outcome, also when Close fails and
// Kangal keeps the output.
func TestCloseOutputWriterLogsOutcomes(t *testing.T) {
	originalLogger, originalLevel := log.Logger, zerolog.GlobalLevel()
	t.Cleanup(func() {
		log.Logger = originalLogger
		zerolog.SetGlobalLevel(originalLevel)
	})
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	var logs bytes.Buffer
	log.Logger = zerolog.New(&logs)
	w := outcomeWriter{
		closeErr: errTestCloseFailed,
		outcomes: []output.Outcome{
			{Path: "run.tar.001"},
			{Path: "run.tar.002"},
		},
	}
	err := closeOutputWriter(nil, w, nil)
	if !errors.Is(err, errTestCloseFailed) {
		t.Errorf("closeOutputWriter() error = %v, want %v", err, errTestCloseFailed)
	}
	for _, want := range []string{
		`{"level":"debug","message":"output: run.tar.001"}`,
		`{"level":"debug","message":"output: run.tar.002"}`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs = %s, want %s", logs.String(), want)
		}
	}
}

func TestFormatOutcome(t *testing.T) {
	tests := []struct {
		name    string
		outcome output.Outcome
		want    string
	}{
		{
			name:    "local output",
			outcome: output.Outcome{Path: "run.tar"},
			want:    "output: run.tar",
		},
		{
			name:    "verified upload, local file deleted",
			outcome: output.Outcome{Path: "run.tar", Upload: &output.UploadResult{SHA1: "abc", Verified: true}, Deleted: true},
			want:    "uploaded: run.tar (sha1 abc, verified; local file deleted)",
		},
		{
			name:    "verified upload, local file kept",
			outcome: output.Outcome{Path: "run.tar", Upload: &output.UploadResult{SHA1: "abc", Verified: true}},
			want:    "uploaded: run.tar (sha1 abc, verified; local file kept)",
		},
		{
			name:    "verified upload, local file not deleted",
			outcome: output.Outcome{Path: "run.tar", Upload: &output.UploadResult{SHA1: "abc", Verified: true}, DeleteError: "run.tar is not the file that Kangal created"},
			want:    "uploaded: run.tar (sha1 abc, verified; local file not deleted: run.tar is not the file that Kangal created)",
		},
		{
			name:    "unverified upload, no remote checksum",
			outcome: output.Outcome{Path: "run.tar", Upload: &output.UploadResult{SHA1: "abc", LocalChecksum: "local=="}},
			want:    "upload not verified; local file kept: run.tar (sha1 abc; S3 returned no CRC-64/NVME checksum)",
		},
		{
			name:    "unverified upload, different remote checksum",
			outcome: output.Outcome{Path: "run.tar", Upload: &output.UploadResult{SHA1: "abc", LocalChecksum: "local==", RemoteChecksum: "remote=="}},
			want:    "upload not verified; local file kept: run.tar (sha1 abc; S3 returned CRC-64/NVME \"remote==\", Kangal computed local==)",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := formatOutcome(test.outcome); got != test.want {
				t.Errorf("formatOutcome(%+v) = %q, want %q", test.outcome, got, test.want)
			}
		})
	}
}

type outcomeWriter struct {
	closeErr error
	outcomes []output.Outcome
}

func (outcomeWriter) Write(context.Context, types.Record) error { return nil }
func (w outcomeWriter) Close() error                            { return w.closeErr }
func (w outcomeWriter) Outcomes() []output.Outcome              { return w.outcomes }

type closeErrorWriter struct{}

func (closeErrorWriter) Write(context.Context, types.Record) error {
	return nil
}

func (closeErrorWriter) Close() error {
	return errTestCloseFailed
}

var errTestFlushFailed = errors.New("test flush failed")

// startedManifestWriter is a configurable output.Writer double for testing
// writeStartedManifest. Set writeErr/flushErr to simulate failures; a nil
// flushErr on a value receiver satisfies the optional Flush interface.
type startedManifestWriter struct {
	writeErr error
	flushErr error
}

func (w startedManifestWriter) Write(context.Context, types.Record) error { return w.writeErr }
func (w startedManifestWriter) Flush() error                              { return w.flushErr }
func (w startedManifestWriter) Close() error                              { return nil }

func TestWriteStartedManifest(t *testing.T) {
	t.Run("returns nil when write and flush succeed", func(t *testing.T) {
		if err := writeStartedManifest(t.Context(), startedManifestWriter{}, types.Record{}); err != nil {
			t.Errorf("writeStartedManifest() error = %v, want nil", err)
		}
	})
	t.Run("propagates flush failure when write succeeds", func(t *testing.T) {
		// Write succeeds into the buffer, but Flush (which actually pushes the
		// started record to disk) fails. The error must propagate so it affects
		// status classification and the command result.
		err := writeStartedManifest(t.Context(), startedManifestWriter{flushErr: errTestFlushFailed}, types.Record{})
		if !errors.Is(err, errTestFlushFailed) {
			t.Errorf("writeStartedManifest() error = %v, want %v", err, errTestFlushFailed)
		}
	})
	t.Run("propagates write failure", func(t *testing.T) {
		err := writeStartedManifest(t.Context(), startedManifestWriter{writeErr: errTestStreamFailed}, types.Record{})
		if !errors.Is(err, errTestStreamFailed) {
			t.Errorf("writeStartedManifest() error = %v, want %v", err, errTestStreamFailed)
		}
	})
	t.Run("skips flush when writer does not implement Flush", func(t *testing.T) {
		// closeErrorWriter implements Write+Close but not Flush; the flush step
		// must be skipped without error or panic.
		if err := writeStartedManifest(t.Context(), closeErrorWriter{}, types.Record{}); err != nil {
			t.Errorf("writeStartedManifest() error = %v, want nil", err)
		}
	})
}

func TestCollectConcurrencyFlagContract(t *testing.T) {
	flag := collectCmd.Flags().Lookup("concurrency")
	if flag == nil {
		t.Fatal("collect command is missing --concurrency")
	}
	if flag.DefValue != "8" {
		t.Errorf("--concurrency default = %q, want 8", flag.DefValue)
	}
	if flag.Shorthand != "" {
		t.Errorf("--concurrency shorthand = %q, want none", flag.Shorthand)
	}
}

func TestCollectNoCompressionFlagContract(t *testing.T) {
	flag := collectCmd.Flags().Lookup("no-compression")
	if flag == nil {
		t.Fatal("collect command is missing --no-compression")
	}
	if flag.DefValue != "false" {
		t.Errorf("--no-compression default = %q, want false", flag.DefValue)
	}
	if flag.Shorthand != "" {
		t.Errorf("--no-compression shorthand = %q, want none", flag.Shorthand)
	}
}

func TestCollectCompressesExplicitOutput(t *testing.T) {
	const moduleName = "test_default_compression"
	registry.Register(collectTestModule{
		name: moduleName,
		stream: func(_ context.Context, _ *collection.Run, emit func(types.Record) error) error {
			return emit(types.Record{
				Module:   moduleName,
				Category: "test",
				Tool:     "kangal",
				Data:     map[string]any{"record_kind": "test_record"},
			})
		},
	})

	outPath := filepath.Join(t.TempDir(), "custom-output-name.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath: outPath,
		Modules: []string{moduleName},
	}))

	if err := cmd.RunE(&cmd, nil); err != nil {
		t.Fatalf("collect RunE error = %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if len(raw) < 2 || raw[0] != gzipID1 || raw[1] != gzipID2 {
		t.Fatalf("output does not start with gzip magic: %x", raw)
	}
	if _, err := os.Stat(outPath + ".gz"); !os.IsNotExist(err) {
		t.Fatalf("unexpected .gz companion file; stat error = %v", err)
	}

	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("create gzip reader: %v", err)
	}
	data, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatalf("read compressed output: %v", err)
	}
	records := decodeJSONL(t, data)
	if len(records) != 3 {
		t.Fatalf("expected 3 records (started + module + final), got %d", len(records))
	}
}

func TestCollectCollectionIDFlagContract(t *testing.T) {
	flag := collectCmd.Flags().Lookup("collection-id")
	if flag == nil {
		t.Fatal("collect command is missing --collection-id")
	}
	if flag.DefValue != "" {
		t.Errorf("--collection-id default = %q, want empty", flag.DefValue)
	}
	if flag.Shorthand != "" {
		t.Errorf("--collection-id shorthand = %q, want none", flag.Shorthand)
	}
}

func TestCollectOptionsIncludeCollectionID(t *testing.T) {
	cmd := &cobra.Command{Use: "collect"}
	cmd.Flags().String("collection-id", "", "")
	if err := cmd.Flags().Set("collection-id", "case/ABC 123"); err != nil {
		t.Fatalf("set --collection-id: %v", err)
	}
	cmd.SetContext(t.Context())

	isolateLogging(t)

	if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
		t.Fatalf("PersistentPreRunE() error = %v", err)
	}
	if got := FromContext(cmd.Context()).CollectionID; got != "case/ABC 123" {
		t.Errorf("CollectionID = %q, want %q", got, "case/ABC 123")
	}
}

// An explicitly empty -m value ("-m ”", "--modules=") keeps one empty item,
// so validateModuleNames rejects it before any output exists. A collect run
// without -m keeps no items.
func TestCollectOptionsKeepExplicitlyEmptyModules(t *testing.T) {
	tests := []struct {
		name  string
		set   bool
		want  []string
		empty bool // validateModuleNames returns the empty-name error
	}{
		{name: "explicitly empty", set: true, want: []string{""}, empty: true},
		{name: "not given", set: false, want: nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "collect"}
			cmd.Flags().String("modules", "", "")
			if test.set {
				if err := cmd.Flags().Set("modules", ""); err != nil {
					t.Fatalf("set --modules: %v", err)
				}
			}
			cmd.SetContext(t.Context())
			isolateLogging(t)

			if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
				t.Fatalf("PersistentPreRunE() error = %v", err)
			}
			got := FromContext(cmd.Context()).Modules
			if !slices.Equal(got, test.want) {
				t.Fatalf("Modules = %q, want %q", got, test.want)
			}
			err := validateModuleNames(got)
			if gotEmpty := err != nil && strings.Contains(err.Error(), "empty name in -m"); gotEmpty != test.empty {
				t.Errorf("validateModuleNames(%q) error = %v, want empty-name error %v", got, err, test.empty)
			}
		})
	}
}

func TestCollectOptionsIncludeNoCompression(t *testing.T) {
	cmd := &cobra.Command{Use: "collect"}
	cmd.Flags().Bool("no-compression", false, "")
	if err := cmd.Flags().Set("no-compression", "true"); err != nil {
		t.Fatalf("set --no-compression: %v", err)
	}
	cmd.SetContext(t.Context())

	isolateLogging(t)

	if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
		t.Fatalf("PersistentPreRunE() error = %v", err)
	}
	if !FromContext(cmd.Context()).NoCompression {
		t.Error("NoCompression = false, want true")
	}
}

func TestResolveCollectionID(t *testing.T) {
	const customID = "case/ABC 123"
	if got := resolveCollectionID(customID); got != customID {
		t.Errorf("resolveCollectionID(custom) = %q, want %q", got, customID)
	}

	generated := resolveCollectionID("")
	parsed, err := uuid.Parse(generated)
	if err != nil {
		t.Fatalf("resolveCollectionID(empty) = %q, want UUID: %v", generated, err)
	}
	if parsed.Version() != 4 {
		t.Errorf("generated UUID version = %d, want 4", parsed.Version())
	}
	if parsed.String() != generated {
		t.Errorf("generated collection ID = %q, want canonical UUID %q", generated, parsed.String())
	}
}

func TestCollectUsesCustomCollectionIDForRecordsAndLogs(t *testing.T) {
	const (
		moduleName = "test_custom_collection_id"
		customID   = "case/ABC 123"
	)
	registry.Register(collectTestModule{
		name: moduleName,
		stream: func(_ context.Context, run *collection.Run, emit func(types.Record) error) error {
			log.Info().Msg("verify collection logger")
			if got := run.Snapshot().CollectionID(); got != customID {
				return fmt.Errorf("snapshot collection ID = %q, want %q", got, customID)
			}
			return emit(types.Record{
				Module:   moduleName,
				Category: "test",
				Tool:     "kangal",
				Data:     map[string]any{"record_kind": "test_record"},
			})
		},
	})

	var logs bytes.Buffer
	originalLogger := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() {
		log.Logger = originalLogger
	})

	outPath := filepath.Join(t.TempDir(), "out.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath:       outPath,
		Modules:       []string{moduleName},
		CollectionID:  customID,
		NoCompression: true,
	}))

	if err := cmd.RunE(&cmd, nil); err != nil {
		t.Fatalf("collect RunE error = %v", err)
	}
	out, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	records := decodeJSONL(t, out)
	if len(records) != 3 {
		t.Fatalf("expected 3 records (started + module + final), got %d", len(records))
	}
	// All records must carry the custom collection ID.
	for i, r := range records {
		if r.CollectionID != customID {
			t.Errorf("record[%d] collection ID = %q, want %q", i, r.CollectionID, customID)
		}
	}
	// The module record is at index 1 (between started and final manifests).
	moduleRec := records[1]
	if moduleRec.Module != moduleName {
		t.Errorf("record[1] module = %q, want %q", moduleRec.Module, moduleName)
	}

	// The final manifest (index 2) must report the delivered-record count
	// and per-module counts, proving the manifest reflects what actually
	// landed rather than what was merely emitted.
	finalRec := records[2]
	if finalRec.Module != collection.ManifestModule {
		t.Fatalf("record[2] module = %q, want %q", finalRec.Module, collection.ManifestModule)
	}
	if status, _ := finalRec.Data["status"].(string); status != collection.StatusCompleted {
		t.Errorf("record[2] status = %q, want %q", status, collection.StatusCompleted)
	}
	if got, _ := finalRec.Data["total_records"].(float64); got != 1 {
		t.Errorf("record[2] total_records = %v, want 1", finalRec.Data["total_records"])
	}
	counts, _ := finalRec.Data["module_record_counts"].(map[string]any)
	if got, _ := counts[moduleName].(float64); got != 1 {
		t.Errorf("record[2] module_record_counts[%q] = %v, want 1", moduleName, counts[moduleName])
	}

	if !strings.Contains(logs.String(), `"collection_id":"case/ABC 123"`) {
		t.Fatalf("custom collection ID missing from logger context: %s", logs.String())
	}
}

// A name in -m that is neither a module nor a group stops collect before
// any module runs or any output exists. The error names each unknown name.
func TestCollectRejectsUnknownModuleBeforeCollection(t *testing.T) {
	const validModule = "test_unknown_check_valid"
	ran := false
	registry.Register(collectTestModule{
		name: validModule,
		stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			ran = true
			return nil
		},
	})
	dir := t.TempDir()
	t.Chdir(dir)

	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		Modules: []string{validModule, "definitely_not_a_module", "also_not_one"},
	}))
	err := cmd.RunE(&cmd, nil)
	if err == nil {
		t.Fatal("collect RunE error = nil, want an unknown-module error")
	}
	for _, want := range []string{`"definitely_not_a_module"`, `"also_not_one"`, "kangal list"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("collect RunE error = %v, want %s", err, want)
		}
	}
	if strings.Contains(err.Error(), validModule) {
		t.Errorf("collect RunE error = %v, names the valid module", err)
	}
	if ran {
		t.Error("the valid module ran; want no collection")
	}
	assertEmptyDir(t, dir)
}

// KANGAL_S3_PUT_URL without --s3-upload stops collect before any output.
func TestCollectRejectsUnusedS3URLBeforeCollection(t *testing.T) {
	const validModule = "test_unused_url_valid"
	registry.Register(collectTestModule{
		name:   validModule,
		stream: func(context.Context, *collection.Run, func(types.Record) error) error { return nil },
	})
	dir := t.TempDir()
	t.Chdir(dir)
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		Modules:  []string{validModule},
		S3PutURL: "https://bucket.s3.us-east-1.amazonaws.com/a.tar?X-Amz-Signature=s",
	}))
	if err := cmd.RunE(&cmd, nil); err == nil || !strings.Contains(err.Error(), "--s3-upload is not given") {
		t.Fatalf("collect RunE error = %v, want the unused URL error", err)
	}
	assertEmptyDir(t, dir)
}

func TestValidateModuleNames(t *testing.T) {
	const module = "test_validate_names_module"
	registry.Register(collectTestModule{name: module})
	tests := []struct {
		name    string
		names   []string
		wantErr string // empty: no error
	}{
		{name: "module", names: []string{module}},
		{name: "group", names: []string{"triage"}},
		{name: "short name", names: []string{"chrome", "persistence"}},
		{name: "short name and full name", names: []string{"chrome", "browser/chrome"}},
		{name: "no names", names: nil},
		{name: "unknown with a group", names: []string{"triage", "nope"}, wantErr: `unknown module or group: "nope";`},
		{name: "duplicate unknown", names: []string{"nope", "nope", "other"}, wantErr: `unknown module or group: "nope", "other";`},
		{name: "empty item", names: []string{module, ""}, wantErr: "empty name in -m; give a module or group name, or remove the extra comma"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateModuleNames(test.names)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validateModuleNames(%q) error = %v, want nil", test.names, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validateModuleNames(%q) error = %v, want %q", test.names, err, test.wantErr)
			}
		})
	}
}

// A short name of two or more groups stops the run, and the error names
// each full name.
func TestValidateModuleNamesAmbiguous(t *testing.T) {
	orig := resolveName
	t.Cleanup(func() { resolveName = orig })
	resolveName = func(name string) (string, error) {
		if name == "chrome" {
			return "", &registry.AmbiguousNameError{Name: name, Matches: []string{"browser/chrome", "x/chrome"}}
		}
		return orig(name)
	}
	err := validateModuleNames([]string{"triage", "chrome"})
	var ambiguous *registry.AmbiguousNameError
	if !errors.As(err, &ambiguous) {
		t.Fatalf("validateModuleNames([triage chrome]) error = %v, want an AmbiguousNameError", err)
	}
	if want := []string{"browser/chrome", "x/chrome"}; !slices.Equal(ambiguous.Matches, want) {
		t.Errorf("validateModuleNames([triage chrome]) matches = %v, want %v", ambiguous.Matches, want)
	}

	// An unknown name and an ambiguous name show in one error.
	err = validateModuleNames([]string{"nope", "chrome"})
	if !errors.As(err, &ambiguous) {
		t.Fatalf("validateModuleNames([nope chrome]) error = %v, want an AmbiguousNameError", err)
	}
	if want := `unknown module or group: "nope";`; !strings.Contains(err.Error(), want) {
		t.Errorf("validateModuleNames([nope chrome]) error = %v, want it to contain %q", err, want)
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	if len(entries) != 0 {
		t.Errorf("output entries = %v, want none", entries)
	}
}

func TestCollectExpandsGroupInRequestedModules(t *testing.T) {
	const groupName = "forensic/peripherals"
	members, ok := registry.GetGroup(groupName)
	if !ok || len(members) == 0 {
		t.Fatalf("group %s has no members", groupName)
	}
	for _, member := range members {
		if original, ok := registry.Get(member); ok {
			t.Cleanup(func() { registry.Register(original) })
		}
		registry.Register(collectTestModule{
			name: member,
			stream: func(_ context.Context, _ *collection.Run, emit func(types.Record) error) error {
				return emit(types.Record{Module: member, Category: "test", Tool: "kangal", Data: map[string]any{"k": 1}})
			},
		})
	}

	// The short name of the group gives the same modules.
	for _, tc := range []struct{ label, name string }{{"full name", groupName}, {"short name", "peripherals"}} {
		name := tc.name
		t.Run(tc.label, func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "out.json")
			cmd := *collectCmd
			cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
				OutPath:       outPath,
				Modules:       []string{name},
				NoCompression: true,
			}))

			if err := cmd.RunE(&cmd, nil); err != nil {
				t.Fatalf("collect RunE error = %v", err)
			}
			out, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read output: %v", err)
			}
			records := decodeJSONL(t, out)
			if want := len(members) + 2; len(records) != want {
				t.Fatalf("expected %d records (started + one for each module + final), got %d", want, len(records))
			}

			want := make([]any, len(members))
			for i, member := range members {
				want[i] = member
			}
			startedRec := records[0]
			// requested_modules must reflect the expanded group, not the raw --modules flag value.
			requested, _ := startedRec.Data["requested_modules"].([]any)
			if !slices.Equal(requested, want) {
				t.Errorf("started requested_modules = %v, want %v", requested, want)
			}
			resolved, _ := startedRec.Data["resolved_modules"].([]any)
			if !slices.Equal(resolved, want) {
				t.Errorf("started resolved_modules = %v, want %v", resolved, want)
			}

			finalRec := records[len(records)-1]
			if status, _ := finalRec.Data["status"].(string); status != collection.StatusCompleted {
				t.Errorf("final status = %q, want %q", status, collection.StatusCompleted)
			}
			finalRequested, _ := finalRec.Data["requested_modules"].([]any)
			if !slices.Equal(finalRequested, want) {
				t.Errorf("final requested_modules = %v, want %v", finalRequested, want)
			}
		})
	}
}

func TestCollectRejectsNegativeConcurrencyBeforeCreatingOutput(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath:       outPath,
		Modules:       []string{"unused"},
		Concurrency:   -1,
		NoCompression: true,
	}))

	err := cmd.RunE(&cmd, nil)
	if err == nil || err.Error() != "--concurrency must be greater than or equal to 0" {
		t.Fatalf("collect RunE error = %v, want concurrency validation error", err)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("output path exists after validation failure; stat error = %v", statErr)
	}
}

func TestCollectRejectsInvalidModulePlanBeforeCreatingOutput(t *testing.T) {
	const moduleName = "test_multiple_live_sources"
	registry.Register(collectTestModule{
		name: moduleName,
		plan: collection.ModulePlan{
			Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
			UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices},
		},
	})
	outPath := filepath.Join(t.TempDir(), "out.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath:       outPath,
		Modules:       []string{moduleName},
		Concurrency:   1,
		NoCompression: true,
	}))

	err := cmd.RunE(&cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "declares multiple blocking live sources") {
		t.Fatalf("collect RunE error = %v, want multiple-live-source planning error", err)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("output path exists after planning failure; stat error = %v", statErr)
	}
}

func TestNewCollectionSnapshotCapturesMetadata(t *testing.T) {
	startedBefore := time.Now().UTC()
	snapshot := newCollectionSnapshot("collection-123")
	startedAfter := time.Now().UTC()

	if got := snapshot.CollectionID(); got != "collection-123" {
		t.Errorf("CollectionID() = %q, want collection-123", got)
	}
	if got := snapshot.StartedAt(); got.Before(startedBefore) || got.After(startedAfter) {
		t.Errorf("StartedAt() = %v, want between %v and %v", got, startedBefore, startedAfter)
	}
	if snapshot.StartedAt().Location() != time.UTC {
		t.Errorf("StartedAt() location = %v, want UTC", snapshot.StartedAt().Location())
	}
	expectedHostname, err := os.Hostname()
	if err != nil {
		expectedHostname = ""
	}
	if got := snapshot.Hostname(); got != expectedHostname {
		t.Errorf("Hostname() = %q, want %q", got, expectedHostname)
	}
}

func TestRunModulesPassesSameRunToEveryModule(t *testing.T) {
	receivedRuns := make(chan *collection.Run, 2)
	mods := []registry.Module{
		collectTestModule{
			name: "first",
			stream: func(_ context.Context, run *collection.Run, _ func(types.Record) error) error {
				receivedRuns <- run
				return nil
			},
		},
		collectTestModule{
			name: "second",
			stream: func(_ context.Context, run *collection.Run, _ func(types.Record) error) error {
				receivedRuns <- run
				return nil
			},
		},
	}
	if err := executeTestModules(t.Context(), mods, 0); err != nil {
		t.Fatalf("execute modules error = %v, want nil", err)
	}
	wantRun := <-receivedRuns
	if wantRun == nil {
		t.Fatal("first module received a nil run")
	}
	if got := <-receivedRuns; got != wantRun {
		t.Errorf("second module run = %p, want shared run %p", got, wantRun)
	}
}

func TestExecuteCollectionPlanRejectsNilPlan(t *testing.T) {
	err := executeCollectionPlan(t.Context(), nil, collection.Snapshot{}, make(chan types.Record))
	if err == nil {
		t.Fatal("executeCollectionPlan() error = nil, want required-plan error")
	}
}

func TestRunModulesRespectsConcurrencyLimit(t *testing.T) {
	const (
		moduleCount = 12
		limit       = 8
	)

	var active atomic.Int64
	var maxActive atomic.Int64
	var ran atomic.Int64
	started := make(chan struct{}, moduleCount)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() {
		releaseOnce.Do(func() { close(release) })
	}
	t.Cleanup(releaseAll)

	mods := make([]registry.Module, 0, moduleCount)
	for i := range moduleCount {
		mods = append(mods, collectTestModule{
			name: fmt.Sprintf("limited_%d", i),
			stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				current := active.Add(1)
				defer active.Add(-1)
				ran.Add(1)
				updateAtomicMax(&maxActive, current)
				started <- struct{}{}
				<-release
				return nil
			},
		})
	}
	result := make(chan error, 1)
	go func() {
		result <- executeTestModules(t.Context(), mods, limit)
	}()

	waitForStarts(t, started, limit)
	select {
	case <-started:
		t.Fatal("a ninth module started before a concurrency slot was released")
	case <-time.After(100 * time.Millisecond):
	}

	releaseAll()
	if err := waitForRunModules(t, result); err != nil {
		t.Fatalf("runModules() error = %v, want nil", err)
	}
	if got := maxActive.Load(); got != limit {
		t.Errorf("maximum active modules = %d, want %d", got, limit)
	}
	if got := ran.Load(); got != moduleCount {
		t.Errorf("modules run = %d, want %d", got, moduleCount)
	}
}

func TestRunModulesZeroConcurrencyIsUnlimited(t *testing.T) {
	const moduleCount = 12

	var active atomic.Int64
	started := make(chan struct{}, moduleCount)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() {
		releaseOnce.Do(func() { close(release) })
	}
	t.Cleanup(releaseAll)

	mods := make([]registry.Module, 0, moduleCount)
	for i := range moduleCount {
		mods = append(mods, collectTestModule{
			name: fmt.Sprintf("unlimited_%d", i),
			stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				active.Add(1)
				defer active.Add(-1)
				started <- struct{}{}
				<-release
				return nil
			},
		})
	}
	result := make(chan error, 1)
	go func() {
		result <- executeTestModules(t.Context(), mods, 0)
	}()

	waitForStarts(t, started, moduleCount)
	if got := active.Load(); got != moduleCount {
		t.Errorf("active modules with unlimited concurrency = %d, want %d", got, moduleCount)
	}
	releaseAll()
	if err := waitForRunModules(t, result); err != nil {
		t.Fatalf("runModules() error = %v, want nil", err)
	}
}

func TestRunModulesFailureReleasesSlotAndContinues(t *testing.T) {
	errFirst := errors.New("first module failed")
	var secondRan atomic.Bool
	mods := []registry.Module{
		collectTestModule{
			name: "first",
			stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				return errFirst
			},
		},
		collectTestModule{
			name: "second",
			stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				secondRan.Store(true)
				return nil
			},
		},
	}

	err := executeTestModules(t.Context(), mods, 1)
	if !errors.Is(err, errFirst) {
		t.Fatalf("runModules() error = %v, want it to wrap %v", err, errFirst)
	}
	if !secondRan.Load() {
		t.Fatal("queued module did not run after the first module failed")
	}
}

func TestRunModulesCancellationStopsQueuedModules(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	started := make(chan struct{})
	var queuedRan atomic.Bool
	mods := []registry.Module{
		collectTestModule{
			name: "active",
			stream: func(ctx context.Context, _ *collection.Run, _ func(types.Record) error) error {
				close(started)
				<-ctx.Done()
				return ctx.Err()
			},
		},
		collectTestModule{
			name: "queued",
			stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				queuedRan.Store(true)
				return nil
			},
		},
	}
	result := make(chan error, 1)
	go func() {
		result <- executeTestModules(ctx, mods, 1)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("active module did not start")
	}
	cancel()

	err := waitForRunModules(t, result)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runModules() error = %v, want context.Canceled", err)
	}
	if queuedRan.Load() {
		t.Fatal("queued module started after context cancellation")
	}
}

func TestDrainRecordsCountsOnlyDeliveredRecords(t *testing.T) {
	// Two modules emit records; every write for "bad" fails. Counts must
	// reflect records that were actually written, not merely emitted, and
	// every write error must be surfaced (never silently dropped).
	recordsCh := make(chan types.Record, 4)
	recs := []types.Record{
		{Module: "good", Data: map[string]any{"k": 1}},
		{Module: "bad", Data: map[string]any{"k": 2}},
		{Module: "good", Data: map[string]any{"k": 3}},
		{Module: "bad", Data: map[string]any{"k": 4}},
	}
	for _, r := range recs {
		recordsCh <- r
	}
	close(recordsCh)

	fw := &fakeWriter{failOnMod: "bad"}
	var delivered []string
	total, counts, writeErr := drainRecords(t.Context(), recordsCh, fw, "cid-123", func(r types.Record) {
		delivered = append(delivered, r.Module+"/"+r.CollectionID)
	})
	if want := []string{"good/cid-123", "good/cid-123"}; !slices.Equal(delivered, want) {
		t.Errorf("onWritten got %v, want %v (written records only, with the collection ID)", delivered, want)
	}

	if total != 2 {
		t.Errorf("totalRecords = %d, want 2 (delivered records only)", total)
	}
	if got := counts["good"]; got != 2 {
		t.Errorf("counts[good] = %d, want 2", got)
	}
	if got := counts["bad"]; got != 0 {
		t.Errorf("counts[bad] = %d, want 0 (all writes failed)", got)
	}
	if writeErr == nil {
		t.Fatal("writeErr = nil, want error from failed writes")
	}
	flat := collection.FlattenErrors(writeErr)
	if want := []string{"write failed for bad (and 1 more records of bad)"}; !slices.Equal(flat, want) {
		t.Errorf("flattened writeErr = %q, want %q (each failure kept as text or count)", flat, want)
	}
	for i, r := range fw.written {
		if r.CollectionID != "cid-123" {
			t.Errorf("written[%d].CollectionID = %q, want %q", i, r.CollectionID, "cid-123")
		}
	}
}

// After the receiver stops reading, the drain stops writing and reports one
// error with the number of records it did not write, not one per record.
func TestDrainRecordsStopsAfterReceiverStalls(t *testing.T) {
	recordsCh := make(chan types.Record, 5)
	for i := range 5 {
		recordsCh <- types.Record{Module: "m", Data: map[string]any{"k": i}}
	}
	close(recordsCh)
	w := &stallingWriter{stallAfter: 1}
	total, _, writeErr := drainRecords(t.Context(), recordsCh, w, "", nil)

	if total != 1 {
		t.Errorf("totalRecords = %d, want 1", total)
	}
	if w.attempts != 2 {
		t.Errorf("write attempts = %d, want 2 (no write after the stall)", w.attempts)
	}
	if !errors.Is(writeErr, output.ErrReceiverStalled) || !strings.Contains(writeErr.Error(), "4 records not written") {
		t.Errorf("writeErr = %v, want one stall error for 4 records", writeErr)
	}
	if got := len(collection.FlattenErrors(writeErr)); got != 1 {
		t.Errorf("flattened writeErr count = %d, want 1", got)
	}
}

// stallingWriter accepts stallAfter records, then fails like a TCP receiver
// that stopped reading.
type stallingWriter struct {
	stallAfter int
	attempts   int
}

func (w *stallingWriter) Write(context.Context, types.Record) error {
	w.attempts++
	if w.attempts > w.stallAfter {
		return fmt.Errorf("%w: test receiver", output.ErrReceiverStalled)
	}
	return nil
}

func (w *stallingWriter) Close() error { return nil }

type fakeWriter struct {
	failOnMod string
	written   []types.Record
}

func (f *fakeWriter) Write(_ context.Context, r types.Record) error {
	if r.Module == f.failOnMod {
		return fmt.Errorf("write failed for %s", r.Module)
	}
	f.written = append(f.written, r)
	return nil
}

func (f *fakeWriter) Close() error { return nil }

func TestExecuteCollectionPlanDoesNotEmitAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	module := collectTestModule{
		name: "cancel_before_emit",
		stream: func(_ context.Context, _ *collection.Run, emit func(types.Record) error) error {
			cancel()
			return emit(types.Record{Module: "cancel_before_emit"})
		},
	}
	plan, err := orchestration.Build([]registry.Module{module}, 1, nil)
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}
	records := make(chan types.Record, 1)
	err = executeCollectionPlan(ctx, plan, collection.NewSnapshot("test", time.Unix(0, 0), "host"), records)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("executeCollectionPlan() error = %v, want context.Canceled", err)
	}
	select {
	case record := <-records:
		t.Fatalf("record emitted after cancellation: %#v", record)
	default:
	}
}

func updateAtomicMax(maximum *atomic.Int64, candidate int64) {
	for {
		current := maximum.Load()
		if candidate <= current || maximum.CompareAndSwap(current, candidate) {
			return
		}
	}
}

func waitForStarts(t *testing.T, started <-chan struct{}, count int) {
	t.Helper()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for range count {
		select {
		case <-started:
		case <-timer.C:
			t.Fatalf("timed out waiting for %d modules to start", count)
		}
	}
}

func waitForRunModules(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(time.Second):
		t.Fatal("runModules did not return")
		return nil
	}
}

func TestClassifyFinalStatus(t *testing.T) {
	tests := []struct {
		name         string
		ctx          func() context.Context
		preflightErr error
		collectErr   error
		outputErr    error
		successful   []string
		failed       []string
		unresolved   []string
		want         string
	}{
		{
			name:       "completed when all modules succeed",
			ctx:        func() context.Context { return t.Context() },
			successful: []string{"mod_a", "mod_b"},
			want:       collection.StatusCompleted,
		},
		{
			name:       "completed_partially when some modules fail",
			ctx:        func() context.Context { return t.Context() },
			successful: []string{"mod_a"},
			failed:     []string{"mod_b"},
			want:       collection.StatusCompletedPartially,
		},
		{
			name:         "failed when preflight error is set",
			ctx:          func() context.Context { return t.Context() },
			preflightErr: errors.New("no valid modules to run"),
			want:         collection.StatusFailed,
		},
		{
			name:   "failed when all modules fail",
			ctx:    func() context.Context { return t.Context() },
			failed: []string{"mod_a", "mod_b"},
			want:   collection.StatusFailed,
		},
		{
			name: "interrupted when context is cancelled",
			ctx: func() context.Context {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				return ctx
			},
			successful: []string{"mod_a"},
			want:       collection.StatusInterrupted,
		},
		{
			name:       "interrupted when collectErr wraps context.Canceled",
			ctx:        func() context.Context { return t.Context() },
			collectErr: fmt.Errorf("schedule modules: %w", context.Canceled),
			want:       collection.StatusInterrupted,
		},
		{
			name:       "completed_partially when module writes fail even if all modules succeed",
			ctx:        func() context.Context { return t.Context() },
			outputErr:  errors.New("disk full"),
			successful: []string{"mod_a", "mod_b"},
			want:       collection.StatusCompletedPartially,
		},
		{
			name:       "completed_partially when the started manifest write is lost",
			ctx:        func() context.Context { return t.Context() },
			outputErr:  errors.New("failed to write started manifest"),
			successful: []string{"mod_a", "mod_b"},
			want:       collection.StatusCompletedPartially,
		},
		{
			name:       "completed_partially when some requested modules are unresolved",
			ctx:        func() context.Context { return t.Context() },
			successful: []string{"mod_a"},
			unresolved: []string{"typo"},
			want:       collection.StatusCompletedPartially,
		},
		{
			name: "interrupted takes priority over write failures",
			ctx: func() context.Context {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				return ctx
			},
			outputErr:  errors.New("disk full"),
			successful: []string{"mod_a"},
			want:       collection.StatusInterrupted,
		},
		{
			name:         "failed takes priority over output failures when preflight fails",
			ctx:          func() context.Context { return t.Context() },
			preflightErr: errors.New("no valid modules to run"),
			outputErr:    errors.New("disk full"),
			want:         collection.StatusFailed,
		},
		{
			name:       "failed when collectErr is set and no module succeeded",
			ctx:        func() context.Context { return t.Context() },
			collectErr: errors.New("prepare filesystem source: permission denied"),
			want:       collection.StatusFailed,
		},
		{
			name:       "completed_partially when collectErr is set but some modules succeeded",
			ctx:        func() context.Context { return t.Context() },
			collectErr: errors.New("prepare filesystem source: permission denied"),
			successful: []string{"mod_a"},
			want:       collection.StatusCompletedPartially,
		},
		{
			name:       "completed_partially when a delayed module-record flush fails",
			ctx:        func() context.Context { return t.Context() },
			outputErr:  errors.New("flush: disk full"),
			successful: []string{"mod_a", "mod_b"},
			want:       collection.StatusCompletedPartially,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := orchestration.NewStats(tt.unresolved)
			for _, m := range tt.successful {
				stats.RecordCompleted(m)
			}
			for _, m := range tt.failed {
				stats.RecordFailure(m)
			}
			got := classifyFinalStatus(tt.ctx(), tt.preflightErr, tt.collectErr, tt.outputErr, stats)
			if got != tt.want {
				t.Errorf("classifyFinalStatus() = %q, want %q", got, tt.want)
			}
		})
	}
}

func executeTestModules(ctx context.Context, mods []registry.Module, concurrency int) error {
	plan, err := orchestration.Build(mods, concurrency, nil)
	if err != nil {
		return err
	}
	snapshot := collection.NewSnapshot("test-collection", time.Unix(0, 0), "test-host")
	return executeCollectionPlan(ctx, plan, snapshot, make(chan types.Record))
}

// A full disk fails every record. The drain logs the first failure of each
// module and error in full at error level, and one line with the count of
// the later failures. With -v, each failure also shows at debug level.
func TestDrainRecordsLogsRepeatedWriteFailuresOnce(t *testing.T) {
	originalLogger, originalLevel := log.Logger, zerolog.GlobalLevel()
	t.Cleanup(func() {
		log.Logger = originalLogger
		zerolog.SetGlobalLevel(originalLevel)
	})
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	var logs bytes.Buffer
	held := &heldLines{}
	log.Logger = zerolog.New(zerolog.MultiLevelWriter(&logs, held.writer()))

	const failures = 1000
	recordsCh := make(chan types.Record, failures+1)
	for i := range failures {
		recordsCh <- types.Record{Module: "bad", Data: map[string]any{"k": i}}
	}
	recordsCh <- types.Record{Module: "good", Data: map[string]any{"k": 0}}
	close(recordsCh)

	total, _, writeErr := drainRecords(t.Context(), recordsCh, &fakeWriter{failOnMod: "bad"}, "", nil)
	if total != 1 {
		t.Errorf("totalRecords = %d, want 1", total)
	}
	// writeErr has one entry for each module and error text, with the count
	// of the later failures, so the error text stays small and the count is
	// kept.
	flat := collection.FlattenErrors(writeErr)
	if len(flat) != 1 {
		t.Fatalf("flattened writeErr count = %d, want 1 (one entry for each module and error)", len(flat))
	}
	wantErr := fmt.Sprintf("write failed for bad (and %d more records of bad)", failures-1)
	if flat[0] != wantErr {
		t.Errorf("flattened writeErr[0] = %q, want %q", flat[0], wantErr)
	}
	if got := len(writeErr.Error()); got > 1024 {
		t.Errorf("writeErr text = %d bytes, want a small text", got)
	}

	var errorLines, debugLines []string
	for line := range strings.Lines(logs.String()) {
		switch {
		case strings.Contains(line, `"level":"error"`):
			errorLines = append(errorLines, line)
		case strings.Contains(line, `"level":"debug"`):
			debugLines = append(debugLines, line)
		}
	}
	if len(errorLines) != 2 {
		t.Fatalf("error lines = %d, want 2 (first failure and one count line):\n%s", len(errorLines), strings.Join(errorLines, ""))
	}
	if !strings.Contains(errorLines[0], `"module":"bad"`) || !strings.Contains(errorLines[0], "write failed for bad") {
		t.Errorf("first error line = %s, want the first failure in full", errorLines[0])
	}
	want := fmt.Sprintf("write failed for %d more records of bad: write failed for bad", failures-1)
	if !strings.Contains(errorLines[1], want) {
		t.Errorf("count line = %s, want it to contain %q", errorLines[1], want)
	}
	if len(debugLines) != failures-1 {
		t.Errorf("debug lines = %d, want %d (each later failure at debug level)", len(debugLines), failures-1)
	}
	if got := len(held.take()); got > 1024 {
		t.Errorf("held error text = %d bytes, want a small buffer", got)
	}
}

// Failures with different modules or error text each keep their own entry
// in writeErr, in the order of the first failure, and a single failure has
// no count.
func TestDrainRecordsGroupsWriteErrorsByModuleAndText(t *testing.T) {
	recordsCh := make(chan types.Record, 8)
	for _, m := range []string{"a", "b", "a", "a", "c", "b"} {
		recordsCh <- types.Record{Module: m, Data: map[string]any{"k": m}}
	}
	close(recordsCh)
	w := &perModuleErrWriter{}
	_, _, writeErr := drainRecords(t.Context(), recordsCh, w, "", nil)

	want := []string{
		"write failed for a (and 2 more records of a)",
		"write failed for b (and 1 more records of b)",
		"write failed for c",
	}
	if got := collection.FlattenErrors(writeErr); !slices.Equal(got, want) {
		t.Errorf("flattened writeErr = %q, want %q", got, want)
	}
	if !errors.Is(writeErr, errPerModuleWrite) {
		t.Errorf("writeErr = %v, want it to wrap the writer error", writeErr)
	}
}

var errPerModuleWrite = errors.New("write failed")

// perModuleErrWriter fails every record with an error that names its module.
type perModuleErrWriter struct{}

func (perModuleErrWriter) Write(_ context.Context, r types.Record) error {
	return fmt.Errorf("%w for %s", errPerModuleWrite, r.Module)
}

func (perModuleErrWriter) Close() error { return nil }
