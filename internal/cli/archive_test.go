// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

func TestParseByteSize(t *testing.T) {
	tests := []struct {
		in      string
		want    int64
		wantErr string
	}{
		{in: "1048576", want: 1 << 20},
		{in: "512b", want: 512},
		{in: "4K", want: 4 << 10},
		{in: "500M", want: 500 << 20},
		{in: "500mib", want: 500 << 20},
		{in: "2G", want: 2 << 30},
		{in: " 2 GiB ", want: 2 << 30},
		{in: "1T", want: 1 << 40},
		{in: "", wantErr: "want a whole number"},
		{in: "M", wantErr: "want a whole number"},
		{in: "-1M", wantErr: "want a whole number"},
		{in: "1.5G", wantErr: "must be a whole number"},
		{in: "500MB", wantErr: "unknown unit"},
		{in: "0", wantErr: "greater than 0"},
		{in: "8388608T", wantErr: "too large"},
		{in: "99999999999999999999", wantErr: "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseByteSize(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseByteSize(%q) error = %v, want %q", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseByteSize(%q) error = %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("parseByteSize(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidateArchiveOptions(t *testing.T) {
	tests := []struct {
		name    string
		opts    Opts
		wantErr string
	}{
		{name: "no split size", opts: Opts{OutPath: "x", NoArchive: true}},
		{name: "split size in directory mode", opts: Opts{SplitSize: 1 << 20}},
		{name: "split size with out", opts: Opts{SplitSize: 1, OutPath: "x"}, wantErr: "only to the default directory output"},
		{name: "split size with tcp", opts: Opts{SplitSize: 1, TCPAddr: "127.0.0.1:9000"}, wantErr: "only to the default directory output"},
		{name: "split size with no archive", opts: Opts{SplitSize: 1, NoArchive: true}, wantErr: "--no-archive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateArchiveOptions(tt.opts)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateArchiveOptions() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateArchiveOptions() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestCollectArchiveFlagContracts(t *testing.T) {
	for name, wantDefault := range map[string]string{"no-archive": "false", "split-size": ""} {
		flag := collectCmd.Flags().Lookup(name)
		if flag == nil {
			t.Fatalf("collect command is missing --%s", name)
		}
		if flag.DefValue != wantDefault {
			t.Errorf("--%s default = %q, want %q", name, flag.DefValue, wantDefault)
		}
		if flag.Shorthand != "" {
			t.Errorf("--%s shorthand = %q, want none", name, flag.Shorthand)
		}
	}
}

func newArchiveFlagsCommand(t *testing.T, flags map[string]string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "collect"}
	cmd.Flags().Bool("no-archive", false, "")
	cmd.Flags().String("split-size", "", "")
	for name, value := range flags {
		if err := cmd.Flags().Set(name, value); err != nil {
			t.Fatalf("set --%s: %v", name, err)
		}
	}
	cmd.SetContext(t.Context())
	originalLogger := log.Logger
	log.Logger = zerolog.Nop()
	t.Cleanup(func() { log.Logger = originalLogger })
	return cmd
}

func TestCollectOptionsIncludeArchiveFlags(t *testing.T) {
	cmd := newArchiveFlagsCommand(t, map[string]string{"no-archive": "true", "split-size": "2M"})
	if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
		t.Fatalf("PersistentPreRunE() error = %v", err)
	}
	opts := FromContext(cmd.Context())
	if !opts.NoArchive {
		t.Error("NoArchive = false, want true")
	}
	if opts.SplitSize != 2<<20 {
		t.Errorf("SplitSize = %d, want %d", opts.SplitSize, 2<<20)
	}
}

func TestCollectOptionsRejectInvalidSplitSize(t *testing.T) {
	cmd := newArchiveFlagsCommand(t, map[string]string{"split-size": "lots"})
	err := rootCmd.PersistentPreRunE(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "--split-size") {
		t.Fatalf("PersistentPreRunE() error = %v, want --split-size error", err)
	}
}

func TestCollectRejectsSplitSizeWithOutBeforeCreatingOutput(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath:   outPath,
		Modules:   []string{"unused"},
		SplitSize: 1 << 20,
	}))

	err := cmd.RunE(&cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "--split-size") {
		t.Fatalf("collect RunE error = %v, want --split-size validation error", err)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("output path exists after validation failure; stat error = %v", statErr)
	}
}

func TestCollectArchivesDefaultDirectoryOutput(t *testing.T) {
	const moduleName = "test_default_archive"
	registry.Register(collectTestModule{
		name: moduleName,
		stream: func(_ context.Context, _ *collection.Run, emit func(types.Record) error) error {
			return emit(types.Record{Module: moduleName, Category: "test", Tool: "kangal"})
		},
	})

	workDir := t.TempDir()
	t.Chdir(workDir)
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		Modules:   []string{moduleName},
		SplitSize: 1024,
	}))
	if err := cmd.RunE(&cmd, nil); err != nil {
		t.Fatalf("collect RunE error = %v", err)
	}

	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, entry := range entries {
		if entry.IsDir() {
			t.Errorf("output directory %s remains after archiving", entry.Name())
			continue
		}
		parts = append(parts, entry.Name())
	}
	if len(parts) < 2 || !strings.HasSuffix(parts[0], "-kangal.tar.001") {
		t.Fatalf("archive parts = %v, want at least two <dir>.tar.NNN parts", parts)
	}

	readers := make([]io.Reader, 0, len(parts))
	for _, part := range parts {
		f, err := os.Open(part)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		readers = append(readers, f)
	}
	tr := tar.NewReader(io.MultiReader(readers...))
	var members []string
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read joined archive: %v", err)
		}
		members = append(members, header.Name)
	}
	joined := strings.Join(members, "\n")
	for _, want := range []string{"/test/test-default-archive.json.gz", "/" + collection.ManifestCategory + "/"} {
		if !strings.Contains(joined, want) {
			t.Errorf("archive members do not contain %q:\n%s", want, joined)
		}
	}
}
