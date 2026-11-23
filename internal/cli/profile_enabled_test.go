// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build profiling

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"testing"
	"time"
)

// helpGoldenSuffix names the help golden files of this build.
const helpGoldenSuffix = "_profiling"

func TestProfilingFlagsAvailableInProfilingBuild(t *testing.T) {
	for _, name := range []string{"cpuprofile", "memprofile", "blockprofile", "mutexprofile", "trace"} {
		if flag := rootCmd.PersistentFlags().Lookup(name); flag == nil {
			t.Errorf("profiling build did not register --%s", name)
		}
	}
}

func TestSelectProfile(t *testing.T) {
	tests := []struct {
		name    string
		opts    profileOptions
		want    profileSpec
		enabled bool
	}{
		{name: "disabled"},
		{
			name:    "cpu",
			opts:    profileOptions{cpuPath: "cpu.pprof"},
			want:    profileSpec{kind: cpuProfile, path: "cpu.pprof"},
			enabled: true,
		},
		{
			name:    "memory",
			opts:    profileOptions{memPath: "mem.pprof"},
			want:    profileSpec{kind: memProfile, path: "mem.pprof"},
			enabled: true,
		},
		{
			name:    "block",
			opts:    profileOptions{blockPath: "block.pprof"},
			want:    profileSpec{kind: blockProfile, path: "block.pprof"},
			enabled: true,
		},
		{
			name:    "mutex",
			opts:    profileOptions{mutexPath: "mutex.pprof"},
			want:    profileSpec{kind: mutexProfile, path: "mutex.pprof"},
			enabled: true,
		},
		{
			name:    "trace",
			opts:    profileOptions{tracePath: "trace.out"},
			want:    profileSpec{kind: traceProfile, path: "trace.out"},
			enabled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, enabled, err := selectProfile(tt.opts)
			if err != nil {
				t.Fatalf("selectProfile() error = %v", err)
			}
			if enabled != tt.enabled {
				t.Fatalf("selectProfile() enabled = %v, want %v", enabled, tt.enabled)
			}
			if got != tt.want {
				t.Errorf("selectProfile() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestSelectProfileRejectsMultipleKinds(t *testing.T) {
	_, _, err := selectProfile(profileOptions{
		cpuPath: "cpu.pprof",
		memPath: "mem.pprof",
	})
	if err == nil {
		t.Fatal("selectProfile() error = nil, want mutually exclusive error")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("selectProfile() error = %q, want mutually exclusive diagnostic", err)
	}
}

func TestBeginProfileRefusesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.pprof")
	const original = "keep me"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatalf("write existing profile: %v", err)
	}

	_, err := beginProfile(profileSpec{kind: memProfile, path: path}, "")
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("beginProfile() error = %v, want os.ErrExist", err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read existing profile: %v", readErr)
	}
	if string(data) != original {
		t.Errorf("existing profile content = %q, want %q", data, original)
	}
}

func TestBeginProfileRemovesFileForUnknownKind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unknown.pprof")
	_, err := beginProfile(profileSpec{kind: profileKind("unknown"), path: path}, "")
	if err == nil {
		t.Fatal("beginProfile() error = nil, want unknown profile kind error")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("profile file still exists after start failure: %v", statErr)
	}
}

func TestAllocationProfileIsPrivateAndNonEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allocs.pprof")
	profile, err := beginProfile(profileSpec{kind: memProfile, path: path}, "")
	if err != nil {
		t.Fatalf("beginProfile() error = %v", err)
	}

	allocations := make([][]byte, 64)
	for i := range allocations {
		allocations[i] = make([]byte, 32*1024)
	}
	if err := profile.stop(); err != nil {
		t.Fatalf("profile.stop() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat allocation profile: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("allocation profile is empty")
	}
	if permissions := info.Mode().Perm(); permissions != 0600 {
		t.Errorf("allocation profile permissions = %04o, want 0600", permissions)
	}
}

func TestRuntimeProfileKindsStartAndStop(t *testing.T) {
	tests := []struct {
		name string
		kind profileKind
	}{
		{name: "cpu", kind: cpuProfile},
		{name: "block", kind: blockProfile},
		{name: "mutex", kind: mutexProfile},
		{name: "trace", kind: traceProfile},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.name+".profile")
			profile, err := beginProfile(profileSpec{kind: tt.kind, path: path}, "")
			if err != nil {
				t.Fatalf("beginProfile() error = %v", err)
			}
			if tt.kind == cpuProfile {
				deadline := time.Now().Add(20 * time.Millisecond)
				for time.Now().Before(deadline) {
					runtime.Gosched()
				}
			}
			if err := profile.stop(); err != nil {
				t.Fatalf("profile.stop() error = %v", err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat profile: %v", err)
			}
			if info.Size() == 0 {
				t.Fatal("profile is empty")
			}
		})
	}
}

func TestMutexProfileRestoresPreviousFraction(t *testing.T) {
	originalFraction := runtime.SetMutexProfileFraction(7)
	t.Cleanup(func() {
		runtime.SetMutexProfileFraction(originalFraction)
	})

	path := filepath.Join(t.TempDir(), "mutex.pprof")
	profile, err := beginProfile(profileSpec{kind: mutexProfile, path: path}, "")
	if err != nil {
		t.Fatalf("beginProfile() error = %v", err)
	}
	if err := profile.stop(); err != nil {
		t.Fatalf("profile.stop() error = %v", err)
	}

	restoredFraction := runtime.SetMutexProfileFraction(7)
	if restoredFraction != 7 {
		t.Errorf("mutex profile fraction after stop = %d, want 7", restoredFraction)
	}
}

func TestStartProfilingRejectsExactCollectionOutputPath(t *testing.T) {
	resetProfilingState(t)
	path := filepath.Join(t.TempDir(), "collision.pprof")
	profileFlags.memPath = path

	err := startProfiling(true, path)
	if err == nil {
		t.Fatal("startProfiling() error = nil, want output collision error")
	}
	if !strings.Contains(err.Error(), "resolve to the same file") {
		t.Fatalf("startProfiling() error = %q, want collision diagnostic", err)
	}
	if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("colliding profile path was created: %v", statErr)
	}
}

func TestStartProfilingRejectsSymlinkedParentOutputPath(t *testing.T) {
	resetProfilingState(t)
	tempDir := t.TempDir()
	realDir := filepath.Join(tempDir, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatalf("create real directory: %v", err)
	}
	linkDir := filepath.Join(tempDir, "alias")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("create directory symlink: %v", err)
	}

	profilePath := filepath.Join(realDir, "collision.pprof")
	profileFlags.memPath = profilePath
	err := startProfiling(true, filepath.Join(linkDir, "collision.pprof"))
	if err == nil {
		t.Fatal("startProfiling() error = nil, want output collision error")
	}
	if !strings.Contains(err.Error(), "resolve to the same file") {
		t.Fatalf("startProfiling() error = %q, want collision diagnostic", err)
	}
	if _, statErr := os.Lstat(profilePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("colliding profile path was created: %v", statErr)
	}
}

func TestStartProfilingRejectsSymlinkToNewProfile(t *testing.T) {
	resetProfilingState(t)
	tempDir := t.TempDir()
	profilePath := filepath.Join(tempDir, "profile.pprof")
	outputPath := filepath.Join(tempDir, "output.json")
	if err := os.Symlink(profilePath, outputPath); err != nil {
		t.Fatalf("create output symlink: %v", err)
	}
	profileFlags.memPath = profilePath

	err := startProfiling(true, outputPath)
	if err == nil {
		t.Fatal("startProfiling() error = nil, want output collision error")
	}
	if !strings.Contains(err.Error(), "resolve to the same file") {
		t.Fatalf("startProfiling() error = %q, want collision diagnostic", err)
	}
	if _, statErr := os.Lstat(profilePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("colliding profile path was not removed: %v", statErr)
	}
	linkTarget, readErr := os.Readlink(outputPath)
	if readErr != nil {
		t.Fatalf("collection output symlink was not preserved: %v", readErr)
	}
	if linkTarget != profilePath {
		t.Errorf("collection output symlink target = %q, want %q", linkTarget, profilePath)
	}
}

func TestStartProfilingAllowsDifferentOutputPath(t *testing.T) {
	resetProfilingState(t)
	tempDir := t.TempDir()
	profilePath := filepath.Join(tempDir, "profile.pprof")
	profileFlags.memPath = profilePath

	if err := startProfiling(true, filepath.Join(tempDir, "output.json")); err != nil {
		t.Fatalf("startProfiling() error = %v", err)
	}
	if err := stopProfiling(); err != nil {
		t.Fatalf("stopProfiling() error = %v", err)
	}
}

func TestStartProfilingRejectsCollectWithDefaultMultiFileOutput(t *testing.T) {
	resetProfilingState(t)
	profilePath := filepath.Join(t.TempDir(), "profile.pprof")
	profileFlags.memPath = profilePath

	err := startProfiling(true, "")
	if err == nil {
		t.Fatal("startProfiling() error = nil, want explicit --out error")
	}
	if !strings.Contains(err.Error(), "requires an explicit --out") {
		t.Fatalf("startProfiling() error = %q, want explicit --out diagnostic", err)
	}
	if _, statErr := os.Lstat(profilePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("profile path was created for default multi-file output: %v", statErr)
	}
}

// A run that writes no collection file — another command, or a collect run
// streaming over TCP — cannot collide with the profile path, so it needs no
// --out. The caller decides which runs those are; see resolveTCPAddr and the
// collectsToFile derivation in PersistentPreRunE.
func TestStartProfilingAllowsRunsThatWriteNoCollectionFile(t *testing.T) {
	resetProfilingState(t)
	profilePath := filepath.Join(t.TempDir(), "profile.pprof")
	profileFlags.memPath = profilePath

	if err := startProfiling(false, ""); err != nil {
		t.Fatalf("startProfiling() error = %v", err)
	}
	if err := stopProfiling(); err != nil {
		t.Fatalf("stopProfiling() error = %v", err)
	}
}

func TestRunningProfileReportsRuntimeWriterError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.out")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatalf("create profile file: %v", err)
	}
	writeErr := errors.New("runtime write failed")
	runtimeOut := &errorRecordingWriter{writer: errorWriter{err: writeErr}}
	if _, err := runtimeOut.Write([]byte("profile")); !errors.Is(err, writeErr) {
		t.Fatalf("runtimeOut.Write() error = %v, want %v", err, writeErr)
	}

	profile := &runningProfile{
		file:       file,
		runtimeOut: runtimeOut,
	}
	if err := profile.stop(); !errors.Is(err, writeErr) {
		t.Fatalf("profile.stop() error = %v, want %v", err, writeErr)
	}
}

func TestErrorRecordingWriterReportsShortWrite(t *testing.T) {
	writer := &errorRecordingWriter{writer: shortWriter{}}
	if _, err := writer.Write([]byte("profile")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write() error = %v, want io.ErrShortWrite", err)
	}
	if err := writer.Err(); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Err() = %v, want io.ErrShortWrite", err)
	}
}

type errorWriter struct {
	err error
}

func (w errorWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	return len(p) - 1, nil
}

func resetProfilingState(t *testing.T) {
	t.Helper()
	originalFlags := profileFlags
	originalActive := activeProfile
	profileFlags = profileOptions{}
	activeProfile = nil
	t.Cleanup(func() {
		if activeProfile != nil {
			if err := stopProfiling(); err != nil {
				t.Errorf("stop active profile during cleanup: %v", err)
			}
		}
		profileFlags = originalFlags
		activeProfile = originalActive
	})
}

func TestProfileRegionAddsStageAndModuleLabels(t *testing.T) {
	called := false
	profileRegion(t.Context(), "collector", "chrome_history", func(ctx context.Context) {
		called = true
		if stage, ok := pprof.Label(ctx, "stage"); !ok || stage != "collector" {
			t.Errorf("stage label = %q, %v; want collector, true", stage, ok)
		}
		if module, ok := pprof.Label(ctx, "module"); !ok || module != "chrome_history" {
			t.Errorf("module label = %q, %v; want chrome_history, true", module, ok)
		}
	})
	if !called {
		t.Fatal("profile region callback was not called")
	}
}
