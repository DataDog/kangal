// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build profiling

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
	"sync"

	"github.com/rs/zerolog/log"
)

const (
	blockProfileRate     = 100_000
	mutexProfileFraction = 10
)

type profileKind string

const (
	cpuProfile   profileKind = "cpu"
	memProfile   profileKind = "memory"
	blockProfile profileKind = "block"
	mutexProfile profileKind = "mutex"
	traceProfile profileKind = "trace"
)

type profileOptions struct {
	cpuPath   string
	memPath   string
	blockPath string
	mutexPath string
	tracePath string
}

type profileSpec struct {
	kind profileKind
	path string
}

type runningProfile struct {
	spec        profileSpec
	file        *os.File
	runtimeOut  *errorRecordingWriter
	stopRuntime func()
	write       func(io.Writer) error
}

type errorRecordingWriter struct {
	mu     sync.Mutex
	writer io.Writer
	err    error
}

var (
	profileFlags  profileOptions
	activeProfile *runningProfile
)

func init() {
	flags := rootCmd.PersistentFlags()
	flags.StringVar(&profileFlags.cpuPath, "cpuprofile", "", "write a CPU profile to this file (profiling build only)")
	flags.StringVar(&profileFlags.memPath, "memprofile", "", "write a cumulative allocation profile to this file (profiling build only)")
	flags.StringVar(&profileFlags.blockPath, "blockprofile", "", "write a goroutine blocking profile to this file (profiling build only)")
	flags.StringVar(&profileFlags.mutexPath, "mutexprofile", "", "write a mutex contention profile to this file (profiling build only)")
	flags.StringVar(&profileFlags.tracePath, "trace", "", "write a Go runtime execution trace to this file (profiling build only)")
}

func selectProfile(opts profileOptions) (profileSpec, bool, error) {
	candidates := []profileSpec{
		{kind: cpuProfile, path: opts.cpuPath},
		{kind: memProfile, path: opts.memPath},
		{kind: blockProfile, path: opts.blockPath},
		{kind: mutexProfile, path: opts.mutexPath},
		{kind: traceProfile, path: opts.tracePath},
	}

	var selected profileSpec
	found := false
	for _, candidate := range candidates {
		if candidate.path == "" {
			continue
		}
		if found {
			return profileSpec{}, false, errors.New("profiling flags are mutually exclusive; set only one of --cpuprofile, --memprofile, --blockprofile, --mutexprofile, or --trace")
		}
		selected = candidate
		found = true
	}
	return selected, found, nil
}

// startProfiling arms the selected profile. collectsToFile reports whether this
// invocation writes collection records to the filesystem, which is the only
// case where the profile and the collection output can contend for a path.
func startProfiling(collectsToFile bool, outputPath string) error {
	spec, enabled, err := selectProfile(profileFlags)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	if activeProfile != nil {
		return errors.New("profiling is already active")
	}
	if collectsToFile && outputPath == "" {
		return errors.New("profiling collect requires an explicit --out path to avoid colliding with timestamped multi-file output; use --out /dev/null --no-compression when collection output is not needed")
	}

	if collectsToFile {
		same, err := sameDestination(spec.path, outputPath)
		if err != nil {
			return fmt.Errorf("comparing profiling and collection output paths: %w", err)
		}
		if same {
			return profileOutputCollisionError(spec.path, outputPath)
		}
	}

	protectedOutputPath := ""
	if collectsToFile {
		protectedOutputPath = outputPath
	}
	profile, err := beginProfile(spec, protectedOutputPath)
	if err != nil {
		return err
	}
	activeProfile = profile
	log.Debug().
		Str("profile_kind", string(spec.kind)).
		Str("profile_path", spec.path).
		Msg("profiling started")
	return nil
}

func beginProfile(spec profileSpec, outputPath string) (*runningProfile, error) {
	file, err := os.OpenFile(spec.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, fmt.Errorf("creating %s profile %s: %w", spec.kind, spec.path, err)
	}

	if outputPath != "" {
		same, err := openFileMatchesPath(file, outputPath)
		if err != nil {
			return nil, abortProfileStart(file, spec, fmt.Errorf("checking collection output path %s: %w", outputPath, err))
		}
		if same {
			return nil, abortProfileStart(file, spec, profileOutputCollisionError(spec.path, outputPath))
		}
	}

	profile := &runningProfile{
		spec: spec,
		file: file,
	}

	switch spec.kind {
	case cpuProfile:
		profile.runtimeOut = &errorRecordingWriter{writer: file}
		if err := pprof.StartCPUProfile(profile.runtimeOut); err != nil {
			return nil, abortProfileStart(file, spec, err)
		}
		profile.stopRuntime = pprof.StopCPUProfile
	case memProfile:
		profile.write = writeRuntimeProfile("allocs")
	case blockProfile:
		runtime.SetBlockProfileRate(blockProfileRate)
		profile.stopRuntime = func() {
			runtime.SetBlockProfileRate(0)
		}
		profile.write = writeRuntimeProfile("block")
	case mutexProfile:
		previousFraction := runtime.SetMutexProfileFraction(mutexProfileFraction)
		profile.stopRuntime = func() {
			runtime.SetMutexProfileFraction(previousFraction)
		}
		profile.write = writeRuntimeProfile("mutex")
	case traceProfile:
		profile.runtimeOut = &errorRecordingWriter{writer: file}
		if err := trace.Start(profile.runtimeOut); err != nil {
			return nil, abortProfileStart(file, spec, err)
		}
		profile.stopRuntime = trace.Stop
	default:
		return nil, abortProfileStart(file, spec, fmt.Errorf("unknown profile kind %q", spec.kind))
	}

	return profile, nil
}

func sameDestination(first, second string) (bool, error) {
	firstPath, err := canonicalDestination(first)
	if err != nil {
		return false, fmt.Errorf("resolving %s: %w", first, err)
	}
	secondPath, err := canonicalDestination(second)
	if err != nil {
		return false, fmt.Errorf("resolving %s: %w", second, err)
	}
	return firstPath == secondPath, nil
}

func canonicalDestination(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

func openFileMatchesPath(file *os.File, path string) (bool, error) {
	profileInfo, err := file.Stat()
	if err != nil {
		return false, err
	}
	outputInfo, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(profileInfo, outputInfo), nil
}

func profileOutputCollisionError(profilePath, outputPath string) error {
	return fmt.Errorf("profiling destination %q and collection output --out %q resolve to the same file; choose different paths", profilePath, outputPath)
}

func abortProfileStart(file *os.File, spec profileSpec, startErr error) error {
	closeErr := file.Close()
	removeErr := os.Remove(spec.path)
	return fmt.Errorf("starting %s profile: %w", spec.kind, errors.Join(startErr, closeErr, removeErr))
}

func writeRuntimeProfile(name string) func(io.Writer) error {
	return func(w io.Writer) error {
		profile := pprof.Lookup(name)
		if profile == nil {
			return fmt.Errorf("runtime profile %q is unavailable", name)
		}
		return profile.WriteTo(w, 0)
	}
}

func stopProfiling() error {
	if activeProfile == nil {
		return nil
	}

	profile := activeProfile
	activeProfile = nil
	err := profile.stop()
	if err != nil {
		return fmt.Errorf("stopping %s profile: %w", profile.spec.kind, err)
	}
	log.Debug().
		Str("profile_kind", string(profile.spec.kind)).
		Str("profile_path", profile.spec.path).
		Msg("profiling finished")
	return nil
}

func (profile *runningProfile) stop() error {
	if profile.stopRuntime != nil {
		profile.stopRuntime()
	}

	var runtimeWriteErr error
	if profile.runtimeOut != nil {
		runtimeWriteErr = profile.runtimeOut.Err()
	}
	var writeErr error
	if profile.write != nil {
		writeErr = profile.write(profile.file)
	}
	closeErr := profile.file.Close()
	return errors.Join(runtimeWriteErr, writeErr, closeErr)
}

func (w *errorRecordingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.mu.Lock()
		if w.err == nil {
			w.err = err
		}
		w.mu.Unlock()
	}
	return n, err
}

func (w *errorRecordingWriter) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func profileRegion(ctx context.Context, stage, module string, fn func(context.Context)) {
	labelArgs := []string{"stage", stage}
	if module != "" {
		labelArgs = append(labelArgs, "module", module)
	}

	pprof.Do(ctx, pprof.Labels(labelArgs...), func(profileCtx context.Context) {
		trace.WithRegion(profileCtx, stage, func() {
			fn(profileCtx)
		})
	})
}
