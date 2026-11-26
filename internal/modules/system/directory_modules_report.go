// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"crypto/sha1" // #nosec G505 -- Forensic byte correlation only.
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

const directoryReportLimit = 8 * 1024 * 1024

type directoryReportBudget struct {
	sync.Mutex
	remaining int
}
type directoryReportStream struct {
	budget   *directoryReportBudget
	retained []byte
	digest   hash.Hash
	length   int64
}

func (s *directoryReportStream) Write(p []byte) (int, error) {
	s.budget.Lock()
	defer s.budget.Unlock()
	_, _ = s.digest.Write(p) // hash.Hash.Write always succeeds.
	s.length += int64(len(p))
	retain := min(len(p), s.budget.remaining)
	s.retained = append(s.retained, p[:retain]...)
	s.budget.remaining -= retain
	return len(p), nil
}
func (s *directoryReportStream) evidence(completed bool) map[string]any {
	return map[string]any{"text": string(s.retained), "base64": base64.StdEncoding.EncodeToString(s.retained), "retained_length": len(s.retained), "stream_length": s.length, "stream_sha1": hex.EncodeToString(s.digest.Sum(nil)), "truncated": s.length > int64(len(s.retained)), "capture_completed": completed}
}

type directoryReportCommand func(context.Context, io.Writer, io.Writer) error

func runDirectoryReport(ctx context.Context, stdout, stderr io.Writer) error {
	command := exec.CommandContext(ctx, "/usr/bin/odutil", "show", "modules")
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C"}
	command.Stdout, command.Stderr = stdout, stderr
	command.WaitDelay = 100 * time.Millisecond
	return command.Run()
}
func readDirectoryReport(ctx context.Context) map[string]any {
	return collectDirectoryReport(ctx, runDirectoryReport)
}

// collectDirectoryReport retains raw diagnostic evidence, without parsing columns
// or treating the current reported loaded set as historical execution proof.
func collectDirectoryReport(ctx context.Context, command directoryReportCommand) map[string]any {
	const path = "/usr/bin/odutil"
	started := time.Now().UTC()
	data := map[string]any{"source": "odutil show modules", "command_path": path, "arguments": []string{"show", "modules"}, "interpretation": "current reported loaded-module snapshot; not execution or historical load proof", "started_at": started.Format(time.RFC3339Nano), "finished_at": nil, "timeout_seconds": 5, "retention_limit": directoryReportLimit, "command_file": nil, "stdout": nil, "stderr": nil, "exit_code": nil, "evidence_partial": false, "errors": []string{}}
	defer func() { data["finished_at"] = time.Now().UTC().Format(time.RFC3339Nano) }()
	observed, err := openPluginPath(ctx, path, false)
	if err != nil {
		directoryReportError(data, err)
		data["command_observation"] = pluginSourceObservation(ctx, path, err)
		return data
	}
	identity, statErr := pluginDescriptorIdentity(observed)
	closeErr := observed.Close()
	if err = errors.Join(statErr, closeErr); err != nil {
		directoryReportError(data, err)
		return data
	}
	data["command_file"] = pluginFileObject(path, collection.FileSourceFstat, identity, "", nil)
	if identity.Mode&unix.S_IFMT != unix.S_IFREG || identity.UID != 0 || identity.Mode&0022 != 0 || identity.Mode&0111 == 0 {
		directoryReportError(data, errors.New("odutil is not a root-owned non-writable executable regular file"))
		return data
	}
	if err := verifyPluginPath(ctx, path, identity, false); err != nil {
		directoryReportError(data, err)
		return data
	}
	budget := &directoryReportBudget{remaining: directoryReportLimit}
	// SHA-1 identifies acquired bytes for forensic correlation, not authentication.
	// no-dd-sa:datadog/go-weakhash
	stdout := &directoryReportStream{budget: budget, digest: sha1.New()} // #nosec G401 -- Forensic correlation hash, not authenticity.
	// SHA-1 identifies acquired bytes for forensic correlation, not authentication.
	// no-dd-sa:datadog/go-weakhash
	stderr := &directoryReportStream{budget: budget, digest: sha1.New()} // #nosec G401 -- Forensic correlation hash, not authenticity.
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	log.Debug().Str("module", directoryPluginsName).Str("source_path", path).Msg(directoryPluginsName + ": reading current loaded module report")
	err = command(callCtx, stdout, stderr)
	interrupted := callCtx.Err() != nil || errors.Is(err, exec.ErrWaitDelay)
	data["stdout"], data["stderr"] = stdout.evidence(!interrupted), stderr.evidence(!interrupted)
	exitCode := 0
	if err != nil {
		exitCode = -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	data["exit_code"] = exitCode
	directoryReportError(data, errors.Join(err, callCtx.Err()))
	if stdout.length > int64(len(stdout.retained)) || stderr.length > int64(len(stderr.retained)) {
		directoryReportError(data, fmt.Errorf("raw report exceeds combined %d-byte retention limit; available complete streams hashed", directoryReportLimit))
	}
	directoryReportError(data, verifyPluginPath(ctx, path, identity, false))
	return data
}

func directoryReportError(data map[string]any, err error) {
	if err == nil {
		return
	}
	data["evidence_partial"] = true
	data["errors"] = append(data["errors"].([]string), err.Error())
	log.Debug().Err(err).Str("module", directoryPluginsName).Str("source_path", "/usr/bin/odutil").Msg(directoryPluginsName + ": loaded module report evidence is partial")
}
