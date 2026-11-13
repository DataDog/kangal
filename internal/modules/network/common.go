// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package network collects macOS network forensic artifacts, including neighbor
// cache entries, live socket state, and wireless device history.
package network

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/types"
)

// netCategory is the source category for this package's modules.
const netCategory = "network"

type commandResult struct {
	stdout []byte
	stderr string
}

type commandRunner func(context.Context, time.Duration) (commandResult, error)

var cachedHostname = sync.OnceValue(func() string {
	h, err := os.Hostname()
	if err != nil {
		log.Debug().Err(err).Msg("network: os.Hostname failed; hostname will be empty in records")
		return ""
	}
	return h
})

func runCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (commandResult, error) {
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(commandCtx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	result := commandResult{stdout: out, stderr: strings.TrimSpace(stderr.String())}
	if err != nil {
		invocation := strings.TrimSpace(name + " " + strings.Join(args, " "))
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, wrapCommandError(invocation, ctxErr, result.stderr)
		}
		if commandErr := commandCtx.Err(); commandErr != nil {
			return result, wrapCommandError(invocation, commandErr, result.stderr)
		}
		return result, wrapCommandError(invocation, err, result.stderr)
	}
	return result, nil
}

func wrapCommandError(invocation string, cause error, stderr string) error {
	if stderr != "" {
		return fmt.Errorf("%s: %w; stderr: %s", invocation, cause, stderr)
	}
	return fmt.Errorf("%s: %w", invocation, cause)
}

func checkInterrupted(ctx context.Context, module string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: collection interrupted: %w", module, err)
	}
	return nil
}

func mergeSourceMessage(existing, msg string) string {
	if existing == "" {
		return msg
	}
	for _, part := range strings.Split(existing, "; ") {
		if part == msg {
			return existing
		}
	}
	return existing + "; " + msg
}

type recordSpec struct {
	module      string
	tool        string
	collectedAt time.Time
	eventTime   time.Time
	eventDesc   string
	sourcePath  string
	hostname    string
	username    string
	data        map[string]any
}

// newRecord builds a fully-populated network-category record.
func newRecord(spec recordSpec) types.Record {
	return types.Record{
		Module:        spec.module,
		Category:      netCategory,
		Hostname:      spec.hostname,
		Username:      spec.username,
		Collected:     spec.collectedAt,
		EventTime:     spec.eventTime,
		EventTimeDesc: spec.eventDesc,
		SourcePath:    spec.sourcePath,
		Tool:          spec.tool,
		ToolVersion:   types.Version,
		Data:          spec.data,
	}
}

// normalizeMAC canonicalises a six-octet BSD-printed MAC (which omits leading
// zeros, e.g. "0:0:5e:0:53:5") to zero-padded lowercase colon form
// ("00:00:5e:00:53:05") so entries correlate cleanly against MACs from other
// sources. It returns ok=false for malformed link-layer values.
func normalizeMAC(mac string) (normalized string, ok bool) {
	const lowerHex = "0123456789abcdef"
	var out [17]byte
	start := 0
	for octet := range 6 {
		if start > len(mac) {
			return strings.ToLower(mac), false
		}
		end := len(mac)
		if sep := strings.IndexByte(mac[start:], ':'); sep >= 0 {
			end = start + sep
		}
		part := mac[start:end]
		if len(part) == 0 || len(part) > 2 {
			return strings.ToLower(mac), false
		}
		n, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return strings.ToLower(mac), false
		}
		pos := octet * 3
		out[pos] = lowerHex[n>>4]
		out[pos+1] = lowerHex[n&0xf]
		if octet < 5 {
			if end == len(mac) {
				return strings.ToLower(mac), false
			}
			out[pos+2] = ':'
			start = end + 1
			continue
		}
		if end != len(mac) {
			return strings.ToLower(mac), false
		}
	}
	return string(out[:]), true
}
