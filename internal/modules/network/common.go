// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package network collects macOS network forensic artifacts, including neighbor
// cache entries, live socket state, and wireless device history.
package network

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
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
	// The result keeps the raw stderr bytes (R17). Only the error text uses
	// the trimmed stderr.
	result := commandResult{stdout: out, stderr: stderr.String()}
	if err != nil {
		invocation := strings.TrimSpace(name + " " + strings.Join(args, " "))
		errStderr := strings.TrimSpace(result.stderr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, wrapCommandError(invocation, ctxErr, errStderr)
		}
		if commandErr := commandCtx.Err(); commandErr != nil {
			return result, wrapCommandError(invocation, commandErr, errStderr)
		}
		return result, wrapCommandError(invocation, err, errStderr)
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

// newNetworkStatus returns the status of one module run. The status record
// uses the module's collection time and sourcePath as its source_path.
func newNetworkStatus(module, sourcePath string, at time.Time, fn func(types.Record) error) *collection.Status {
	return collection.NewStatus(collection.StatusEnvelope{
		Module:      module,
		Category:    netCategory,
		Hostname:    cachedHostname(),
		CollectedAt: at,
		SourcePath:  sourcePath,
	}, fn)
}

// commandFailed reports whether err is a source failure. A failure that the
// cancellation caused (collection.CancelledFailure) is not a source failure
// (R12): the status record then has termination cancelled, and Finish
// records the cancel cause.
func commandFailed(ctx context.Context, err error) bool {
	return err != nil && !collection.CancelledFailure(ctx, err)
}

// keepCommandStderr writes the full stderr of one command to the status key
// stderrKey (R17). The size guard of the status does not drop this key: the
// output writer splits a status record above the limit into chunks. Stderr
// that is not valid UTF-8 goes to stderrKey + "_base64". The stderr issue is
// a short pointer to the key: its error text gives the stderr size and the
// key name, and not a second copy of the stderr.
func keepCommandStderr(st *collection.Status, stderrKey, commandLine, stderr string) {
	if stderr == "" {
		return
	}
	key := stderrKey
	if utf8.ValidString(stderr) {
		st.Set(key, stderr)
	} else {
		key += "_base64"
		st.Set(key, base64.StdEncoding.EncodeToString([]byte(stderr)))
	}
	st.Issue(collection.Issue{
		Kind:  "stderr",
		Path:  commandLine,
		Error: fmt.Sprintf("%d bytes of stderr are in the status key %s", len(stderr), key),
	})
}

// recordCommand writes the result of one command to the status. Command
// stderr goes in full to the status key stderrKey, and an issue of kind
// stderr with the command line as its path points to that key.
// tool is the source_errors key (the command name). A command that failed
// and printed no output is a failed source: recordCommand writes
// source_errors[tool] and a collection_error record. A command that failed
// but printed output gets only source_errors[tool], and the caller parses the
// output. failed tells if the command failed. err is the error of Emit.
func recordCommand(ctx context.Context, st *collection.Status, tool, commandLine, stderrKey string, result commandResult, cmdErr error) (failed bool, err error) {
	keepCommandStderr(st, stderrKey, commandLine, result.stderr)
	if !commandFailed(ctx, cmdErr) {
		return false, nil
	}
	// After ctx stopped the run, the writer rejects new records. Then only
	// source_errors keeps the failure.
	if len(bytes.TrimSpace(result.stdout)) == 0 && ctx.Err() == nil {
		return true, st.SourceFailure(tool, commandLine, "run", cmdErr)
	}
	st.SourceError(tool, "run: "+cmdErr.Error())
	return true, nil
}

// recordEnrichmentCommand writes the result of one enrichment command to
// the status. An enrichment command only adds context to records that the
// module already collected (R20), so its failure is not a source failure:
// it is an issue of kind enrichment with the command line as its path, and
// it does not set partial. Command stderr goes in full to the status key
// stderrKey, and an issue of kind stderr points to that key.
// failed tells if the command failed.
func recordEnrichmentCommand(ctx context.Context, st *collection.Status, commandLine, stderrKey string, result commandResult, cmdErr error) (failed bool) {
	keepCommandStderr(st, stderrKey, commandLine, result.stderr)
	if !commandFailed(ctx, cmdErr) {
		return false
	}
	st.Issue(collection.Issue{Kind: "enrichment", Path: commandLine, Error: "run: " + cmdErr.Error()})
	return true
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
