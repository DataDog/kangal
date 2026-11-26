// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

var (
	displayNumericHotplugPattern = regexp.MustCompile(`(?i)^Display\s+(\d+)\s+hot plug\s+([01])$`)
	displayHotplugStatePattern   = regexp.MustCompile(`(?i)\[ Display:Hotplug\s+\]\s+(?:Inserting hotplug event for state|Processing hotplug)\s+"([^"]+)".*display id:\s*(\d+)`)
	displayPersistPattern        = regexp.MustCompile(`(?i)\[ Display:Persist\s+\]\s+v:\s*0x([0-9a-f]+)\s+m:\s*0x([0-9a-f]+)\s+s:\s*0x([0-9a-f]+)\s+y:\s*0x([0-9a-f]+)\s+w:\s*0x([0-9a-f]+).*p:\s*0x([0-9a-f]+)`)
	displayModePattern           = regexp.MustCompile(`(?i)\[ Display:Mode\s+\]\s+Generating modes for display\s+0x([0-9a-f]+)\s+\(([^,]+),\s*([^)]+)\)`)
	displayConfigRemovedPattern  = regexp.MustCompile(`(?i)\[ Display:Config\s+\]\s+display\s+0x([0-9a-f]+)\s+removed`)
	displayConfigSavePattern     = regexp.MustCompile(`(?i)\[ Display:Persist\s+\]\s+Saving configuration:\s*(.+)\.$`)
)

// connected_devices collects physically attached peripherals from macOS,
// covering both live state and the historical device evidence macOS persists.
// It consolidates the hardware sources into one module, emitting one record per
// device:
//
// Live state:
//   - displays          — system_profiler SPDisplaysDataType (EDID serial,
//     product/vendor id, connection type)
//   - audio devices      — system_profiler SPAudioDataType
//   - thunderbolt/USB4    — system_profiler SPThunderboltDataType
//   - USB devices         — ioreg IOUSBHostDevice (reliable on Apple Silicon,
//     where SPUSBDataType is empty)
//
// History:
//   - display history     — com.apple.windowserver.displays.plist (system + every
//     resolved user's ByHost variant): every display UUID the machine has used,
//     enriched with its mapped identity/config context as semantic summary,
//     display, identity, set, and config records.
//   - device attach/detach — the shared Unified Log stream routes retained
//     high-confidence USB/Thunderbolt/display/physical-audio lifecycle candidates
//     to this module (device_log_event records). Retention is controlled by macOS.
//
// Live sources are current state, so their event_time is the collection time;
// display-history records use the source plist's mtime and device_log_event
// records use the log entry's own timestamp. Each source fails independently: a
// failing source emits a collection_error record and the others still run. Large
// parent objects are shaped into semantic child records where needed. One
// trailing collection_status record summarizes the run; a canceled run also
// returns a wrapped context error.
const connectedDevicesModuleName = "connected_devices"
const connectedDevicesCategory = "system"

const (
	spDisplaysType    = "SPDisplaysDataType"
	spAudioType       = "SPAudioDataType"
	spThunderboltType = "SPThunderboltDataType"
	usbSource         = "ioreg -a -r -c IOUSBHostDevice -l"

	systemProfilerTimeout = 30 * time.Second
	ioregTimeout          = 30 * time.Second
	windowserverPlist     = "/Library/Preferences/com.apple.windowserver.displays.plist"

	// maxRecordEncodedBytes caps the largest shaped records that can otherwise
	// exceed Datadog's ~1 MB log-entry limit: display-history semantic rows and
	// USB child/plugin subtrees. Most live records are naturally small, but the
	// heavy USB subtrees need explicit split/truncation behavior.
	//
	// TODO(kangal): this cap is really only needed for the TCP writer; local
	// file/stdout output should be uncapped. That's a cross-module change (output
	// mode isn't plumbed into modules today) - tracked separately.
	maxRecordEncodedBytes     = 920 << 10
	maxDisplayHistoryBytes    = 64 << 20
	maxDisplayHistoryPaths    = 4096
	maxDisplayHistoryDirNames = 1024
	maxIoregOutputBytes       = 256 << 20
	deviceLogFilterVersion    = "physical-device-lifecycle-v2"

	evidenceScopeCurrent     = "current_live_state"
	evidenceScopeHistorical  = "historical"
	evidenceScopeRetainedLog = "retained_log"
	evidenceScopeDiagnostic  = "diagnostic"

	connectionScopePluggedExternal  = "plugged_external"
	connectionScopeWirelessExternal = "wireless_external"
	connectionScopeBuiltIn          = "built_in"
	connectionScopeVirtual          = "virtual"
	connectionScopeHostAdapter      = "host_adapter"
	connectionScopeBusController    = "bus_controller"
	connectionScopeHistorical       = "historical"
	connectionScopeRetainedLog      = "retained_log_event"
	connectionScopeDiagnostic       = "diagnostic"
	connectionScopeUnknown          = "unknown"
)

func deviceLogSource() string {
	return "log show --style ndjson --info --debug --end <collection_boundary> --predicate <physical-device lifecycle>"
}

func deviceLogSourceForQuery(query collection.UnifiedLogQuery) string {
	if query.Scope == collection.UnifiedLogInterestAll {
		return "shared log show --style ndjson --info --debug --end <collection_boundary>"
	}
	if len(query.Scopes) > 1 {
		return "shared log show --style ndjson --info --debug --end <collection_boundary> --predicate <combined focused interests>"
	}
	return deviceLogSource()
}

type cappedReadSeeker struct {
	rs       io.ReadSeeker
	max      int64
	pos      int64
	exceeded bool
}

func (r *cappedReadSeeker) Read(p []byte) (int, error) {
	if r.pos > r.max {
		r.exceeded = true
		return 0, fmt.Errorf("read exceeded %d byte cap", r.max)
	}
	remaining := r.max - r.pos
	if remaining == 0 {
		var one [1]byte
		n, err := r.rs.Read(one[:])
		if n > 0 {
			r.pos += int64(n)
			r.exceeded = true
			return 0, fmt.Errorf("read exceeded %d byte cap", r.max)
		}
		return 0, err
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.rs.Read(p)
	r.pos += int64(n)
	return n, err
}

func (r *cappedReadSeeker) Seek(offset int64, whence int) (int64, error) {
	pos, err := r.rs.Seek(offset, whence)
	if err != nil {
		return pos, err
	}
	if pos > r.max {
		r.exceeded = true
		cappedPos, seekErr := r.rs.Seek(r.max, io.SeekStart)
		r.pos = cappedPos
		if seekErr != nil {
			return cappedPos, seekErr
		}
		return cappedPos, fmt.Errorf("seek exceeded %d byte cap", r.max)
	}
	r.pos = pos
	return pos, nil
}

// Command paths. Package variables so tests can run a fake command; never a
// runtime knob.
var (
	connectedDevicesSystemProfilerPath = "/usr/sbin/system_profiler"
	connectedDevicesIoregPath          = "/usr/sbin/ioreg"
)

func defaultSystemProfilerRunner(ctx context.Context, dataType string, timeout time.Duration) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, connectedDevicesSystemProfilerPath, "-json", dataType)
	cmd.WaitDelay = 5 * time.Second
	// R17: keep the stderr in full. The status keeps it.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, stderr.Bytes(), commandRunError(ctx, "system_profiler "+dataType, err)
	}
	return out, stderr.Bytes(), nil
}

func defaultIoregRunner(ctx context.Context, timeout time.Duration) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, connectedDevicesIoregPath, "-a", "-r", "-c", "IOUSBHostDevice", "-l")
	cmd.WaitDelay = 5 * time.Second
	// R17: keep the stderr in full. The status keeps it.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("opening ioreg stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, stderr.Bytes(), commandRunError(ctx, "ioreg", err)
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, maxIoregOutputBytes+1))
	if len(out) > maxIoregOutputBytes {
		out = out[:maxIoregOutputBytes]
		readErr = errors.Join(readErr, fmt.Errorf("ioreg output exceeded %d byte read cap", maxIoregOutputBytes))
		cancel()
		_ = stdout.Close()
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		if waitErr != nil {
			return out, stderr.Bytes(), errors.Join(readErr, commandRunError(ctx, "ioreg", waitErr))
		}
		return out, stderr.Bytes(), readErr
	}
	if waitErr != nil {
		return out, stderr.Bytes(), commandRunError(ctx, "ioreg", waitErr)
	}
	return out, stderr.Bytes(), nil
}

// commandRunError labels a command error. The stderr is not in the text:
// the status keeps it in full (system_profiler_stderr, ioreg_stderr).
func commandRunError(ctx context.Context, label string, err error) error {
	base := fmt.Errorf("%s: %w", label, err)
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(base, ctxErr) {
		return errors.Join(base, ctxErr)
	}
	return base
}

// recordCommandStderr keeps the stderr of one command run for the status
// (R17). The stderr of a run that succeeded also gives one stderr issue per
// line (A5); such an issue does not set partial.
func (stats *connectedDevicesStats) recordCommandStderr(tool, dataType, path string, stderr []byte, runErr error) {
	if len(stderr) == 0 {
		return
	}
	if tool == "ioreg" {
		stats.ioregStderr = stderr
	} else {
		if stats.systemProfilerStderr == nil {
			stats.systemProfilerStderr = map[string][]byte{}
		}
		stats.systemProfilerStderr[dataType] = stderr
	}
	if runErr != nil {
		return
	}
	for _, line := range strings.Split(string(stderr), "\n") {
		if line = strings.TrimRight(line, "\r"); strings.TrimSpace(line) != "" {
			stats.st.Issue(collection.Issue{Kind: "stderr", Path: path, Error: line})
		}
	}
}

// addCommandStderr writes the kept stderr to the status: as text when it is
// valid UTF-8, else as base64 under the _base64 key.
func addCommandStderr(st *collection.Status, stats *connectedDevicesStats) {
	if len(stats.ioregStderr) > 0 {
		if utf8.Valid(stats.ioregStderr) {
			st.Set("ioreg_stderr", string(stats.ioregStderr))
		} else {
			st.Set("ioreg_stderr_base64", base64.StdEncoding.EncodeToString(stats.ioregStderr))
		}
	}
	text, encoded := map[string]string{}, map[string]string{}
	for dataType, stderr := range stats.systemProfilerStderr {
		if utf8.Valid(stderr) {
			text[dataType] = string(stderr)
		} else {
			encoded[dataType] = base64.StdEncoding.EncodeToString(stderr)
		}
	}
	if len(text) > 0 {
		st.Set("system_profiler_stderr", text)
	}
	if len(encoded) > 0 {
		st.Set("system_profiler_stderr_base64", encoded)
	}
}

type connectedDevicesModule struct {
	systemProfilerRunner func(context.Context, string, time.Duration) ([]byte, []byte, error) // stdout, stderr, error
	ioregRunner          func(context.Context, time.Duration) ([]byte, []byte, error)         // stdout, stderr, error
	displayHistoryPaths  func(context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int)
}

func (m connectedDevicesModule) runSystemProfiler(ctx context.Context, dataType string, timeout time.Duration) ([]byte, []byte, error) {
	if m.systemProfilerRunner != nil {
		return m.systemProfilerRunner(ctx, dataType, timeout)
	}
	return defaultSystemProfilerRunner(ctx, dataType, timeout)
}

func (m connectedDevicesModule) runIoreg(ctx context.Context, timeout time.Duration) ([]byte, []byte, error) {
	if m.ioregRunner != nil {
		return m.ioregRunner(ctx, timeout)
	}
	return defaultIoregRunner(ctx, timeout)
}

func (m connectedDevicesModule) resolveDisplayHistoryPaths(ctx context.Context) ([]string, map[string]error, []dsclDiscoveryIssue, int) {
	if m.displayHistoryPaths != nil {
		return m.displayHistoryPaths(ctx)
	}
	return defaultDisplayHistoryTargets(ctx)
}

func (connectedDevicesModule) Name() string     { return connectedDevicesModuleName }
func (connectedDevicesModule) Category() string { return connectedDevicesCategory }

func (connectedDevicesModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices},
	}
}
func (connectedDevicesModule) Description() string {
	return "Collect attached peripherals — displays (with EDID), audio, Thunderbolt/USB4, and USB devices — from macOS live state, plus display history and retained physical-device lifecycle log events."
}

var _ registry.Module = connectedDevicesModule{}

func init() { registry.Register(connectedDevicesModule{}) }

type connectedDevicesStats struct {
	displays                   int
	adapters                   int
	displayHistory             int
	audioDevices               int
	audioFiltered              int
	audioFilteredByScope       map[string]int
	thunderboltBus             int
	usbDevices                 int
	deviceLogEvents            int
	deviceLogLines             int
	deviceLogEventsReturned    int
	deviceLogEventsFiltered    int
	deviceLogTrailers          int
	deviceLogQuery             collection.UnifiedLogQuery
	deviceLogSummary           collection.UnifiedLogSummary
	deviceLogSummarySet        bool                 // the provider delivered its terminal summary
	malformedEmitted           int                  // malformed entries with the complete raw value
	malformedTruncated         int                  // malformed entries that keep only a preview of the raw value
	encodeErrors               int                  // items that the module could not write in full
	homeIssues                 []dsclDiscoveryIssue // display-history home discovery issues (ACQ-6)
	homeDiscoveryRan           bool                 // home discovery ran, so its counters are written
	displayHistoryHomesSkipped int                  // homes not plausibly local, not read (OUT-4 scope exclusion)
	systemProfilerStderr       map[string][]byte    // full stderr per system_profiler data type (R17)
	ioregStderr                []byte               // full ioreg stderr (R17)
	// st is the module status. Stream sets it. A failed source goes
	// through st.SourceFailure, and an item error adds a status issue.
	st *collection.Status
}

func (m connectedDevicesModule) Stream(ctx context.Context, run *collection.Run, sink func(types.Record) error) error {
	// The live-state records use the time that Stream starts as their
	// collected time, so the status uses the same time.
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      connectedDevicesModuleName,
		Category:    connectedDevicesCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
		SourcePath:  connectedDevicesModuleName,
	}, sink)
	stats := &connectedDevicesStats{
		audioFilteredByScope: map[string]int{},
		st:                   st,
	}
	// The Status counts every record the sink accepts, chunk records
	// included, and the records with evidence_partial: true.
	fn := st.Emit
	deviceLog, err := run.UnifiedLog(connectedDevicesModuleName)
	if err != nil {
		st.SourceError("unified_log", "acquire: "+err.Error())
		addConnectedDevicesStatus(st, stats)
		return st.Finish(ctx, fmt.Errorf("acquire: %w", err))
	}

	// The retained-log source is timeline corroboration over macOS-retained data,
	// bounded from the collection start with `--end <collection_boundary>`.

	log.Debug().
		Str("host", cachedHostname()).
		Msg("connected_devices: starting collection")

	var stepErr error
	for _, step := range []func() error{
		func() error { return m.collectDisplays(ctx, collectedAt, stats, fn) },
		func() error { return m.collectDisplayHistory(ctx, collectedAt, stats, fn) },
		func() error { return m.collectAudio(ctx, collectedAt, stats, fn) },
		func() error { return m.collectThunderbolt(ctx, collectedAt, stats, fn) },
		func() error { return m.collectUSB(ctx, collectedAt, stats, fn) },
		func() error { return m.collectDeviceLog(ctx, collectedAt, deviceLog, stats, fn) },
	} {
		if ctx.Err() != nil {
			break
		}
		if stepErr = step(); stepErr != nil {
			break // only a callback failure stops the run
		}
	}

	log.Debug().
		Int("displays", stats.displays).Int("display_adapters", stats.adapters).
		Int("display_history", stats.displayHistory).Int("audio", stats.audioDevices).
		Int("audio_excluded", stats.audioFiltered).
		Int("thunderbolt", stats.thunderboltBus).Int("usb", stats.usbDevices).
		Int("device_log_events", stats.deviceLogEvents).
		Int("device_log_excluded", stats.deviceLogEventsFiltered).
		Int("malformed_emitted", stats.malformedEmitted).
		Int("malformed_truncated_skipped", stats.malformedTruncated).
		Int("encode_errors", stats.encodeErrors).Msg("connected_devices: finished collection")

	addConnectedDevicesStatus(st, stats)
	return st.Finish(ctx, stepErr)
}

// --- system_profiler sources -------------------------------------------------

// systemProfilerArray runs system_profiler for one data type and returns
// its array. ok is false when the source has no usable output: the failure
// is then recorded (R1), and err is not nil only when the callback failed. A
// run that failed but printed output that decodes gets only a source_errors
// entry (R2), and the module parses the output.
func (m connectedDevicesModule) systemProfilerArray(ctx context.Context, dataType string, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) (items []any, ok bool, err error) {
	out, stderr, runErr := m.runSystemProfiler(ctx, dataType, systemProfilerTimeout)
	stats.recordCommandStderr("system_profiler", dataType, "system_profiler -json "+dataType, stderr, runErr)
	items, decodeErr := spArray(out, dataType)
	if decodeErr != nil {
		return nil, false, m.commandFailure(ctx, "system_profiler", dataType, runErr, decodeErr, out, at, stats, fn)
	}
	if runErr != nil && !collection.CancelledFailure(ctx, runErr) {
		stats.st.SourceError("system_profiler", dataType+" run: "+runErr.Error())
	}
	return items, true, nil
}

// commandFailure records one command source without usable output (R1,
// R2). runErr is the error of the command and decodeErr the error of its
// output. The error text names the command error when there is one. The raw
// output goes to a source_evidence record. A run that the cancellation
// stopped is not a source failure (R12): commandFailure records nothing, and
// Finish records the cancel cause.
func (m connectedDevicesModule) commandFailure(ctx context.Context, tool, dataType string, runErr, decodeErr error, out []byte, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	if collection.CancelledFailure(ctx, runErr) {
		return nil
	}
	stage, cause := "run", runErr
	if runErr == nil {
		stage, cause = "decode", decodeErr
	}
	if dataType != "" {
		stage = dataType + " " + stage
	}
	return m.sourceFailure(tool, "", stage, cause, out, nil, at, stats, fn)
}

func spArray(out []byte, dataType string) ([]any, error) {
	root, err := decodeJSONObject(out)
	if err != nil {
		return nil, err
	}
	raw, ok := root[dataType]
	if !ok {
		return nil, fmt.Errorf("system_profiler output missing %q key", dataType)
	}
	return anySlice(raw)
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("JSON object has trailing data")
	}
	return root, nil
}

func (m connectedDevicesModule) collectDisplays(ctx context.Context, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	gpus, ok, err := m.systemProfilerArray(ctx, spDisplaysType, at, stats, fn)
	if !ok {
		return err
	}
	src := "system_profiler -json " + spDisplaysType
	for _, raw := range gpus {
		gpu, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(src, "displays.gpu_entry", raw, at, stats, fn); err != nil {
				return err
			}
			continue
		}
		gpuName, _ := gpu["_name"].(string)

		// Surface a present-but-malformed spdisplays_ndrvs rather than silently
		// treating it as "no displays" (which would mask a parse failure).
		ndrvs, ndrvErr := anySlice(gpu["spdisplays_ndrvs"])
		if ndrvErr != nil {
			if err := m.malformed(src, "displays.ndrvs", gpu["spdisplays_ndrvs"], at, stats, fn); err != nil {
				return err
			}
		}

		// Always emit an adapter record per GPU so the parent context is never
		// dropped. gpu_fields is the verbatim GPU object minus the child display
		// array (each display is emitted as its own record) — nothing lost overall.
		adapter := map[string]any{"gpu": gpuName, "gpu_fields": encodeFieldsExcept(gpu, "spdisplays_ndrvs")}
		classifyRecord(adapter, evidenceScopeCurrent, connectionScopeHostAdapter, false, false)
		if err := fn(m.item("display_adapter", src, at, adapter)); err != nil {
			return err
		}
		stats.adapters++

		for _, d := range ndrvs {
			disp, ok := d.(map[string]any)
			if !ok {
				if err := m.malformed(src, "displays.ndrv_entry", d, at, stats, fn); err != nil {
					return err
				}
				continue
			}
			name, _ := disp["_name"].(string)
			data := map[string]any{"gpu": gpuName, "display_name": name, "display_fields": encodePayloadValue(disp)}
			promoteString(disp, "_spdisplays_display-serial-number", data, "serial_number")
			promoteString(disp, "_spdisplays_display-product-id", data, "product_id")
			promoteString(disp, "_spdisplays_display-vendor-id", data, "vendor_id")
			promoteString(disp, "spdisplays_connection_type", data, "connection_type")
			promoteString(disp, "_spdisplays_resolution", data, "resolution")
			promoteDisplayNormalized(disp, data, name)
			connectionScope, physicalExternal, pluggedExternal := classifyDisplaySource(disp)
			classifyRecord(data, evidenceScopeCurrent, connectionScope, physicalExternal, pluggedExternal)
			if err := fn(m.item("display", src, at, data)); err != nil {
				return err
			}
			stats.displays++
		}
	}
	return nil
}

// encodeFieldsExcept returns the verbatim (JSON-safe) object with one child key
// omitted — used to carry a parent's non-child fields on records where the child
// collection is emitted separately (GPU minus its displays, audio group minus
// its items).
func encodeFieldsExcept(src map[string]any, omit string) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		if k == omit {
			continue
		}
		out[k] = encodePayloadValue(v)
	}
	return out
}

// defaultDisplayHistoryTargets returns the windowserver display-history plists to read:
// the system plist plus local resolved users' ByHost variants. A home that is
// not plausibly local is not traversed, only counted in homesSkipped (a scope
// exclusion, OUT-4): network/mobile/NFS homes can block in metadata syscalls
// that context cancellation cannot preempt. Present-but-unreadable ByHost
// directories surface as collection_error rather than silently narrowing.
func defaultDisplayHistoryTargets(ctx context.Context) (paths []string, dirErrs map[string]error, issues []dsclDiscoveryIssue, homesSkipped int) {
	paths = []string{windowserverPlist}
	dirErrs = map[string]error{}
	homes, issues := userHomes(ctx)
outer:
	for _, uh := range homes {
		if ctx.Err() != nil {
			dirErrs["display-history target discovery"] = ctx.Err()
			break
		}
		if !plausiblyLocalHome(uh.Home) {
			homesSkipped++
			continue
		}
		dir := filepath.Join(uh.Home, "Library", "Preferences", "ByHost")
		entries, err := displayHistoryReadDir(ctx, dir, maxDisplayHistoryDirNames)
		for _, name := range entries {
			if len(paths) >= maxDisplayHistoryPaths {
				dirErrs[dir] = fmt.Errorf("display-history target count exceeded %d path cap", maxDisplayHistoryPaths)
				break outer
			}
			paths = append(paths, filepath.Join(dir, name))
		}
		if err != nil {
			if !os.IsNotExist(err) {
				dirErrs[dir] = displayHistoryDirFailure(ctx, err, dir, uh) // present but unreadable — surface it
			}
			continue
		}
	}
	return paths, dirErrs, issues, homesSkipped
}

// displayHistoryDirError is the error of a ByHost directory that Kangal
// could not list. excluded is the excluded_entry of a directory that macOS
// protects; fields are the fields of the failure otherwise.
type displayHistoryDirError struct {
	err      error
	excluded *collection.Exclusion
	fields   map[string]any
}

func (e *displayHistoryDirError) Error() string { return e.err.Error() }
func (e *displayHistoryDirError) Unwrap() error { return e.err }

// displayHistoryDirFailure applies the macOS protected-path rule
// (macOSProtectionBelow) to err, the listing error of the ByHost directory
// dir of uh. It runs only on the failure path.
func displayHistoryDirFailure(ctx context.Context, err error, dir string, uh userHome) error {
	protection, denied, ok := macOSProtectionBelow(ctx, err, dir, uh.Home, connectedDevicesEntryFlags, connectedDevicesRootWithFullDiskAccess)
	if ok {
		exclusion := protection.Exclusion(collection.ProtectedRead{Path: denied, Username: uh.Username, Stage: "read_dir", Error: err.Error()})
		return &displayHistoryDirError{err: err, excluded: &exclusion}
	}
	if fields := protection.FailureFields(); fields != nil {
		return &displayHistoryDirError{err: err, fields: fields}
	}
	return err
}

// Test seams of the macOS protected-path rule for the ByHost directories.
// displayHistoryReadDir lists one directory. connectedDevicesEntryFlags and
// connectedDevicesRootWithFullDiskAccess run only after an EPERM
// (collection.MacOSProtectionFor).
var (
	displayHistoryReadDir                  = readDisplayHistoryDirNoFollow
	connectedDevicesEntryFlags             = collection.EntryFlags
	connectedDevicesRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

func readDisplayHistoryDirNoFollow(ctx context.Context, path string, maxNames int) ([]string, error) {
	fd, err := sysretry.Open(ctx, path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open display-history directory without following symlinks", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg("connected_devices: close of display-history directory failed")
		}
	}()
	var names []string
	for {
		if ctx.Err() != nil {
			return names, ctx.Err()
		}
		entries, err := f.ReadDir(128)
		for _, e := range entries {
			if ctx.Err() != nil {
				return names, ctx.Err()
			}
			n := e.Name()
			if strings.HasPrefix(n, "com.apple.windowserver.displays.") && strings.HasSuffix(n, ".plist") {
				names = append(names, n)
				if maxNames > 0 && len(names) >= maxNames {
					return names, fmt.Errorf("display-history directory contains at least %d matching plist names; stopping at cap", maxNames)
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return names, err
		}
	}
	return names, nil
}

// openDisplayHistoryPlistNoFollow opens path without following a link. fi
// is the fstat of the opened descriptor, or the lstat when the open did not
// get that far; source names which one (a collection.FileSource value).
func openDisplayHistoryPlistNoFollow(path string) (file *os.File, fi os.FileInfo, source string, integrityIssues []string, err error) {
	lstatInfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, "", nil, err
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 {
		return nil, lstatInfo, collection.FileSourceLstat, []string{"source_is_symlink"}, fmt.Errorf("display-history plist is a symlink; refusing to follow")
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, lstatInfo, collection.FileSourceLstat, []string{"source_not_regular_file"}, fmt.Errorf("display-history plist is not a regular file")
	}
	var lstat unix.Stat_t
	if err := sysretry.Lstat(context.Background(), path, &lstat); err != nil {
		return nil, lstatInfo, collection.FileSourceLstat, nil, fmt.Errorf("lstat %s: %w", path, err)
	}
	lstatSnap := displayHistoryFileStatSnapshotFromUnix(lstat)
	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, lstatInfo, collection.FileSourceLstat, nil, fmt.Errorf("open %s without following symlinks: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	openedInfo, err := f.Stat()
	if err != nil {
		closeDisplayHistoryFile(f, path)
		return nil, lstatInfo, collection.FileSourceLstat, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	if !openedInfo.Mode().IsRegular() {
		closeDisplayHistoryFile(f, path)
		return nil, openedInfo, collection.FileSourceFstat, []string{"opened_file_not_regular"}, fmt.Errorf("display-history plist is not a regular file after open")
	}
	var openedStat unix.Stat_t
	if err := sysretry.Fstat(context.Background(), fd, &openedStat); err != nil {
		closeDisplayHistoryFile(f, path)
		return nil, openedInfo, collection.FileSourceFstat, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	openedSnap := displayHistoryFileStatSnapshotFromUnix(openedStat)
	openIssues := openedDisplayHistoryFileIntegrityIssues(lstatSnap, openedSnap)
	if len(openIssues) > 0 {
		closeDisplayHistoryFile(f, path)
		return nil, openedInfo, collection.FileSourceFstat, openIssues, fmt.Errorf("display-history plist changed identity while opening")
	}
	return f, openedInfo, collection.FileSourceFstat, nil, nil
}

func closeDisplayHistoryFile(f *os.File, path string) {
	if f == nil {
		return
	}
	if cerr := f.Close(); cerr != nil {
		log.Debug().Err(cerr).Str("path", path).Msg("connected_devices: close of display-history plist failed")
	}
}

func addFileRawPreviewFields(f *os.File, fields map[string]any, rawLength int64) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		fields["raw_preview_error"] = err.Error()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxInlineErrorRawBytes+1))
	if len(raw) > maxInlineErrorRawBytes {
		raw = raw[:maxInlineErrorRawBytes]
		fields["raw_inline_truncated"] = true
		fields["raw_preview_truncated"] = true
	}
	if len(raw) > 0 {
		fields["raw_length"] = rawLength
		fields["raw_preview_sha1"] = sha1Hex(raw)
		fields["raw_preview_b64"] = base64.StdEncoding.EncodeToString(raw)
		fields["raw_preview_length"] = len(raw)
		if int64(len(raw)) == rawLength {
			fields["raw_b64"] = base64.StdEncoding.EncodeToString(raw)
		}
	}
	if err != nil {
		fields["raw_preview_error"] = err.Error()
	}
}

type displayHistoryFileStatSnapshot struct {
	dev  uint64
	ino  uint64
	uid  uint64
	gid  uint64
	size int64
}

func displayHistoryFileStatSnapshotFromUnix(st unix.Stat_t) displayHistoryFileStatSnapshot {
	return displayHistoryFileStatSnapshot{
		dev:  uint64(st.Dev),
		ino:  st.Ino,
		uid:  uint64(st.Uid),
		gid:  uint64(st.Gid),
		size: st.Size,
	}
}

func openedDisplayHistoryFileIntegrityIssues(lstat, opened displayHistoryFileStatSnapshot) []string {
	var issues []string
	if lstat.dev != opened.dev {
		issues = append(issues, "opened_file_dev_mismatch")
	}
	if lstat.ino != opened.ino {
		issues = append(issues, "opened_file_ino_mismatch")
	}
	if lstat.uid != opened.uid {
		issues = append(issues, "opened_file_uid_mismatch")
	}
	if lstat.gid != opened.gid {
		issues = append(issues, "opened_file_gid_mismatch")
	}
	if lstat.size != opened.size {
		issues = append(issues, "opened_file_size_mismatch")
	}
	if len(issues) > 0 {
		return issues
	}
	return nil
}

// collectDisplayHistory parses the windowserver display-history plist(s). Each
// plist emits a concise source summary plus semantic display/config/mapping
// records instead of one giant plist blob. event_time is the plist's mtime (last
// display-config change).
func (m connectedDevicesModule) collectDisplayHistory(ctx context.Context, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	paths, dirErrs, issues, homesSkipped := m.resolveDisplayHistoryPaths(ctx)
	if ctx.Err() != nil {
		return nil // a cancellation, never a source failure; Stream reports it
	}
	stats.homeIssues = issues
	stats.homeDiscoveryRan = true
	stats.displayHistoryHomesSkipped = homesSkipped
	failures := homeDiscoveryFailures(issues)
	for _, source := range slices.Sorted(maps.Keys(failures)) {
		issue := failures[source]
		stage := dsclFailureKinds[issue.Reason]
		path := ""
		if source == "/Users" {
			path = cmp.Or(issue.Home, source)
		}
		if e := stats.st.SourceFailure(source, path, stage, errors.New(issue.ParseError)); e != nil {
			return e
		}
	}
	if e := excludeProtectedHomes(stats.st, issues); e != nil {
		return e
	}
	for _, dir := range slices.Sorted(maps.Keys(dirErrs)) {
		// A ByHost directory that macOS protects is not partial (R6).
		var dirErr *displayHistoryDirError
		switch {
		case errors.As(dirErrs[dir], &dirErr) && dirErr.excluded != nil:
			if e := stats.st.Exclude(*dirErr.excluded); e != nil {
				return e
			}
		case dirErr != nil:
			log.Debug().Err(dirErr.err).Str("source", dir).Msg("connected_devices: source collection failed")
			if e := stats.st.SourceFailureWith(dir, dir, "read_dir", dirErr.err, dirErr.fields); e != nil {
				return e
			}
		default:
			if e := m.sourceFailure(dir, dir, "read_dir", dirErrs[dir], nil, nil, at, stats, fn); e != nil {
				return e
			}
		}
	}
	for _, path := range paths {
		if ctx.Err() != nil {
			return nil
		}
		f, fi, fileSource, integrityIssues, err := openDisplayHistoryPlistNoFollow(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue // a user who never configured a display is expected
			}
			fields := map[string]any{}
			if fi != nil && fi.Mode()&os.ModeSymlink != 0 {
				// The module refuses the link; the object keeps its link
				// text, or symlink_target_error.
				fields["file"] = buildFileMetadata(path, fi).withSource(fileSource).toMap()
			} else if fi != nil {
				fields["file"] = collection.FileObjectFromInfo(path, fileSource, fi, collection.FileObjectOptions{})
			}
			if len(integrityIssues) > 0 {
				fields["integrity_issues"] = integrityIssues
			}
			if e := m.sourceFailure(path, path, "open", err, nil, fields, at, stats, fn); e != nil {
				return e
			}
			continue
		}
		eventTime := fi.ModTime().UTC()
		file := collection.FileObjectFromInfo(path, fileSource, fi, collection.FileObjectOptions{})
		if fi.Size() > maxDisplayHistoryBytes {
			fields := map[string]any{
				"file":                 file,
				"source_file_read_cap": maxDisplayHistoryBytes,
				"integrity_issues":     []string{"source_exceeds_size_cap"},
			}
			addFileRawPreviewFields(f, fields, fi.Size())
			err := fmt.Errorf("display-history plist is %d bytes, above %d byte read cap", fi.Size(), maxDisplayHistoryBytes)
			if e := m.sourceFailure(path, path, "read", err, nil, fields, at, stats, fn); e != nil {
				closeDisplayHistoryFile(f, path)
				return e
			}
			closeDisplayHistoryFile(f, path)
			continue
		}
		var root map[string]any
		decodeReader := &cappedReadSeeker{rs: f, max: maxDisplayHistoryBytes}
		decodeErr := plist.NewDecoder(decodeReader).Decode(&root)
		if decodeErr != nil {
			fields := map[string]any{"file": file}
			if decodeReader.exceeded || decodeReader.pos > maxDisplayHistoryBytes {
				fields["source_file_read_cap"] = maxDisplayHistoryBytes
				fields["integrity_issues"] = []string{"source_exceeds_size_cap"}
			}
			addFileRawPreviewFields(f, fields, fi.Size())
			if e := m.sourceFailure(path, path, "decode", decodeErr, nil, fields, at, stats, fn); e != nil {
				closeDisplayHistoryFile(f, path)
				return e
			}
			closeDisplayHistoryFile(f, path)
			continue
		}
		closeDisplayHistoryFile(f, path)

		if err := m.emitDisplayHistory(at, eventTime, path, file, root, stats, fn); err != nil {
			return err
		}
	}
	return nil
}

type displayHistoryDisplay struct {
	UUID           string
	Identity       string
	SeenInUsedUUID bool
	ConfigCount    int
	Sets           map[string]struct{}
}

type displayHistorySet struct {
	Name    string
	Fields  map[string]any
	Configs []any
}

type displayHistoryIdentity struct {
	EntryKey string
	Tuple    []any
	Identity string
	UUID     string
}

// emitDisplayHistory emits display-history as semantic records: a source
// summary, one row per historic display UUID, one row per identity tuple, one
// row per display set's non-config fields, and one row per saved config.
// file is the file metadata object of the plist that root comes from.
func (m connectedDevicesModule) emitDisplayHistory(at, eventTime time.Time, path string, file map[string]any, root map[string]any, stats *connectedDevicesStats, fn func(types.Record) error) error {
	sets, setErr := m.displayHistorySets(path, eventTime, root, stats, fn)
	if setErr != nil {
		return setErr
	}
	displays, identities, identityErr := m.displayHistoryInventory(path, eventTime, root, sets, stats, fn)
	if identityErr != nil {
		return identityErr
	}

	configCount := 0
	for _, set := range sets {
		configCount += len(set.Configs)
	}
	displayRows := displayHistoryDisplayRows(displays)
	summary := map[string]any{
		"record_kind":     "display_history",
		"top_level_keys":  sortedKeys(root),
		"display_count":   len(displayRows),
		"displays":        displayRows,
		"set_count":       len(sets),
		"config_count":    configCount,
		"identity_count":  len(identities),
		"metadata_fields": displayHistoryMetadata(root),
		"file":            file,
	}
	if err := m.emitSizedHistoryRecord(at, eventTime, path, file, summary, stats, fn); err != nil {
		return err
	}
	if rawMappings, ok := root["DisplayUUIDMappings_v3"]; ok {
		data := map[string]any{
			"record_kind":    "display_history_mappings",
			"mapping_fields": encodePayloadValue(rawMappings),
		}
		if err := m.emitSizedHistoryRecord(at, eventTime, path, file, data, stats, fn); err != nil {
			return err
		}
	}
	for _, row := range displayRows {
		data := map[string]any{
			"record_kind":        "display_history_display",
			"display_uuid":       row["display_uuid"],
			"seen_in_used_uuids": row["seen_in_used_uuids"],
			"config_count":       row["config_count"],
			"sets":               row["sets"],
		}
		if identity, ok := row["identity"]; ok {
			data["identity"] = identity
		}
		if candidate, ok := row["historical_external_candidate"]; ok {
			data["historical_external_candidate"] = candidate
			data["physical_external"] = candidate
		}
		if err := m.emitSizedHistoryRecord(at, eventTime, path, file, data, stats, fn); err != nil {
			return err
		}
	}
	for _, id := range identities {
		data := map[string]any{
			"record_kind":    "display_history_identity",
			"entry_key":      id.EntryKey,
			"identity":       id.Identity,
			"display_uuid":   id.UUID,
			"identity_tuple": encodePayloadValue(id.Tuple),
		}
		if id.Identity != "" {
			data["historical_external_candidate"] = true
			data["physical_external"] = true
		}
		if len(id.Tuple) > 2 {
			data["tuple_index"] = encodePayloadValue(id.Tuple[2])
		}
		if err := m.emitSizedHistoryRecord(at, eventTime, path, file, data, stats, fn); err != nil {
			return err
		}
	}
	for _, set := range sets {
		if err := m.emitSizedHistoryRecord(at, eventTime, path, file, map[string]any{
			"record_kind":  "display_history_set",
			"set_name":     set.Name,
			"config_count": len(set.Configs),
			"set_fields":   encodePayloadValue(set.Fields),
		}, stats, fn); err != nil {
			return err
		}
		for i, cfg := range set.Configs {
			data := displayHistoryConfigRecord(set.Name, i, cfg, displays)
			if err := m.emitSizedHistoryRecord(at, eventTime, path, file, data, stats, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m connectedDevicesModule) displayHistorySets(path string, eventTime time.Time, root map[string]any, stats *connectedDevicesStats, fn func(types.Record) error) ([]displayHistorySet, error) {
	var sets []displayHistorySet
	for _, name := range []string{"DisplayAnyUserSets", "DisplaySets"} {
		raw, ok := root[name]
		if !ok {
			continue
		}
		setMap, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(path, "display_history."+name, raw, eventTime, stats, fn); err != nil {
				return nil, err
			}
			continue
		}
		fields := encodeFieldsExcept(setMap, "Configs")
		configs, err := anySlice(setMap["Configs"])
		if err != nil {
			if e := m.malformed(path, "display_history."+name+".Configs", setMap["Configs"], eventTime, stats, fn); e != nil {
				return nil, e
			}
		}
		validConfigs := make([]any, 0, len(configs))
		for i, cfg := range configs {
			if _, ok := cfg.(map[string]any); !ok {
				if err := m.malformed(path, fmt.Sprintf("display_history.%s.Configs[%d]", name, i), cfg, eventTime, stats, fn); err != nil {
					return nil, err
				}
				continue
			}
			validConfigs = append(validConfigs, cfg)
		}
		sets = append(sets, displayHistorySet{Name: name, Fields: fields, Configs: validConfigs})
	}
	return sets, nil
}

func (m connectedDevicesModule) displayHistoryInventory(path string, eventTime time.Time, root map[string]any, sets []displayHistorySet, stats *connectedDevicesStats, fn func(types.Record) error) (map[string]*displayHistoryDisplay, []displayHistoryIdentity, error) {
	displays := map[string]*displayHistoryDisplay{}
	ensure := func(uuid string) *displayHistoryDisplay {
		d := displays[uuid]
		if d == nil {
			d = &displayHistoryDisplay{UUID: uuid, Sets: map[string]struct{}{}}
			displays[uuid] = d
		}
		return d
	}

	var identities []displayHistoryIdentity
	if raw, ok := root["DisplayUUIDMappings_v3"]; ok {
		mappings, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(path, "display_history.DisplayUUIDMappings_v3", raw, eventTime, stats, fn); err != nil {
				return nil, nil, err
			}
		} else {
			used, err := anySlice(mappings["UsedUUIDs"])
			if err != nil {
				if e := m.malformed(path, "display_history.DisplayUUIDMappings_v3.UsedUUIDs", mappings["UsedUUIDs"], eventTime, stats, fn); e != nil {
					return nil, nil, e
				}
			}
			for i, u := range used {
				uuid, ok := u.(string)
				if !ok || uuid == "" {
					if err := m.malformed(path, fmt.Sprintf("display_history.DisplayUUIDMappings_v3.UsedUUIDs[%d]", i), u, eventTime, stats, fn); err != nil {
						return nil, nil, err
					}
					continue
				}
				ensure(uuid).SeenInUsedUUID = true
			}
			ids, err := m.displayHistoryIdentities(path, eventTime, mappings, ensure, stats, fn)
			if err != nil {
				return nil, nil, err
			}
			identities = append(identities, ids...)
		}
	}

	for _, set := range sets {
		if err := m.addDisplayHistorySetDisplays(path, eventTime, set, ensure, stats, fn); err != nil {
			return nil, nil, err
		}
	}
	return displays, identities, nil
}

func (m connectedDevicesModule) addDisplayHistorySetDisplays(path string, eventTime time.Time, set displayHistorySet, ensure func(string) *displayHistoryDisplay, stats *connectedDevicesStats, fn func(types.Record) error) error {
	for cfgIdx, cfg := range set.Configs {
		cfgMap, _ := cfg.(map[string]any)
		rawDisplays, err := anySlice(cfgMap["DisplayConfig"])
		if err != nil {
			if e := m.malformed(path, fmt.Sprintf("display_history.%s.Configs[%d].DisplayConfig", set.Name, cfgIdx), cfgMap["DisplayConfig"], eventTime, stats, fn); e != nil {
				return e
			}
			continue
		}
		if err := m.addDisplayHistoryConfigDisplays(path, eventTime, set.Name, cfgIdx, rawDisplays, ensure, stats, fn); err != nil {
			return err
		}
	}
	return nil
}

func (m connectedDevicesModule) addDisplayHistoryConfigDisplays(path string, eventTime time.Time, setName string, cfgIdx int, rawDisplays []any, ensure func(string) *displayHistoryDisplay, stats *connectedDevicesStats, fn func(types.Record) error) error {
	for dispIdx, rawDisplay := range rawDisplays {
		displayMap, ok := rawDisplay.(map[string]any)
		if !ok {
			if err := m.malformed(path, fmt.Sprintf("display_history.%s.Configs[%d].DisplayConfig[%d]", setName, cfgIdx, dispIdx), rawDisplay, eventTime, stats, fn); err != nil {
				return err
			}
			continue
		}
		uuid, _ := displayMap["UUID"].(string)
		if uuid == "" {
			if err := m.malformed(path, fmt.Sprintf("display_history.%s.Configs[%d].DisplayConfig[%d].UUID", setName, cfgIdx, dispIdx), displayMap["UUID"], eventTime, stats, fn); err != nil {
				return err
			}
			continue
		}
		d := ensure(uuid)
		d.ConfigCount++
		d.Sets[setName] = struct{}{}
		if master, _ := displayMap["MasterUUID"].(string); master != "" {
			ensure(master).Sets[setName] = struct{}{}
		}
	}
	return nil
}

func (m connectedDevicesModule) displayHistoryIdentities(path string, eventTime time.Time, mappings map[string]any, ensure func(string) *displayHistoryDisplay, stats *connectedDevicesStats, fn func(types.Record) error) ([]displayHistoryIdentity, error) {
	raw, ok := mappings["UUIDEntryMap"]
	if !ok {
		return nil, nil
	}
	entryMap, ok := raw.(map[string]any)
	if !ok {
		if err := m.malformed(path, "display_history.DisplayUUIDMappings_v3.UUIDEntryMap", raw, eventTime, stats, fn); err != nil {
			return nil, err
		}
		return nil, nil
	}
	var identities []displayHistoryIdentity
	for _, key := range sortedKeys(entryMap) {
		list, err := anySlice(entryMap[key])
		if err != nil {
			if e := m.malformed(path, "display_history.DisplayUUIDMappings_v3.UUIDEntryMap."+key, entryMap[key], eventTime, stats, fn); e != nil {
				return nil, e
			}
			continue
		}
		for i, rawTuple := range list {
			tuple, err := anySlice(rawTuple)
			if err != nil || len(tuple) < 2 {
				if e := m.malformed(path, fmt.Sprintf("display_history.DisplayUUIDMappings_v3.UUIDEntryMap.%s[%d]", key, i), rawTuple, eventTime, stats, fn); e != nil {
					return nil, e
				}
				continue
			}
			identity, _ := tuple[0].(string)
			uuid, _ := tuple[1].(string)
			if uuid == "" {
				if e := m.malformed(path, fmt.Sprintf("display_history.DisplayUUIDMappings_v3.UUIDEntryMap.%s[%d].uuid", key, i), rawTuple, eventTime, stats, fn); e != nil {
					return nil, e
				}
				continue
			}
			if identity != "" {
				ensure(uuid).Identity = identity
			}
			identities = append(identities, displayHistoryIdentity{EntryKey: key, Tuple: tuple, Identity: identity, UUID: uuid})
		}
	}
	return identities, nil
}

func displayHistoryDisplayRows(displays map[string]*displayHistoryDisplay) []map[string]any {
	keys := sortedKeys(displays)
	rows := make([]map[string]any, 0, len(keys))
	for _, uuid := range keys {
		d := displays[uuid]
		row := map[string]any{
			"display_uuid":       d.UUID,
			"seen_in_used_uuids": d.SeenInUsedUUID,
			"config_count":       d.ConfigCount,
			"sets":               sortedSet(d.Sets),
		}
		if d.Identity != "" {
			row["identity"] = d.Identity
			row["historical_external_candidate"] = true
		}
		rows = append(rows, row)
	}
	return rows
}

func sortedSet(set map[string]struct{}) []string {
	if len(set) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func displayHistoryMetadata(root map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range sortedKeys(root) {
		switch key {
		case "DisplayUUIDMappings_v3", "DisplayAnyUserSets", "DisplaySets":
			continue
		}
		out[key] = encodePayloadValue(root[key])
	}
	return out
}

func displayHistoryConfigRecord(setName string, index int, cfg any, inventory map[string]*displayHistoryDisplay) map[string]any {
	data := map[string]any{
		"record_kind":   "display_history_config",
		"set_name":      setName,
		"config_index":  index,
		"config_fields": encodePayloadValue(cfg),
	}
	cfgMap, ok := cfg.(map[string]any)
	if !ok {
		return data
	}
	promoteAny(cfgMap, "ConfigVersion", data, "config_version")
	promoteAny(cfgMap, "DefaultConfigVersion", data, "default_config_version")
	rawDisplays, err := anySlice(cfgMap["DisplayConfig"])
	if err != nil {
		return data
	}
	displays := make([]map[string]any, 0, len(rawDisplays))
	uuids := make([]string, 0, len(rawDisplays))
	externalCandidateUUIDs := make([]string, 0, len(rawDisplays))
	for _, rawDisplay := range rawDisplays {
		displayMap, ok := rawDisplay.(map[string]any)
		if !ok {
			continue
		}
		uuid, _ := displayMap["UUID"].(string)
		if uuid != "" {
			uuids = append(uuids, uuid)
		}
		row := map[string]any{}
		promoteAny(displayMap, "UUID", row, "display_uuid")
		if inv := inventory[uuid]; inv != nil && inv.Identity != "" {
			row["identity"] = inv.Identity
			row["historical_external_candidate"] = true
			externalCandidateUUIDs = append(externalCandidateUUIDs, uuid)
		}
		promoteAny(displayMap, "MasterUUID", row, "master_uuid")
		promoteAny(displayMap, "Rotation", row, "rotation")
		promoteAny(displayMap, "CurrentInfo", row, "current_info")
		promoteAny(displayMap, "UnmirrorInfo", row, "unmirror_info")
		displays = append(displays, row)
	}
	data["display_count"] = len(displays)
	data["display_uuids"] = uuids
	data["displays"] = displays
	if len(externalCandidateUUIDs) > 0 {
		data["contains_external_candidate"] = true
		data["external_candidate_display_uuids"] = externalCandidateUUIDs
		data["physical_external"] = true
	}
	return data
}

// emitSizedHistoryRecord emits one display-history record. file is the file
// metadata object of the plist; an error record that replaces data keeps it.
func (m connectedDevicesModule) emitSizedHistoryRecord(at, eventTime time.Time, path string, file map[string]any, data map[string]any, stats *connectedDevicesStats, fn func(types.Record) error) error {
	rec := m.historyRecord(at, eventTime, path, data)
	encoded, err := rec.JSONLine()
	if err != nil {
		fields := boundedHistoryFallbackErrorFields(data, 0)
		fields["file"] = file
		return m.itemErrorWithData(path, fmt.Errorf("encoding %s record: %w", data["record_kind"], err), at, stats, fn, fields)
	}
	if len(encoded) <= maxRecordEncodedBytes {
		if err := fn(rec); err != nil {
			return err
		}
		stats.displayHistory++
		return nil
	}

	rec.Data = boundedHistoryRecordData(data, len(encoded))
	boundedEncoded, boundedErr := rec.JSONLine()
	if boundedErr != nil {
		fields := boundedHistoryFallbackErrorFields(data, len(encoded))
		fields["file"] = file
		return m.itemErrorWithData(path, fmt.Errorf("encoding bounded %s record: %w", data["record_kind"], boundedErr), at, stats, fn, fields)
	}
	if len(boundedEncoded) > maxRecordEncodedBytes {
		fields := boundedHistoryFallbackErrorFields(data, len(encoded))
		fields["file"] = file
		return m.itemErrorWithData(path, fmt.Errorf("encoded bounded %s record remains %d bytes, above %d byte record cap", data["record_kind"], len(boundedEncoded), maxRecordEncodedBytes), at, stats, fn, fields)
	}
	if err := fn(rec); err != nil {
		return err
	}
	stats.displayHistory++
	return nil
}

func boundedHistoryRecordData(data map[string]any, originalBytes int) map[string]any {
	out := make(map[string]any, len(data)+8)
	partial := false
	for k, v := range data {
		if !addBoundedJSONValue(out, k, v) {
			partial = true
		}
	}
	if partial {
		out["evidence_partial"] = true
	}
	out["record_original_bytes"] = originalBytes
	return out
}

func boundedHistoryFallbackErrorFields(data map[string]any, originalBytes int) map[string]any {
	fields := map[string]any{}
	if kind, ok := data["record_kind"]; ok {
		fields["dropped_record_kind"] = kind
	}
	if originalBytes > 0 {
		fields["record_original_bytes"] = originalBytes
	}
	addJSONPreview(fields, "dropped_history_record", data)
	return fields
}

// addBoundedJSONValue copies v into dst, or a bounded preview when its JSON
// encoding exceeds the raw diagnostic excerpt. kept is true when v is stored
// in full, and false when a preview or a <key>_encode_error replaced it.
func addBoundedJSONValue(dst map[string]any, key string, v any) (kept bool) {
	encoded := encodePayloadValue(v)
	preview, err := jsonPreviewFor(encoded)
	if err != nil {
		dst[key+"_encode_error"] = err.Error()
		return false
	}
	if preview.length > maxInlineErrorRawBytes {
		addJSONPreviewResult(dst, key, preview)
		dst[key+"_truncated"] = true
		return false
	}
	dst[key] = encoded
	return true
}

// historyRecord builds a display-history record whose event_time is the source
// plist's mtime.
func (connectedDevicesModule) historyRecord(collectedAt, eventTime time.Time, source string, data map[string]any) types.Record {
	physicalExternal, _ := data["physical_external"].(bool)
	pluggedExternal, _ := data["plugged_external"].(bool)
	classifyRecord(data, evidenceScopeHistorical, connectionScopeHistorical, physicalExternal, pluggedExternal)
	return newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", collectedAt, eventTime,
		"windowserver display-history plist mtime", source, cachedHostname(), "", data)
}

func (m connectedDevicesModule) collectAudio(ctx context.Context, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	elements, ok, err := m.systemProfilerArray(ctx, spAudioType, at, stats, fn)
	if !ok {
		return err
	}
	src := "system_profiler -json " + spAudioType
	for _, raw := range elements {
		el, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(src, "audio.element", raw, at, stats, fn); err != nil {
				return err
			}
			continue
		}
		items, itemsErr := anySlice(el["_items"])
		if itemsErr != nil {
			if err := m.malformed(src, "audio._items", el["_items"], at, stats, fn); err != nil {
				return err
			}
		}
		if len(items) == 0 {
			name, _ := el["_name"].(string)
			data := map[string]any{"device_name": name, "device_fields": encodePayloadValue(el)}
			promoteString(el, "coreaudio_device_transport", data, "transport")
			promoteString(el, "coreaudio_device_manufacturer", data, "manufacturer")
			if err := m.emitAudioDevice(src, at, el, data, stats, fn); err != nil {
				return err
			}
			continue
		}
		// Carry the parent group context (its _name and any non-_items keys) on
		// every child device so no group-level field is lost.
		groupName, _ := el["_name"].(string)
		groupFields := encodeFieldsExcept(el, "_items")
		for _, d := range items {
			dev, ok := d.(map[string]any)
			if !ok {
				if err := m.malformed(src, "audio.device_entry", d, at, stats, fn); err != nil {
					return err
				}
				continue
			}
			name, _ := dev["_name"].(string)
			data := map[string]any{
				"device_name":   name,
				"device_fields": encodePayloadValue(dev),
				"group_name":    groupName,
				"group_fields":  groupFields,
			}
			promoteString(dev, "coreaudio_device_transport", data, "transport")
			promoteString(dev, "coreaudio_device_manufacturer", data, "manufacturer")
			if err := m.emitAudioDevice(src, at, dev, data, stats, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m connectedDevicesModule) emitAudioDevice(src string, at time.Time, raw map[string]any, data map[string]any, stats *connectedDevicesStats, fn func(types.Record) error) error {
	connectionScope, physicalExternal, pluggedExternal := classifyAudioSource(raw)
	classifyRecord(data, evidenceScopeCurrent, connectionScope, physicalExternal, pluggedExternal)
	if !pluggedExternal {
		stats.audioFiltered++
		stats.audioFilteredByScope[connectionScope]++
		data["filter_reason"] = "non_plugged_audio_device"
		if err := fn(m.item("audio_device_filtered", src, at, data)); err != nil {
			return err
		}
		return nil
	}
	if err := fn(m.item("audio_device", src, at, data)); err != nil {
		return err
	}
	stats.audioDevices++
	return nil
}

func (m connectedDevicesModule) collectThunderbolt(ctx context.Context, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	buses, ok, err := m.systemProfilerArray(ctx, spThunderboltType, at, stats, fn)
	if !ok {
		return err
	}
	src := "system_profiler -json " + spThunderboltType
	for _, raw := range buses {
		bus, ok := raw.(map[string]any)
		if !ok {
			if err := m.malformed(src, "thunderbolt.bus_entry", raw, at, stats, fn); err != nil {
				return err
			}
			continue
		}
		name, _ := bus["_name"].(string)
		data := map[string]any{"bus_name": name, "bus_fields": encodePayloadValue(bus)}
		promoteString(bus, "vendor_name_key", data, "vendor_name")
		promoteString(bus, "device_name_key", data, "device_name")
		promoteString(bus, "domain_uuid_key", data, "domain_uuid")
		classifyRecord(data, evidenceScopeCurrent, connectionScopeBusController, false, false)
		if err := fn(m.item("thunderbolt_bus", src, at, data)); err != nil {
			return err
		}
		stats.thunderboltBus++
	}
	return nil
}

func (m connectedDevicesModule) collectUSB(ctx context.Context, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	out, stderr, runErr := m.runIoreg(ctx, ioregTimeout)
	stats.recordCommandStderr("ioreg", "", connectedDevicesIoregPath, stderr, runErr)
	var entries []map[string]any
	if decodeErr := plist.NewDecoder(bytes.NewReader(out)).Decode(&entries); decodeErr != nil {
		return m.commandFailure(ctx, "ioreg", "", runErr, decodeErr, out, at, stats, fn)
	}
	if runErr != nil && !collection.CancelledFailure(ctx, runErr) {
		// The command failed but printed output that decodes (R2).
		stats.st.SourceError("ioreg", "run: "+runErr.Error())
	}
	for _, entry := range entries {
		if err := m.emitUSBEntry(entry, at, stats, fn); err != nil {
			return err
		}
	}
	return nil
}

func (m connectedDevicesModule) emitUSBEntry(entry map[string]any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	name, _ := entry["IORegistryEntryName"].(string)
	data, interfaceErr := usbDeviceData(entry, name)
	if interfaceErr != nil {
		if err := m.malformed(usbSource, "usb_device.IORegistryEntryChildren", entry["IORegistryEntryChildren"], at, stats, fn); err != nil {
			return err
		}
	}
	parentID := usbParentIdentity(name, data)
	rec := m.item("usb_device", usbSource, at, data)
	encoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(usbSource, fmt.Errorf("encoding usb record %q: %w", name, err), at, stats, fn)
	}
	if len(encoded) > maxRecordEncodedBytes {
		return m.emitOversizedUSBEntry(name, rec, data, parentID, len(encoded), at, stats, fn)
	}
	return emitUSBRecord(rec, stats, fn)
}

func usbDeviceData(entry map[string]any, name string) (map[string]any, error) {
	data := map[string]any{"device_name": name, "device_fields": encodePayloadValue(entry)}
	promoteAny(entry, "USB Vendor Name", data, "vendor_name")
	promoteAny(entry, "USB Product Name", data, "product_name")
	promoteAny(entry, "USB Serial Number", data, "serial_number")
	promoteAny(entry, "idVendor", data, "id_vendor")
	promoteAny(entry, "idProduct", data, "id_product")
	promoteUSBNormalized(entry, data)
	interfaceErr := promoteUSBInterfaces(entry, data)
	classifyRecord(data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	return data, interfaceErr
}

func (m connectedDevicesModule) emitOversizedUSBEntry(name string, rec types.Record, data, parentID map[string]any, originalBytes int, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	splitBytes, ok, err := m.splitOversizedUSBEntry(name, &rec, data, parentID, originalBytes, at, stats, fn)
	if err != nil || !ok {
		return err
	}
	if splitBytes > maxRecordEncodedBytes {
		return m.emitBoundedUSBEntry(rec, data, parentID, originalBytes, splitBytes, at, stats, fn)
	}
	if data["device_fields_split"] == true {
		log.Debug().
			Str("device", name).
			Int("original_bytes", originalBytes).
			Int("split_bytes", splitBytes).
			Msg("connected_devices: usb record over cap; split children/plugins into linked records")
	}
	return emitUSBRecord(rec, stats, fn)
}

func (m connectedDevicesModule) splitOversizedUSBEntry(name string, rec *types.Record, data, parentID map[string]any, originalBytes int, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) (int, bool, error) {
	splitBytes := originalBytes
	split, err := m.splitUSBKnownSubtrees(data, parentID, at, stats, fn)
	if err != nil {
		return splitBytes, false, err
	}
	if split {
		var ok bool
		splitBytes, ok, err = m.reencodeSplitUSBEntry(name, rec, data, originalBytes, "split", at, stats, fn)
		if err != nil || !ok {
			return splitBytes, ok, err
		}
	}
	if splitBytes <= maxRecordEncodedBytes {
		return splitBytes, true, nil
	}
	split, err = m.splitUSBRemainingFields(data, parentID, at, stats, fn)
	if err != nil {
		return splitBytes, false, err
	}
	if split {
		return m.reencodeSplitUSBEntry(name, rec, data, originalBytes, "dynamically split", at, stats, fn)
	}
	return splitBytes, true, nil
}

func (m connectedDevicesModule) reencodeSplitUSBEntry(name string, rec *types.Record, data map[string]any, originalBytes int, label string, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) (int, bool, error) {
	data["device_fields_original_bytes"] = originalBytes
	rec.Data = data
	encoded, err := rec.JSONLine()
	if err == nil {
		return len(encoded), true, nil
	}
	if e := m.itemError(usbSource, fmt.Errorf("encoding %s usb record %q: %w", label, name, err), at, stats, fn); e != nil {
		return 0, false, e
	}
	return 0, false, nil
}

func (m connectedDevicesModule) emitBoundedUSBEntry(rec types.Record, data, parentID map[string]any, originalBytes, splitBytes int, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	rec.Data = boundedUSBParentData(data, rec.Data["device_fields"], originalBytes, splitBytes)
	boundedEncoded, err := rec.JSONLine()
	if err != nil {
		return m.itemErrorWithData(usbSource, fmt.Errorf("encoding bounded usb record: %w", err), at, stats, fn, boundedUSBFallbackErrorFields(parentID, data, splitBytes))
	}
	if len(boundedEncoded) > maxRecordEncodedBytes {
		err := fmt.Errorf("encoded bounded usb record remains %d bytes, above %d byte record cap", len(boundedEncoded), maxRecordEncodedBytes)
		return m.itemErrorWithData(usbSource, err, at, stats, fn, boundedUSBFallbackErrorFields(parentID, data, splitBytes))
	}
	return emitUSBRecord(rec, stats, fn)
}

func emitUSBRecord(rec types.Record, stats *connectedDevicesStats, fn func(types.Record) error) error {
	if err := fn(rec); err != nil {
		return err
	}
	stats.usbDevices++
	return nil
}

type usbLinkedSubtree struct {
	key  string
	kind string
}

var usbLinkedSubtrees = []usbLinkedSubtree{
	{"IORegistryEntryChildren", "usb_device_children"},
	{"IOCFPlugInTypes", "usb_device_plugins"},
}

func usbParentIdentity(name string, data map[string]any) map[string]any {
	parentID := map[string]any{"device_name": name}
	for _, k := range []string{
		"serial_number", "vendor_name", "product_name", "id_vendor", "id_product",
		"serial", "vendor", "model", "vendor_id", "model_id", "usb_address", "usb_port",
	} {
		if v, ok := data[k]; ok {
			parentID[k] = v
		}
	}
	return parentID
}

func (m connectedDevicesModule) splitUSBKnownSubtrees(data, parentID map[string]any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) (bool, error) {
	verbatim, _ := data["device_fields"].(map[string]any) // encodePayloadValue copy; safe to mutate
	if verbatim == nil {
		return false, nil
	}
	var splitKeys []string
	for _, split := range usbLinkedSubtrees {
		sub, ok := verbatim[split.key]
		if !ok {
			continue
		}
		linked := map[string]any{"parent": parentID, "subtree": split.key, split.key: sub}
		classifyRecord(linked, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
		if err := m.emitSizedUSBLinkedRecord(split.kind, split.key, linked, at, stats, fn); err != nil {
			return false, err
		}
		delete(verbatim, split.key)
		splitKeys = append(splitKeys, split.key)
	}
	if len(splitKeys) == 0 {
		return false, nil
	}
	data["device_fields_split"] = true
	data["device_fields_split_subtrees"] = splitKeys
	return true, nil
}

func (m connectedDevicesModule) splitUSBRemainingFields(data, parentID map[string]any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) (bool, error) {
	verbatim, _ := data["device_fields"].(map[string]any) // encodePayloadValue copy; safe to mutate
	if verbatim == nil {
		return false, nil
	}
	var splitKeys []string
	for _, key := range sortedKeys(verbatim) {
		value := verbatim[key]
		if err := m.emitSizedUSBFieldRecord(parentID, key, value, at, stats, fn); err != nil {
			return false, err
		}
		delete(verbatim, key)
		splitKeys = append(splitKeys, key)
		parentRec := m.item("usb_device", usbSource, at, data)
		encoded, err := parentRec.JSONLine()
		if err == nil && len(encoded) <= maxRecordEncodedBytes {
			break
		}
	}
	if len(splitKeys) == 0 {
		return false, nil
	}
	data["device_fields_split"] = true
	existing, _ := data["device_fields_split_subtrees"].([]string)
	data["device_fields_split_subtrees"] = append(existing, splitKeys...)
	return true, nil
}

func boundedUSBParentData(data map[string]any, deviceFields any, originalBytes, splitBytes int) map[string]any {
	out := make(map[string]any, len(data)+8)
	for k, v := range data {
		if k == "device_fields" {
			continue
		}
		addBoundedRecordValue(out, k, v)
	}
	addJSONPreview(out, "device_fields", deviceFields)
	out["device_fields_truncated"] = true
	out["evidence_partial"] = true
	out["device_fields_split"] = true
	out["device_fields_original_bytes"] = originalBytes
	out["record_original_bytes"] = splitBytes
	return out
}

func boundedUSBFallbackErrorFields(parent map[string]any, data map[string]any, recordBytes int) map[string]any {
	fields := map[string]any{"record_original_bytes": recordBytes}
	fields["parent"] = boundedUSBParentIdentity(parent)
	addJSONPreview(fields, "dropped_usb_record", data)
	return fields
}

func (m connectedDevicesModule) emitSizedUSBLinkedRecord(kind, subtree string, data map[string]any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	rec := m.item(kind, usbSource, at, data)
	encoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(usbSource, fmt.Errorf("encoding %s record for subtree %q: %w", kind, subtree, err), at, stats, fn)
	}
	if len(encoded) > maxRecordEncodedBytes {
		parent, _ := data["parent"].(map[string]any)
		return m.emitOversizedUSBValue(kind, subtree, parent, data[subtree], len(encoded), at, stats, fn)
	}
	return fn(rec)
}

func (m connectedDevicesModule) emitSizedUSBFieldRecord(parent map[string]any, path string, value any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	data := map[string]any{
		"parent":      parent,
		"field_path":  path,
		"field_value": encodePayloadValue(value),
	}
	classifyRecord(data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	rec := m.item("usb_device_field", usbSource, at, data)
	encoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(usbSource, fmt.Errorf("encoding usb field record for path %q: %w", path, err), at, stats, fn)
	}
	if len(encoded) <= maxRecordEncodedBytes {
		return fn(rec)
	}
	return m.emitOversizedUSBValue("usb_device_field", path, parent, value, len(encoded), at, stats, fn)
}

func (m connectedDevicesModule) emitOversizedUSBValue(kind, path string, parent map[string]any, value any, originalRecordBytes int, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	switch v := value.(type) {
	case map[string]any:
		for _, key := range sortedKeys(v) {
			if err := m.emitSizedUSBFieldRecord(parent, joinUSBFieldPath(path, key), v[key], at, stats, fn); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for i, child := range v {
			if err := m.emitSizedUSBFieldRecord(parent, fmt.Sprintf("%s[%d]", path, i), child, at, stats, fn); err != nil {
				return err
			}
		}
		return nil
	case []map[string]any:
		for i, child := range v {
			if err := m.emitSizedUSBFieldRecord(parent, fmt.Sprintf("%s[%d]", path, i), child, at, stats, fn); err != nil {
				return err
			}
		}
		return nil
	default:
		return m.emitBoundedUSBScalarRecord(kind, path, parent, value, originalRecordBytes, at, stats, fn)
	}
}

func joinUSBFieldPath(parentPath, key string) string {
	if parentPath == "" {
		return key
	}
	return parentPath + "." + key
}

func (m connectedDevicesModule) emitBoundedUSBScalarRecord(kind, path string, parent map[string]any, value any, originalRecordBytes int, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	preview, err := jsonPreviewFor(encodePayloadValue(value))
	if err != nil {
		return m.itemError(usbSource, fmt.Errorf("encoding oversized usb value at path %q: %w", path, err), at, stats, fn)
	}
	boundedParent := boundedUSBParentIdentity(parent)
	data := map[string]any{
		"parent":                         boundedParent,
		"linked_record_original_bytes":   originalRecordBytes,
		"linked_record_original_too_big": true,
		"evidence_partial":               true,
	}
	if kind == "usb_device_field" {
		data["field_path"] = path
		data["field_value_truncated"] = true
		addJSONPreviewResult(data, "field_value", preview)
	} else {
		data["subtree"] = path
		data["subtree_truncated"] = true
		data["subtree_original_bytes"] = preview.length
		data["subtree_sha1"] = preview.sha1
		data["subtree_preview_b64"] = base64.StdEncoding.EncodeToString(preview.preview)
		data["subtree_preview_length"] = len(preview.preview)
		if preview.truncated {
			data["subtree_preview_truncated"] = true
		}
	}
	classifyRecord(data, evidenceScopeCurrent, connectionScopePluggedExternal, true, true)
	rec := m.item(kind, usbSource, at, data)
	encoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(usbSource, fmt.Errorf("encoding bounded %s record for path %q: %w", kind, path, err), at, stats, fn)
	}
	if len(encoded) > maxRecordEncodedBytes {
		return m.itemErrorWithData(usbSource, fmt.Errorf("encoded bounded %s record for path %q is %d bytes, above %d byte record cap", kind, path, len(encoded), maxRecordEncodedBytes), at, stats, fn, boundedUSBValueFallbackErrorFields(parent, kind, path, preview, originalRecordBytes))
	}
	return fn(rec)
}

func boundedUSBValueFallbackErrorFields(parent map[string]any, kind, path string, preview jsonPreviewResult, recordBytes int) map[string]any {
	fields := map[string]any{
		"parent":                       boundedUSBParentIdentity(parent),
		"dropped_record_kind":          kind,
		"field_path":                   path,
		"linked_record_original_bytes": recordBytes,
	}
	addJSONPreviewResult(fields, "dropped_usb_value", preview)
	return fields
}

func boundedUSBParentIdentity(parent map[string]any) map[string]any {
	out := make(map[string]any, len(parent))
	for k, v := range parent {
		addBoundedRecordValue(out, k, v)
	}
	return out
}

// collectDeviceLog consumes the module's pre-registered shared Unified Log
// queue. The provider routes device candidates from a broad or combined
// source. This module keeps a stricter filter so framework churn and wireless
// discovery do not become connected-device evidence.
func (m connectedDevicesModule) collectDeviceLog(ctx context.Context, at time.Time, handle collection.UnifiedLogHandle, stats *connectedDevicesStats, fn func(types.Record) error) error {
	stats.deviceLogQuery = handle.Query()
	src := deviceLogSourceForQuery(stats.deviceLogQuery)
	var callbackErr error
	summary, consumeErr := handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
		stats.deviceLogLines++
		if err := m.handleDeviceLogItem(src, stats.deviceLogQuery.Scope, item, at, stats, fn); err != nil {
			callbackErr = err
			return err
		}
		return nil
	})
	stats.deviceLogSummary = summary
	// Consume returns a zero summary with every error; it is not a count.
	stats.deviceLogSummarySet = consumeErr == nil
	// Reconcile the local item count with the provider's terminal routed count.
	if summary.RoutedLines > stats.deviceLogLines {
		stats.deviceLogLines = summary.RoutedLines
	}

	if callbackErr != nil {
		return callbackErr
	}
	if ctx.Err() != nil {
		return nil
	}
	if consumeErr != nil {
		// A handle error is this module's own source failure.
		return m.sourceFailure("unified_log", "", "consume", consumeErr, nil, nil, at, stats, fn)
	}
	failure := collection.UnifiedLogFailure(summary, nil)
	if failure == nil {
		return nil
	}
	// The shared provider reports its own failure to the scheduler, so the
	// module records it only in its status (OUT-7): AddUnifiedLogSummary
	// writes source_errors["unified_log"]. Routed evidence is kept.
	log.Debug().Err(failure).Str("source", src).
		Int("device_log_lines_read", stats.deviceLogLines).
		Int("device_log_events_emitted", stats.deviceLogEvents).
		Msg("connected_devices: shared Unified Log source failed")
	return nil
}

func (m connectedDevicesModule) handleDeviceLogItem(source string, scope collection.UnifiedLogInterest, item collection.UnifiedLogItem, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	switch item.Kind() {
	case collection.UnifiedLogItemMalformed:
		return m.malformedDeviceLogItem(source, item, at, stats, fn)
	case collection.UnifiedLogItemTrailer:
		if scope != collection.UnifiedLogInterestConnectedDevices {
			return nil
		}
		entry := item.Fields()
		if count, ok := deviceLogTrailerCount(entry); ok {
			return m.emitDeviceLogTrailer(source, entry, item.Raw(), count, at, stats, fn)
		}
		stats.deviceLogEventsReturned++
		stats.deviceLogEventsFiltered++
		return nil
	case collection.UnifiedLogItemEntry:
		// Continue below.
	default:
		return fmt.Errorf("unsupported shared Unified Log item kind %s", item.Kind())
	}

	entry := item.Fields()
	stats.deviceLogEventsReturned++
	family, reason, ok := connectedDeviceLogMatch(entry)
	if !ok {
		stats.deviceLogEventsFiltered++
		return nil
	}
	return m.emitDeviceLogEvent(source, entry, item.Raw(), family, reason, at, stats, fn)
}

func (m connectedDevicesModule) emitDeviceLogTrailer(source string, entry map[string]any, rawLine []byte, count int, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	stats.deviceLogTrailers++
	data := map[string]any{
		"record_kind":    "device_log_stream_trailer",
		"event_fields":   encodePayloadValue(entry),
		"reported_count": count,
	}
	classifyRecord(data, evidenceScopeRetainedLog, connectionScopeRetainedLog, false, false)
	rec := newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at,
		"log show stream trailer (collection time)", source, cachedHostname(), "", data)
	return m.emitSizedDeviceLogRecord(rec, rawLine, stats, fn)
}

func (m connectedDevicesModule) emitDeviceLogEvent(source string, entry map[string]any, rawLine []byte, family, reason string, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	eventTime, desc := deviceLogEventTime(entry, at)
	data := map[string]any{
		"record_kind":   "device_log_event",
		"device_family": family,
		"match_reason":  reason,
		"event_fields":  encodePayloadValue(entry),
	}
	classifyRecord(data, evidenceScopeRetainedLog, connectionScopeRetainedLog, false, false)
	promoteBoundedLogField(entry, "eventMessage", data, "message")
	promoteBoundedLogField(entry, "subsystem", data, "subsystem")
	promoteBoundedLogField(entry, "category", data, "category")
	promoteBoundedLogField(entry, "processImagePath", data, "process")
	promoteDisplayLogFields(entry, data)
	rec := newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, eventTime, desc, source, cachedHostname(), "", data)
	if err := m.emitSizedDeviceLogRecord(rec, rawLine, stats, fn); err != nil {
		return err
	}
	stats.deviceLogEvents++
	return nil
}

func (m connectedDevicesModule) emitSizedDeviceLogRecord(rec types.Record, rawLine []byte, stats *connectedDevicesStats, fn func(types.Record) error) error {
	encoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(rec.SourcePath, fmt.Errorf("encoding %s record: %w", rec.Data["record_kind"], err), rec.Collected, stats, fn)
	}
	if len(encoded) <= maxRecordEncodedBytes {
		return fn(rec)
	}

	data := make(map[string]any, len(rec.Data)+8)
	for k, v := range rec.Data {
		if k == "event_fields" {
			continue
		}
		data[k] = v
	}
	addRawPreview(data, "event_fields", rawLine)
	data["event_fields_truncated"] = true
	data["evidence_partial"] = true
	data["record_original_bytes"] = len(encoded)
	rec.Data = data

	truncatedEncoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(rec.SourcePath, fmt.Errorf("encoding truncated %s record: %w", rec.Data["record_kind"], err), rec.Collected, stats, fn)
	}
	if len(truncatedEncoded) > maxRecordEncodedBytes {
		return m.itemError(rec.SourcePath, fmt.Errorf("encoded truncated %s record is %d bytes, above %d byte record cap", rec.Data["record_kind"], len(truncatedEncoded), maxRecordEncodedBytes), rec.Collected, stats, fn)
	}
	return fn(rec)
}

func (m connectedDevicesModule) malformedDeviceLogItem(source string, item collection.UnifiedLogItem, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	log.Debug().Str("source", source).Str("context", "device_log.line").Str("got_type", "invalid_ndjson").Msg("connected_devices: malformed entry emitted")
	raw := item.Raw()
	data := map[string]any{
		"record_kind": "malformed_entry",
		"context":     "device_log.line",
		"got_type":    "invalid_ndjson",
		"parse_error": item.ParseError(),
	}
	if rawInfo := item.RawEvidence(); rawInfo.Truncated {
		// The provider kept a prefix. The complete line's length and SHA-1
		// come from the provider; the retained prefix has its own hash.
		// Only a cut line is partial evidence (R4).
		stats.malformedTruncated++
		data["evidence_partial"] = true
		data["raw_truncated"] = true
		data["raw_original_length"] = rawInfo.OriginalLength
		data["raw_sha1"] = rawInfo.OriginalSHA1
		data["raw_prefix_sha1"] = sha1Hex(raw)
	} else {
		stats.malformedEmitted++
		data["raw_original_length"] = len(raw)
		data["raw_sha1"] = sha1Hex(raw)
	}
	if len(stats.deviceLogQuery.Scopes) > 1 {
		// A combined focused source cannot classify a malformed line, so it
		// delivers the line to every focused consumer that is reading. The
		// line's device relevance is unknown.
		data["device_log_source_combined"] = true
	}
	classifyRecord(data, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)

	inline := make(map[string]any, len(data)+2)
	for k, v := range data {
		inline[k] = v
	}
	inline["raw_base64"] = base64.StdEncoding.EncodeToString(raw)
	if utf8.Valid(raw) {
		inline["raw"] = string(raw)
	}
	const desc = "malformed entry at collection time"
	rec := newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at, desc, source, cachedHostname(), "", inline)
	encoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(source, fmt.Errorf("encoding malformed_entry record: %w", err), at, stats, fn)
	}
	if len(encoded) <= maxRecordEncodedBytes {
		return fn(rec)
	}

	// The line does not fit one record: keep every retained byte in linked
	// chunks and leave the parent without the raw bytes.
	count := (len(raw) + deviceLogRawChunkBytes - 1) / deviceLogRawChunkBytes
	evidenceID := sha1Hex([]byte(fmt.Sprintf("%s|%s|%d|%s", source, at.Format(time.RFC3339Nano), stats.malformedEmitted+stats.malformedTruncated, sha1Hex(raw))))
	data["evidence_chunked"] = true
	data["evidence_id"] = evidenceID
	data["raw_chunk_count"] = count
	parent := newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at, desc, source, cachedHostname(), "", data)
	if err := fn(parent); err != nil {
		return err
	}
	for index := 0; index < count; index++ {
		start := index * deviceLogRawChunkBytes
		end := min(start+deviceLogRawChunkBytes, len(raw))
		chunk := map[string]any{
			"record_kind":      "evidence_chunk",
			"evidence_chunked": true,
			"evidence_id":      evidenceID,
			"raw_chunk_index":  index,
			"raw_chunk_count":  count,
			"raw_base64":       base64.StdEncoding.EncodeToString(raw[start:end]),
		}
		classifyRecord(chunk, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)
		if err := fn(newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at,
			"malformed entry chunk at collection time", source, cachedHostname(), "", chunk)); err != nil {
			return err
		}
	}
	return nil
}

func deviceLogTrailerCount(entry map[string]any) (int, bool) {
	finished, ok := anyInt(entry["finished"])
	if !ok || finished != 1 {
		return 0, false
	}
	count, ok := anyInt(entry["count"])
	if !ok {
		return 0, false
	}
	return count, true
}

func connectedDeviceLogMatch(entry map[string]any) (string, string, bool) {
	if logField(entry, "eventType") != "logEvent" {
		return "", "", false
	}

	msg := logField(entry, "eventMessage")
	subsystem := logField(entry, "subsystem")
	category := logField(entry, "category")
	process := logField(entry, "processImagePath")
	sender := logField(entry, "sender")
	senderImage := logField(entry, "senderImagePath")
	msgLower := strings.ToLower(msg)
	subLower := strings.ToLower(subsystem)
	catLower := strings.ToLower(category)
	procLower := strings.ToLower(process)
	senderLower := strings.ToLower(sender)
	senderImageLower := strings.ToLower(senderImage)
	searchLower := strings.Join([]string{msgLower, subLower, catLower, procLower, senderLower, senderImageLower}, " ")

	if isNoisyDeviceLogBucket(subLower, catLower, procLower, msgLower) {
		return "", "", false
	}
	if strings.Contains(msgLower, "current number of connected usbs") ||
		strings.Contains(msgLower, "desense detection") ||
		strings.Contains(msgLower, "supportsbackgroundaudio") ||
		strings.Contains(msgLower, "fusbprocesswindowstate") {
		return "", "", false
	}

	if strings.Contains(msgLower, "usb device") && hasLifecycleTerm(msgLower) {
		return "usb_thunderbolt", "USB device lifecycle message", true
	}
	if hasAny(searchLower, "iousb", "iothunderbolt", "thunderbolt", "usb4") && hasLifecycleTerm(searchLower) {
		return "usb_thunderbolt", "usb/thunderbolt lifecycle fields", true
	}
	if usbHIDLifecycle(searchLower) {
		return "usb_thunderbolt", "usb hid lifecycle fields", true
	}
	if audioDeviceLifecycle(searchLower) {
		return "audio", "audio device lifecycle fields", true
	}
	if displayHotplugLifecycle(msgLower, subLower, catLower, procLower, senderImageLower) {
		return "display", "display hotplug lifecycle fields", true
	}
	if displayConfigLifecycle(msgLower, subLower, catLower, procLower, senderImageLower) {
		return "display", "display configuration lifecycle fields", true
	}
	if displayConfigSaveLifecycle(msgLower, subLower, catLower, procLower, senderImageLower) {
		return "display", "display configuration save fields", true
	}
	if displayIdentityLifecycle(msgLower, subLower, catLower, procLower, senderImageLower) {
		return "display", "display identity fields", true
	}
	if hasAny(searchLower, "displayport", "hdmi", "edid", "external display", "iodisplay") && hasLifecycleTerm(searchLower) {
		return "display", "display lifecycle fields", true
	}

	return "", "", false
}

func isNoisyDeviceLogBucket(subsystem, category, process, message string) bool {
	switch {
	case strings.Contains(process, "/usr/bin/log"):
		return true
	case strings.Contains(process, "/runningboardd") || subsystem == "com.apple.runningboard":
		return true
	case strings.HasPrefix(subsystem, "com.apple.webkit"):
		return true
	case subsystem == "com.apple.corebrightness.cbdisplaymoduleskl.1":
		return true
	case subsystem == "com.apple.displayservicesclient":
		return true
	case subsystem == "com.apple.powerd" && category == "displaystate":
		return true
	case subsystem == "com.apple.coremedia":
		return true
	case (subsystem == "com.apple.coreaudio" || subsystem == "com.apple.audio.asdt") && !audioDeviceLifecycle(message):
		return true
	case subsystem == "com.apple.bluetooth":
		return true
	case subsystem == "com.apple.duetactivityscheduler" || subsystem == "com.apple.backgroundsystemtasks":
		return true
	case strings.HasPrefix(subsystem, "com.sentinelone."):
		return true
	case subsystem == "com.apple.hearing":
		return true
	}
	return false
}

func audioDeviceLifecycle(message string) bool {
	if hasAny(message, "bluetooth", "btdevice", "cbdevice", "airplay", "wireless", "unifiedaudiodevice") {
		return false
	}
	if !hasLifecycleTerm(message) {
		return false
	}
	if !hasAny(message, "audio", "applehda", "ioaudio") {
		return false
	}
	return hasAny(message,
		"applehda",
		"ioaudio",
		"usb audio",
		"usb",
		"hdmi",
		"displayport",
		"display audio",
		"external audio",
		"external display")
}

func usbHIDLifecycle(message string) bool {
	if hasAny(message, "transport:bluetooth", "transport: bluetooth", "bluetooth") {
		return false
	}
	if !hasAny(message, "iohidservice", "transport:usb", "transport: usb") {
		return false
	}
	return hasAny(message, "service added", "service removed", "service terminated", "service matched")
}

func displayHotplugLifecycle(message, subsystem, category, process, senderImage string) bool {
	if !displayLogContext(subsystem, category, process, senderImage) {
		return false
	}
	return hasAny(message, "display:hotplug", "hot plug")
}

func displayConfigLifecycle(message, subsystem, category, process, senderImage string) bool {
	if !displayLogContext(subsystem, category, process, senderImage) {
		return false
	}
	return strings.Contains(message, "display:config") && hasLifecycleTerm(message)
}

func displayConfigSaveLifecycle(message, subsystem, category, process, senderImage string) bool {
	if !displayLogContext(subsystem, category, process, senderImage) {
		return false
	}
	return displayConfigSavePattern.MatchString(message)
}

func displayIdentityLifecycle(message, subsystem, category, process, senderImage string) bool {
	if !displayLogContext(subsystem, category, process, senderImage) {
		return false
	}
	if displayPersistPattern.MatchString(message) {
		return true
	}
	return strings.Contains(message, "generating modes for display") &&
		hasAny(message, "external-", "external display")
}

func displayLogContext(subsystem, category, process, senderImage string) bool {
	return subsystem == "com.apple.skylight" ||
		category == "display" ||
		category == "windowserver" ||
		strings.Contains(process, "/windowserver") ||
		strings.Contains(senderImage, "/skylight") ||
		strings.Contains(senderImage, "/quartzcore")
}

func hasLifecycleTerm(s string) bool {
	return hasAny(s,
		" connected",
		" disconnected",
		"deviceconnected:",
		"device connected",
		"device disconnected",
		"connecting device",
		"disconnecting device",
		" attached",
		" detached",
		"device attached",
		"device detached",
		"attach event",
		"detach event",
		"added",
		"removed",
		"matched",
		"terminated",
		"device found",
		"monitor device found",
		"pairing",
		"unpair",
		"enumerate",
		"enumerated",
		"enumerating",
		"enumeration")
}

func hasAny(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func logField(entry map[string]any, key string) string {
	if v, ok := entry[key].(string); ok {
		return v
	}
	return ""
}

// deviceLogEventTime extracts a log entry's own timestamp, falling back to a
// labeled collection time when absent/unparseable.
func deviceLogEventTime(entry map[string]any, at time.Time) (time.Time, string) {
	ts, _ := entry["timestamp"].(string)
	for _, layout := range []string{"2006-01-02 15:04:05.000000-0700", "2006-01-02 15:04:05-0700", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.UTC(), "unified log entry timestamp"
		}
	}
	return at, "collection_time (log timestamp unknown)"
}

// --- record helpers ----------------------------------------------------------

func classifyRecord(data map[string]any, evidenceScope, connectionScope string, physicalExternal, pluggedExternal bool) {
	data["evidence_scope"] = evidenceScope
	data["connection_scope"] = connectionScope
	data["physical_external"] = physicalExternal
	data["plugged_external"] = pluggedExternal
}

func classifyDisplaySource(src map[string]any) (string, bool, bool) {
	name := lowerScalar(src["_name"])
	displayType := lowerScalar(src["spdisplays_display_type"])
	connectionType := lowerScalar(src["spdisplays_connection_type"])
	if hasAny(name, "airplay", "sidecar", "wireless") || hasAny(displayType, "airplay", "sidecar", "wireless") || hasAny(connectionType, "airplay", "sidecar", "wireless") {
		return connectionScopeWirelessExternal, true, false
	}
	if hasAny(name, "virtual") || hasAny(displayType, "virtual") || hasAny(connectionType, "virtual") {
		return connectionScopeVirtual, false, false
	}
	if hasAny(name, "color lcd", "built-in") || hasAny(displayType, "built", "internal") || hasAny(connectionType, "built", "internal") {
		return connectionScopeBuiltIn, false, false
	}
	if displayType != "" || connectionType != "" || hasDisplayIdentity(src) || isValue(src["spdisplays_online"], "spdisplays_yes") {
		return connectionScopePluggedExternal, true, true
	}
	return connectionScopeUnknown, false, false
}

func hasDisplayIdentity(src map[string]any) bool {
	for _, key := range []string{"_spdisplays_display-serial-number", "_spdisplays_display-product-id", "_spdisplays_display-vendor-id"} {
		if _, ok := scalarString(src[key]); ok {
			return true
		}
	}
	return false
}

func classifyAudioSource(src map[string]any) (string, bool, bool) {
	transport := lowerScalar(src["coreaudio_device_transport"])
	switch {
	case strings.Contains(transport, "virtual"):
		return connectionScopeVirtual, false, false
	case strings.Contains(transport, "bluetooth"):
		return connectionScopeWirelessExternal, true, false
	case strings.Contains(transport, "built"):
		return connectionScopeBuiltIn, false, false
	case hasAny(transport, "usb", "displayport", "hdmi"):
		return connectionScopePluggedExternal, true, true
	case transport != "":
		return connectionScopeUnknown, false, false
	default:
		return connectionScopeUnknown, false, false
	}
}

func lowerScalar(v any) string {
	s, ok := scalarString(v)
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func (connectedDevicesModule) item(kind, source string, at time.Time, data map[string]any) types.Record {
	data["record_kind"] = kind
	return newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at,
		"collection_time (live system state)", source, cachedHostname(), "", data)
}

// malformed emits a diagnostic record for a present-but-unexpected entry (wrong
// shape) so evidence is never silently dropped, and counts it. Follows the
// no-silent-loss invariant (cf. configuration_profiles' malformed records).
func (m connectedDevicesModule) malformed(source, context string, raw any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	gotType := fmt.Sprintf("%T", raw)
	log.Debug().Str("source", source).Str("context", context).Str("got_type", gotType).Msg("connected_devices: malformed entry emitted")
	data := map[string]any{
		"record_kind": "malformed_entry",
		"context":     context,
		"got_type":    gotType,
		"raw":         encodePayloadValue(raw),
	}
	classifyRecord(data, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)
	rec := newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at,
		"malformed entry at collection time", source, cachedHostname(), "", data)
	encoded, err := rec.JSONLine()
	if err == nil && len(encoded) <= maxRecordEncodedBytes {
		// The record keeps the complete raw value, so it is not partial
		// evidence (R4).
		stats.malformedEmitted++
		return fn(rec)
	}

	stats.malformedTruncated++
	delete(data, "raw")
	addJSONPreview(data, "raw", encodePayloadValue(raw))
	data["raw_truncated"] = true
	data["evidence_partial"] = true
	if err != nil {
		data["record_encode_error"] = err.Error()
	} else {
		data["record_original_bytes"] = len(encoded)
	}
	rec.Data = data
	truncatedEncoded, err := rec.JSONLine()
	if err != nil {
		return m.itemError(source, fmt.Errorf("encoding bounded malformed %s record: %w", context, err), at, stats, fn)
	}
	if len(truncatedEncoded) > maxRecordEncodedBytes {
		return m.itemError(source, fmt.Errorf("encoded bounded malformed %s record is %d bytes, above %d byte record cap", context, len(truncatedEncoded), maxRecordEncodedBytes), at, stats, fn)
	}
	return fn(rec)
}

const maxInlineErrorRawBytes = 64 << 10

// deviceLogRawChunkBytes is the raw-byte size of one evidence_chunk record.
const deviceLogRawChunkBytes = 192 << 10

// sourceFailure records one whole source that failed (R1) and returns nil so
// that the other sources still run. It returns an error only when the
// callback fails. When the module holds evidence of the source (raw output
// or file fields), it first emits a source_evidence record that keeps them,
// so no data is lost. Small raw outputs are kept inline as base64. A larger
// raw output keeps its length, its SHA-1 and a base64 prefix, and the record
// then has evidence_partial: true. Then st.SourceFailure writes
// source_errors[source] and the collection_error record.
func (connectedDevicesModule) sourceFailure(source, path, stage string, cause error, raw []byte, fields map[string]any, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	log.Debug().Err(cause).Str("source", source).Msg("connected_devices: source collection failed")
	if len(raw) > 0 || len(fields) > 0 {
		data := map[string]any{"record_kind": "source_evidence", "source": source}
		if stage != "" {
			data["stage"] = stage
		}
		for k, v := range fields {
			data[k] = encodePayloadValue(v)
		}
		classifyRecord(data, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)
		if len(raw) > 0 {
			data["raw_length"] = len(raw)
			data["raw_sha1"] = sha1Hex(raw)
			if len(raw) <= maxInlineErrorRawBytes {
				data["raw_b64"] = base64.StdEncoding.EncodeToString(raw)
			} else {
				data["raw_preview_b64"] = base64.StdEncoding.EncodeToString(raw[:maxInlineErrorRawBytes])
				data["raw_preview_length"] = maxInlineErrorRawBytes
				data["raw_inline_truncated"] = true
			}
		}
		if data["raw_inline_truncated"] == true {
			data["evidence_partial"] = true
		}
		if err := fn(newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at,
			"collection_time (source evidence)", cmp.Or(path, source), cachedHostname(), "", data)); err != nil {
			return err
		}
	}
	return stats.st.SourceFailure(source, path, stage, cause)
}

// itemError records one item that the module could not write (R2). It is
// not a whole source: the module emits an item_error record with the error
// text in encode_error and evidence_partial: true, counts it in
// encode_errors and adds a status issue. It returns nil so that the source
// continues, and an error only when the callback fails.
func (m connectedDevicesModule) itemError(source string, cause error, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error) error {
	return m.itemErrorWithData(source, cause, at, stats, fn, nil)
}

// itemErrorWithData is itemError with the bounded fields that describe the
// item, for example a preview of the record that did not fit.
func (connectedDevicesModule) itemErrorWithData(source string, cause error, at time.Time, stats *connectedDevicesStats, fn func(types.Record) error, fields map[string]any) error {
	log.Debug().Err(cause).Str("source", source).Msg("connected_devices: an item could not be written")
	stats.encodeErrors++
	stats.st.Issue(collection.Issue{Kind: "encode", Path: source, Error: cause.Error()})
	data := map[string]any{}
	for k, v := range fields {
		data[k] = encodePayloadValue(v)
	}
	data["record_kind"] = "item_error"
	data["encode_error"] = cause.Error()
	data["evidence_partial"] = true
	classifyRecord(data, evidenceScopeDiagnostic, connectionScopeDiagnostic, false, false)
	return fn(newRecord(connectedDevicesModuleName, connectedDevicesCategory, "kangal", at, at,
		"collection_time (item error)", source, cachedHostname(), "", data))
}

// addConnectedDevicesStatus writes the module counters, the home discovery
// outcome, the shared Unified Log summary and the failed sources to st.
func addConnectedDevicesStatus(st *collection.Status, stats *connectedDevicesStats) {
	addCommandStderr(st, stats)
	for counter, n := range map[string]int{
		"displays_emitted":            stats.displays,
		"display_adapters_emitted":    stats.adapters,
		"display_history_emitted":     stats.displayHistory,
		"audio_emitted":               stats.audioDevices,
		"audio_excluded":              stats.audioFiltered,
		"thunderbolt_emitted":         stats.thunderboltBus,
		"usb_emitted":                 stats.usbDevices,
		"device_log_events_emitted":   stats.deviceLogEvents,
		"lines_read_count":            stats.deviceLogLines,
		"events_returned_count":       stats.deviceLogEventsReturned,
		"events_excluded":             stats.deviceLogEventsFiltered,
		"trailers_emitted":            stats.deviceLogTrailers,
		"malformed_emitted":           stats.malformedEmitted,
		"malformed_truncated_skipped": stats.malformedTruncated,
		"encode_errors":               stats.encodeErrors,
	} {
		st.Add(counter, n)
	}
	st.Set("device_log_filter_version", deviceLogFilterVersion)
	st.Set("evidence_scope", evidenceScopeDiagnostic)
	st.Set("connection_scope", connectionScopeDiagnostic)
	st.Set("physical_external", false)
	st.Set("plugged_external", false)
	if len(stats.audioFilteredByScope) > 0 {
		st.Set("audio_excluded_by_scope", maps.Clone(stats.audioFilteredByScope))
	}

	// A home discovery failure already has its collection_error record
	// and its source_errors entry from st.SourceFailure, so
	// addHomeDiscovery gets only the other issues.
	if stats.homeDiscoveryRan {
		addHomeDiscovery(st, slices.DeleteFunc(slices.Clone(stats.homeIssues), func(issue dsclDiscoveryIssue) bool {
			return dsclFailureKinds[issue.Reason] != "" || issue.Reason == "users_dir_unreadable"
		}))
		st.Add("display_history_homes_excluded", stats.displayHistoryHomesSkipped)
	}

	query, summary := stats.deviceLogQuery, stats.deviceLogSummary
	if stats.deviceLogSummarySet {
		st.AddUnifiedLogSummary(query, summary)
	} else {
		// Consume returned an error, so the summary is not a count. The
		// query still tells the analyst what the module asked for.
		if query.Scope != 0 {
			st.Set("query_scope", query.Scope.String())
		}
		if query.Invocation != "" {
			st.Set("invocation", query.Invocation)
		}
	}
	if summary.Stderr != "" && summary.SourceEntries == 0 {
		st.Set("note", "No Unified Log entries were collected. The local log store can be inaccessible. Run as root or give the binary Full Disk Access.")
	}
	// A combined focused source shares its command with another interest.
	// Its source counters, like a broad source's, therefore describe the
	// whole command and not only device findings.
	if len(query.Scopes) > 1 {
		st.Set("device_log_source_combined", true)
	}
}

// promoteString copies a non-empty string field to the top level of data.
func promoteString(src map[string]any, srcKey string, dst map[string]any, dstKey string) {
	if v, ok := src[srcKey].(string); ok && v != "" {
		dst[dstKey] = v
	}
}

// promoteAny copies any present, non-nil field to the top level (encoded so
// nested []byte survives JSON).
func promoteAny(src map[string]any, srcKey string, dst map[string]any, dstKey string) {
	if v, ok := src[srcKey]; ok && v != nil {
		dst[dstKey] = encodePayloadValue(v)
	}
}

func promoteBoundedLogField(src map[string]any, srcKey string, dst map[string]any, dstKey string) {
	v, ok := src[srcKey]
	if !ok || v == nil {
		return
	}
	if s, ok := v.(string); ok && len(s) > maxInlineErrorRawBytes {
		addRawPreview(dst, dstKey, []byte(s))
		dst[dstKey+"_truncated"] = true
		return
	}
	dst[dstKey] = encodePayloadValue(v)
}

func promoteDisplayLogFields(src map[string]any, dst map[string]any) {
	message := logField(src, "eventMessage")
	if message == "" {
		return
	}

	if match := displayNumericHotplugPattern.FindStringSubmatch(message); match != nil {
		if displayID, ok := parseDecimalLogInt(match[1]); ok {
			dst["display_id"] = displayID
		}
		connected := match[2] == "1"
		dst["display_hotplug_connected"] = connected
		if connected {
			dst["display_hotplug_state"] = "in"
		} else {
			dst["display_hotplug_state"] = "out"
		}
		return
	}

	if match := displayHotplugStatePattern.FindStringSubmatch(message); match != nil {
		state := strings.ToLower(strings.TrimSpace(match[1]))
		if displayID, ok := parseDecimalLogInt(match[2]); ok {
			dst["display_id"] = displayID
		}
		if state != "" {
			dst["display_hotplug_state"] = state
			switch state {
			case "in":
				dst["display_hotplug_connected"] = true
			case "out":
				dst["display_hotplug_connected"] = false
			}
		}
		return
	}

	if match := displayPersistPattern.FindStringSubmatch(message); match != nil {
		promoteDisplayPersistFields(match, dst)
		return
	}

	if match := displayModePattern.FindStringSubmatch(message); match != nil {
		if displayID, ok := parseHexLogInt(match[1]); ok {
			dst["display_id"] = displayID
		}
		if slot := strings.TrimSpace(match[2]); slot != "" {
			dst["display_slot"] = slot
		}
		if name := strings.TrimSpace(match[3]); name != "" {
			dst["display_name"] = name
			dst["name"] = name
		}
		return
	}

	if strings.Contains(strings.ToLower(message), "display:config") && strings.Contains(strings.ToLower(message), "added") {
		dst["display_config_action"] = "added"
		return
	}

	if match := displayConfigRemovedPattern.FindStringSubmatch(message); match != nil {
		if displayID, ok := parseHexLogInt(match[1]); ok {
			dst["display_id"] = displayID
		}
		dst["display_config_action"] = "removed"
		return
	}

	if match := displayConfigSavePattern.FindStringSubmatch(message); match != nil {
		scope := strings.TrimSpace(match[1])
		if scope != "" {
			dst["display_config_save_scope"] = scope
			dst["display_config_saved"] = true
			dst["display_config_permanent_store"] = strings.Contains(strings.ToLower(scope), "permanent store")
		}
	}
}

func promoteDisplayPersistFields(match []string, dst map[string]any) {
	if len(match) < 7 {
		return
	}
	if vendorID, ok := normalizedLowerHex(match[1], 4); ok {
		dst["vendor_id"] = vendorID
	}
	if vendorInt, ok := parseHexLogInt(match[1]); ok {
		if code := eisaVendorCode(vendorInt); code != "" {
			dst["vendor_code"] = code
		}
	}
	if productID, ok := normalizedLowerHex(match[2], 4); ok {
		dst["product_id"] = productID
	}
	if serial, ok := normalizedLowerHex(match[3], 8); ok {
		dst["serial_number"] = serial
	}
	if year, ok := parseHexLogInt(match[4]); ok {
		dst["manufactured_year"] = year
	}
	if week, ok := parseHexLogInt(match[5]); ok {
		dst["manufactured_week"] = week
	}
	if persistFlags, ok := normalizedLowerHex(match[6], 4); ok {
		dst["display_persist_flags"] = persistFlags
	}
}

func parseDecimalLogInt(s string) (int, bool) {
	return parseLogInt(s, 10)
}

func parseHexLogInt(s string) (int, bool) {
	return parseLogInt(s, 16)
}

func parseLogInt(s string, base int) (int, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), base, 0)
	if err != nil || v < int64(math.MinInt) || v > int64(math.MaxInt) {
		return 0, false
	}
	return int(v), true
}

func normalizedLowerHex(s string, width int) (string, bool) {
	value, ok := parseHexLogInt(s)
	if !ok || value < 0 {
		return "", false
	}
	return fmt.Sprintf("%0*x", width, value), true
}

func eisaVendorCode(id int) string {
	if id <= 0 || id > 0x7fff {
		return ""
	}
	out := []byte{
		byte('A' + ((id >> 10) & 0x1f) - 1),
		byte('A' + ((id >> 5) & 0x1f) - 1),
		byte('A' + (id & 0x1f) - 1),
	}
	for _, ch := range out {
		if ch < 'A' || ch > 'Z' {
			return ""
		}
	}
	return string(out)
}

func addJSONPreview(dst map[string]any, prefix string, v any) {
	preview, err := jsonPreviewFor(v)
	if err != nil {
		dst[prefix+"_encode_error"] = err.Error()
		return
	}
	addJSONPreviewResult(dst, prefix, preview)
}

func addBoundedRecordValue(dst map[string]any, key string, v any) {
	if s, ok := v.(string); ok && len(s) > maxInlineErrorRawBytes {
		addRawPreview(dst, key, []byte(s))
		dst[key+"_truncated"] = true
		return
	}
	dst[key] = encodePayloadValue(v)
}

type jsonPreviewResult struct {
	length    int
	sha1      string
	preview   []byte
	truncated bool
}

type jsonPreviewWriter struct {
	hash       hash.Hash
	limit      int
	length     int
	preview    []byte
	pending    byte
	hasPending bool
}

func newJSONPreviewWriter(limit int) *jsonPreviewWriter {
	return &jsonPreviewWriter{hash: sha1.New(), limit: limit}
}

func (w *jsonPreviewWriter) Write(b []byte) (int, error) {
	n := len(b)
	if n == 0 {
		return 0, nil
	}
	if w.hasPending {
		w.writeFinalByte(w.pending)
		w.hasPending = false
	}
	if len(b) > 1 {
		w.writeBytes(b[:len(b)-1])
	}
	w.pending = b[len(b)-1]
	w.hasPending = true
	return n, nil
}

func (w *jsonPreviewWriter) finish(trimTrailingNewline bool) jsonPreviewResult {
	if w.hasPending {
		if !trimTrailingNewline || w.pending != '\n' {
			w.writeFinalByte(w.pending)
		}
		w.hasPending = false
	}
	return jsonPreviewResult{
		length:    w.length,
		sha1:      fmt.Sprintf("%x", w.hash.Sum(nil)),
		preview:   append([]byte(nil), w.preview...),
		truncated: w.length > len(w.preview),
	}
}

func (w *jsonPreviewWriter) writeFinalByte(b byte) {
	w.writeBytes([]byte{b})
}

func (w *jsonPreviewWriter) writeBytes(b []byte) {
	w.length += len(b)
	_, _ = w.hash.Write(b)
	if len(w.preview) >= w.limit {
		return
	}
	take := len(b)
	if len(w.preview)+take > w.limit {
		take = w.limit - len(w.preview)
	}
	w.preview = append(w.preview, b[:take]...)
}

func jsonPreviewFor(v any) (jsonPreviewResult, error) {
	w := newJSONPreviewWriter(maxInlineErrorRawBytes)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return jsonPreviewResult{}, err
	}
	return w.finish(true), nil
}

func addJSONPreviewResult(dst map[string]any, prefix string, preview jsonPreviewResult) {
	dst[prefix+"_length"] = preview.length
	dst[prefix+"_sha1"] = preview.sha1
	dst[prefix+"_preview_b64"] = base64.StdEncoding.EncodeToString(preview.preview)
	dst[prefix+"_preview_length"] = len(preview.preview)
	if preview.truncated {
		dst[prefix+"_preview_truncated"] = true
	}
}

func addRawPreview(dst map[string]any, prefix string, raw []byte) {
	dst[prefix+"_length"] = len(raw)
	dst[prefix+"_sha1"] = sha1Hex(raw)
	previewLen := len(raw)
	if previewLen > maxInlineErrorRawBytes {
		previewLen = maxInlineErrorRawBytes
	}
	dst[prefix+"_preview_b64"] = base64.StdEncoding.EncodeToString(raw[:previewLen])
	dst[prefix+"_preview_length"] = previewLen
	if previewLen < len(raw) {
		dst[prefix+"_preview_truncated"] = true
	}
}

func sha1Hex(raw []byte) string {
	sum := sha1.Sum(raw)
	return fmt.Sprintf("%x", sum)
}

func promoteDisplayNormalized(src map[string]any, dst map[string]any, name string) {
	if name != "" {
		dst["name"] = name
	}
	promoteScalarString(src, "_spdisplays_displayID", dst, "display_id")
	promoteScalarString(src, "_spdisplays_pixels", dst, "pixels")
	promoteScalarString(src, "spdisplays_display_type", dst, "display_type")
	promoteInt(src, "_spdisplays_display-week", dst, "manufactured_week")
	promoteInt(src, "_spdisplays_display-year", dst, "manufactured_year")

	if v, ok := displayFlag(src, "spdisplays_ambient_brightness_enabled", "spdisplays_yes"); ok {
		dst["ambient_brightness_enabled"] = v
	} else if v, ok := displayFlag(src, "spdisplays_ambient_brightness", "spdisplays_yes"); ok {
		dst["ambient_brightness_enabled"] = v
	}
	if v, ok := displayFlag(src, "spdisplays_main", "spdisplays_yes"); ok {
		dst["main"] = v
	}
	if v, ok := displayFlag(src, "spdisplays_mirror", "spdisplays_on"); ok {
		dst["mirror"] = v
	}
	if v, ok := displayFlag(src, "spdisplays_online", "spdisplays_yes"); ok {
		dst["online"] = v
	}
	if rotation, ok := displayRotation(src["spdisplays_rotation"]); ok {
		dst["rotation"] = rotation
	}
}

func promoteUSBNormalized(src map[string]any, dst map[string]any) {
	if vendor, ok := scalarString(src["USB Vendor Name"]); ok {
		dst["vendor"] = vendor
	}
	if model, ok := firstScalarString(src, "USB Product Name", "IORegistryEntryName"); ok {
		dst["model"] = model
	}
	if serial, ok := firstScalarString(src, "USB Serial Number", "iSerialNumber"); ok {
		dst["serial"] = serial
	}
	promoteInt(src, "USB Address", dst, "usb_address")
	promoteInt(src, "PortNum", dst, "usb_port")
	if vendorID, ok := usbHexID(src["idVendor"]); ok {
		dst["vendor_id"] = vendorID
	}
	if modelID, ok := usbHexID(src["idProduct"]); ok {
		dst["model_id"] = modelID
	}
	if version, ok := usbBCDVersion(src["bcdDevice"]); ok {
		dst["version"] = version
	}
	promoteUSBNumberString(src, "bDeviceClass", dst, "class")
	promoteUSBNumberString(src, "bDeviceSubClass", dst, "subclass")
	promoteUSBNumberString(src, "bDeviceProtocol", dst, "protocol")

	dst["removable"] = 1
	if nonRemovable, ok := src["non-removable"]; ok && isYes(nonRemovable) {
		dst["removable"] = 0
	}
}

// promoteUSBInterfaces summarizes immediate IOUSBHostInterface children. The
// full child tree remains in device_fields, including malformed or unknown
// values that this derived summary cannot normalize.
func promoteUSBInterfaces(src map[string]any, dst map[string]any) error {
	childrenValue, present := src["IORegistryEntryChildren"]
	if !present {
		return nil
	}
	children, err := anySlice(childrenValue)
	if err != nil {
		return fmt.Errorf("decode IORegistryEntryChildren: %w", err)
	}

	interfaces := make([]map[string]any, 0, len(children))
	for _, childValue := range children {
		child, ok := childValue.(map[string]any)
		if !ok || child["IOObjectClass"] != "IOUSBHostInterface" {
			continue
		}
		fields := map[string]any{}
		promoteUSBNumberString(child, "bInterfaceClass", fields, "class")
		promoteUSBNumberString(child, "bInterfaceSubClass", fields, "subclass")
		promoteUSBNumberString(child, "bInterfaceProtocol", fields, "protocol")
		interfaces = append(interfaces, fields)
	}
	if len(interfaces) == 0 {
		return nil
	}
	dst["interface_count"] = len(interfaces)
	dst["interface_classes"] = interfaces
	return nil
}

func promoteScalarString(src map[string]any, srcKey string, dst map[string]any, dstKey string) {
	if v, ok := scalarString(src[srcKey]); ok {
		dst[dstKey] = v
	}
}

func promoteInt(src map[string]any, srcKey string, dst map[string]any, dstKey string) {
	if v, ok := anyInt(src[srcKey]); ok {
		dst[dstKey] = v
	}
}

func promoteUSBNumberString(src map[string]any, srcKey string, dst map[string]any, dstKey string) {
	if v, ok := anyInt(src[srcKey]); ok {
		dst[dstKey] = strconv.Itoa(v & 0xff)
	}
}

func firstScalarString(src map[string]any, keys ...string) (string, bool) {
	for _, key := range keys {
		if v, ok := scalarString(src[key]); ok {
			return v, true
		}
	}
	return "", false
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, x != ""
	case json.Number:
		return x.String(), x.String() != ""
	default:
		if i, ok := anyInt(v); ok {
			return strconv.Itoa(i), true
		}
		return "", false
	}
}

func anyInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int8:
		return int(x), true
	case int16:
		return int(x), true
	case int32:
		return int(x), true
	case int64:
		return intFromInt64(x)
	case uint:
		return intFromUint64(uint64(x))
	case uint8:
		return int(x), true
	case uint16:
		return int(x), true
	case uint32:
		return intFromUint64(uint64(x))
	case uint64:
		return intFromUint64(x)
	case float32:
		return intFromFloat64(float64(x))
	case float64:
		return intFromFloat64(x)
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return intFromInt64(i)
		}
		if f, err := x.Float64(); err == nil {
			return intFromFloat64(f)
		}
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err == nil {
			return intFromInt64(i)
		}
	}
	return 0, false
}

func intFromInt64(v int64) (int, bool) {
	if v < int64(math.MinInt) || v > int64(math.MaxInt) {
		return 0, false
	}
	return int(v), true
}

func intFromUint64(v uint64) (int, bool) {
	if v > uint64(math.MaxInt) {
		return 0, false
	}
	return int(v), true
}

func intFromFloat64(v float64) (int, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < float64(math.MinInt) || v >= float64(math.MaxInt) {
		return 0, false
	}
	i := int(v)
	return i, float64(i) == v
}

func displayFlag(src map[string]any, key string, yesValue string) (int, bool) {
	v, ok := src[key]
	if !ok || v == nil {
		return 0, false
	}
	if isValue(v, yesValue) {
		return 1, true
	}
	return 0, true
}

func displayRotation(v any) (int, bool) {
	if rotation, ok := anyInt(v); ok {
		return rotation, true
	}
	s, ok := scalarString(v)
	if !ok {
		return 0, false
	}
	if s == "spdisplays_supported" {
		return 0, true
	}
	rotation, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return rotation, true
}

func usbHexID(v any) (string, bool) {
	id, ok := anyInt(v)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%04x", id&0xffff), true
}

func usbBCDVersion(v any) (string, bool) {
	bcd, ok := anyInt(v)
	if !ok {
		return "", false
	}
	lo := bcd & 0xff
	hi := (bcd >> 8) & 0xff
	major := (hi/16)*10 + hi%16
	minor := (lo/16)*10 + lo%16
	return fmt.Sprintf("%d.%d", major, minor), true
}

func isYes(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	default:
		return isValue(v, "yes")
	}
}

func isValue(v any, want string) bool {
	s, ok := scalarString(v)
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(s), want)
}
