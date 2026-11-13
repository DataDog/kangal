// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// connectionsModuleName is the registry name for the lsof-backed socket collector.
const connectionsModuleName = "network_connections"

const (
	lsofConnectionsSource = "/usr/sbin/lsof -nP -w -iTCP -iUDP -F0pcLuftanPT -T fqs"
	processPathSource     = "/usr/sbin/lsof -nP -w -a -p <pid-list> -d txt -F0pfn"
	connectionsTimeout    = 20 * time.Second
)

type processPathRunner func(context.Context, time.Duration, []int) (commandResult, error)

func runLsofSockets(ctx context.Context, timeout time.Duration) (commandResult, error) {
	return runCommand(ctx, timeout, "/usr/sbin/lsof", "-nP", "-w", "-iTCP", "-iUDP", "-F0pcLuftanPT", "-T", "fqs")
}

func runLsofPaths(ctx context.Context, timeout time.Duration, pids []int) (commandResult, error) {
	if len(pids) == 0 {
		return commandResult{}, nil
	}
	pidList := make([]string, 0, len(pids))
	for _, pid := range pids {
		pidList = append(pidList, strconv.Itoa(pid))
	}
	return runCommand(ctx, timeout, "/usr/sbin/lsof", "-nP", "-w", "-a", "-p", strings.Join(pidList, ","), "-d", "txt", "-F0pfn")
}

// connectionsModule collects the host socket table via lsof's tagged field
// output. lsof is libproc-backed on macOS, gives process attribution, and
// avoids the brittle, privilege-sensitive PCB table parsing required by
// netstat/sysctl. This is a passive live-state read, not traffic capture.
type connectionsModule struct {
	lsofRunner commandRunner
	pathRunner processPathRunner
}

func newConnectionsModule() connectionsModule {
	return connectionsModule{
		lsofRunner: runLsofSockets,
		pathRunner: runLsofPaths,
	}
}

func (m connectionsModule) runLsof(ctx context.Context) (commandResult, error) {
	if m.lsofRunner == nil {
		m.lsofRunner = runLsofSockets
	}
	return m.lsofRunner(ctx, connectionsTimeout)
}

func (m connectionsModule) runProcessPaths(ctx context.Context, pids []int) (commandResult, error) {
	if m.pathRunner == nil {
		m.pathRunner = runLsofPaths
	}
	return m.pathRunner(ctx, connectionsTimeout, pids)
}

func (connectionsModule) Name() string     { return connectionsModuleName }
func (connectionsModule) Category() string { return netCategory }

func (connectionsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }
func (connectionsModule) Description() string {
	return "Collect system-wide open TCP/UDP sockets via lsof: listening TCP ports, established TCP connections, bound UDP sockets, process ownership, endpoints, and TCP queue/state metadata."
}

var _ registry.Module = connectionsModule{}

func init() { registry.Register(newConnectionsModule()) }

type connectionsStats struct {
	sockets           int
	malformed         int
	processPaths      int
	processPathIssues []processPathParseIssue
	sourceErrors      map[string]string
	sourceWarnings    map[string]string
	sourceFailures    []error
}

func (m connectionsModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	hostname := cachedHostname()
	stats := &connectionsStats{}

	log.Debug().
		Str("hostname", hostname).
		Msg("network_connections: starting collection")

	result, err := m.runLsof(ctx)
	if result.stderr != "" {
		stats.addSourceWarning(lsofConnectionsSource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(lsofConnectionsSource, err)
	}
	if err := checkInterrupted(ctx, connectionsModuleName); err != nil {
		return stats.withSourceFailures(err)
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		log.Debug().Err(err).Str("source", lsofConnectionsSource).Msg("network_connections: source collection failed")
		record := newRecord(recordSpec{
			module:      connectionsModuleName,
			tool:        "kangal",
			collectedAt: collectedAt,
			eventTime:   collectedAt,
			eventDesc:   "collection status at collection time",
			sourcePath:  lsofConnectionsSource,
			hostname:    hostname,
			data:        map[string]any{"record_kind": "collection_error", "source": lsofConnectionsSource, "error": err.Error()},
		})
		if emitErr := fn(record); emitErr != nil {
			return errors.Join(
				fmt.Errorf("network_connections: source collection failed for %s: %w", lsofConnectionsSource, err),
				fmt.Errorf("network_connections: emit collection_error for %s: %w", lsofConnectionsSource, emitErr),
			)
		}
		if err := checkInterrupted(ctx, connectionsModuleName); err != nil {
			return stats.withSourceFailures(err)
		}
	} else {
		if err != nil {
			log.Debug().
				Err(err).
				Str("source", lsofConnectionsSource).
				Int("output_bytes", len(result.stdout)).
				Msg("network_connections: lsof errored but produced output; parsing anyway")
		}
		sockets := parseLsofSockets(result.stdout)
		processPaths, err := m.collectProcessPaths(ctx, stats, sockets)
		if err != nil {
			return stats.withSourceFailures(err)
		}
		if err := m.emitLsof(ctx, sockets, processPaths, collectedAt, hostname, stats, fn); err != nil {
			return stats.withSourceFailures(err)
		}
	}

	if err := checkInterrupted(ctx, connectionsModuleName); err != nil {
		return stats.withSourceFailures(err)
	}
	log.Debug().
		Int("sockets", stats.sockets).
		Int("malformed_records", stats.malformed).
		Int("process_paths", stats.processPaths).
		Int("source_errors", len(stats.sourceErrors)).
		Int("source_warnings", len(stats.sourceWarnings)).
		Msg("network_connections: finished collection")
	if err := fn(m.statusRecord(collectedAt, stats)); err != nil {
		return stats.withSourceFailures(fmt.Errorf("network_connections: emit collection_status: %w", err))
	}
	return stats.withSourceFailures(checkInterrupted(ctx, connectionsModuleName))
}

func (m connectionsModule) collectProcessPaths(ctx context.Context, stats *connectionsStats, sockets []lsofSocket) (map[int]processPathInfo, error) {
	pids := socketProcessIDs(sockets)
	if len(pids) == 0 {
		return nil, nil
	}
	result, err := m.runProcessPaths(ctx, pids)
	if result.stderr != "" {
		stats.addSourceWarning(processPathSource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(processPathSource, err)
	}
	if err := checkInterrupted(ctx, connectionsModuleName); err != nil {
		return nil, err
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		log.Debug().Err(err).Str("source", processPathSource).Msg("network_connections: process path enrichment failed")
		return nil, nil
	}
	if err != nil {
		log.Debug().Err(err).Str("source", processPathSource).Msg("network_connections: process path enrichment errored but produced output; parsing anyway")
	}
	paths, issues := parseProcessPaths(result.stdout)
	for _, issue := range issues {
		stats.addProcessPathParseIssue(issue)
		log.Debug().
			Str("source", processPathSource).
			Str("parse_error", issue.reason).
			Any("raw_fields", issue.rawFields).
			Msg("network_connections: malformed process path enrichment; preserved raw fields")
	}
	stats.processPaths = len(paths)
	return paths, nil
}

func (m connectionsModule) emitLsof(ctx context.Context, sockets []lsofSocket, processPaths map[int]processPathInfo, at time.Time, hostname string, stats *connectionsStats, fn func(types.Record) error) error {
	for _, socket := range sockets {
		if err := checkInterrupted(ctx, connectionsModuleName); err != nil {
			return err
		}
		data := socket.data(processPaths)
		if data["parse_error"] != nil {
			stats.malformed++
			parseErr, _ := data["parse_error"].(string)
			log.Debug().
				Str("source", lsofConnectionsSource).
				Str("record_kind", "socket").
				Str("parse_error", parseErr).
				Any("raw_fields", data["raw_fields"]).
				Msg("network_connections: malformed lsof socket record; emitted raw fields")
		}
		stats.sockets++
		record := newRecord(recordSpec{
			module:      connectionsModuleName,
			tool:        "kangal",
			collectedAt: at,
			eventTime:   at,
			eventDesc:   "collection_time (live system state)",
			sourcePath:  lsofConnectionsSource,
			hostname:    hostname,
			username:    socket.username(),
			data:        data,
		})
		if err := fn(record); err != nil {
			return fmt.Errorf("network_connections: emit socket from %s: %w", lsofConnectionsSource, err)
		}
		if err := checkInterrupted(ctx, connectionsModuleName); err != nil {
			return err
		}
	}
	return nil
}

func (connectionsModule) statusRecord(at time.Time, stats *connectionsStats) types.Record {
	data := map[string]any{
		"record_kind":          "collection_status",
		"source":               lsofConnectionsSource,
		"sockets_emitted":      stats.sockets,
		"malformed_records":    stats.malformed,
		"process_paths_cached": stats.processPaths,
	}
	if len(stats.sourceErrors) > 0 {
		data["source_errors"] = stats.sourceErrors
	}
	if len(stats.sourceWarnings) > 0 {
		data["source_warnings"] = stats.sourceWarnings
	}
	if len(stats.processPathIssues) > 0 {
		data["process_path_parse_errors"] = processPathIssueData(stats.processPathIssues)
	}
	return newRecord(recordSpec{
		module:      connectionsModuleName,
		tool:        "kangal",
		collectedAt: at,
		eventTime:   at,
		eventDesc:   "collection status at collection time",
		sourcePath:  connectionsModuleName,
		hostname:    cachedHostname(),
		data:        data,
	})
}

func (s *connectionsStats) addSourceError(source string, cause error) {
	if cause == nil {
		return
	}
	s.addSourceFailure(source, cause.Error(), cause)
}

func (s *connectionsStats) addSourceMessage(source, msg string) {
	if msg == "" {
		return
	}
	s.addSourceFailure(source, msg, errors.New(msg))
}

func (s *connectionsStats) addProcessPathParseIssue(issue processPathParseIssue) {
	s.processPathIssues = append(s.processPathIssues, issue)
	s.addSourceMessage(processPathSource, "one or more unparsed process path fragments")
}

func (s *connectionsStats) addSourceFailure(source, msg string, cause error) {
	if s.sourceErrors == nil {
		s.sourceErrors = make(map[string]string, 2)
	}
	existing := s.sourceErrors[source]
	merged := mergeSourceMessage(existing, msg)
	s.sourceErrors[source] = merged
	if merged == existing {
		return
	}
	s.sourceFailures = append(s.sourceFailures, fmt.Errorf("%s: %w", source, cause))
}

func (s *connectionsStats) addSourceWarning(source, msg string) {
	if msg == "" {
		return
	}
	if s.sourceWarnings == nil {
		s.sourceWarnings = make(map[string]string, 2)
	}
	s.sourceWarnings[source] = mergeSourceMessage(s.sourceWarnings[source], msg)
}

func (s *connectionsStats) withSourceFailures(err error) error {
	if err == nil || len(s.sourceFailures) == 0 {
		return err
	}
	errs := make([]error, 0, len(s.sourceFailures)+1)
	errs = append(errs, err)
	errs = append(errs, s.sourceFailures...)
	return errors.Join(errs...)
}

type lsofSocket struct {
	process lsofFields
	file    lsofFields
}

type lsofFields map[byte][]string

func (f lsofFields) add(id byte, value string) {
	f[id] = append(f[id], value)
}

func (f lsofFields) first(id byte) string {
	if vals := f[id]; len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func parseLsofSockets(out []byte) []lsofSocket {
	var sockets []lsofSocket
	process := lsofFields{}
	var file lsofFields
	var processHasFile bool

	hasProcess := func() bool {
		return len(process) > 0
	}
	flushFile := func() {
		if file == nil {
			return
		}
		sockets = append(sockets, lsofSocket{process: process, file: file})
		file = nil
		processHasFile = true
	}
	flushProcess := func() {
		flushFile()
		if !hasProcess() {
			return
		}
		if !processHasFile {
			sockets = append(sockets, lsofSocket{process: process})
		}
		process = lsofFields{}
		processHasFile = false
	}

	for part := range bytes.SplitSeq(out, []byte{0}) {
		field := bytes.Trim(part, "\r\n")
		if len(field) == 0 {
			continue
		}
		id := field[0]
		value := string(field[1:])
		switch id {
		case 'p':
			flushProcess()
			process = lsofFields{}
			process.add(id, value)
		case 'f':
			flushFile()
			file = lsofFields{}
			file.add(id, value)
		default:
			if file != nil {
				file.add(id, value)
			} else {
				process.add(id, value)
			}
		}
	}
	flushProcess()
	return sockets
}

func (s lsofSocket) username() string {
	return s.process.first('L')
}

func (s lsofSocket) data(processPaths map[int]processPathInfo) map[string]any {
	data, parseErrors := s.baseData()
	s.addProcessPaths(data, processPaths)
	s.addTCPData(data)
	s.addEndpointData(data, &parseErrors)
	data["socket_kind"] = socketKind(s.file.first('P'), stringValue(data["tcp_state"]), s.file.first('n'))
	annotateOpenPort(data)
	if len(parseErrors) > 0 {
		data["parse_error"] = strings.Join(parseErrors, "; ")
	}
	return data
}

func (s lsofSocket) baseData() (map[string]any, []string) {
	data := map[string]any{
		"record_kind": "socket",
		"source":      "lsof",
		"raw_fields":  s.rawFields(),
	}

	var parseErrors []string
	addString := func(key string, value string) {
		if value != "" {
			data[key] = value
		}
	}
	addInt := func(key, rawKey, value string) {
		if value == "" {
			return
		}
		data[rawKey] = value
		i, err := strconv.Atoi(value)
		if err != nil {
			parseErrors = append(parseErrors, fmt.Sprintf("%s is not an integer", rawKey))
			return
		}
		data[key] = i
	}

	addInt("process_id", "process_id_raw", s.process.first('p'))
	addString("process_name", s.process.first('c'))
	addInt("process_uid", "process_uid_raw", s.process.first('u'))
	addString("process_login_name", s.process.first('L'))
	addString("file_descriptor", s.file.first('f'))
	addString("file_descriptor_access", s.file.first('a'))
	addString("socket_address_family", s.file.first('t'))
	addString("transport_protocol", s.file.first('P'))
	addString("socket_endpoint", s.file.first('n'))

	if s.file.first('n') == "" {
		parseErrors = append(parseErrors, "missing socket endpoint field")
	}
	if s.process.first('p') == "" {
		parseErrors = append(parseErrors, "missing process id")
	}
	if s.file.first('f') == "" {
		parseErrors = append(parseErrors, "missing file descriptor")
	}
	if len(s.file) == 0 {
		parseErrors = append(parseErrors, "missing file set")
	}
	if s.file.first('P') == "" {
		parseErrors = append(parseErrors, "missing transport protocol")
	}
	return data, parseErrors
}

func (s lsofSocket) addProcessPaths(data map[string]any, processPaths map[int]processPathInfo) {
	pid, ok := data["process_id"].(int)
	if !ok {
		return
	}
	paths, ok := processPaths[pid]
	if !ok {
		return
	}
	if paths.executablePath != "" {
		data["process_executable_path"] = paths.executablePath
		data["process_executable_path_source"] = processPathSource
	}
	if len(paths.textPaths) > 0 {
		data["process_text_paths"] = append([]string(nil), paths.textPaths...)
		data["process_text_path_count"] = len(paths.textPaths)
		data["process_text_paths_source"] = processPathSource
	}
}

func (s lsofSocket) addTCPData(data map[string]any) {
	tcpInfo := parseTCPInfo(s.file['T'])
	if len(tcpInfo) > 0 {
		data["tcp_info"] = tcpInfo
		if state, _ := tcpInfo["ST"].(string); state != "" {
			data["tcp_state"] = state
		}
		if qr, ok := tcpInfoInt(tcpInfo, "QR"); ok {
			data["read_queue_bytes"] = qr
		}
		if qs, ok := tcpInfoInt(tcpInfo, "QS"); ok {
			data["send_queue_bytes"] = qs
		}
	}
}

func (s lsofSocket) addEndpointData(data map[string]any, parseErrors *[]string) {
	endpoint := s.file.first('n')
	if endpoint != "" {
		if ok := parseEndpointInto(data, endpoint, parseErrors); !ok {
			*parseErrors = append(*parseErrors, "could not parse endpoint")
		}
	}
}

func socketProcessIDs(sockets []lsofSocket) []int {
	seen := map[int]struct{}{}
	for _, socket := range sockets {
		pid, err := strconv.Atoi(socket.process.first('p'))
		if err != nil {
			continue
		}
		seen[pid] = struct{}{}
	}
	pids := make([]int, 0, len(seen))
	for pid := range seen {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids
}

type processPathInfo struct {
	executablePath string
	textPaths      []string
}

type processPathParseIssue struct {
	reason    string
	rawFields map[string]any
}

func processPathIssueData(issues []processPathParseIssue) []map[string]any {
	out := make([]map[string]any, 0, len(issues))
	for _, issue := range issues {
		out = append(out, map[string]any{
			"parse_error": issue.reason,
			"raw_fields":  issue.rawFields,
		})
	}
	return out
}

func parseProcessPaths(out []byte) (map[int]processPathInfo, []processPathParseIssue) {
	paths := map[int]processPathInfo{}
	var issues []processPathParseIssue
	var currentPID int
	var currentFD string
	processRaw := lsofFields{}
	fileRaw := lsofFields{}
	fileHasName := false
	issueRaw := func() map[string]any {
		raw := make(lsofFields, len(processRaw)+len(fileRaw))
		for id, vals := range processRaw {
			raw[id] = slices.Clone(vals)
		}
		for id, vals := range fileRaw {
			raw[id] = slices.Clone(vals)
		}
		return rawLsofFields(raw)
	}
	addIssue := func(reason string) {
		issues = append(issues, processPathParseIssue{
			reason:    reason,
			rawFields: issueRaw(),
		})
	}
	flushFile := func() {
		if currentFD != "" && !fileHasName {
			addIssue("file descriptor without process text path")
		}
		currentFD = ""
		fileRaw = lsofFields{}
		fileHasName = false
	}
	for part := range bytes.SplitSeq(out, []byte{0}) {
		field := bytes.Trim(part, "\r\n")
		if len(field) == 0 {
			continue
		}
		id := field[0]
		value := string(field[1:])
		switch id {
		case 'p':
			flushFile()
			processRaw = lsofFields{}
			processRaw.add(id, value)
			pid, err := strconv.Atoi(value)
			if err != nil {
				currentPID = 0
				addIssue("process_id_raw is not an integer")
				continue
			}
			currentPID = pid
		case 'f':
			flushFile()
			fileRaw = lsofFields{}
			fileRaw.add(id, value)
			currentFD = value
		case 'n':
			fileRaw.add(id, value)
			fileHasName = true
			switch {
			case currentPID == 0:
				addIssue("path field without valid process id")
				continue
			case currentFD == "":
				addIssue("path field without file descriptor")
				continue
			case currentFD != "txt":
				addIssue("path field for non-text file descriptor")
				continue
			case value == "":
				addIssue("empty process text path")
				continue
			}
			info := paths[currentPID]
			if info.executablePath == "" {
				info.executablePath = value
			}
			info.textPaths = append(info.textPaths, value)
			paths[currentPID] = info
		default:
			if currentFD != "" {
				fileRaw.add(id, value)
			} else {
				processRaw.add(id, value)
			}
		}
	}
	flushFile()
	return paths, issues
}

func (s lsofSocket) rawFields() map[string]any {
	return map[string]any{
		"process": rawLsofFields(s.process),
		"file":    rawLsofFields(s.file),
	}
}

func rawLsofFields(fields lsofFields) map[string]any {
	raw := make(map[string]any, len(fields))
	for id, vals := range fields {
		key := string(id)
		if len(vals) == 1 {
			raw[key] = vals[0]
		} else {
			raw[key] = slices.Clone(vals)
		}
	}
	return raw
}

func parseTCPInfo(values []string) map[string]any {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]any, len(values))
	raw := make([]string, 0, len(values))
	for _, value := range values {
		raw = append(raw, value)
		key, val, found := strings.Cut(value, "=")
		if !found || key == "" {
			appendTCPValue(out, value, true)
			continue
		}
		appendTCPValue(out, key, parseTCPValue(val))
	}
	out["raw"] = raw
	return out
}

func parseTCPValue(value string) any {
	if nested, ok := parseTCPSubfields(value); ok {
		return nested
	}
	if i, err := strconv.Atoi(value); err == nil {
		return i
	}
	return value
}

func parseTCPSubfields(value string) (map[string]any, bool) {
	if !strings.Contains(value, ",") {
		return nil, false
	}
	out := map[string]any{"raw": value}
	var flags []string
	var parsed bool
	for part := range strings.SplitSeq(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, val, found := strings.Cut(part, "=")
		if !found || key == "" {
			flags = append(flags, part)
			continue
		}
		parsed = true
		appendTCPValue(out, key, parseTCPValue(val))
	}
	if len(flags) > 0 {
		out["flags"] = flags
	}
	return out, parsed || len(flags) > 0
}

func appendTCPValue(out map[string]any, key string, value any) {
	if existing, ok := out[key]; ok {
		switch t := existing.(type) {
		case []any:
			out[key] = append(t, value)
		default:
			out[key] = []any{t, value}
		}
		return
	}
	out[key] = value
}

func tcpInfoInt(info map[string]any, key string) (int, bool) {
	switch v := info[key].(type) {
	case int:
		return v, true
	case string:
		i, err := strconv.Atoi(v)
		return i, err == nil
	case []any:
		for _, value := range v {
			if nested, ok := tcpValueInt(value); ok {
				return nested, true
			}
		}
		return 0, false
	default:
		return 0, false
	}
}

func tcpValueInt(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case string:
		i, err := strconv.Atoi(v)
		return i, err == nil
	default:
		return 0, false
	}
}

func parseEndpointInto(data map[string]any, endpoint string, parseErrors *[]string) bool {
	localRaw, remoteRaw, connected := strings.Cut(endpoint, "->")
	if local, ok := parseEndpointSide(localRaw); ok {
		addEndpointSide(data, "local", local, parseErrors)
	} else {
		data["local_endpoint_raw"] = strings.TrimSpace(localRaw)
		return false
	}
	data["connected"] = connected
	if connected {
		if remote, ok := parseEndpointSide(remoteRaw); ok {
			addEndpointSide(data, "remote", remote, parseErrors)
		} else {
			data["remote_endpoint_raw"] = strings.TrimSpace(remoteRaw)
			return false
		}
	}
	return true
}

type endpointSide struct {
	address string
	portRaw string
}

func parseEndpointSide(side string) (endpointSide, bool) {
	side = strings.TrimSpace(side)
	if side == "" {
		return endpointSide{}, false
	}
	if side == "*" {
		return endpointSide{address: "*"}, true
	}
	if strings.HasPrefix(side, "[") {
		end := strings.LastIndex(side, "]")
		if end <= 0 {
			return endpointSide{address: side}, true
		}
		ep := endpointSide{address: side[1:end]}
		if len(side) > end+1 && side[end+1] == ':' {
			ep.portRaw = side[end+2:]
		}
		return ep, true
	}
	if strings.Count(side, ":") == 1 {
		host, port, _ := strings.Cut(side, ":")
		return endpointSide{address: host, portRaw: port}, true
	}
	return endpointSide{address: side}, true
}

func addEndpointSide(out map[string]any, prefix string, side endpointSide, parseErrors *[]string) {
	if side.address != "" {
		out[prefix+"_address"] = side.address
	}
	if side.portRaw == "" {
		return
	}
	out[prefix+"_port_raw"] = side.portRaw
	if side.portRaw == "*" {
		return
	}
	if port, err := strconv.Atoi(side.portRaw); err == nil {
		out[prefix+"_port"] = port
	} else {
		*parseErrors = append(*parseErrors, prefix+"_port_raw is not an integer")
	}
}

func annotateOpenPort(data map[string]any) {
	port, ok := data["local_port"].(int)
	if !ok {
		return
	}
	switch data["socket_kind"] {
	case "tcp_listen":
		data["open_port"] = port
		if raw, _ := data["local_port_raw"].(string); raw != "" {
			data["open_port_raw"] = raw
		}
		data["is_listening"] = true
		data["local_port_role"] = "listening"
	case "udp_bound":
		data["open_port"] = port
		if raw, _ := data["local_port_raw"].(string); raw != "" {
			data["open_port_raw"] = raw
		}
		data["local_port_role"] = "bound"
	case "tcp_connection", "udp_connected":
		data["local_port_role"] = "connected_local"
	default:
		data["local_port_role"] = "local_endpoint"
	}
}

func socketKind(protocol, tcpState, endpoint string) string {
	switch strings.ToUpper(protocol) {
	case "TCP":
		switch tcpState {
		case "LISTEN":
			return "tcp_listen"
		case "":
			return "tcp"
		default:
			if strings.Contains(endpoint, "->") {
				return "tcp_connection"
			}
			return "tcp_" + strings.ToLower(tcpState)
		}
	case "UDP":
		if strings.Contains(endpoint, "->") {
			return "udp_connected"
		}
		return "udp_bound"
	default:
		return "socket"
	}
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}
