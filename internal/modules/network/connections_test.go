// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func stubConnections(out []byte, err error) connectionsModule {
	return stubConnectionsPaths(out, err, nil, nil)
}

func stubConnectionsPaths(out []byte, err error, pathOut []byte, pathErr error) connectionsModule {
	return connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: out}, err
		},
		pathRunner: func(_ context.Context, _ time.Duration, _ []int) (commandResult, error) {
			return commandResult{stdout: pathOut}, pathErr
		},
	}
}

func stubConnectionsPathsForPIDs(t *testing.T, out []byte, err error, pathOut []byte, pathErr error, wantPIDs []int) connectionsModule {
	t.Helper()
	return connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: out}, err
		},
		pathRunner: func(_ context.Context, _ time.Duration, pids []int) (commandResult, error) {
			if !slices.Equal(pids, wantPIDs) {
				t.Fatalf("process path pids = %v, want %v", pids, wantPIDs)
			}
			return commandResult{stdout: pathOut}, pathErr
		},
	}
}

func lsofFixture(groups ...[]string) []byte {
	var b strings.Builder
	for i, group := range groups {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strings.Join(group, "\x00"))
		b.WriteByte(0)
	}
	return []byte(b.String())
}

func TestNetworkConnectionsStream(t *testing.T) {
	recs := collectConnectionsFixture(t)
	sockets := recordsByKind(recs, "socket")
	if len(sockets) != 4 {
		t.Fatalf("socket records = %d, want 4", len(sockets))
	}
	for _, socket := range sockets {
		if socket.SourcePath != lsofConnectionsSource {
			t.Fatalf("socket source_path = %q, want %q", socket.SourcePath, lsofConnectionsSource)
		}
	}

	assertListeningSocket(t, requireSocketByFD(t, sockets, "3"))
	assertConnectedSocket(t, requireSocketByFD(t, sockets, "4"))
	assertUDPSocket(t, requireSocketByFD(t, sockets, "8"))
	assertUDPConnectedSocket(t, requireSocketByFD(t, sockets, "9"))
	assertConnectionsStatus(t, recs)
}

func requireSocketByFD(t *testing.T, sockets []types.Record, fd string) types.Record {
	t.Helper()
	for _, socket := range sockets {
		if socket.Data["file_descriptor"] == fd {
			return socket
		}
	}
	t.Fatalf("socket with file_descriptor %q missing", fd)
	return types.Record{}
}

func collectConnectionsFixture(t *testing.T) []types.Record {
	t.Helper()
	out := lsofFixture(
		[]string{
			"p100", "cserver", "u501", "Lalice",
			"f3", "au", "tIPv4", "PTCP", "n127.0.0.1:8080",
			"TST=LISTEN", "TQR=0", "TQS=0", "TSO=ACCEPTCONN,PQLEN=0,QLEN=0,QLIM=128",
		},
		[]string{
			"f4", "au", "tIPv4", "PTCP", "n192.168.1.10:49152->203.0.113.10:443",
			"TST=ESTABLISHED", "TQR=12", "TQS=3", "TTF=MSS=1440,UNKNOWN=0x540003e4",
		},
		[]string{
			"p200", "cmdns", "u0", "Lroot",
			"f8", "au", "tIPv6", "PUDP", "n[::1]:5353",
		},
		[]string{
			"p300", "cresolver", "u501", "Lalice",
			"f9", "au", "tIPv4", "PUDP", "n192.168.1.10:5353->8.8.8.8:53",
		},
	)
	pathOut := lsofFixture(
		[]string{"p100", "ftxt", "n/usr/local/bin/server", "ftxt", "n/usr/lib/libSystem.B.dylib"},
		[]string{"p200", "ftxt", "n/usr/sbin/mdns"},
	)
	m := stubConnectionsPathsForPIDs(t, out, nil, pathOut, nil, []int{100, 200, 300})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	return recs
}

func assertListeningSocket(t *testing.T, socket types.Record) {
	t.Helper()
	if socket.Module != connectionsModuleName {
		t.Fatalf("module = %q, want %q", socket.Module, connectionsModuleName)
	}
	if socket.Category != netCategory {
		t.Fatalf("category = %q, want %q", socket.Category, netCategory)
	}
	if socket.Username != "alice" {
		t.Errorf("username = %q, want alice", socket.Username)
	}
	if socket.Data["socket_kind"] != "tcp_listen" {
		t.Errorf("socket_kind = %v, want tcp_listen", socket.Data["socket_kind"])
	}
	if socket.Data["process_id"] != 100 {
		t.Errorf("process_id = %v, want 100", socket.Data["process_id"])
	}
	if socket.Data["process_name"] != "server" {
		t.Errorf("process_name = %v, want server", socket.Data["process_name"])
	}
	if socket.Data["process_executable_path"] != "/usr/local/bin/server" {
		t.Errorf("process_executable_path = %v, want /usr/local/bin/server", socket.Data["process_executable_path"])
	}
	if socket.Data["process_executable_path_source"] != processPathSource {
		t.Errorf("process_executable_path_source = %v, want %s", socket.Data["process_executable_path_source"], processPathSource)
	}
	wantTextPaths := []string{"/usr/local/bin/server", "/usr/lib/libSystem.B.dylib"}
	gotTextPaths, ok := socket.Data["process_text_paths"].([]string)
	if !ok || !slices.Equal(gotTextPaths, wantTextPaths) {
		t.Errorf("process_text_paths = %#v, want %#v", socket.Data["process_text_paths"], wantTextPaths)
	}
	if socket.Data["process_text_path_count"] != 2 {
		t.Errorf("process_text_path_count = %v, want 2", socket.Data["process_text_path_count"])
	}
	if socket.Data["process_text_paths_source"] != processPathSource {
		t.Errorf("process_text_paths_source = %v, want %s", socket.Data["process_text_paths_source"], processPathSource)
	}
	if socket.Data["process_uid"] != 501 {
		t.Errorf("process_uid = %v, want 501", socket.Data["process_uid"])
	}
	if socket.Data["process_login_name"] != "alice" {
		t.Errorf("process_login_name = %v, want alice", socket.Data["process_login_name"])
	}
	if socket.Data["file_descriptor"] != "3" {
		t.Errorf("file_descriptor = %v, want 3", socket.Data["file_descriptor"])
	}
	if socket.Data["file_descriptor_access"] != "u" {
		t.Errorf("file_descriptor_access = %v, want u", socket.Data["file_descriptor_access"])
	}
	if socket.Data["socket_address_family"] != "IPv4" {
		t.Errorf("socket_address_family = %v, want IPv4", socket.Data["socket_address_family"])
	}
	if socket.Data["transport_protocol"] != "TCP" {
		t.Errorf("transport_protocol = %v, want TCP", socket.Data["transport_protocol"])
	}
	if socket.Data["socket_endpoint"] != "127.0.0.1:8080" {
		t.Errorf("socket_endpoint = %v, want 127.0.0.1:8080", socket.Data["socket_endpoint"])
	}
	if socket.Data["local_address"] != "127.0.0.1" {
		t.Errorf("local_address = %v, want 127.0.0.1", socket.Data["local_address"])
	}
	if socket.Data["local_port"] != 8080 {
		t.Errorf("local_port = %v, want 8080", socket.Data["local_port"])
	}
	if socket.Data["local_port_raw"] != "8080" {
		t.Errorf("local_port_raw = %v, want 8080", socket.Data["local_port_raw"])
	}
	if socket.Data["tcp_state"] != "LISTEN" {
		t.Errorf("tcp_state = %v, want LISTEN", socket.Data["tcp_state"])
	}
	if socket.Data["open_port"] != 8080 {
		t.Errorf("open_port = %v, want 8080", socket.Data["open_port"])
	}
	if socket.Data["open_port_raw"] != "8080" {
		t.Errorf("open_port_raw = %v, want 8080", socket.Data["open_port_raw"])
	}
	if socket.Data["local_port_role"] != "listening" {
		t.Errorf("local_port_role = %v, want listening", socket.Data["local_port_role"])
	}
	if socket.Data["is_listening"] != true {
		t.Errorf("is_listening = %v, want true", socket.Data["is_listening"])
	}
	if socket.Data["read_queue_bytes"] != 0 {
		t.Errorf("read_queue_bytes = %v, want 0", socket.Data["read_queue_bytes"])
	}
}

func assertConnectedSocket(t *testing.T, socket types.Record) {
	t.Helper()
	if socket.Data["socket_kind"] != "tcp_connection" {
		t.Errorf("socket_kind = %v, want tcp_connection", socket.Data["socket_kind"])
	}
	if socket.Data["remote_address"] != "203.0.113.10" {
		t.Errorf("remote_address = %v, want 203.0.113.10", socket.Data["remote_address"])
	}
	if socket.Data["remote_port"] != 443 {
		t.Errorf("remote_port = %v, want 443", socket.Data["remote_port"])
	}
	if socket.Data["remote_port_raw"] != "443" {
		t.Errorf("remote_port_raw = %v, want 443", socket.Data["remote_port_raw"])
	}
	if socket.Data["local_address"] != "192.168.1.10" {
		t.Errorf("local_address = %v, want 192.168.1.10", socket.Data["local_address"])
	}
	if socket.Data["local_port"] != 49152 {
		t.Errorf("local_port = %v, want 49152", socket.Data["local_port"])
	}
	if socket.Data["local_port_raw"] != "49152" {
		t.Errorf("local_port_raw = %v, want 49152", socket.Data["local_port_raw"])
	}
	if socket.Data["file_descriptor"] != "4" {
		t.Errorf("connected file_descriptor = %v, want 4", socket.Data["file_descriptor"])
	}
	requireAbsent(t, socket.Data, "open_port")
	if socket.Data["local_port_role"] != "connected_local" {
		t.Errorf("connected local_port_role = %v, want connected_local", socket.Data["local_port_role"])
	}
	if socket.Data["read_queue_bytes"] != 12 {
		t.Errorf("read_queue_bytes = %v, want 12", socket.Data["read_queue_bytes"])
	}
	if socket.Data["send_queue_bytes"] != 3 {
		t.Errorf("send_queue_bytes = %v, want 3", socket.Data["send_queue_bytes"])
	}
	raw, ok := socket.Data["raw_fields"].(map[string]any)
	if !ok {
		t.Fatalf("raw_fields type = %T", socket.Data["raw_fields"])
	}
	file, ok := raw["file"].(map[string]any)
	if !ok {
		t.Fatalf("raw_fields.file type = %T", raw["file"])
	}
	wantT := []string{"ST=ESTABLISHED", "QR=12", "QS=3", "TF=MSS=1440,UNKNOWN=0x540003e4"}
	gotT, ok := file["T"].([]string)
	if !ok || !slices.Equal(gotT, wantT) {
		t.Fatalf("raw T fields = %#v, want %#v", file["T"], wantT)
	}
	tcpInfo, ok := socket.Data["tcp_info"].(map[string]any)
	if !ok {
		t.Fatalf("tcp_info type = %T", socket.Data["tcp_info"])
	}
	tf, ok := tcpInfo["TF"].(map[string]any)
	if !ok {
		t.Fatalf("tcp_info.TF type = %T, want nested map", tcpInfo["TF"])
	}
	if tf["raw"] != "MSS=1440,UNKNOWN=0x540003e4" || tf["MSS"] != 1440 || tf["UNKNOWN"] != "0x540003e4" {
		t.Fatalf("tcp_info.TF = %#v, want parsed nested fields with raw", tf)
	}
}

func assertUDPSocket(t *testing.T, socket types.Record) {
	t.Helper()
	if socket.Username != "root" {
		t.Errorf("udp username = %q, want root", socket.Username)
	}
	if socket.Data["socket_kind"] != "udp_bound" {
		t.Errorf("udp socket_kind = %v, want udp_bound", socket.Data["socket_kind"])
	}
	if socket.Data["socket_address_family"] != "IPv6" {
		t.Errorf("socket_address_family = %v, want IPv6", socket.Data["socket_address_family"])
	}
	if socket.Data["local_address"] != "::1" {
		t.Errorf("local_address = %v, want ::1", socket.Data["local_address"])
	}
	if socket.Data["local_port"] != 5353 {
		t.Errorf("local_port = %v, want 5353", socket.Data["local_port"])
	}
	if socket.Data["open_port"] != 5353 {
		t.Errorf("udp open_port = %v, want 5353", socket.Data["open_port"])
	}
	if socket.Data["open_port_raw"] != "5353" {
		t.Errorf("udp open_port_raw = %v, want 5353", socket.Data["open_port_raw"])
	}
	if socket.Data["local_port_role"] != "bound" {
		t.Errorf("udp local_port_role = %v, want bound", socket.Data["local_port_role"])
	}
}

func assertUDPConnectedSocket(t *testing.T, socket types.Record) {
	t.Helper()
	if socket.Data["socket_kind"] != "udp_connected" {
		t.Errorf("udp connected socket_kind = %v, want udp_connected", socket.Data["socket_kind"])
	}
	if socket.Data["local_address"] != "192.168.1.10" {
		t.Errorf("udp connected local_address = %v, want 192.168.1.10", socket.Data["local_address"])
	}
	if socket.Data["local_port"] != 5353 {
		t.Errorf("udp connected local_port = %v, want 5353", socket.Data["local_port"])
	}
	if socket.Data["local_port_raw"] != "5353" {
		t.Errorf("udp connected local_port_raw = %v, want 5353", socket.Data["local_port_raw"])
	}
	if socket.Data["remote_address"] != "8.8.8.8" {
		t.Errorf("udp connected remote_address = %v, want 8.8.8.8", socket.Data["remote_address"])
	}
	if socket.Data["remote_port"] != 53 {
		t.Errorf("udp connected remote_port = %v, want 53", socket.Data["remote_port"])
	}
	if socket.Data["remote_port_raw"] != "53" {
		t.Errorf("udp connected remote_port_raw = %v, want 53", socket.Data["remote_port_raw"])
	}
	if socket.Data["local_port_role"] != "connected_local" {
		t.Errorf("udp connected local_port_role = %v, want connected_local", socket.Data["local_port_role"])
	}
	requireAbsent(t, socket.Data, "open_port")
}

func assertConnectionsStatus(t *testing.T, recs []types.Record) {
	t.Helper()
	status := recordsByKind(recs, "collection_status")
	if len(status) != 1 {
		t.Fatalf("collection_status = %d, want 1", len(status))
	}
	if status[0].SourcePath != connectionsModuleName {
		t.Errorf("status source_path = %q, want %q", status[0].SourcePath, connectionsModuleName)
	}
	if status[0].Data["sockets_emitted"] != 4 {
		t.Errorf("sockets_emitted = %v, want 4", status[0].Data["sockets_emitted"])
	}
	if status[0].Data["malformed_emitted"] != 0 {
		t.Errorf("malformed_emitted = %v, want 0", status[0].Data["malformed_emitted"])
	}
	if status[0].Data["process_paths_cached_count"] != 2 {
		t.Errorf("process_paths_cached_count = %v, want 2", status[0].Data["process_paths_cached_count"])
	}
}

func TestNetworkConnectionsProcessPathErrorIsSoft(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	m := stubConnectionsPathsForPIDs(t, out, nil, nil, errors.New("lsof path lookup failed"), []int{100})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	socket := requireKindRecord(t, recs, "socket")
	requireAbsent(t, socket.Data, "process_executable_path")
	// The process path lookup is enrichment (R20): the socket records are
	// complete, so its failure is an enrichment issue, not a source failure.
	if errRecs := recordsByKind(recs, collection.ErrorRecordKind); len(errRecs) != 0 {
		t.Errorf("collection_error records = %d, want 0", len(errRecs))
	}
	status := requireKindRecord(t, recs, "collection_status")
	requireEnrichmentIssue(t, status, "lsof path lookup failed")
}

// requireEnrichmentIssue checks that a failed process path lookup is one
// enrichment issue and that the status is not partial.
func requireEnrichmentIssue(t *testing.T, status types.Record, text string) {
	t.Helper()
	if _, ok := status.Data["source_errors"]; ok {
		t.Errorf("source_errors = %#v, want none for a failed enrichment", status.Data["source_errors"])
	}
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false", status.Data["partial"])
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "enrichment" || issues[0]["path"] != processPathSource || issues[0]["error"] != "run: "+text {
		t.Errorf("source_issues = %#v, want one enrichment issue for the process path lookup", issues)
	}
}

func TestNetworkConnectionsProcessPathPartialErrorPreservesPaths(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	pathOut := lsofFixture([]string{"p100", "ftxt", "n/usr/local/bin/server"})
	m := stubConnectionsPathsForPIDs(t, out, nil, pathOut, errors.New("lsof path lookup failed"), []int{100})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("Stream() error = %v, want nil", err)
	}
	socket := requireKindRecord(t, recs, "socket")
	if socket.Data["process_executable_path"] != "/usr/local/bin/server" {
		t.Fatalf("process_executable_path = %v, want /usr/local/bin/server", socket.Data["process_executable_path"])
	}
	if socket.Data["process_executable_path_source"] != processPathSource {
		t.Fatalf("process_executable_path_source = %v, want %s", socket.Data["process_executable_path_source"], processPathSource)
	}
	status := requireKindRecord(t, recs, "collection_status")
	requireEnrichmentIssue(t, status, "lsof path lookup failed")
	if status.Data["process_paths_cached_count"] != 1 {
		t.Fatalf("process_paths_cached_count = %v, want 1", status.Data["process_paths_cached_count"])
	}
}

func TestNetworkConnectionsProcessPathMalformedFragmentsAreSurfaced(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	pathOut := lsofFixture(
		[]string{"pbad", "ftxt", "n/orphaned/path"},
		[]string{"p100", "f10", "fmem", "n/not-a-text-mapping", "ftxt", "n/usr/local/bin/server"},
	)
	m := stubConnectionsPathsForPIDs(t, out, nil, pathOut, nil, []int{100})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	socket := requireKindRecord(t, recs, "socket")
	if socket.Data["process_executable_path"] != "/usr/local/bin/server" {
		t.Fatalf("process_executable_path = %v, want /usr/local/bin/server", socket.Data["process_executable_path"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	// The records keep the raw fields, so no evidence is missing (R4).
	if status.Data["partial"] != false {
		t.Fatalf("partial = %v, want false: the raw fields are kept", status.Data["partial"])
	}
	if status.Data["malformed_process_paths_emitted"] != 4 {
		t.Fatalf("malformed_process_paths_emitted = %v, want 4", status.Data["malformed_process_paths_emitted"])
	}
	if len(recordsByKind(recs, "collection_error")) != 0 {
		t.Fatal("a malformed fragment is not a failed source: want no collection_error")
	}
	errRecs := recordsByKind(recs, "malformed_process_path")
	if len(errRecs) != 4 {
		t.Fatalf("malformed_process_path records = %d, want one per fragment", len(errRecs))
	}
	want := []string{
		"process_id_raw is not an integer",
		"path field without valid process id",
		"file descriptor without process text path",
		"path field for non-text file descriptor",
	}
	for i, reason := range want {
		if errRecs[i].Data["parse_error"] != reason || errRecs[i].Data["raw_fields"] == nil || errRecs[i].Data["source"] != processPathSource {
			t.Fatalf("malformed_process_path %d = %#v, want %q with raw_fields", i, errRecs[i].Data, reason)
		}
	}
}

func TestNetworkConnectionsSourceWarning(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	m := connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: out, stderr: "lsof warning"}, nil
		},
		pathRunner: func(_ context.Context, _ time.Duration, _ []int) (commandResult, error) {
			return commandResult{}, nil
		},
	}

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	status := requireKindRecord(t, recs, "collection_status")
	issues := statusIssues(status, "stderr")
	if len(issues) != 1 || issues[0]["path"] != lsofConnectionsSource || issues[0]["error"] != stderrPointer(len("lsof warning"), "lsof_stderr") {
		t.Fatalf("stderr issues = %#v, want a pointer to lsof_stderr", status.Data["source_issues"])
	}
	if status.Data["lsof_stderr"] != "lsof warning" {
		t.Fatalf("lsof_stderr = %v, want lsof warning", status.Data["lsof_stderr"])
	}
	if status.Data["partial"] != false {
		t.Fatalf("partial = %v, want false: stderr of a command that succeeded loses no evidence", status.Data["partial"])
	}
}

func TestNetworkConnectionsPartialError(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	m := stubConnections(out, errors.New("lsof warned"))

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recordsByKind(recs, "socket")) != 1 {
		t.Fatalf("socket records = %d, want 1", len(recordsByKind(recs, "socket")))
	}
	if len(recordsByKind(recs, "collection_error")) != 0 {
		t.Fatal("partial output should not emit collection_error")
	}
	status := requireKindRecord(t, recs, "collection_status")
	sourceErrors, ok := status.Data["source_errors"].(map[string]string)
	if !ok || sourceErrors[lsofTool] == "" {
		t.Fatalf("source_errors = %#v, want lsof error", status.Data["source_errors"])
	}
}

func TestNetworkConnectionsEmitErrorPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("lsof partial failure")
	emitErr := errors.New("emit failed")
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	m := stubConnections(out, sourceErr)

	calls := 0
	err := m.Stream(t.Context(), newTestCollectionRun(m), func(types.Record) error {
		calls++
		return emitErr
	})
	if !errors.Is(err, emitErr) {
		t.Fatalf("stream error = %v, want emit error %v", err, emitErr)
	}
	if calls != 1 {
		t.Fatalf("callback calls = %d, want 1: no record after a callback failure", calls)
	}
}

func TestNetworkConnectionsSourceErrorCancellationPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("permission denied")
	m := stubConnections(nil, sourceErr)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		if r.Data["record_kind"] == "collection_error" {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	requireSourceError(t, status, lsofTool, sourceErr.Error())
}

func TestNetworkConnectionsSourceExecutionCancellationPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("lsof permission denied")
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	m := connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			cancel()
			return commandResult{stderr: "lsof stderr"}, sourceErr
		},
		pathRunner: func(_ context.Context, _ time.Duration, _ []int) (commandResult, error) {
			return commandResult{}, nil
		},
	}

	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if len(recs) != 1 {
		t.Fatalf("records = %d, want only the status record after source execution cancellation", len(recs))
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	requireSourceError(t, status, lsofTool, sourceErr.Error())
}

func TestNetworkConnectionsProcessPathExecutionCancellationPreservesEnrichmentError(t *testing.T) {
	sourceErr := errors.New("path lookup canceled")
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	m := connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: out}, nil
		},
		pathRunner: func(_ context.Context, _ time.Duration, _ []int) (commandResult, error) {
			cancel()
			return commandResult{stderr: "path stderr"}, sourceErr
		},
	}

	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if len(recs) != 1 {
		t.Fatalf("records = %d, want only the status record after process path execution cancellation", len(recs))
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	// The process path lookup is enrichment (R20): its error text stays in
	// an enrichment issue.
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if !slices.ContainsFunc(issues, func(issue map[string]any) bool {
		return issue["kind"] == "enrichment" && issue["error"] == "run: "+sourceErr.Error()
	}) {
		t.Fatalf("source_issues = %#v, want the enrichment error", issues)
	}
	// The stderr of the process path run is one stderr issue.
	stderrIssues := 0
	for _, issue := range issues {
		if issue["kind"] == "stderr" {
			stderrIssues++
			if issue["path"] != processPathSource || issue["error"] != "11 bytes of stderr are in the status key process_path_stderr" {
				t.Errorf("stderr issue = %#v, want path %q and a pointer to process_path_stderr", issue, processPathSource)
			}
		}
	}
	if got := status.Data["process_path_stderr"]; got != "path stderr" {
		t.Errorf("process_path_stderr = %#v, want the full stderr", got)
	}
	if stderrIssues != 1 {
		t.Errorf("stderr issues = %d, want 1: %#v", stderrIssues, issues)
	}
}

func TestNetworkConnectionsSourceError(t *testing.T) {
	m := stubConnections(nil, errors.New("permission denied"))

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recordsByKind(recs, "socket")) != 0 {
		t.Fatalf("socket records = %d, want 0", len(recordsByKind(recs, "socket")))
	}
	if len(recordsByKind(recs, "collection_error")) != 1 {
		t.Fatalf("collection_error = %d, want 1", len(recordsByKind(recs, "collection_error")))
	}
	status := recordsByKind(recs, "collection_status")
	if len(status) != 1 {
		t.Fatalf("collection_status = %d, want 1", len(status))
	}
}

func TestNetworkConnectionsMalformedRecord(t *testing.T) {
	// File set before any process set: the socket evidence is still emitted
	// with raw fields and a parse_error instead of being dropped.
	out := lsofFixture([]string{"f9", "tIPv4", "PTCP", "n*:*", "TST=LISTEN", "TXX=kept"})
	m := stubConnections(out, nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	sockets := recordsByKind(recs, "socket")
	if len(sockets) != 1 {
		t.Fatalf("socket records = %d, want 1", len(sockets))
	}
	if sockets[0].Data["parse_error"] == nil {
		t.Fatalf("parse_error missing from malformed record: %#v", sockets[0].Data)
	}
	tcpInfo, ok := sockets[0].Data["tcp_info"].(map[string]any)
	if !ok {
		t.Fatalf("tcp_info missing: %#v", sockets[0].Data["tcp_info"])
	}
	if tcpInfo["XX"] != "kept" {
		t.Errorf("unknown TCP info field XX = %v, want kept", tcpInfo["XX"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["malformed_emitted"] != 1 {
		t.Errorf("malformed_emitted = %v, want 1", status.Data["malformed_emitted"])
	}
}

func TestNetworkConnectionsProcessOnlyFragmentEmitsRaw(t *testing.T) {
	out := lsofFixture([]string{"p123", "corphan", "u501", "Lalice"})
	m := stubConnections(out, nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	socket := requireKindRecord(t, recs, "socket")
	if socket.Data["process_id"] != 123 || socket.Data["process_name"] != "orphan" {
		t.Fatalf("process-only lsof fields missing: %#v", socket.Data)
	}
	if socket.Data["parse_error"] != "missing socket endpoint field; missing file descriptor; missing file set; missing transport protocol" {
		t.Fatalf("parse_error = %v, want missing file set context", socket.Data["parse_error"])
	}
	raw, ok := socket.Data["raw_fields"].(map[string]any)
	if !ok {
		t.Fatalf("raw_fields type = %T", socket.Data["raw_fields"])
	}
	if _, ok := raw["process"].(map[string]any); !ok {
		t.Fatalf("raw_fields.process missing: %#v", raw)
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["malformed_emitted"] != 1 {
		t.Fatalf("malformed_emitted = %v, want 1", status.Data["malformed_emitted"])
	}
}

func TestNetworkConnectionsPartialEndpointKeepsLocalFields(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080->", "TST=ESTABLISHED"})
	m := stubConnections(out, nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	socket := requireKindRecord(t, recs, "socket")
	if socket.Data["parse_error"] != "could not parse endpoint" {
		t.Fatalf("parse_error = %v, want could not parse endpoint", socket.Data["parse_error"])
	}
	if socket.Data["connected"] != true {
		t.Fatalf("connected = %v, want true", socket.Data["connected"])
	}
	if socket.Data["local_address"] != "127.0.0.1" || socket.Data["local_port"] != 8080 {
		t.Fatalf("local endpoint fields missing after partial parse: %#v", socket.Data)
	}
	if socket.Data["local_port_role"] != "connected_local" {
		t.Fatalf("local_port_role = %v, want connected_local", socket.Data["local_port_role"])
	}
}

func TestNetworkConnectionsInvalidEndpointPortPreservesRaw(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:notaport", "TST=LISTEN"})
	m := stubConnections(out, nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	socket := requireKindRecord(t, recs, "socket")
	if socket.Data["local_port_raw"] != "notaport" {
		t.Fatalf("local_port_raw = %v, want notaport", socket.Data["local_port_raw"])
	}
	requireAbsent(t, socket.Data, "local_port")
	if socket.Data["parse_error"] != "local_port_raw is not an integer" {
		t.Fatalf("parse_error = %v, want invalid local port", socket.Data["parse_error"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["malformed_emitted"] != 1 {
		t.Fatalf("malformed_emitted = %v, want 1", status.Data["malformed_emitted"])
	}
}

func TestNetworkConnectionsWildcardPortsAreValid(t *testing.T) {
	tests := []struct {
		name     string
		family   string
		endpoint string
		wantAddr string
		wantRaw  string
		wantPort any
	}{
		{name: "star address and port", family: "IPv4", endpoint: "*:*", wantAddr: "*", wantRaw: "*"},
		{name: "IPv4 unspecified address", family: "IPv4", endpoint: "0.0.0.0:*", wantAddr: "0.0.0.0", wantRaw: "*"},
		{name: "IPv6 unspecified address", family: "IPv6", endpoint: "[::]:*", wantAddr: "::", wantRaw: "*"},
		{name: "numeric wildcard listener", family: "IPv4", endpoint: "*:8080", wantAddr: "*", wantRaw: "8080", wantPort: 8080},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "t" + test.family, "PTCP", "n" + test.endpoint, "TST=LISTEN"})
			module := stubConnections(out, nil)
			recs, err := collectTestModule(t.Context(), module)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			socket := requireKindRecord(t, recs, "socket")
			if socket.Data["local_address"] != test.wantAddr || socket.Data["local_port_raw"] != test.wantRaw {
				t.Fatalf("endpoint fields = %#v, want address %q and raw port %q", socket.Data, test.wantAddr, test.wantRaw)
			}
			if test.wantPort == nil {
				requireAbsent(t, socket.Data, "local_port")
			} else if socket.Data["local_port"] != test.wantPort {
				t.Errorf("local_port = %v, want %v", socket.Data["local_port"], test.wantPort)
			}
			requireAbsent(t, socket.Data, "parse_error")
			status := requireKindRecord(t, recs, "collection_status")
			if status.Data["malformed_emitted"] != 0 {
				t.Errorf("malformed_emitted = %v, want 0", status.Data["malformed_emitted"])
			}
		})
	}
}

func TestParseTCPInfoPreservesNestedAndDuplicateFields(t *testing.T) {
	info := parseTCPInfo([]string{
		"TF=MSS=1440,UNKNOWN=0x540003e4",
		"TF=MSS=1200",
		"QS=3",
		"QS=4",
		"SO=ACCEPTCONN,PQLEN=0,QLIM=128",
	})
	tf, ok := info["TF"].([]any)
	if !ok || len(tf) != 2 {
		t.Fatalf("TF = %#v, want two preserved values", info["TF"])
	}
	firstTF, ok := tf[0].(map[string]any)
	if !ok || firstTF["MSS"] != 1440 || firstTF["UNKNOWN"] != "0x540003e4" {
		t.Fatalf("first TF = %#v, want parsed nested fields", tf[0])
	}
	qs, ok := info["QS"].([]any)
	if !ok || !slices.Equal(qs, []any{3, 4}) {
		t.Fatalf("QS = %#v, want duplicate queue values", info["QS"])
	}
	so, ok := info["SO"].(map[string]any)
	if !ok {
		t.Fatalf("SO = %#v, want nested map", info["SO"])
	}
	flags, ok := so["flags"].([]string)
	if !ok || !slices.Equal(flags, []string{"ACCEPTCONN"}) || so["PQLEN"] != 0 || so["QLIM"] != 128 {
		t.Fatalf("SO = %#v, want flags and queue limit fields", so)
	}
	if got, ok := tcpInfoInt(info, "QS"); !ok || got != 3 {
		t.Fatalf("tcpInfoInt duplicate QS = %d, %v; want 3, true", got, ok)
	}
}

func TestNetworkConnectionsCancellationDuringEmit(t *testing.T) {
	out := lsofFixture(
		[]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"},
		[]string{"f4", "tIPv4", "PTCP", "n192.168.1.10:49152->203.0.113.10:443", "TST=ESTABLISHED"},
	)
	m := stubConnections(out, nil)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	var recs []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		recs = append(recs, r)
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if got := len(recordsByKind(recs, "socket")); got != 1 {
		t.Fatalf("socket records = %d, want 1 before cancellation", got)
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	if status.Data["sockets_emitted"] != 1 {
		t.Fatalf("sockets_emitted = %v, want 1", status.Data["sockets_emitted"])
	}
}

func TestNetworkConnectionsCancellationAfterLastSocketWritesStatus(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	m := stubConnections(out, nil)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	var kinds []any
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		kinds = append(kinds, r.Data["record_kind"])
		if r.Data["record_kind"] == "socket" {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if len(kinds) != 2 || kinds[0] != "socket" || kinds[1] != collection.StatusRecordKind {
		t.Fatalf("emitted kinds = %#v, want socket, then the cancelled status", kinds)
	}
}

func TestStatusContractNetworkConnections(t *testing.T) {
	m := stubConnections(nil, nil)
	t.Run("completed", func(t *testing.T) {
		statustest.Completed(t, "network_connections", m, newTestCollectionRun(m))
	})
	t.Run("sink failure", func(t *testing.T) {
		statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
	})
}

// TestNetworkConnectionsKeepsStderrAboveStatusLimit checks R17: the status
// keeps the full stderr of each command in a descriptive key, also when the
// stderr is larger than the status record limit. Each stderr issue stays in
// the sample as a short pointer to its key.
func TestNetworkConnectionsKeepsStderrAboveStatusLimit(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	lsofStderr := "lsof: " + strings.Repeat("w", 1<<20)
	pathStderr := "lsof path: " + strings.Repeat("p", 1<<20)
	m := connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: out, stderr: lsofStderr}, nil
		},
		pathRunner: func(_ context.Context, _ time.Duration, _ []int) (commandResult, error) {
			return commandResult{stderr: pathStderr}, nil
		},
	}

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["lsof_stderr"] != lsofStderr {
		t.Errorf("lsof_stderr has %d bytes, want the full %d bytes", len(fmt.Sprint(status.Data["lsof_stderr"])), len(lsofStderr))
	}
	if status.Data["process_path_stderr"] != pathStderr {
		t.Errorf("process_path_stderr has %d bytes, want the full %d bytes", len(fmt.Sprint(status.Data["process_path_stderr"])), len(pathStderr))
	}
	for _, key := range []string{"lsof_stderr_base64", "process_path_stderr_base64"} {
		if v, ok := status.Data[key]; ok {
			t.Errorf("%s present = %.40v, want absent for valid UTF-8 stderr", key, v)
		}
	}
	if status.Data["source_issue_count"] != 2 {
		t.Errorf("source_issue_count = %v, want 2", status.Data["source_issue_count"])
	}
	requireStderrPointers(t, status, map[string]string{
		lsofConnectionsSource: stderrPointer(len(lsofStderr), "lsof_stderr"),
		processPathSource:     stderrPointer(len(pathStderr), "process_path_stderr"),
	})
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false: the status keeps the full stderr", status.Data["partial"])
	}
}

// TestNetworkConnectionsKeepsStderrOfFailedCommand checks that a failed
// command with stderr gets its source_errors entry and its stderr key.
func TestNetworkConnectionsKeepsStderrOfFailedCommand(t *testing.T) {
	out := lsofFixture([]string{"p100", "cserver", "u501", "Lalice", "f3", "tIPv4", "PTCP", "n127.0.0.1:8080", "TST=LISTEN"})
	lsofStderr := "lsof: WARNING: can't stat() fuse file system\n"
	pathStderr := "lsof: no such process\n"
	m := connectionsModule{
		lsofRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: out, stderr: lsofStderr}, errors.New("exit status 1")
		},
		pathRunner: func(_ context.Context, _ time.Duration, _ []int) (commandResult, error) {
			return commandResult{stderr: pathStderr}, errors.New("exit status 1")
		},
	}

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	status := requireKindRecord(t, recs, "collection_status")
	requireSourceError(t, status, lsofTool, "run: exit status 1")
	if status.Data["lsof_stderr"] != lsofStderr {
		t.Errorf("lsof_stderr = %q, want %q", status.Data["lsof_stderr"], lsofStderr)
	}
	if status.Data["process_path_stderr"] != pathStderr {
		t.Errorf("process_path_stderr = %q, want %q", status.Data["process_path_stderr"], pathStderr)
	}
	if got := statusIssues(status, "enrichment"); len(got) != 1 || got[0]["path"] != processPathSource {
		t.Errorf("enrichment issues = %#v, want one for %s", got, processPathSource)
	}
	requireStderrPointers(t, status, map[string]string{
		lsofConnectionsSource: stderrPointer(len(lsofStderr), "lsof_stderr"),
		processPathSource:     stderrPointer(len(pathStderr), "process_path_stderr"),
	})
}
