// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func stubNeighbor(arpOut []byte, arpErr error, ndpOut []byte, ndpErr error) neighborCacheModule {
	return stubNeighborFull(neighborStub{arpOut: arpOut, arpErr: arpErr, ndpOut: ndpOut, ndpErr: ndpErr})
}

type neighborStub struct {
	arpOut, ndpOut, arpReachabilityOut, ndpReachabilityOut, routeOut []byte
	arpErr, ndpErr, arpReachabilityErr, ndpReachabilityErr, routeErr error
	arpStderr, ndpStderr                                             string
	arpReachabilityStderr, ndpReachabilityStderr, routeStderr        string
}

type neighborResolverFunc func(context.Context, string) ([]string, error)

func (f neighborResolverFunc) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return f(ctx, addr)
}

func stubNeighborFull(s neighborStub) neighborCacheModule {
	return neighborCacheModule{
		resolver: neighborResolverFunc(func(context.Context, string) ([]string, error) {
			return nil, nil
		}),
		arpRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: s.arpOut, stderr: s.arpStderr}, s.arpErr
		},
		ndpRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: s.ndpOut, stderr: s.ndpStderr}, s.ndpErr
		},
		arpReachabilityRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: s.arpReachabilityOut, stderr: s.arpReachabilityStderr}, s.arpReachabilityErr
		},
		ndpReachabilityRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: s.ndpReachabilityOut, stderr: s.ndpReachabilityStderr}, s.ndpReachabilityErr
		},
		routeRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{stdout: s.routeOut, stderr: s.routeStderr}, s.routeErr
		},
	}
}

func recordByIP(recs []types.Record, kind, ip string) map[string]any {
	for _, r := range recordsByKind(recs, kind) {
		if r.Data["ip"] == ip {
			return r.Data
		}
	}
	return nil
}

func hasLabel(data map[string]any, label string) bool {
	labels, ok := data["context_labels"].([]string)
	if !ok {
		return false
	}
	for _, got := range labels {
		if got == label {
			return true
		}
	}
	return false
}

// Addresses and hostnames below are synthetic. MAC values retain the address
// bits and short octets required to test classification and normalization.
const arpFixture = `? (192.0.2.1) at 0:0:5e:0:53:5 on en0 ifscope [ethernet]
host.local (192.0.2.25) at 02:00:5e:00:53:06 on en0 ifscope permanent [ethernet]
? (192.0.2.99) at (incomplete) on en0 [ethernet]
garbage arp line`

const ndpFixture = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                             2:0:5e:0:53:7   en0 permanent R
fd00::1234                         (incomplete)       utun4 permanent R`

func TestNeighborCacheStream(t *testing.T) {
	m := stubNeighbor([]byte(arpFixture), nil, []byte(ndpFixture), nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	arp := recordsByKind(recs, "arp_entry")
	if len(arp) != 4 { // 3 parsed + 1 raw/unparsed
		t.Fatalf("arp_entry = %d, want 4", len(arp))
	}
	ndp := recordsByKind(recs, "ndp_entry")
	if len(ndp) != 2 {
		t.Fatalf("ndp_entry = %d, want 2 (header skipped)", len(ndp))
	}

	// ARP: MAC normalized + protocol tag.
	var arp1 map[string]any
	for _, r := range arp {
		if r.Data["ip"] == "192.0.2.1" {
			arp1 = r.Data
		}
	}
	if arp1 == nil {
		t.Fatal("missing arp entry 192.0.2.1")
	}
	if arp1["mac"] != "00:00:5e:00:53:05" {
		t.Errorf("arp mac = %v, want zero-padded", arp1["mac"])
	}
	if arp1["protocol"] != "ipv4" {
		t.Errorf("arp protocol = %v", arp1["protocol"])
	}

	// NDP: IPv6 %zone split, MAC normalized, protocol tag.
	var ndp1 map[string]any
	for _, r := range ndp {
		if r.Data["ip"] == "fe80::1" {
			ndp1 = r.Data
		}
	}
	if ndp1 == nil {
		t.Fatal("missing ndp entry fe80::1")
	}
	if ndp1["ip_zone"] != "en0" {
		t.Errorf("ndp ip_zone = %v, want en0", ndp1["ip_zone"])
	}
	if ndp1["mac"] != "02:00:5e:00:53:07" {
		t.Errorf("ndp mac = %v, want zero-padded lowercase", ndp1["mac"])
	}
	if ndp1["protocol"] != "ipv6" {
		t.Errorf("ndp protocol = %v", ndp1["protocol"])
	}
	// incomplete ndp entry flagged
	var incompleteFound bool
	for _, r := range ndp {
		if r.Data["incomplete"] == true {
			incompleteFound = true
		}
	}
	if !incompleteFound {
		t.Error("expected an incomplete ndp entry")
	}

	status := recordsByKind(recs, "collection_status")
	if len(status) != 1 {
		t.Fatalf("status = %d, want 1", len(status))
	}
	if status[0].Data["arp_emitted"] != 4 {
		t.Errorf("arp_emitted = %v, want 4", status[0].Data["arp_emitted"])
	}
	if status[0].Data["arp_parsed_count"] != 3 {
		t.Errorf("arp_parsed = %v, want 3", status[0].Data["arp_parsed_count"])
	}
	if status[0].Data["ndp_emitted"] != 2 {
		t.Errorf("ndp_emitted = %v, want 2", status[0].Data["ndp_emitted"])
	}
	if status[0].Data["ndp_parsed_count"] != 2 {
		t.Errorf("ndp_parsed = %v, want 2", status[0].Data["ndp_parsed_count"])
	}
	if status[0].Data["unparsed_lines_count"] != 1 {
		t.Errorf("unparsed_lines = %v, want 1", status[0].Data["unparsed_lines_count"])
	}
}

func TestNeighborHostnameUpdate(t *testing.T) {
	m := stubNeighbor([]byte(arpFixture), nil, []byte(ndpFixture), nil)
	m.resolver = neighborResolverFunc(func(_ context.Context, addr string) ([]string, error) {
		switch addr {
		case "192.0.2.1":
			return []string{"example-router.local.", "EXAMPLE-ROUTER.local."}, nil
		case "fe80::1%en0":
			return []string{"example-device.local."}, nil
		default:
			return nil, errors.New("no reverse name")
		}
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	arp := recordByIP(recs, "arp_entry", "192.0.2.1")
	if arp["hostname_resolved"] != "example-router.local" || arp["hostname_source"] != "reverse_dns" {
		t.Fatalf("ARP hostname enrichment = %v / %v, want example-router.local / reverse_dns", arp["hostname_resolved"], arp["hostname_source"])
	}
	ndp := recordByIP(recs, "ndp_entry", "fe80::1")
	if ndp["hostname_resolved"] != "example-device.local" || ndp["hostname_source"] != "reverse_dns" {
		t.Fatalf("NDP hostname enrichment = %v / %v, want example-device.local / reverse_dns", ndp["hostname_resolved"], ndp["hostname_source"])
	}
	existing := recordByIP(recs, "arp_entry", "192.0.2.25")
	if existing["hostname_resolved"] != "host.local" || existing["hostname_source"] != "arp_table" {
		t.Fatalf("ARP table hostname = %v / %v, want host.local / arp_table", existing["hostname_resolved"], existing["hostname_source"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["hostname_enrichment_resolved_count"] != 2 || status.Data["hostname_records_enriched_count"] != 2 {
		t.Fatalf("hostname counters = resolved %v, records %v; want 2 / 2", status.Data["hostname_enrichment_resolved_count"], status.Data["hostname_records_enriched_count"])
	}
}

func TestNeighborBroadcastMACSkipsHostnameLookup(t *testing.T) {
	m := stubNeighbor([]byte("? (192.168.1.200) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"), nil, nil, nil)
	resolverCalls := 0
	m.resolver = neighborResolverFunc(func(context.Context, string) ([]string, error) {
		resolverCalls++
		return []string{"should-not-resolve.local."}, nil
	})

	records, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if resolverCalls != 0 {
		t.Fatalf("resolver calls = %d, want 0 for broadcast MAC", resolverCalls)
	}
	arp := requireKindRecord(t, records, "arp_entry")
	if arp.Data["ip_is_broadcast"] != true || arp.Data["mac_is_broadcast"] != true {
		t.Fatalf("broadcast classification missing: %v", arp.Data)
	}
	status := requireKindRecord(t, records, "collection_status")
	if status.Data["hostname_enrichment_candidates_count"] != 0 || status.Data["hostname_ineligible_records_excluded"] != 1 {
		t.Fatalf("hostname eligibility counters do not exclude broadcast record: %v", status.Data)
	}
}

func TestBoundedNeighborResolver(t *testing.T) {
	started := make(chan string, 4)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseCalls := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseCalls)
	underlying := neighborResolverFunc(func(ctx context.Context, addr string) ([]string, error) {
		if ctx.Done() != nil {
			return nil, errors.New("underlying resolver received a cancelable context")
		}
		started <- addr
		<-release
		return []string{"peer.local."}, nil
	})
	resolver := newBoundedNeighborResolver(underlying, 2)

	results := make(chan error, 4)
	for i := range 4 {
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			_, err := resolver.LookupAddr(ctx, fmt.Sprintf("10.0.0.%d", i+1))
			results <- err
		}()
	}
	for range 2 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("two underlying resolver calls did not start")
		}
	}

	capacityLimited := 0
	for range 4 {
		select {
		case err := <-results:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("lookup error = %v, want deadline exceeded", err)
			}
			if errors.Is(err, errNeighborResolverCapacity) {
				capacityLimited++
			}
		case <-time.After(time.Second):
			t.Fatal("bounded resolver did not return at caller deadlines")
		}
	}
	if capacityLimited != 2 {
		t.Fatalf("capacity-limited lookups = %d, want 2", capacityLimited)
	}
	select {
	case addr := <-started:
		t.Fatalf("underlying resolver exceeded its two-call limit with %s", addr)
	default:
	}

	releaseCalls()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	names, err := resolver.LookupAddr(ctx, "10.0.0.9")
	if err != nil {
		t.Fatalf("lookup after slot release: %v", err)
	}
	if len(names) != 1 || names[0] != "peer.local." {
		t.Fatalf("lookup after slot release = %v, want peer.local.", names)
	}
}

func TestNeighborHostnameEmission(t *testing.T) {
	m := stubNeighbor([]byte("? (10.0.0.2) at 0:1:2:3:4:5 on en0 ifscope [ethernet]\n"), nil, nil, nil)
	lookupStarted := make(chan struct{})
	releaseLookup := make(chan struct{})
	var once sync.Once
	m.resolver = neighborResolverFunc(func(ctx context.Context, _ string) ([]string, error) {
		once.Do(func() { close(lookupStarted) })
		select {
		case <-releaseLookup:
			return []string{"peer.local."}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	m.hostnameTimeout = time.Second
	m.hostnameBudget = time.Second
	emitted := make(chan types.Record, 4)
	done := make(chan error, 1)
	go func() {
		done <- m.Stream(t.Context(), newTestCollectionRun(m), func(record types.Record) error {
			emitted <- record
			return nil
		})
	}()

	<-lookupStarted
	select {
	case record := <-emitted:
		t.Fatalf("record emitted before enrichment finished: %v", record.Data)
	default:
	}
	close(releaseLookup)
	if err := <-done; err != nil {
		t.Fatalf("stream: %v", err)
	}
	first := <-emitted
	if first.Data["record_kind"] != "arp_entry" || first.Data["hostname_resolved"] != "peer.local" {
		t.Fatalf("first emitted record = %v, want enriched arp_entry", first.Data)
	}
}

func TestNeighborHostnameBudget(t *testing.T) {
	var fixture strings.Builder
	for i := 1; i <= 64; i++ {
		fmt.Fprintf(&fixture, "? (10.0.0.%d) at 0:1:2:3:4:%x on en0 ifscope [ethernet]\n", i, i)
	}
	m := stubNeighbor([]byte(fixture.String()), nil, nil, nil)
	releaseResolver := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseResolver) }) }
	t.Cleanup(release)
	m.resolver = neighborResolverFunc(func(context.Context, string) ([]string, error) {
		<-releaseResolver // Simulate a resolver that does not honor cancellation.
		return nil, nil
	})
	m.hostnameTimeout = 250 * time.Millisecond
	m.hostnameBudget = 30 * time.Millisecond
	m.hostnameWorkers = 4

	type collectResult struct {
		records []types.Record
		err     error
	}
	done := make(chan collectResult, 1)
	started := time.Now()
	go func() {
		recs, err := collectTestModule(t.Context(), m)
		done <- collectResult{records: recs, err: err}
	}()
	var result collectResult
	select {
	case result = <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("collection did not respect the hostname enrichment budget")
	}
	elapsed := time.Since(started)
	release()
	if result.err != nil {
		t.Fatalf("collect: %v", result.err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("collection took %v, want bounded hostname pass", elapsed)
	}
	arp := recordsByKind(result.records, "arp_entry")
	if len(arp) != 64 {
		t.Fatalf("arp_entry = %d, want all 64 primary records", len(arp))
	}
	for _, record := range arp {
		if _, exists := record.Data["hostname_resolved"]; exists {
			t.Fatalf("timed-out enrichment added hostname: %v", record.Data)
		}
	}
	status := requireKindRecord(t, result.records, "collection_status")
	if status.Data["hostname_enrichment_budget_exhausted"] != true {
		t.Fatalf("hostname_enrichment_budget_exhausted = %v, want true", status.Data["hostname_enrichment_budget_exhausted"])
	}
	if timeouts, _ := status.Data["hostname_enrichment_timeout_count"].(int); timeouts == 0 {
		t.Fatalf("hostname_enrichment_timeout_count = %v, want non-zero", status.Data["hostname_enrichment_timeout_count"])
	}
	if status.Data["hostname_enrichment_attempted_count"] != 4 || status.Data["hostname_enrichment_completed_count"] != 0 {
		t.Fatalf("hostname lookup accounting = attempted %v, completed %v; want 4 / 0", status.Data["hostname_enrichment_attempted_count"], status.Data["hostname_enrichment_completed_count"])
	}
	if status.Data["hostname_enrichment_abandoned_in_flight_count"] != 4 {
		t.Fatalf("hostname_enrichment_abandoned_in_flight = %v, want 4", status.Data["hostname_enrichment_abandoned_in_flight_count"])
	}
	if status.Data["hostname_enrichment_skipped_count"] != 60 {
		t.Fatalf("hostname_enrichment_skipped = %v, want 60 unstarted lookup targets", status.Data["hostname_enrichment_skipped_count"])
	}
}

func TestNeighborResultDrain(t *testing.T) {
	resolvedRecord := map[string]any{"record_kind": "arp_entry", "ip": "10.0.0.2"}
	results := make(chan hostnameLookupResult, 3)
	results <- hostnameLookupResult{
		target: hostnameLookupTarget{addr: "10.0.0.2", records: []map[string]any{resolvedRecord}},
		names:  []string{"peer.local."},
	}
	results <- hostnameLookupResult{
		target:   hostnameLookupTarget{addr: "10.0.0.3"},
		err:      context.DeadlineExceeded,
		timedOut: true,
	}
	results <- hostnameLookupResult{
		target:          hostnameLookupTarget{addr: "10.0.0.4"},
		err:             errNeighborResolverCapacity,
		capacityLimited: true,
	}
	stats := &neighborStats{hostnameAttempted: 3}

	drainHostnameLookupResults(stats, results)

	if stats.hostnameCompleted != 3 || stats.hostnameResolved != 1 || stats.hostnameTimeouts != 1 || stats.hostnameCapacityLimited != 1 {
		t.Fatalf("drained result counters = completed %d, resolved %d, timeouts %d, capacity %d; want 3, 1, 1, 1", stats.hostnameCompleted, stats.hostnameResolved, stats.hostnameTimeouts, stats.hostnameCapacityLimited)
	}
	if resolvedRecord["hostname_resolved"] != "peer.local" || resolvedRecord["hostname_source"] != "reverse_dns" {
		t.Fatalf("drained successful result was not applied: %v", resolvedRecord)
	}
}

func TestNeighborCanceledPassStartsNoLookups(t *testing.T) {
	resolverCalls := make(chan struct{}, 1)
	m := stubNeighbor(nil, nil, nil, nil)
	m.resolver = neighborResolverFunc(func(context.Context, string) ([]string, error) {
		resolverCalls <- struct{}{}
		return nil, nil
	})
	records := []types.Record{{Data: map[string]any{"record_kind": "arp_entry", "ip": "10.0.0.2"}}}
	stats := &neighborStats{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	m.enrichNeighborHostnames(ctx, stats, records)

	select {
	case <-resolverCalls:
		t.Fatal("resolver was called after the enrichment pass was canceled")
	default:
	}
	if stats.hostnameAttempted != 0 || stats.hostnameSkipped != 1 || stats.hostnameCanceled != 0 {
		t.Fatalf("canceled pass counters = attempted %d, skipped %d, canceled %d; want 0, 1, 0", stats.hostnameAttempted, stats.hostnameSkipped, stats.hostnameCanceled)
	}
}

func TestNeighborCancellationFlush(t *testing.T) {
	arpInput := []byte("? (10.0.0.2) at 0:1:2:3:4:5 on en0 ifscope [ethernet]\n")
	ndpInput := []byte("Neighbor Linklayer-Address Netif Expire St Flgs Prbs\nfe80::1%en0 2:0:5e:0:53:7 en0 permanent R\n")
	m := stubNeighbor(arpInput, nil, ndpInput, nil)
	lookupStarted := make(chan struct{})
	var once sync.Once
	m.resolver = neighborResolverFunc(func(ctx context.Context, _ string) ([]string, error) {
		once.Do(func() { close(lookupStarted) })
		<-ctx.Done()
		return nil, ctx.Err()
	})
	m.hostnameBudget = time.Second

	ctx, cancel := context.WithCancel(t.Context())
	var records []types.Record
	done := make(chan error, 1)
	go func() {
		done <- m.Stream(ctx, newTestCollectionRun(m), func(record types.Record) error {
			records = append(records, record)
			return nil
		})
	}()
	<-lookupStarted
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context canceled", err)
	}

	if got := len(recordsByKind(records, "arp_entry")); got != 1 {
		t.Fatalf("arp_entry records after cancellation = %d, want 1", got)
	}
	if got := len(recordsByKind(records, "ndp_entry")); got != 1 {
		t.Fatalf("ndp_entry records after cancellation = %d, want 1", got)
	}
	for _, kind := range []string{"arp_entry", "ndp_entry"} {
		for _, record := range recordsByKind(records, kind) {
			if _, ok := record.Data["hostname_resolved"]; ok {
				t.Fatalf("%s received hostname after canceled enrichment: %v", kind, record.Data)
			}
		}
	}
	status := requireKindRecord(t, records, "collection_status")
	if status.Data["arp_captured_count"] != 1 || status.Data["arp_emitted"] != 1 || status.Data["ndp_captured_count"] != 1 || status.Data["ndp_emitted"] != 1 {
		t.Fatalf("interrupted primary counters are not accurate: %v", status.Data)
	}
	if status.Data["termination"] != collection.TerminationCancelled || status.Data["partial"] != true {
		t.Fatalf("interrupted status termination, partial = %v, %v; want cancelled, true", status.Data["termination"], status.Data["partial"])
	}
	attempted, _ := status.Data["hostname_enrichment_attempted_count"].(int)
	if status.Data["hostname_enrichment_canceled_count"] != attempted {
		t.Fatalf("canceled hostname lookups = %v, want attempted count %d", status.Data["hostname_enrichment_canceled_count"], attempted)
	}
	if status.Data["hostname_enrichment_timeout_count"] != 0 || status.Data["hostname_enrichment_error_count"] != 0 || status.Data["hostname_enrichment_abandoned_in_flight_count"] != 0 {
		t.Fatalf("parent cancellation was classified as a resolver failure: %v", status.Data)
	}
	if status.Data["hostname_enrichment_budget_exhausted"] != false {
		t.Fatalf("hostname_enrichment_budget_exhausted = %v, want false", status.Data["hostname_enrichment_budget_exhausted"])
	}
}

func TestNeighborCallbackFailureStopsEmission(t *testing.T) {
	const arpOut = `? (192.168.1.1) at 00:00:5e:00:53:08 on en0 ifscope [ethernet]`
	const arpReachability = `Neighbor Linklayer Address Expire(O) Expire(I) Netif Refs Prbs
192.168.1.200 aa:bb:cc:dd:ee:ff 2m00s 1m00s en0 3 1
192.168.1.201 aa:bb:cc:dd:ee:01 2m00s 1m00s en0 3 1`
	m := stubNeighborFull(neighborStub{
		arpOut:             []byte(arpOut),
		arpReachabilityOut: []byte(arpReachability),
	})
	ctx, cancel := context.WithCancel(t.Context())
	callbackErr := errors.New("output stopped")
	calls := 0
	err := m.Stream(ctx, newTestCollectionRun(m), func(record types.Record) error {
		calls++
		if record.Data["record_kind"] == "arp_reachability_entry" {
			cancel()
			return callbackErr
		}
		return nil
	})
	// The callback also cancelled ctx, so Stream returns the cause.
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if calls != 2 {
		t.Fatalf("callback calls = %d, want primary record and one failed reachability record", calls)
	}
}

func TestNeighborCacheSourceIsolation(t *testing.T) {
	cases := []struct {
		name          string
		arpOut        []byte
		arpErr        error
		ndpOut        []byte
		ndpErr        error
		wantErrSource string
		wantErrPath   string
		wantOtherKind string
		wantOther     int
	}{
		{
			name:          "arp fails ndp succeeds",
			arpErr:        errors.New("arp exploded"),
			ndpOut:        []byte(ndpFixture),
			wantErrSource: arpTool,
			wantErrPath:   arpSource,
			wantOtherKind: "ndp_entry",
			wantOther:     2,
		},
		{
			name:          "ndp fails arp succeeds",
			arpOut:        []byte(arpFixture),
			ndpErr:        errors.New("ndp exploded"),
			wantErrSource: ndpTool,
			wantErrPath:   ndpSource,
			wantOtherKind: "arp_entry",
			wantOther:     4,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := stubNeighbor(tc.arpOut, tc.arpErr, tc.ndpOut, tc.ndpErr)
			recs, err := collectTestModule(t.Context(), m)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			errRec := requireKindRecord(t, recs, "collection_error")
			if errRec.Data["source"] != tc.wantErrSource || errRec.Data["path"] != tc.wantErrPath {
				t.Fatalf("collection_error source, path = %v, %v; want %s, %s", errRec.Data["source"], errRec.Data["path"], tc.wantErrSource, tc.wantErrPath)
			}
			if errRec.Data["error"] == "" {
				t.Fatal("collection_error error is empty")
			}
			if got := len(recordsByKind(recs, tc.wantOtherKind)); got != tc.wantOther {
				t.Fatalf("%s should still collect despite other source failure, got %d", tc.wantOtherKind, got)
			}
			status := requireKindRecord(t, recs, "collection_status")
			sourceErrors, ok := status.Data["source_errors"].(map[string]string)
			if !ok || sourceErrors[tc.wantErrSource] == "" {
				t.Fatalf("source_errors = %#v, want %s source error", status.Data["source_errors"], tc.wantErrSource)
			}
		})
	}
}

// TestNeighborCachePartialError: a runner that returns output AND a non-zero
// error (ndp's common per-interface ioctl failure) must still be parsed, with
// the error recorded softly in the status record — never discarded.
func TestNeighborCachePartialError(t *testing.T) {
	cases := []struct {
		name       string
		arpErr     error
		ndpErr     error
		wantSource string
		wantKind   string
		wantCount  int
	}{
		{
			name:       "arp partial error",
			arpErr:     errors.New("arp: partial ioctl failure"),
			wantSource: arpTool,
			wantKind:   "arp_entry",
			wantCount:  4,
		},
		{
			name:       "ndp partial error",
			ndpErr:     errors.New("ndp: ioctl(SIOCGNBRINFO_IN6): Invalid argument"),
			wantSource: ndpTool,
			wantKind:   "ndp_entry",
			wantCount:  2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := stubNeighbor([]byte(arpFixture), tc.arpErr, []byte(ndpFixture), tc.ndpErr)
			recs, err := collectTestModule(t.Context(), m)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			if got := len(recordsByKind(recs, tc.wantKind)); got != tc.wantCount {
				t.Errorf("%s entries should be parsed despite the error, got %d", tc.wantKind, got)
			}
			if len(recordsByKind(recs, "collection_error")) != 0 {
				t.Error("partial error (output present) should not emit a hard collection_error")
			}
			status := requireKindRecord(t, recs, "collection_status")
			if se, ok := status.Data["source_errors"].(map[string]string); !ok || se[tc.wantSource] == "" {
				t.Errorf("expected %s error recorded softly in status, got %v", tc.wantSource, status.Data["source_errors"])
			}
		})
	}
}

func TestNeighborCacheEmitErrorPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("arp partial failure")
	emitErr := errors.New("emit failed")
	m := stubNeighbor([]byte("? (10.0.0.1) at 0:1:2:3:4:5 on en0 ifscope [ethernet]\n"), sourceErr, nil, nil)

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

func TestNeighborCacheSourceErrorCancellationPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("arp permission denied")
	m := stubNeighbor(nil, sourceErr, nil, nil)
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
	requireSourceError(t, status, arpTool, sourceErr.Error())
}

func TestNeighborCacheSourceExecutionCancellationPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("arp execution failed")
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	m := neighborCacheModule{
		arpRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			cancel()
			return commandResult{stderr: "arp stderr"}, sourceErr
		},
		ndpRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{}, nil
		},
		arpReachabilityRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{}, nil
		},
		ndpReachabilityRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{}, nil
		},
		routeRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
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
	// Only the status record: the source failed and ctx stopped the run.
	if len(recs) != 1 {
		t.Fatalf("records = %d, want only the status record after source execution cancellation", len(recs))
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	requireSourceError(t, status, arpTool, sourceErr.Error())
}

func TestNeighborCacheEnrichmentExecutionCancellationPreservesSourceError(t *testing.T) {
	sourceErr := errors.New("arp reachability failed")
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	m := neighborCacheModule{
		arpRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{}, nil
		},
		ndpRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{}, nil
		},
		arpReachabilityRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			cancel()
			return commandResult{stderr: "reachability stderr"}, sourceErr
		},
		ndpReachabilityRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
			return commandResult{}, nil
		},
		routeRunner: func(_ context.Context, _ time.Duration) (commandResult, error) {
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
	// Only the status record: the source failed and ctx stopped the run.
	if len(recs) != 1 {
		t.Fatalf("records = %d, want only the status record after enrichment execution cancellation", len(recs))
	}
	status := requireStatus(t, recs, collection.TerminationCancelled)
	requireSourceError(t, status, arpTool, sourceErr.Error())
}

func TestNormalizeMAC(t *testing.T) {
	cases := map[string]struct {
		want string
		ok   bool
	}{
		"0:0:5e:0:53:5":     {want: "00:00:5e:00:53:05", ok: true},
		"00:00:5E:00:53:04": {want: "00:00:5e:00:53:04", ok: true},
		"1:2":               {want: "1:2", ok: false},
		"notamac":           {want: "notamac", ok: false},
	}
	for in, tc := range cases {
		got, ok := normalizeMAC(in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("normalizeMAC(%q) = %q, %v; want %q, %v", in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNeighborCacheInvalidNeighborIPPreservesRaw(t *testing.T) {
	const ndpOut = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
not-an-ip%en0                           2:0:5e:0:53:7   en0 permanent R`
	m := stubNeighbor([]byte("? (not-an-ip) at 0:1:2:3:4:5 on en0 ifscope [ethernet]\n"), nil, []byte(ndpOut), nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	arp := requireKindRecord(t, recs, "arp_entry")
	requireAbsent(t, arp.Data, "ip")
	if arp.Data["ip_raw"] != "not-an-ip" {
		t.Fatalf("arp ip_raw = %v, want not-an-ip", arp.Data["ip_raw"])
	}
	if arp.Data["parse_error"] != "invalid neighbor ip" {
		t.Fatalf("arp parse_error = %v, want invalid neighbor ip", arp.Data["parse_error"])
	}
	ndp := requireKindRecord(t, recs, "ndp_entry")
	requireAbsent(t, ndp.Data, "ip")
	if ndp.Data["ip_raw"] != "not-an-ip" || ndp.Data["ip_zone"] != "en0" {
		t.Fatalf("ndp raw IP fields missing: %#v", ndp.Data)
	}
	if ndp.Data["parse_error"] != "invalid neighbor ip" {
		t.Fatalf("ndp parse_error = %v, want invalid neighbor ip", ndp.Data["parse_error"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["arp_emitted"] != 1 || status.Data["arp_parsed_count"] != 0 || status.Data["ndp_emitted"] != 1 || status.Data["ndp_parsed_count"] != 0 {
		t.Fatalf("status counts = %#v, want emitted raw records with zero parsed primary rows", status.Data)
	}
}

func TestNeighborCacheInvalidReachabilityFieldsPreserveRaw(t *testing.T) {
	const arpReachability = `Neighbor                Linklayer Address Expire(O) Expire(I) Netif Refs Prbs
not-an-ip               aa:bb:cc:dd:ee:ff 2m00s     1m00s     en0   nope  maybe`
	const ndpReachability = `Neighbor                                Linklayer Address  Netif Expire(O) Expire(I) St Flgs Prbs
not-an-ip%en0                          12:34:56:78:9a:bc    en0  21h expired   S  R    nope`
	m := stubNeighborFull(neighborStub{
		arpReachabilityOut: []byte(arpReachability),
		ndpReachabilityOut: []byte(ndpReachability),
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	arp := requireKindRecord(t, recs, "arp_reachability_entry")
	requireAbsent(t, arp.Data, "ip")
	if arp.Data["ip_raw"] != "not-an-ip" {
		t.Fatalf("arp reachability ip_raw = %v, want not-an-ip", arp.Data["ip_raw"])
	}
	if arp.Data["reachability_references_raw"] != "nope" || arp.Data["reachability_probes_raw"] != "maybe" {
		t.Fatalf("arp reachability raw counters missing: %#v", arp.Data)
	}
	if arp.Data["parse_error"] != "invalid neighbor ip; reachability_references_raw is not an integer; reachability_probes_raw is not an integer" {
		t.Fatalf("arp reachability parse_error = %v", arp.Data["parse_error"])
	}
	ndp := requireKindRecord(t, recs, "ndp_reachability_entry")
	requireAbsent(t, ndp.Data, "ip")
	if ndp.Data["ip_raw"] != "not-an-ip" || ndp.Data["ip_zone"] != "en0" {
		t.Fatalf("ndp reachability raw IP fields missing: %#v", ndp.Data)
	}
	if ndp.Data["reachability_probes_raw"] != "nope" {
		t.Fatalf("ndp reachability_probes_raw = %v, want nope", ndp.Data["reachability_probes_raw"])
	}
	if ndp.Data["parse_error"] != "invalid neighbor ip; reachability_probes_raw is not an integer" {
		t.Fatalf("ndp reachability parse_error = %v", ndp.Data["parse_error"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	// The raw lines are kept, so no evidence is missing.
	if status.Data["source_errors"] != nil || status.Data["partial"] != false {
		t.Fatalf("source_errors, partial = %#v, %v; want none, false: the raw lines are kept", status.Data["source_errors"], status.Data["partial"])
	}
	if status.Data["unparsed_lines_count"] != 2 {
		t.Fatalf("unparsed_lines = %v, want 2 malformed reachability rows", status.Data["unparsed_lines_count"])
	}
	unparsed, ok := status.Data["unparsed_context_lines"].(map[string][]string)
	if !ok {
		t.Fatalf("unparsed_context_lines type = %T", status.Data["unparsed_context_lines"])
	}
	if got := len(unparsed[arpReachabilitySource]); got != 1 {
		t.Fatalf("arp unparsed context lines = %d, want 1", got)
	}
	if got := len(unparsed[ndpReachabilitySource]); got != 1 {
		t.Fatalf("ndp unparsed context lines = %d, want 1", got)
	}
}

func TestNeighborCacheInvalidReachabilityMACIsStatusVisible(t *testing.T) {
	const arpReachability = `Neighbor                Linklayer Address Expire(O) Expire(I) Netif Refs Prbs
192.168.1.200           not-a-mac 2m00s     1m00s     en0   3     1`
	const ndpReachability = `Neighbor                                Linklayer Address  Netif Expire(O) Expire(I) St Flgs Prbs
fe80::200%en0                          not-a-mac    en0  21h expired   S  R    4`
	m := stubNeighborFull(neighborStub{
		arpReachabilityOut: []byte(arpReachability),
		ndpReachabilityOut: []byte(ndpReachability),
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	arp := requireKindRecord(t, recs, "arp_reachability_entry")
	if arp.Data["reachability_mac_raw"] != "not-a-mac" {
		t.Fatalf("arp reachability_mac_raw = %v, want not-a-mac", arp.Data["reachability_mac_raw"])
	}
	requireAbsent(t, arp.Data, "reachability_mac")
	if arp.Data["parse_error"] != "invalid reachability mac address" {
		t.Fatalf("arp reachability parse_error = %v", arp.Data["parse_error"])
	}
	ndp := requireKindRecord(t, recs, "ndp_reachability_entry")
	if ndp.Data["reachability_mac_raw"] != "not-a-mac" {
		t.Fatalf("ndp reachability_mac_raw = %v, want not-a-mac", ndp.Data["reachability_mac_raw"])
	}
	requireAbsent(t, ndp.Data, "reachability_mac")
	if ndp.Data["parse_error"] != "invalid reachability mac address" {
		t.Fatalf("ndp reachability parse_error = %v", ndp.Data["parse_error"])
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["unparsed_lines_count"] != 2 {
		t.Fatalf("unparsed_lines = %v, want 2 malformed reachability rows", status.Data["unparsed_lines_count"])
	}
	// The raw lines are kept, so no evidence is missing.
	if status.Data["source_errors"] != nil || status.Data["partial"] != false {
		t.Fatalf("source_errors, partial = %#v, %v; want none, false: the raw lines are kept", status.Data["source_errors"], status.Data["partial"])
	}
	unparsed, ok := status.Data["unparsed_context_lines"].(map[string][]string)
	if !ok {
		t.Fatalf("unparsed_context_lines type = %T", status.Data["unparsed_context_lines"])
	}
	if got := len(unparsed[arpReachabilitySource]); got != 1 {
		t.Fatalf("arp unparsed context lines = %d, want 1", got)
	}
	if got := len(unparsed[ndpReachabilitySource]); got != 1 {
		t.Fatalf("ndp unparsed context lines = %d, want 1", got)
	}
}

func TestNeighborCacheMalformedPrimaryRowsEmitRaw(t *testing.T) {
	m := stubNeighbor([]byte("bad arp row\n"), nil, []byte("bad ndp row\n"), nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	arp := requireKindRecord(t, recs, "arp_entry")
	if arp.Data["raw"] != "bad arp row" || arp.Data["parse_error"] == nil {
		t.Fatalf("malformed arp row not preserved with parse_error: %#v", arp.Data)
	}
	ndp := requireKindRecord(t, recs, "ndp_entry")
	if ndp.Data["raw"] != "bad ndp row" || ndp.Data["parse_error"] == nil {
		t.Fatalf("malformed ndp row not preserved with parse_error: %#v", ndp.Data)
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["unparsed_lines_count"] != 2 {
		t.Fatalf("unparsed_lines = %v, want 2", status.Data["unparsed_lines_count"])
	}
}

// TestNeighborCacheNDPColumns: the NDP Prbs (probe count) column is captured
// dynamically, not dropped by a hard-coded field index.
func TestNeighborCacheNDPColumns(t *testing.T) {
	const ndp7col = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fe80::2%en0                             00:00:5e:00:53:09  en0 23h59m58s S  R    5
fe80::3%en0                             00:00:5e:00:53:0a  en0 23h59m58s S       7`
	m := stubNeighbor([]byte("? (10.0.0.1) at 0:1:2:3:4:5 on en0 ifscope notstatic [ethernet]\n"), nil, []byte(ndp7col), nil)

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	ndp := recordsByKind(recs, "ndp_entry")
	if len(ndp) != 2 {
		t.Fatalf("ndp_entry = %d, want 2", len(ndp))
	}
	withFlags := recordByIP(recs, "ndp_entry", "fe80::2")
	if withFlags == nil {
		t.Fatal("missing ndp entry fe80::2")
	}
	if got := withFlags["probes"]; got != 5 {
		t.Errorf("ndp probes = %v, want 5 (Prbs column must not be dropped)", got)
	}
	if got := withFlags["flags"]; got != "R" {
		t.Errorf("ndp flags = %v, want R", got)
	}
	if got := withFlags["state"]; got != "S" {
		t.Errorf("ndp state = %v, want S", got)
	}
	withoutFlags := recordByIP(recs, "ndp_entry", "fe80::3")
	if withoutFlags == nil {
		t.Fatal("missing ndp entry fe80::3")
	}
	if got := withoutFlags["probes"]; got != 7 {
		t.Errorf("blank-flags ndp probes = %v, want 7", got)
	}
	requireAbsent(t, withoutFlags, "flags")

	arp := recordsByKind(recs, "arp_entry")
	if len(arp) != 1 {
		t.Fatalf("arp_entry = %d, want 1", len(arp))
	}
	if got := arp[0].Data["flags_raw"]; got != "ifscope notstatic [ethernet]" {
		t.Errorf("arp flags_raw = %v, want full trailing text", got)
	}
	if got := arp[0].Data["ifscope"]; got != true {
		t.Errorf("arp ifscope = %v, want true", got)
	}
	requireAbsent(t, arp[0].Data, "static")
}

func TestNeighborCacheContextEnrichment(t *testing.T) {
	recs := collectNeighborContextFixture(t)
	assertGatewayContext(t, recs)
	assertMulticastContext(t, recs)
	assertNDPContext(t, recs)
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["context_enrichers_count"] != 3 {
		t.Errorf("context_enrichers = %v, want 3", status.Data["context_enrichers_count"])
	}
}

func collectNeighborContextFixture(t *testing.T) []types.Record {
	t.Helper()
	const arpOut = `? (192.168.1.1) at 00:00:5e:00:53:08 on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]`
	const ndpOut = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fe80::200:5eff:fe00:5308%en0           00:00:5e:00:53:08    en0 22h45m38s S  R`
	const arpReachability = `Neighbor                Linklayer Address Expire(O) Expire(I) Netif Refs Prbs
192.168.1.1             00:00:5e:00:53:08 1m16s     1m12s     en0   1
192.168.1.1             00:00:5e:00:53:08 2m00s     1m50s     en0   2`
	const ndpReachability = `Neighbor                                Linklayer Address  Netif Expire(O) Expire(I) St Flgs Prbs
fe80::200:5eff:fe00:5308%en0           00:00:5e:00:53:08    en0  22h45m38s expired   S  R    2`
	const routeOut = `   route to: default
destination: default
       gateway: 192.168.1.1
     interface: en0
        flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
          mtu: 1500`
	m := stubNeighborFull(neighborStub{
		arpOut:             []byte(arpOut),
		ndpOut:             []byte(ndpOut),
		arpReachabilityOut: []byte(arpReachability),
		ndpReachabilityOut: []byte(ndpReachability),
		routeOut:           []byte(routeOut),
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	return recs
}

func assertGatewayContext(t *testing.T, recs []types.Record) {
	t.Helper()
	gateway := recordByIP(recs, "arp_entry", "192.168.1.1")
	if gateway == nil {
		t.Fatal("missing enriched gateway ARP entry")
	}
	if gateway["default_gateway"] != true {
		t.Errorf("gateway markers missing: %#v", gateway)
	}
	requireAbsent(t, gateway, "gateway")
	if gateway["default_gateway_interface"] != "en0" {
		t.Errorf("default_gateway_interface = %v, want en0", gateway["default_gateway_interface"])
	}
	if gateway["ip_scope"] != "private" {
		t.Errorf("ip_scope = %v, want private", gateway["ip_scope"])
	}
	if gateway["ifscope"] != true {
		t.Errorf("ifscope = %v, want true", gateway["ifscope"])
	}
	if gateway["expire_original"] != "1m16s" || gateway["expire_interface"] != "1m12s" {
		t.Errorf("expiry enrichment missing: original=%v interface=%v", gateway["expire_original"], gateway["expire_interface"])
	}
	if gateway["reachability_references"] != 1 {
		t.Errorf("reachability_references = %v, want 1", gateway["reachability_references"])
	}
	if gateway["reachability_row_count"] != 2 {
		t.Errorf("reachability_row_count = %v, want 2", gateway["reachability_row_count"])
	}
	rows, ok := gateway["reachability_rows"].([]map[string]any)
	if !ok || len(rows) != 2 {
		t.Fatalf("reachability_rows = %#v, want two preserved rows", gateway["reachability_rows"])
	}
	if rows[0]["reachability_row_index"] != 0 || rows[1]["reachability_row_index"] != 1 {
		t.Fatalf("reachability row indexes missing: %#v", rows)
	}
	if rows[1]["reachability_references"] != 2 || rows[1]["expire_original"] != "2m00s" {
		t.Fatalf("second reachability row not preserved: %#v", rows[1])
	}
	if gateway["mac_type"] != "unicast" || gateway["mac_oui"] != "00:00:5e" {
		t.Errorf("mac enrichment missing: mac_type=%v mac_oui=%v", gateway["mac_type"], gateway["mac_oui"])
	}
	if !hasLabel(gateway, "default_gateway") || !hasLabel(gateway, "private_ip") {
		t.Errorf("gateway context labels missing: %#v", gateway["context_labels"])
	}
}

func assertMulticastContext(t *testing.T, recs []types.Record) {
	t.Helper()
	multicast := recordByIP(recs, "arp_entry", "224.0.0.251")
	if multicast == nil {
		t.Fatal("missing multicast ARP entry")
	}
	if multicast["ip_scope"] != "multicast" {
		t.Errorf("multicast ip_scope = %v, want multicast", multicast["ip_scope"])
	}
	if multicast["mac_type"] != "multicast" {
		t.Errorf("multicast mac_type = %v, want multicast", multicast["mac_type"])
	}
	if multicast["permanent"] != true {
		t.Errorf("permanent = %v, want true", multicast["permanent"])
	}
	if !hasLabel(multicast, "multicast_ip") || !hasLabel(multicast, "ipv4_multicast_mac") {
		t.Errorf("multicast labels missing: %#v", multicast["context_labels"])
	}
}

func assertNDPContext(t *testing.T, recs []types.Record) {
	t.Helper()
	ndp := recordByIP(recs, "ndp_entry", "fe80::200:5eff:fe00:5308")
	if ndp == nil {
		t.Fatal("missing enriched NDP entry")
	}
	if ndp["state_description"] != "stale" {
		t.Errorf("state_description = %v, want stale", ndp["state_description"])
	}
	if ndp["router"] != true {
		t.Errorf("router = %v, want true", ndp["router"])
	}
	if ndp["expire_interface"] != "expired" {
		t.Errorf("expire_interface = %v, want expired", ndp["expire_interface"])
	}
	if ndp["reachability_probes"] != 2 {
		t.Errorf("reachability_probes = %v, want 2", ndp["reachability_probes"])
	}
	if !hasLabel(ndp, "router") || !hasLabel(ndp, "link_local_ip") {
		t.Errorf("ndp labels missing: %#v", ndp["context_labels"])
	}
}

func TestNeighborCacheUnmatchedReachabilityAndDefaultRouteEmit(t *testing.T) {
	const arpOut = `? (192.168.1.1) at 00:00:5e:00:53:08 on en0 ifscope [ethernet]`
	const arpReachability = `Neighbor                Linklayer Address Expire(O) Expire(I) Netif Refs Prbs
192.168.1.200           aa:bb:cc:dd:ee:ff 2m00s     1m00s     en0   3     1
192.168.1.200           aa:bb:cc:dd:ee:ff 3m00s     2m00s     en0   4     2`
	const ndpReachability = `Neighbor                                Linklayer Address  Netif Expire(O) Expire(I) St Flgs Prbs
fe80::200%en0                          12:34:56:78:9a:bc    en0  21h expired   S  R    4`
	const routeOut = `   route to: default
destination: default
       gateway: 192.168.1.254
     interface: en0
        flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
          mtu: 1500`
	m := stubNeighborFull(neighborStub{
		arpOut:             []byte(arpOut),
		arpReachabilityOut: []byte(arpReachability),
		ndpReachabilityOut: []byte(ndpReachability),
		routeOut:           []byte(routeOut),
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	arpReachabilityRecords := recordsByKind(recs, "arp_reachability_entry")
	if len(arpReachabilityRecords) != 2 {
		t.Fatalf("arp_reachability_entry = %d, want 2", len(arpReachabilityRecords))
	}
	for i, rec := range arpReachabilityRecords {
		if rec.SourcePath != arpReachabilitySource {
			t.Fatalf("arp reachability source path = %q, want %q", rec.SourcePath, arpReachabilitySource)
		}
		if rec.Data["primary_match"] != "missing" || rec.Data["ip"] != "192.168.1.200" || rec.Data["interface"] != "en0" {
			t.Fatalf("unmatched arp reachability context missing: %#v", rec.Data)
		}
		if rec.Data["reachability_row_index"] != i || rec.Data["reachability_row_count"] != 2 {
			t.Fatalf("arp reachability row metadata missing: %#v", rec.Data)
		}
	}
	if arpReachabilityRecords[0].Data["reachability_references"] != 3 || arpReachabilityRecords[0].Data["reachability_probes"] != 1 {
		t.Fatalf("first arp reachability counters missing: %#v", arpReachabilityRecords[0].Data)
	}
	if arpReachabilityRecords[1].Data["reachability_references"] != 4 || arpReachabilityRecords[1].Data["reachability_probes"] != 2 {
		t.Fatalf("second arp reachability counters missing: %#v", arpReachabilityRecords[1].Data)
	}

	ndpReachabilityRec := requireKindRecord(t, recs, "ndp_reachability_entry")
	if ndpReachabilityRec.Data["primary_match"] != "missing" || ndpReachabilityRec.Data["ip"] != "fe80::200" {
		t.Fatalf("unmatched ndp reachability context missing: %#v", ndpReachabilityRec.Data)
	}
	if ndpReachabilityRec.Data["reachability_state"] != "S" || ndpReachabilityRec.Data["reachability_flags"] != "R" || ndpReachabilityRec.Data["reachability_probes"] != 4 {
		t.Fatalf("ndp reachability columns missing: %#v", ndpReachabilityRec.Data)
	}

	route := requireKindRecord(t, recs, "default_route")
	if route.SourcePath != defaultRouteSource {
		t.Fatalf("default_route source path = %q, want %q", route.SourcePath, defaultRouteSource)
	}
	if route.Data["gateway"] != "192.168.1.254" || route.Data["interface"] != "en0" || route.Data["route_mtu"] != "1500" {
		t.Fatalf("default route fields missing: %#v", route.Data)
	}
	fields, ok := route.Data["route_fields"].(map[string]string)
	if !ok || fields["flags"] == "" || fields["destination"] != "default" {
		t.Fatalf("route_fields = %#v, want parsed route key/value fields", route.Data["route_fields"])
	}

	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["unmatched_context_emitted"] != 3 {
		t.Fatalf("unmatched_context_emitted = %v, want 3", status.Data["unmatched_context_emitted"])
	}
	if status.Data["default_routes_emitted"] != 1 {
		t.Fatalf("default_routes_emitted = %v, want 1", status.Data["default_routes_emitted"])
	}
}

func TestNeighborCacheContextErrorsAreSurfaced(t *testing.T) {
	m := stubNeighborFull(neighborStub{
		arpOut:             []byte("? (10.0.0.1) at 0:1:2:3:4:5 on en0 ifscope [ethernet]\n"),
		ndpOut:             []byte(ndpFixture),
		arpReachabilityErr: errors.New("arp reachability failed"),
		ndpReachabilityOut: []byte("bad ndp reachability line\nanother bad line\n"),
		routeOut:           []byte("route to: default\n"),
		routeStderr:        "route warning",
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recordsByKind(recs, "arp_entry")) != 1 {
		t.Fatalf("primary ARP evidence should still emit")
	}
	if len(recordsByKind(recs, "ndp_entry")) != 2 {
		t.Fatalf("primary NDP evidence should still emit")
	}
	status := requireKindRecord(t, recs, "collection_status")
	sourceErrors, ok := status.Data["source_errors"].(map[string]string)
	if !ok {
		t.Fatalf("source_errors type = %T", status.Data["source_errors"])
	}
	if sourceErrors[arpTool] != "run: arp reachability failed" {
		t.Fatalf("missing arp reachability source error: %#v", sourceErrors)
	}
	errRec := requireKindRecord(t, recs, "collection_error")
	if errRec.Data["source"] != arpTool || errRec.Data["path"] != arpReachabilitySource || errRec.Data["error"] != "run: arp reachability failed" {
		t.Fatalf("collection_error = %#v, want the arp reachability failure", errRec.Data)
	}
	// The default_route record keeps the raw output, so a missing gateway
	// is a neutral count (R4).
	if status.Data["default_route_unparsed_count"] != 1 {
		t.Fatalf("default_route_unparsed_count = %v, want 1", status.Data["default_route_unparsed_count"])
	}
	route := requireKindRecord(t, recs, "default_route")
	if route.SourcePath != defaultRouteSource {
		t.Fatalf("default_route source path = %q, want %q", route.SourcePath, defaultRouteSource)
	}
	if route.Data["raw"] != "route to: default" {
		t.Fatalf("default_route raw = %q, want route to: default", route.Data["raw"])
	}
	if route.Data["parse_error"] != "route output did not include a gateway" {
		t.Fatalf("default_route parse_error = %v, want missing gateway parse error", route.Data["parse_error"])
	}
	requireAbsent(t, route.Data, "gateway")
	if status.Data["default_routes_emitted"] != 1 {
		t.Fatalf("default_routes_emitted = %v, want 1", status.Data["default_routes_emitted"])
	}
	if issues := statusIssues(status, "stderr"); len(issues) != 1 || issues[0]["path"] != defaultRouteSource || issues[0]["error"] != stderrPointer(len("route warning"), "route_stderr") {
		t.Fatalf("stderr issues = %#v, want a pointer to route_stderr", issues)
	}
	if status.Data["route_stderr"] != "route warning" {
		t.Fatalf("route_stderr = %v, want route warning", status.Data["route_stderr"])
	}
	unparsed, ok := status.Data["unparsed_context_lines"].(map[string][]string)
	if !ok {
		t.Fatalf("unparsed_context_lines type = %T", status.Data["unparsed_context_lines"])
	}
	if got := len(unparsed[ndpReachabilitySource]); got != 2 {
		t.Fatalf("unparsed ndp reachability lines = %d, want 2", got)
	}
}

func TestNeighborEmitCancellation(t *testing.T) {
	m := stubNeighbor([]byte(arpFixture), nil, []byte(ndpFixture), nil)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	var records []types.Record
	err := m.Stream(ctx, newTestCollectionRun(m), func(record types.Record) error {
		records = append(records, record)
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if got := len(recordsByKind(records, "arp_entry")); got != 4 {
		t.Fatalf("arp_entry records = %d, want all 4 captured records", got)
	}
	if got := len(recordsByKind(records, "ndp_entry")); got != 2 {
		t.Fatalf("ndp_entry records = %d, want all 2 captured records", got)
	}
	if got := len(recordsByKind(records, "collection_status")); got != 1 {
		t.Fatalf("collection_status records = %d, want 1", got)
	}
}

func TestNeighborFinalCancellation(t *testing.T) {
	const ndpOnly = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                             2:0:5e:0:53:7   en0 permanent R`
	m := stubNeighbor(nil, nil, []byte(ndpOnly), nil)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	var kinds []any
	err := m.Stream(ctx, newTestCollectionRun(m), func(r types.Record) error {
		kinds = append(kinds, r.Data["record_kind"])
		if r.Data["record_kind"] == "ndp_entry" {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream error = %v, want context.Canceled", err)
	}
	if len(kinds) != 2 || kinds[0] != "ndp_entry" || kinds[1] != "collection_status" {
		t.Fatalf("emitted kinds = %#v, want ndp_entry and interrupted collection_status", kinds)
	}
}

func TestNDPStateDescription(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "no state", in: "N", want: "no_state"},
		{name: "wait delete", in: "W", want: "wait_delete"},
		{name: "incomplete", in: "I", want: "incomplete"},
		{name: "reachable", in: "R", want: "reachable"},
		{name: "stale lowercase", in: "s", want: "stale"},
		{name: "delay", in: "D", want: "delay"},
		{name: "probe", in: "P", want: "probe"},
		{name: "unknown marker", in: "?", want: "unknown"},
		{name: "unrecognized", in: "Z", want: "unrecognized"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ndpStateDescription(tc.in); got != tc.want {
				t.Fatalf("ndpStateDescription(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestStatusContractNeighborCache(t *testing.T) {
	m := stubNeighborFull(neighborStub{})
	t.Run("completed", func(t *testing.T) {
		statustest.Completed(t, "neighbor_cache", m, newTestCollectionRun(m))
	})
	t.Run("sink failure", func(t *testing.T) {
		statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
	})
}

// TestNeighborCacheKeepsStderrAboveStatusLimit checks R17: the status keeps
// the full stderr of each command in a descriptive key, also when the stderr
// is larger than the status record limit. Stderr that is not valid UTF-8 goes
// to the _base64 key. Each stderr issue stays in the sample as a short
// pointer to its key.
func TestNeighborCacheKeepsStderrAboveStatusLimit(t *testing.T) {
	huge := "arp: " + strings.Repeat("a", 1<<20)
	binary := "ndp: \xff\xfe"
	m := stubNeighborFull(neighborStub{
		arpOut:                []byte(arpFixture),
		ndpOut:                []byte(ndpFixture),
		arpStderr:             huge,
		ndpStderr:             binary,
		arpReachabilityStderr: "arp -l warning",
		ndpReachabilityStderr: "ndp -l warning",
		routeStderr:           "route warning",
	})

	recs, err := collectTestModule(t.Context(), m)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	status := requireKindRecord(t, recs, "collection_status")
	if status.Data["arp_stderr"] != huge {
		t.Errorf("arp_stderr has %d bytes, want the full %d bytes", len(fmt.Sprint(status.Data["arp_stderr"])), len(huge))
	}
	if got, want := status.Data["ndp_stderr_base64"], base64.StdEncoding.EncodeToString([]byte(binary)); got != want {
		t.Errorf("ndp_stderr_base64 = %v, want %q", got, want)
	}
	if v, ok := status.Data["ndp_stderr"]; ok {
		t.Errorf("ndp_stderr present = %#v, want absent", v)
	}
	for key, want := range map[string]string{
		"arp_reachability_stderr": "arp -l warning",
		"ndp_reachability_stderr": "ndp -l warning",
		"route_stderr":            "route warning",
	} {
		if status.Data[key] != want {
			t.Errorf("%s = %v, want %q", key, status.Data[key], want)
		}
		if v, ok := status.Data[key+"_base64"]; ok {
			t.Errorf("%s_base64 present = %#v, want absent for valid UTF-8 stderr", key, v)
		}
	}
	if v, ok := status.Data["arp_stderr_base64"]; ok {
		t.Errorf("arp_stderr_base64 present = %.40v, want absent for valid UTF-8 stderr", v)
	}
	if status.Data["source_issue_count"] != 5 {
		t.Errorf("source_issue_count = %v, want 5", status.Data["source_issue_count"])
	}
	requireStderrPointers(t, status, map[string]string{
		arpSource:             stderrPointer(len(huge), "arp_stderr"),
		ndpSource:             stderrPointer(len(binary), "ndp_stderr_base64"),
		arpReachabilitySource: stderrPointer(len("arp -l warning"), "arp_reachability_stderr"),
		ndpReachabilitySource: stderrPointer(len("ndp -l warning"), "ndp_reachability_stderr"),
		defaultRouteSource:    stderrPointer(len("route warning"), "route_stderr"),
	})
}
