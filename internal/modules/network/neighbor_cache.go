// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// neighborCacheName is the registry name for the ARP/NDP cache collector.
const neighborCacheName = "neighbor_cache"

const (
	// -n = numeric output (no reverse-DNS). Faster and deterministic, avoids a
	// resolver hang on addresses with no PTR (VPN/utun neighbours), and is the
	// forensically-correct primary read. Hostnames are derived in a separate,
	// bounded pass and never replace these raw addresses.
	arpSource                 = "arp -a -n"
	arpReachabilitySource     = "arp -a -n -l"
	ndpSource                 = "ndp -a -n"
	ndpReachabilitySource     = "ndp -a -n -l"
	defaultRouteSource        = "route -n get default"
	neighborTimeout           = 15 * time.Second
	hostnameLookupTimeout     = time.Second
	hostnameEnrichmentBudget  = 5 * time.Second
	hostnameLookupWorkers     = 8
	hostnameSystemLookupLimit = 8
)

var (
	errNeighborResolverCapacity                  = errors.New("neighbor hostname resolver capacity unavailable")
	defaultNeighborResolver     neighborResolver = newBoundedNeighborResolver(net.DefaultResolver, hostnameSystemLookupLimit)
)

func runARPCommand(ctx context.Context, timeout time.Duration) (commandResult, error) {
	return runCommand(ctx, timeout, "/usr/sbin/arp", "-a", "-n")
}

func runNDPCommand(ctx context.Context, timeout time.Duration) (commandResult, error) {
	return runCommand(ctx, timeout, "/usr/sbin/ndp", "-a", "-n")
}

func runARPReachability(ctx context.Context, timeout time.Duration) (commandResult, error) {
	return runCommand(ctx, timeout, "/usr/sbin/arp", "-a", "-n", "-l")
}

func runNDPReachability(ctx context.Context, timeout time.Duration) (commandResult, error) {
	return runCommand(ctx, timeout, "/usr/sbin/ndp", "-a", "-n", "-l")
}

func runDefaultRoute(ctx context.Context, timeout time.Duration) (commandResult, error) {
	return runCommand(ctx, timeout, "/sbin/route", "-n", "get", "default")
}

// neighborCacheModule collects the host's ARP (IPv4) and NDP (IPv6) neighbor
// caches via `arp -a` and `ndp -a`. Each entry maps a local-segment IP to the
// hardware address of the device that answered for it, plus the interface. This
// reads the kernel's existing neighbor tables, then performs bounded reverse
// lookups for the addresses that were already present. It does not scan for
// additional neighbors.
type neighborCacheModule struct {
	resolver              neighborResolver
	hostnameTimeout       time.Duration
	hostnameBudget        time.Duration
	hostnameWorkers       int
	arpRunner             commandRunner
	ndpRunner             commandRunner
	arpReachabilityRunner commandRunner
	ndpReachabilityRunner commandRunner
	routeRunner           commandRunner
}

func newNeighborCacheModule() neighborCacheModule {
	return neighborCacheModule{
		resolver:              defaultNeighborResolver,
		hostnameTimeout:       hostnameLookupTimeout,
		hostnameBudget:        hostnameEnrichmentBudget,
		hostnameWorkers:       hostnameLookupWorkers,
		arpRunner:             runARPCommand,
		ndpRunner:             runNDPCommand,
		arpReachabilityRunner: runARPReachability,
		ndpReachabilityRunner: runNDPReachability,
		routeRunner:           runDefaultRoute,
	}
}

type neighborResolver interface {
	LookupAddr(context.Context, string) ([]string, error)
}

// boundedNeighborResolver keeps macOS system-resolver behavior, including its
// DNS and mDNS routing, while bounding calls that can outlive their caller's
// context. A slot remains occupied until the underlying system call returns.
type boundedNeighborResolver struct {
	resolver neighborResolver
	slots    chan struct{}
}

func newBoundedNeighborResolver(resolver neighborResolver, limit int) *boundedNeighborResolver {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if limit <= 0 {
		limit = hostnameSystemLookupLimit
	}
	return &boundedNeighborResolver{resolver: resolver, slots: make(chan struct{}, limit)}
}

func (r *boundedNeighborResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case r.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", errNeighborResolverCapacity, ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		<-r.slots
		return nil, err
	}

	type resolverResult struct {
		names []string
		err   error
	}
	result := make(chan resolverResult, 1)
	go func() {
		if err := ctx.Err(); err != nil {
			<-r.slots
			result <- resolverResult{err: err}
			return
		}
		// A non-canceling context makes the slot track the real lifetime of
		// the macOS system call, which can outlive the caller's deadline.
		names, err := r.resolver.LookupAddr(context.Background(), addr)
		<-r.slots
		result <- resolverResult{names: names, err: err}
	}()

	select {
	case resolved := <-result:
		return resolved.names, resolved.err
	default:
	}
	select {
	case resolved := <-result:
		return resolved.names, resolved.err
	case <-ctx.Done():
		select {
		case resolved := <-result:
			return resolved.names, resolved.err
		default:
			return nil, ctx.Err()
		}
	}
}

func (m neighborCacheModule) runARP(ctx context.Context) (commandResult, error) {
	if m.arpRunner == nil {
		m.arpRunner = runARPCommand
	}
	return m.arpRunner(ctx, neighborTimeout)
}

func (m neighborCacheModule) runNDP(ctx context.Context) (commandResult, error) {
	if m.ndpRunner == nil {
		m.ndpRunner = runNDPCommand
	}
	return m.ndpRunner(ctx, neighborTimeout)
}

func (m neighborCacheModule) runARPReachability(ctx context.Context) (commandResult, error) {
	if m.arpReachabilityRunner == nil {
		m.arpReachabilityRunner = runARPReachability
	}
	return m.arpReachabilityRunner(ctx, neighborTimeout)
}

func (m neighborCacheModule) runNDPReachability(ctx context.Context) (commandResult, error) {
	if m.ndpReachabilityRunner == nil {
		m.ndpReachabilityRunner = runNDPReachability
	}
	return m.ndpReachabilityRunner(ctx, neighborTimeout)
}

func (m neighborCacheModule) runRoute(ctx context.Context) (commandResult, error) {
	if m.routeRunner == nil {
		m.routeRunner = runDefaultRoute
	}
	return m.routeRunner(ctx, neighborTimeout)
}

func (neighborCacheModule) Name() string     { return neighborCacheName }
func (neighborCacheModule) Category() string { return netCategory }

func (neighborCacheModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }
func (neighborCacheModule) Description() string {
	return "Collect the ARP (IPv4) and NDP (IPv6) neighbor caches (arp -a -n, ndp -a -n), then use bounded reverse lookups to enrich cached peers with hostnames. This creates DNS/mDNS traffic but does not scan for new neighbors."
}

var _ registry.Module = neighborCacheModule{}

func init() { registry.Register(newNeighborCacheModule()) }

type neighborStats struct {
	arpCaptured             int
	arpEmitted              int
	arpParsed               int
	ndpCaptured             int
	ndpEmitted              int
	ndpParsed               int
	unparsed                int
	contextEnrichers        int
	unmatchedContext        int
	defaultRoutes           int
	sourceErrors            map[string]string
	sourceWarnings          map[string]string
	unparsedContext         map[string][]string
	sourceFailures          []error
	hostnameCandidates      int
	hostnameAttempted       int
	hostnameCompleted       int
	hostnameResolved        int
	hostnameRecordsEnriched int
	hostnameIneligible      int
	hostnameTimeouts        int
	hostnameErrors          int
	hostnameCanceled        int
	hostnameCapacityLimited int
	hostnameSkipped         int
	hostnameAbandoned       int
	hostnameDuration        time.Duration
	hostnameBudgetExhausted bool
	interrupted             string
}

type neighborEnrichment struct {
	arpReachability map[neighborKey][]map[string]any
	ndpReachability map[neighborKey][]map[string]any
	defaultIPv4     defaultRouteInfo
}

type defaultRouteInfo struct {
	gateway   string
	iface     string
	source    string
	raw       string
	fields    map[string]string
	available bool
}

type neighborKey struct {
	ip    string
	iface string
}

func (m neighborCacheModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	// Live-state artifact: event_time is the collection time.
	collectedAt := time.Now().UTC()
	stats := &neighborStats{}
	hostname := cachedHostname()

	log.Debug().Str("hostname", hostname).Msg("neighbor_cache: starting collection")

	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return err
	}
	enrichment, err := m.collectEnrichment(ctx, stats)
	if err != nil {
		return stats.withSourceFailures(err)
	}

	// Keep the numeric primary read independent from name resolution. Records
	// are buffered only so successful hostname lookups can update the original
	// arp_entry/ndp_entry before the output callback sees it.
	var arpRecords, ndpRecords []types.Record
	usedARPReachability := map[neighborKey]struct{}{}
	if err := m.collectARP(ctx, collectedAt, hostname, stats, &enrichment, usedARPReachability, appendNeighborRecord(&arpRecords)); err != nil {
		return m.finishInterrupted(collectedAt, stats, arpRecords, 0, ndpRecords, 0, err, fn)
	}
	usedNDPReachability := map[neighborKey]struct{}{}
	if err := m.collectNDP(ctx, collectedAt, hostname, stats, &enrichment, usedNDPReachability, appendNeighborRecord(&ndpRecords)); err != nil {
		return m.finishInterrupted(collectedAt, stats, arpRecords, 0, ndpRecords, 0, err, fn)
	}
	m.enrichNeighborHostnames(ctx, stats, arpRecords, ndpRecords)
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return m.finishInterrupted(collectedAt, stats, arpRecords, 0, ndpRecords, 0, err, fn)
	}
	arpNext, emitted, err := emitNeighborRecords(arpRecords, 0, "arp_entry", fn)
	stats.arpEmitted += emitted
	if err != nil {
		return stats.withSourceFailures(err)
	}
	if err := m.emitUnmatchedReachability(ctx, collectedAt, hostname, "ipv4", arpReachabilitySource, "arp_reachability_entry", enrichment.arpReachability, usedARPReachability, stats, fn); err != nil {
		var emitErr *neighborEmitError
		if errors.As(err, &emitErr) {
			return stats.withSourceFailures(err)
		}
		if ctx.Err() != nil {
			return m.finishInterrupted(collectedAt, stats, arpRecords, arpNext, ndpRecords, 0, err, fn)
		}
		return stats.withSourceFailures(err)
	}
	ndpNext, emitted, err := emitNeighborRecords(ndpRecords, 0, "ndp_entry", fn)
	stats.ndpEmitted += emitted
	if err != nil {
		return stats.withSourceFailures(err)
	}
	if err := m.emitUnmatchedReachability(ctx, collectedAt, hostname, "ipv6", ndpReachabilitySource, "ndp_reachability_entry", enrichment.ndpReachability, usedNDPReachability, stats, fn); err != nil {
		var emitErr *neighborEmitError
		if errors.As(err, &emitErr) {
			return stats.withSourceFailures(err)
		}
		if ctx.Err() != nil {
			return m.finishInterrupted(collectedAt, stats, arpRecords, arpNext, ndpRecords, ndpNext, err, fn)
		}
		return stats.withSourceFailures(err)
	}
	if err := m.emitDefaultRoute(ctx, collectedAt, hostname, enrichment.defaultIPv4, stats, fn); err != nil {
		var emitErr *neighborEmitError
		if errors.As(err, &emitErr) {
			return stats.withSourceFailures(err)
		}
		if ctx.Err() != nil {
			return m.finishInterrupted(collectedAt, stats, arpRecords, arpNext, ndpRecords, ndpNext, err, fn)
		}
		return stats.withSourceFailures(err)
	}
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return m.finishInterrupted(collectedAt, stats, arpRecords, arpNext, ndpRecords, ndpNext, err, fn)
	}
	log.Debug().
		Int("arp_emitted", stats.arpEmitted).
		Int("arp_parsed", stats.arpParsed).
		Int("ndp_emitted", stats.ndpEmitted).
		Int("ndp_parsed", stats.ndpParsed).
		Int("unparsed_lines", stats.unparsed).
		Int("context_enrichers", stats.contextEnrichers).
		Int("unmatched_context", stats.unmatchedContext).
		Int("default_routes", stats.defaultRoutes).
		Int("source_errors", len(stats.sourceErrors)).
		Int("source_warnings", len(stats.sourceWarnings)).
		Int("hostname_candidates", stats.hostnameCandidates).
		Int("hostname_attempted", stats.hostnameAttempted).
		Int("hostname_resolved", stats.hostnameResolved).
		Int("hostname_timeouts", stats.hostnameTimeouts).
		Int("hostname_canceled", stats.hostnameCanceled).
		Int("hostname_capacity_limited", stats.hostnameCapacityLimited).
		Int("hostname_errors", stats.hostnameErrors).
		Int64("hostname_duration_ms", stats.hostnameDuration.Milliseconds()).
		Bool("hostname_budget_exhausted", stats.hostnameBudgetExhausted).
		Msg("neighbor_cache: finished collection")
	if err := fn(m.statusRecord(collectedAt, stats)); err != nil {
		return stats.withSourceFailures(fmt.Errorf("neighbor_cache: emit collection_status: %w", err))
	}
	return stats.withSourceFailures(checkInterrupted(ctx, neighborCacheName))
}

func appendNeighborRecord(records *[]types.Record) func(types.Record) error {
	return func(record types.Record) error {
		*records = append(*records, record)
		return nil
	}
}

func emitNeighborRecords(records []types.Record, start int, primaryKind string, fn func(types.Record) error) (next, primaryEmitted int, err error) {
	for i := start; i < len(records); i++ {
		record := records[i]
		if err := fn(record); err != nil {
			kind, _ := record.Data["record_kind"].(string)
			return i, primaryEmitted, fmt.Errorf("neighbor_cache: emit buffered %s from %s: %w", kind, record.SourcePath, err)
		}
		if record.Data["record_kind"] == primaryKind {
			primaryEmitted++
		}
	}
	return len(records), primaryEmitted, nil
}

func (m neighborCacheModule) finishInterrupted(at time.Time, stats *neighborStats, arpRecords []types.Record, arpNext int, ndpRecords []types.Record, ndpNext int, cause error, fn func(types.Record) error) error {
	if len(arpRecords) == 0 && len(ndpRecords) == 0 {
		return stats.withSourceFailures(cause)
	}
	stats.interrupted = cause.Error()

	_, emitted, err := emitNeighborRecords(arpRecords, arpNext, "arp_entry", fn)
	stats.arpEmitted += emitted
	if err != nil {
		return stats.withSourceFailures(errors.Join(cause, err))
	}
	_, emitted, err = emitNeighborRecords(ndpRecords, ndpNext, "ndp_entry", fn)
	stats.ndpEmitted += emitted
	if err != nil {
		return stats.withSourceFailures(errors.Join(cause, err))
	}
	if err := fn(m.statusRecord(at, stats)); err != nil {
		return stats.withSourceFailures(errors.Join(cause, fmt.Errorf("neighbor_cache: emit interrupted collection_status: %w", err)))
	}
	return stats.withSourceFailures(cause)
}

func (m neighborCacheModule) collectEnrichment(ctx context.Context, stats *neighborStats) (neighborEnrichment, error) {
	var out neighborEnrichment
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return out, err
	}
	var arpReachability, ndpReachability map[neighborKey][]map[string]any
	var defaultIPv4 defaultRouteInfo
	var arpStats, ndpStats, routeStats neighborStats
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		arpReachability = m.collectARPReachability(ctx, &arpStats)
	}()
	go func() {
		defer wg.Done()
		ndpReachability = m.collectNDPReachability(ctx, &ndpStats)
	}()
	go func() {
		defer wg.Done()
		defaultIPv4 = m.collectDefaultRoute(ctx, &routeStats)
	}()
	wg.Wait()
	out.arpReachability = arpReachability
	out.ndpReachability = ndpReachability
	out.defaultIPv4 = defaultIPv4
	mergeNeighborStats(stats, &arpStats)
	mergeNeighborStats(stats, &ndpStats)
	mergeNeighborStats(stats, &routeStats)
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return out, err
	}
	return out, nil
}

// --- ARP (IPv4) --------------------------------------------------------------

func (m neighborCacheModule) collectARP(ctx context.Context, at time.Time, hostname string, stats *neighborStats, enrichment *neighborEnrichment, usedReachability map[neighborKey]struct{}, fn func(types.Record) error) error {
	result, err := m.runARP(ctx)
	if result.stderr != "" {
		stats.addSourceWarning(arpSource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(arpSource, err)
	}
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return err
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		return m.sourceError(ctx, arpSource, err, at, hostname, stats, fn)
	}
	if err != nil {
		// Some BSD neighbor tools print a usable table to stdout while exiting
		// non-zero (e.g. a per-interface ioctl failure). Never discard present
		// output: parse it and record the error softly in the status record.
		log.Debug().
			Err(err).
			Str("source", arpSource).
			Int("output_bytes", len(result.stdout)).
			Msg("neighbor_cache: arp errored but produced output; parsing anyway")
	}
	for rawBytes := range bytes.Lines(result.stdout) {
		if err := checkInterrupted(ctx, neighborCacheName); err != nil {
			return err
		}
		line := strings.TrimSpace(string(rawBytes))
		if line == "" {
			continue
		}
		data, parsed := parseARPEntry(line, enrichment, usedReachability)
		if parsed {
			stats.arpParsed++
		} else {
			stats.unparsed++
		}
		if parseErr, _ := data["parse_error"].(string); parseErr != "" {
			logParseFailure(arpSource, "arp_entry", parseErr, line, "neighbor_cache: malformed arp entry; emitted raw")
		}
		stats.arpCaptured++
		record := newRecord(recordSpec{
			module:      neighborCacheName,
			tool:        "kangal",
			collectedAt: at,
			eventTime:   at,
			eventDesc:   "collection_time (live system state)",
			sourcePath:  arpSource,
			hostname:    hostname,
			data:        data,
		})
		if err := fn(record); err != nil {
			return fmt.Errorf("neighbor_cache: emit arp_entry from %s: %w", arpSource, err)
		}
		if err := checkInterrupted(ctx, neighborCacheName); err != nil {
			return err
		}
	}
	return nil
}

func parseARPEntry(line string, enrichment *neighborEnrichment, usedReachability map[neighborKey]struct{}) (map[string]any, bool) {
	data := map[string]any{"record_kind": "arp_entry", "protocol": "ipv4", "raw": line}
	host, ip, mac, iface, rest, ok := splitARPLine(line)
	if !ok {
		data["parse_error"] = "line did not match expected arp -a format"
		return data, false
	}
	parsedIP, valid := setNeighborIP(data, ip, "")
	data["interface"] = iface
	if host != "?" {
		data["hostname_resolved"] = host
	}
	if mac == "(incomplete)" {
		data["incomplete"] = true
	} else {
		data["mac_raw"] = mac
		if normalizedMAC, ok := normalizeMAC(mac); ok {
			data["mac"] = normalizedMAC
			annotateMAC(data, normalizedMAC)
		} else {
			addParseError(data, "invalid mac address")
			valid = false
		}
	}
	if linkType := bracketValue(rest); linkType != "" {
		data["link_type"] = linkType
	}
	if trimmed := strings.TrimSpace(rest); trimmed != "" {
		data["flags_raw"] = trimmed
	}
	for tok := range strings.FieldsSeq(rest) {
		switch tok {
		case "ifscope", "permanent", "published", "static", "proxy", "router", "reject", "blackhole", "temp", "only":
			data[tok] = true
		case "pub":
			data["published"] = true
		}
	}
	if valid {
		key := neighborKey{ip: ip, iface: iface}
		if rows := enrichment.arpReachability[key]; len(rows) > 0 {
			mergeReachabilityData(data, rows)
			usedReachability[key] = struct{}{}
		}
		annotateNeighbor(data, "ipv4", parsedIP, ip, iface, enrichment)
	}
	return data, valid
}

func splitARPLine(line string) (host, ip, mac, iface, rest string, ok bool) {
	host, tail, ok := strings.Cut(line, " (")
	if !ok || host == "" {
		return "", "", "", "", "", false
	}
	ip, tail, ok = strings.Cut(tail, ") at ")
	if !ok || ip == "" {
		return "", "", "", "", "", false
	}
	mac, tail, ok = strings.Cut(tail, " on ")
	if !ok || mac == "" {
		return "", "", "", "", "", false
	}
	if iface, rest, ok = strings.Cut(tail, " "); ok {
		return host, ip, mac, iface, " " + rest, iface != ""
	}
	return host, ip, mac, tail, "", tail != ""
}

func bracketValue(s string) string {
	start := strings.IndexByte(s, '[')
	if start < 0 {
		return ""
	}
	end := strings.IndexByte(s[start+1:], ']')
	if end < 0 {
		return ""
	}
	return s[start+1 : start+1+end]
}

// --- NDP (IPv6) --------------------------------------------------------------

func (m neighborCacheModule) collectNDP(ctx context.Context, at time.Time, hostname string, stats *neighborStats, enrichment *neighborEnrichment, usedReachability map[neighborKey]struct{}, fn func(types.Record) error) error {
	result, err := m.runNDP(ctx)
	if result.stderr != "" {
		stats.addSourceWarning(ndpSource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(ndpSource, err)
	}
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return err
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		return m.sourceError(ctx, ndpSource, err, at, hostname, stats, fn)
	}
	if err != nil {
		// `ndp -a` commonly prints its table to stdout while emitting a
		// per-interface ioctl error to stderr and exiting non-zero. Parse the
		// table anyway; record the error softly in the status record.
		log.Debug().
			Err(err).
			Str("source", ndpSource).
			Int("output_bytes", len(result.stdout)).
			Msg("neighbor_cache: ndp errored but produced output; parsing anyway")
	}
	for rawBytes := range bytes.Lines(result.stdout) {
		if err := checkInterrupted(ctx, neighborCacheName); err != nil {
			return err
		}
		line := strings.TrimSpace(string(rawBytes))
		// Skip blank lines and the column header (match the full header signature,
		// not a bare "Neighbor" prefix, so a real neighbor row can't be dropped).
		if line == "" || isNeighborHeader(line) {
			continue
		}
		data, parsed := parseNDPEntry(line, enrichment, usedReachability)
		if parsed {
			stats.ndpParsed++
		} else {
			stats.unparsed++
		}
		if parseErr, _ := data["parse_error"].(string); parseErr != "" {
			logParseFailure(ndpSource, "ndp_entry", parseErr, line, "neighbor_cache: malformed ndp entry; emitted raw")
		}
		stats.ndpCaptured++
		record := newRecord(recordSpec{
			module:      neighborCacheName,
			tool:        "kangal",
			collectedAt: at,
			eventTime:   at,
			eventDesc:   "collection_time (live system state)",
			sourcePath:  ndpSource,
			hostname:    hostname,
			data:        data,
		})
		if err := fn(record); err != nil {
			return fmt.Errorf("neighbor_cache: emit ndp_entry from %s: %w", ndpSource, err)
		}
		if err := checkInterrupted(ctx, neighborCacheName); err != nil {
			return err
		}
	}
	return nil
}

func parseNDPEntry(line string, enrichment *neighborEnrichment, usedReachability map[neighborKey]struct{}) (map[string]any, bool) {
	data := map[string]any{"record_kind": "ndp_entry", "protocol": "ipv6", "raw": line}
	fields := strings.Fields(line)
	if len(fields) < 5 {
		data["parse_error"] = "line did not match expected ndp -a format"
		return data, false
	}
	neighbor, mac, netif := fields[0], fields[1], fields[2]
	neighborIP, scope, _ := strings.Cut(neighbor, "%")
	parsedIP, valid := setNeighborIP(data, neighborIP, scope)
	data["interface"] = netif
	if mac == "(incomplete)" {
		data["incomplete"] = true
	} else {
		data["mac_raw"] = mac
		if normalizedMAC, ok := normalizeMAC(mac); ok {
			data["mac"] = normalizedMAC
			annotateMAC(data, normalizedMAC)
		} else {
			addParseError(data, "invalid mac address")
			valid = false
		}
	}
	if !applyNDPColumns(data, fields[3:], "expire", "state", "flags", "probes", "extra_columns") {
		valid = false
	}
	if valid {
		key := neighborKey{ip: neighborIP, iface: netif}
		if rows := enrichment.ndpReachability[key]; len(rows) > 0 {
			mergeReachabilityData(data, rows)
			usedReachability[key] = struct{}{}
		}
		if state, _ := data["state"].(string); state != "" {
			data["state_description"] = ndpStateDescription(state)
		}
		annotateNDPFlags(data)
		annotateNeighbor(data, "ipv6", parsedIP, neighborIP, netif, enrichment)
	}
	return data, valid
}

type hostnameLookupTarget struct {
	addr    string
	records []map[string]any
}

type hostnameLookupResult struct {
	target          hostnameLookupTarget
	names           []string
	err             error
	timedOut        bool
	canceled        bool
	capacityLimited bool
}

func (m neighborCacheModule) enrichNeighborHostnames(ctx context.Context, stats *neighborStats, recordSets ...[]types.Record) {
	started := time.Now()
	targets, ineligible := neighborHostnameTargets(recordSets...)
	stats.hostnameCandidates = len(targets)
	stats.hostnameIneligible = ineligible
	if len(targets) == 0 {
		stats.hostnameDuration = time.Since(started)
		return
	}

	resolver := m.resolver
	if resolver == nil {
		resolver = defaultNeighborResolver
	}
	lookupTimeout := m.hostnameTimeout
	if lookupTimeout <= 0 {
		lookupTimeout = hostnameLookupTimeout
	}
	budget := m.hostnameBudget
	if budget <= 0 {
		budget = hostnameEnrichmentBudget
	}
	workers := m.hostnameWorkers
	if workers <= 0 {
		workers = hostnameLookupWorkers
	}
	if workers > len(targets) {
		workers = len(targets)
	}

	passCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	jobs := make(chan hostnameLookupTarget)
	results := make(chan hostnameLookupResult, len(targets))
	defer close(jobs)

	for range workers {
		go func() {
			for target := range jobs {
				if passCtx.Err() != nil {
					continue
				}
				lookupCtx, lookupCancel := context.WithTimeout(passCtx, lookupTimeout)
				names, err := resolver.LookupAddr(lookupCtx, target.addr)
				canceled := errors.Is(lookupCtx.Err(), context.Canceled) || errors.Is(err, context.Canceled)
				capacityLimited := !canceled && errors.Is(err, errNeighborResolverCapacity)
				timedOut := !capacityLimited && (errors.Is(lookupCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded))
				lookupCancel()
				results <- hostnameLookupResult{
					target:          target,
					names:           names,
					err:             err,
					timedOut:        timedOut,
					canceled:        canceled,
					capacityLimited: capacityLimited,
				}
			}
		}()
	}

	next := 0
	for stats.hostnameCompleted < len(targets) {
		// Prefer results that are already ready. If the full-pass deadline is
		// also ready, a plain select can otherwise report a successful lookup
		// as an abandoned timeout.
		select {
		case result := <-results:
			applyHostnameLookupResult(stats, result)
			continue
		default:
		}
		if passCtx.Err() != nil {
			finishHostnameEnrichment(ctx, stats, results, len(targets), started)
			return
		}

		var readyJobs chan<- hostnameLookupTarget
		var nextTarget hostnameLookupTarget
		if next < len(targets) {
			readyJobs = jobs
			nextTarget = targets[next]
		}
		select {
		case readyJobs <- nextTarget:
			next++
			stats.hostnameAttempted++
		case result := <-results:
			applyHostnameLookupResult(stats, result)
		case <-passCtx.Done():
			finishHostnameEnrichment(ctx, stats, results, len(targets), started)
			return
		}
	}
	stats.hostnameDuration = time.Since(started)
}

func finishHostnameEnrichment(ctx context.Context, stats *neighborStats, results <-chan hostnameLookupResult, targets int, started time.Time) {
	drainHostnameLookupResults(stats, results)
	unfinished := stats.hostnameAttempted - stats.hostnameCompleted
	if unfinished > 0 {
		if ctx.Err() != nil {
			stats.hostnameCanceled += unfinished
		} else {
			stats.hostnameTimeouts += unfinished
			stats.hostnameAbandoned += unfinished
		}
	}
	stats.hostnameSkipped = targets - stats.hostnameAttempted
	stats.hostnameBudgetExhausted = ctx.Err() == nil
	stats.hostnameDuration = time.Since(started)
}

func applyHostnameLookupResult(stats *neighborStats, result hostnameLookupResult) {
	stats.hostnameCompleted++
	names := normalizeResolvedHostnames(result.names)
	if len(names) == 0 {
		if result.canceled {
			stats.hostnameCanceled++
		} else if result.capacityLimited {
			stats.hostnameCapacityLimited++
		} else if result.timedOut {
			stats.hostnameTimeouts++
		} else if result.err != nil {
			stats.hostnameErrors++
		}
		return
	}
	stats.hostnameResolved++
	for _, data := range result.target.records {
		if _, exists := data["hostname_resolved"]; exists {
			continue
		}
		data["hostname_resolved"] = names[0]
		data["hostname_source"] = "reverse_dns"
		if len(names) > 1 {
			data["hostnames_resolved"] = names
		}
		stats.hostnameRecordsEnriched++
	}
}

func drainHostnameLookupResults(stats *neighborStats, results <-chan hostnameLookupResult) {
	for {
		select {
		case result := <-results:
			applyHostnameLookupResult(stats, result)
		default:
			return
		}
	}
}

func neighborHostnameTargets(recordSets ...[]types.Record) ([]hostnameLookupTarget, int) {
	byAddr := make(map[string]*hostnameLookupTarget)
	skipped := 0
	for _, records := range recordSets {
		for i := range records {
			data := records[i].Data
			kind, _ := data["record_kind"].(string)
			if kind != "arp_entry" && kind != "ndp_entry" {
				continue
			}
			if hostname, _ := data["hostname_resolved"].(string); hostname != "" {
				if _, exists := data["hostname_source"]; !exists {
					data["hostname_source"] = "arp_table"
				}
				skipped++
				continue
			}
			if data["ip_is_broadcast"] == true || data["mac_is_broadcast"] == true {
				skipped++
				continue
			}
			ipText, _ := data["ip"].(string)
			ip := net.ParseIP(ipText)
			if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
				skipped++
				continue
			}
			addr := ipText
			if ip.To4() == nil && ip.IsLinkLocalUnicast() {
				zone, _ := data["ip_zone"].(string)
				if zone == "" {
					zone, _ = data["interface"].(string)
				}
				if zone == "" {
					skipped++
					continue
				}
				addr += "%" + zone
			}
			target := byAddr[addr]
			if target == nil {
				target = &hostnameLookupTarget{addr: addr}
				byAddr[addr] = target
			}
			target.records = append(target.records, data)
		}
	}

	targets := make([]hostnameLookupTarget, 0, len(byAddr))
	for _, target := range byAddr {
		targets = append(targets, *target)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].addr < targets[j].addr })
	return targets, skipped
}

func normalizeResolvedHostnames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSuffix(strings.TrimSpace(name), ".")
		if name == "" {
			continue
		}
		duplicate := false
		for _, existing := range out {
			if strings.EqualFold(existing, name) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			out = append(out, name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

// --- passive context enrichment ---------------------------------------------

func (m neighborCacheModule) collectARPReachability(ctx context.Context, stats *neighborStats) map[neighborKey][]map[string]any {
	result, err := m.runARPReachability(ctx)
	if result.stderr != "" {
		stats.addSourceWarning(arpReachabilitySource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(arpReachabilitySource, err)
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		log.Debug().Err(err).Str("source", arpReachabilitySource).Msg("neighbor_cache: arp reachability enrichment failed")
		return nil
	}
	if err != nil {
		log.Debug().Err(err).Str("source", arpReachabilitySource).Msg("neighbor_cache: arp reachability errored but produced output; parsing anyway")
	}

	entries := make(map[neighborKey][]map[string]any)
	for rawBytes := range bytes.Lines(result.stdout) {
		if ctx.Err() != nil {
			return entries
		}
		line := strings.TrimSpace(string(rawBytes))
		if line == "" || isNeighborHeader(line) {
			continue
		}
		fields := strings.Fields(line)
		// arp -a -n -l columns: Neighbor Linklayer Address Expire(O) Expire(I) Netif Refs Prbs
		if len(fields) < 5 {
			stats.unparsed++
			noteParseError(stats, arpReachabilitySource, line)
			logParseFailure(arpReachabilitySource, "arp_reachability", "line did not match expected arp -a -n -l format", line, "neighbor_cache: unparseable arp reachability line")
			continue
		}
		ip, iface := fields[0], fields[4]
		lineHasIssue := false
		recordLineIssue := func() {
			if !lineHasIssue {
				stats.unparsed++
				noteParseError(stats, arpReachabilitySource, line)
				lineHasIssue = true
			}
		}
		data := map[string]any{
			"reachability_source": arpReachabilitySource,
			"reachability_raw":    line,
			"expire_original":     fields[2],
			"expire_interface":    fields[3],
		}
		if _, valid := setNeighborIP(data, ip, ""); !valid {
			recordLineIssue()
		}
		if fields[1] != "(incomplete)" {
			data["reachability_mac_raw"] = fields[1]
			if normalizedMAC, ok := normalizeMAC(fields[1]); ok {
				data["reachability_mac"] = normalizedMAC
			} else {
				data["reachability_mac_parse_error"] = "invalid mac address"
				addParseError(data, "invalid reachability mac address")
				recordLineIssue()
			}
		}
		if len(fields) > 5 {
			if !setOptionalInt(data, "reachability_references", "reachability_references_raw", fields[5]) {
				recordLineIssue()
			}
		}
		if len(fields) > 6 {
			if !setOptionalInt(data, "reachability_probes", "reachability_probes_raw", fields[6]) {
				recordLineIssue()
			}
		}
		if len(fields) > 7 {
			data["reachability_extra_columns"] = fields[7:]
		}
		if lineHasIssue {
			logParseFailure(arpReachabilitySource, "arp_reachability", stringValue(data["parse_error"]), line, "neighbor_cache: malformed arp reachability line; emitted raw")
		}
		key := neighborKey{ip: ip, iface: iface}
		entries[key] = append(entries[key], data)
	}
	if len(entries) > 0 {
		stats.contextEnrichers++
	}
	return entries
}

func (m neighborCacheModule) collectNDPReachability(ctx context.Context, stats *neighborStats) map[neighborKey][]map[string]any {
	result, err := m.runNDPReachability(ctx)
	if result.stderr != "" {
		stats.addSourceWarning(ndpReachabilitySource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(ndpReachabilitySource, err)
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		log.Debug().Err(err).Str("source", ndpReachabilitySource).Msg("neighbor_cache: ndp reachability enrichment failed")
		return nil
	}
	if err != nil {
		log.Debug().Err(err).Str("source", ndpReachabilitySource).Msg("neighbor_cache: ndp reachability errored but produced output; parsing anyway")
	}

	entries := make(map[neighborKey][]map[string]any)
	for rawBytes := range bytes.Lines(result.stdout) {
		if ctx.Err() != nil {
			return entries
		}
		line := strings.TrimSpace(string(rawBytes))
		if line == "" || isNeighborHeader(line) {
			continue
		}
		fields := strings.Fields(line)
		// ndp -a -n -l columns: Neighbor Linklayer Address Netif Expire(O) Expire(I) St Flgs Prbs
		if len(fields) < 6 {
			stats.unparsed++
			noteParseError(stats, ndpReachabilitySource, line)
			logParseFailure(ndpReachabilitySource, "ndp_reachability", "line did not match expected ndp -a -n -l format", line, "neighbor_cache: unparseable ndp reachability line")
			continue
		}
		ip, zone, _ := strings.Cut(fields[0], "%")
		lineHasIssue := false
		recordLineIssue := func() {
			if !lineHasIssue {
				stats.unparsed++
				noteParseError(stats, ndpReachabilitySource, line)
				lineHasIssue = true
			}
		}
		data := map[string]any{
			"reachability_source": ndpReachabilitySource,
			"reachability_raw":    line,
			"expire_original":     fields[3],
			"expire_interface":    fields[4],
			"reachability_state":  fields[5],
		}
		if _, valid := setNeighborIP(data, ip, zone); !valid {
			recordLineIssue()
		}
		if fields[1] != "(incomplete)" {
			data["reachability_mac_raw"] = fields[1]
			if normalizedMAC, ok := normalizeMAC(fields[1]); ok {
				data["reachability_mac"] = normalizedMAC
			} else {
				data["reachability_mac_parse_error"] = "invalid mac address"
				addParseError(data, "invalid reachability mac address")
				recordLineIssue()
			}
		}
		if !applyNDPExtras(data, fields[6:], "reachability_flags", "reachability_probes", "reachability_probes_raw", "reachability_extra_columns") {
			recordLineIssue()
		}
		if lineHasIssue {
			logParseFailure(ndpReachabilitySource, "ndp_reachability", stringValue(data["parse_error"]), line, "neighbor_cache: malformed ndp reachability line; emitted raw")
		}
		key := neighborKey{ip: ip, iface: fields[2]}
		entries[key] = append(entries[key], data)
	}
	if len(entries) > 0 {
		stats.contextEnrichers++
	}
	return entries
}

func (m neighborCacheModule) collectDefaultRoute(ctx context.Context, stats *neighborStats) defaultRouteInfo {
	result, err := m.runRoute(ctx)
	if result.stderr != "" {
		stats.addSourceWarning(defaultRouteSource, result.stderr)
	}
	if err != nil {
		stats.addSourceError(defaultRouteSource, err)
	}
	if ctx.Err() != nil {
		return defaultRouteInfo{}
	}
	if err != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		log.Debug().Err(err).Str("source", defaultRouteSource).Msg("neighbor_cache: default route enrichment failed")
		return defaultRouteInfo{}
	}
	if err != nil {
		log.Debug().Err(err).Str("source", defaultRouteSource).Msg("neighbor_cache: default route errored but produced output; parsing anyway")
	}

	routeRaw := strings.TrimSpace(string(result.stdout))
	info := defaultRouteInfo{source: defaultRouteSource, raw: routeRaw, fields: map[string]string{}}
	for rawBytes := range bytes.Lines(result.stdout) {
		key, value, found := strings.Cut(strings.TrimSpace(string(rawBytes)), ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		fieldKey := normalizeRouteKey(key)
		info.fields[fieldKey] = value
		switch fieldKey {
		case "gateway":
			info.gateway = value
		case "interface":
			info.iface = value
		}
	}
	if info.gateway == "" {
		if err == nil && routeRaw != "" {
			stats.addSourceMessage(defaultRouteSource, "route output did not include a gateway")
			log.Debug().Str("source", defaultRouteSource).Str("output", info.raw).Msg("neighbor_cache: route output missing gateway")
		}
		info.available = false
		if len(info.fields) > 0 || info.raw != "" {
			stats.contextEnrichers++
			return info
		}
		return defaultRouteInfo{}
	}
	info.available = true
	stats.contextEnrichers++
	return info
}

func normalizeRouteKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.ReplaceAll(key, " ", "_")
	key = strings.ReplaceAll(key, "-", "_")
	return key
}

func (m neighborCacheModule) emitUnmatchedReachability(ctx context.Context, at time.Time, hostname, protocol, source, recordKind string, entries map[neighborKey][]map[string]any, used map[neighborKey]struct{}, stats *neighborStats, fn func(types.Record) error) error {
	for key, rows := range entries {
		if err := checkInterrupted(ctx, neighborCacheName); err != nil {
			return err
		}
		if _, ok := used[key]; ok {
			continue
		}
		for i, extra := range rows {
			data := cloneAnyMap(extra)
			data["record_kind"] = recordKind
			data["source"] = source
			data["protocol"] = protocol
			if _, ok := data["ip"]; !ok {
				data["ip_raw"] = key.ip
			}
			data["interface"] = key.iface
			data["primary_match"] = "missing"
			data["reachability_row_index"] = i
			if len(rows) > 1 {
				data["reachability_row_count"] = len(rows)
			}
			stats.unmatchedContext++
			record := newRecord(recordSpec{
				module:      neighborCacheName,
				tool:        "kangal",
				collectedAt: at,
				eventTime:   at,
				eventDesc:   "collection_time (live system state)",
				sourcePath:  source,
				hostname:    hostname,
				data:        data,
			})
			if err := fn(record); err != nil {
				return &neighborEmitError{err: fmt.Errorf("neighbor_cache: emit %s from %s: %w", recordKind, source, err)}
			}
			if err := checkInterrupted(ctx, neighborCacheName); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m neighborCacheModule) emitDefaultRoute(ctx context.Context, at time.Time, hostname string, route defaultRouteInfo, stats *neighborStats, fn func(types.Record) error) error {
	if route.raw == "" && len(route.fields) == 0 {
		return nil
	}
	if err := checkInterrupted(ctx, neighborCacheName); err != nil {
		return err
	}
	data := map[string]any{
		"record_kind":   "default_route",
		"source":        defaultRouteSource,
		"protocol":      "ipv4",
		"default_route": true,
		"raw":           route.raw,
		"route_fields":  cloneStringMap(route.fields),
	}
	for key, value := range route.fields {
		if value == "" {
			continue
		}
		data["route_"+key] = value
	}
	if route.gateway != "" {
		data["gateway"] = route.gateway
	}
	if route.iface != "" {
		data["interface"] = route.iface
	}
	if route.gateway == "" {
		addParseError(data, "route output did not include a gateway")
	}
	stats.defaultRoutes++
	record := newRecord(recordSpec{
		module:      neighborCacheName,
		tool:        "kangal",
		collectedAt: at,
		eventTime:   at,
		eventDesc:   "collection_time (live system state)",
		sourcePath:  defaultRouteSource,
		hostname:    hostname,
		data:        data,
	})
	if err := fn(record); err != nil {
		return &neighborEmitError{err: fmt.Errorf("neighbor_cache: emit default_route from %s: %w", defaultRouteSource, err)}
	}
	return checkInterrupted(ctx, neighborCacheName)
}

// neighborEmitError marks a callback failure. Stream must not call the
// callback again after this error, even if the callback also canceled ctx.
type neighborEmitError struct {
	err error
}

func (e *neighborEmitError) Error() string { return e.err.Error() }
func (e *neighborEmitError) Unwrap() error { return e.err }

func cloneAnyMap(in map[string]any) map[string]any {
	return maps.Clone(in)
}

func cloneStringMap(in map[string]string) map[string]string {
	return maps.Clone(in)
}

func isNeighborHeader(line string) bool {
	return strings.HasPrefix(line, "Neighbor") && strings.Contains(line, "Linklayer")
}

func noteParseError(stats *neighborStats, source, line string) {
	stats.addSourceMessage(source, "one or more unparsed context lines")
	if stats.unparsedContext == nil {
		stats.unparsedContext = make(map[string][]string, 2)
	}
	stats.unparsedContext[source] = append(stats.unparsedContext[source], line)
}

func mergeNeighborData(data map[string]any, extra map[string]any) {
	for k, v := range extra {
		if _, exists := data[k]; exists {
			continue
		}
		data[k] = v
	}
}

func mergeReachabilityData(data map[string]any, rows []map[string]any) {
	if len(rows) == 0 {
		return
	}
	mergeNeighborData(data, rows[0])
	copies := make([]map[string]any, 0, len(rows))
	for i, row := range rows {
		copied := cloneAnyMap(row)
		copied["reachability_row_index"] = i
		copies = append(copies, copied)
	}
	data["reachability_rows"] = copies
	data["reachability_row_count"] = len(copies)
}

func setNeighborIP(data map[string]any, raw, zone string) (net.IP, bool) {
	data["ip_raw"] = raw
	if zone != "" {
		data["ip_zone"] = zone
	}
	parsed := net.ParseIP(raw)
	if parsed == nil {
		addParseError(data, "invalid neighbor ip")
		return nil, false
	}
	data["ip"] = raw
	return parsed, true
}

func addParseError(data map[string]any, msg string) {
	if msg == "" {
		return
	}
	if existing, _ := data["parse_error"].(string); existing != "" {
		data["parse_error"] = existing + "; " + msg
		return
	}
	data["parse_error"] = msg
}

func setOptionalInt(data map[string]any, key, rawKey, raw string) bool {
	if n, err := strconv.Atoi(raw); err == nil {
		data[key] = n
		return true
	}
	data[rawKey] = raw
	addParseError(data, rawKey+" is not an integer")
	return false
}

func applyNDPColumns(data map[string]any, fields []string, expireKey, stateKey, flagsKey, probesKey, extraKey string) bool {
	if len(fields) < 2 {
		return true
	}
	data[expireKey] = fields[0]
	data[stateKey] = fields[1]
	return applyNDPExtras(data, fields[2:], flagsKey, probesKey, probesKey+"_raw", extraKey)
}

func applyNDPExtras(data map[string]any, fields []string, flagsKey, probesKey, probesRawKey, extraKey string) bool {
	if len(fields) == 0 {
		return true
	}
	ok := true
	remaining := fields
	if _, err := strconv.Atoi(remaining[0]); err == nil {
		ok = setOptionalInt(data, probesKey, probesRawKey, remaining[0]) && ok
		remaining = remaining[1:]
	} else {
		data[flagsKey] = remaining[0]
		remaining = remaining[1:]
		if len(remaining) > 0 {
			ok = setOptionalInt(data, probesKey, probesRawKey, remaining[0]) && ok
			remaining = remaining[1:]
		}
	}
	if len(remaining) > 0 {
		data[extraKey] = remaining
	}
	return ok
}

func annotateMAC(data map[string]any, mac string) {
	if len(mac) < 8 {
		return
	}
	first, err := strconv.ParseUint(mac[:2], 16, 8)
	if err != nil {
		return
	}

	data["mac_oui"] = mac[:8]
	if mac == "ff:ff:ff:ff:ff:ff" {
		data["mac_type"] = "broadcast"
		data["mac_is_broadcast"] = true
		addContextLabel(data, "broadcast_mac")
		return
	}
	if first&1 == 1 {
		data["mac_type"] = "multicast"
		data["mac_is_multicast"] = true
		addContextLabel(data, "multicast_mac")
		if strings.HasPrefix(mac, "01:00:5e:") {
			addContextLabel(data, "ipv4_multicast_mac")
		}
		if strings.HasPrefix(mac, "33:33:") {
			addContextLabel(data, "ipv6_multicast_mac")
		}
	} else {
		data["mac_type"] = "unicast"
	}
	if first&2 == 2 {
		data["mac_is_locally_administered"] = true
		addContextLabel(data, "locally_administered_mac")
	}
}

func logParseFailure(source, recordKind, parseErr, line, msg string) {
	log.Debug().
		Str("source", source).
		Str("record_kind", recordKind).
		Str("parse_error", parseErr).
		Str("line", line).
		Msg(msg)
}

func (s *neighborStats) addSourceError(source string, cause error) {
	if cause == nil {
		return
	}
	s.addSourceFailure(source, cause.Error(), cause)
}

func (s *neighborStats) addSourceMessage(source, msg string) {
	if msg == "" {
		return
	}
	s.addSourceFailure(source, msg, errors.New(msg))
}

func (s *neighborStats) addSourceFailure(source, msg string, cause error) {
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

func (s *neighborStats) addSourceWarning(source, msg string) {
	if msg == "" {
		return
	}
	if s.sourceWarnings == nil {
		s.sourceWarnings = make(map[string]string, 2)
	}
	s.sourceWarnings[source] = mergeSourceMessage(s.sourceWarnings[source], msg)
}

func (s *neighborStats) withSourceFailures(err error) error {
	if err == nil || len(s.sourceFailures) == 0 {
		return err
	}
	errs := make([]error, 0, len(s.sourceFailures)+1)
	errs = append(errs, err)
	errs = append(errs, s.sourceFailures...)
	return errors.Join(errs...)
}

func mergeNeighborStats(dst, src *neighborStats) {
	dst.unparsed += src.unparsed
	dst.contextEnrichers += src.contextEnrichers
	if len(src.sourceErrors) > 0 && dst.sourceErrors == nil {
		dst.sourceErrors = make(map[string]string, len(src.sourceErrors))
	}
	for source, msg := range src.sourceErrors {
		dst.sourceErrors[source] = mergeSourceMessage(dst.sourceErrors[source], msg)
	}
	for source, msg := range src.sourceWarnings {
		dst.addSourceWarning(source, msg)
	}
	if len(src.unparsedContext) > 0 && dst.unparsedContext == nil {
		dst.unparsedContext = make(map[string][]string, len(src.unparsedContext))
	}
	for source, lines := range src.unparsedContext {
		dst.unparsedContext[source] = append(dst.unparsedContext[source], lines...)
	}
	dst.sourceFailures = append(dst.sourceFailures, src.sourceFailures...)
}

func annotateNeighbor(data map[string]any, protocol string, parsed net.IP, ip, iface string, enrichment *neighborEnrichment) {
	if data["incomplete"] == true {
		addContextLabel(data, "incomplete")
	}
	if parsed == nil {
		return
	}
	switch protocol {
	case "ipv4":
		annotateIPv4(data, parsed)
		if enrichment.defaultIPv4.available && ip == enrichment.defaultIPv4.gateway && (enrichment.defaultIPv4.iface == "" || enrichment.defaultIPv4.iface == iface) {
			data["default_gateway"] = true
			data["default_gateway_interface"] = enrichment.defaultIPv4.iface
			data["default_gateway_source"] = enrichment.defaultIPv4.source
			if enrichment.defaultIPv4.raw != "" {
				data["default_gateway_raw"] = enrichment.defaultIPv4.raw
			}
			addContextLabel(data, "default_gateway")
		}
	case "ipv6":
		annotateIPv6(data, parsed)
	}
	if data["router"] == true {
		addContextLabel(data, "router")
	}
}

func annotateIPv4(data map[string]any, ip net.IP) {
	v4 := ip.To4()
	if v4 == nil {
		return
	}
	switch {
	case ip.IsLoopback():
		data["ip_scope"] = "loopback"
		data["ip_is_loopback"] = true
		addContextLabel(data, "loopback_ip")
	case data["mac_is_broadcast"] == true || v4.Equal(net.IPv4bcast):
		data["ip_scope"] = "broadcast"
		data["ip_is_broadcast"] = true
		addContextLabel(data, "broadcast_ip")
	case ip.IsMulticast():
		data["ip_scope"] = "multicast"
		data["ip_is_multicast"] = true
		addContextLabel(data, "multicast_ip")
	case ip.IsLinkLocalUnicast():
		data["ip_scope"] = "link_local"
		data["ip_is_link_local"] = true
		addContextLabel(data, "link_local_ip")
	case ip.IsPrivate():
		data["ip_scope"] = "private"
		data["ip_is_private"] = true
		addContextLabel(data, "private_ip")
	default:
		data["ip_scope"] = "global_unicast"
		addContextLabel(data, "global_unicast_ip")
	}
}

func annotateIPv6(data map[string]any, ip net.IP) {
	switch {
	case ip.IsLoopback():
		data["ip_scope"] = "loopback"
		data["ip_is_loopback"] = true
		addContextLabel(data, "loopback_ip")
	case ip.IsMulticast():
		data["ip_scope"] = "multicast"
		data["ip_is_multicast"] = true
		addContextLabel(data, "multicast_ip")
	case ip.IsLinkLocalUnicast():
		data["ip_scope"] = "link_local"
		data["ip_is_link_local"] = true
		addContextLabel(data, "link_local_ip")
	case isUniqueLocal(ip):
		data["ip_scope"] = "unique_local"
		data["ip_is_private"] = true
		addContextLabel(data, "unique_local_ip")
	case ip.IsGlobalUnicast():
		data["ip_scope"] = "global_unicast"
		addContextLabel(data, "global_unicast_ip")
	}
}

func isUniqueLocal(ip net.IP) bool {
	v6 := ip.To16()
	return v6 != nil && ip.To4() == nil && v6[0]&0xfe == 0xfc
}

func annotateNDPFlags(data map[string]any) {
	flags, _ := data["flags"].(string)
	if flags == "" {
		flags, _ = data["reachability_flags"].(string)
	}
	if flags == "" {
		return
	}
	var descriptions []string
	if strings.Contains(flags, "R") {
		data["router"] = true
		descriptions = append(descriptions, "router")
		addContextLabel(data, "router")
	}
	if strings.Contains(flags, "p") {
		data["proxy"] = true
		descriptions = append(descriptions, "proxy_neighbor_advertisement")
		addContextLabel(data, "proxy_neighbor")
	}
	if len(descriptions) > 0 {
		data["ndp_flags_description"] = descriptions
	}
}

func ndpStateDescription(state string) string {
	switch strings.ToUpper(state) {
	case "N":
		return "no_state"
	case "W":
		return "wait_delete"
	case "I":
		return "incomplete"
	case "R":
		return "reachable"
	case "S":
		return "stale"
	case "D":
		return "delay"
	case "P":
		return "probe"
	case "?":
		return "unknown"
	default:
		return "unrecognized"
	}
}

func addContextLabel(data map[string]any, label string) {
	if label == "" {
		return
	}
	labels, _ := data["context_labels"].([]string)
	for _, existing := range labels {
		if existing == label {
			return
		}
	}
	data["context_labels"] = append(labels, label)
}

// --- status / error ----------------------------------------------------------

func (neighborCacheModule) sourceError(ctx context.Context, source string, cause error, at time.Time, hostname string, stats *neighborStats, fn func(types.Record) error) error {
	stats.addSourceError(source, cause)
	log.Debug().Err(cause).Str("source", source).Msg("neighbor_cache: source collection failed")
	record := newRecord(recordSpec{
		module:      neighborCacheName,
		tool:        "kangal",
		collectedAt: at,
		eventTime:   at,
		eventDesc:   "collection status at collection time",
		sourcePath:  source,
		hostname:    hostname,
		data:        map[string]any{"record_kind": "collection_error", "source": source, "error": cause.Error()},
	})
	if err := fn(record); err != nil {
		return errors.Join(
			fmt.Errorf("neighbor_cache: source collection failed for %s: %w", source, cause),
			fmt.Errorf("neighbor_cache: emit collection_error for %s: %w", source, err),
		)
	}
	return checkInterrupted(ctx, neighborCacheName)
}

func (neighborCacheModule) statusRecord(at time.Time, stats *neighborStats) types.Record {
	data := map[string]any{
		"record_kind":                             "collection_status",
		"arp_captured":                            stats.arpCaptured,
		"arp_emitted":                             stats.arpEmitted,
		"arp_parsed":                              stats.arpParsed,
		"ndp_captured":                            stats.ndpCaptured,
		"ndp_emitted":                             stats.ndpEmitted,
		"ndp_parsed":                              stats.ndpParsed,
		"unparsed_lines":                          stats.unparsed,
		"context_enrichers":                       stats.contextEnrichers,
		"unmatched_context_emitted":               stats.unmatchedContext,
		"default_route_records_emitted":           stats.defaultRoutes,
		"hostname_enrichment_enabled":             true,
		"hostname_enrichment_candidates":          stats.hostnameCandidates,
		"hostname_enrichment_attempted":           stats.hostnameAttempted,
		"hostname_enrichment_completed":           stats.hostnameCompleted,
		"hostname_enrichment_resolved":            stats.hostnameResolved,
		"hostname_records_enriched":               stats.hostnameRecordsEnriched,
		"hostname_ineligible_records":             stats.hostnameIneligible,
		"hostname_enrichment_unresolved":          stats.hostnameAttempted - stats.hostnameResolved,
		"hostname_enrichment_timeouts":            stats.hostnameTimeouts,
		"hostname_enrichment_canceled":            stats.hostnameCanceled,
		"hostname_enrichment_capacity_limited":    stats.hostnameCapacityLimited,
		"hostname_enrichment_errors":              stats.hostnameErrors,
		"hostname_enrichment_skipped":             stats.hostnameSkipped,
		"hostname_enrichment_abandoned_in_flight": stats.hostnameAbandoned,
		"hostname_enrichment_duration_ms":         stats.hostnameDuration.Milliseconds(),
		"hostname_enrichment_budget_exhausted":    stats.hostnameBudgetExhausted,
	}
	if len(stats.sourceErrors) > 0 {
		data["source_errors"] = stats.sourceErrors
	}
	if len(stats.sourceWarnings) > 0 {
		data["source_warnings"] = stats.sourceWarnings
	}
	if len(stats.unparsedContext) > 0 {
		data["unparsed_context_lines"] = stats.unparsedContext
	}
	if stats.interrupted != "" {
		data["collection_interrupted"] = stats.interrupted
	}
	return newRecord(recordSpec{
		module:      neighborCacheName,
		tool:        "kangal",
		collectedAt: at,
		eventTime:   at,
		eventDesc:   "collection status at collection time",
		sourcePath:  neighborCacheName,
		hostname:    cachedHostname(),
		data:        data,
	})
}
