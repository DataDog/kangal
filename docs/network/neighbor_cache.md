# Neighbor Cache (ARP & NDP)

**Category**: Network<br>
**Evidence type**: `arp -a -n` / `arp -a -n -l` (IPv4) + `ndp -a -n` / `ndp -a -n -l` (IPv6) neighbor caches, with default-route context and active reverse-name enrichment<br>
**Default paths**: N/A — read from the `arp`, `ndp`, and `route` CLIs, not disk<br>
**Source code**: `internal/modules/network/neighbor_cache.go`<br>
**Last updated**: 2026-10-22

## Description

### Evidence context

ARP and NDP caches link IP addresses to link-layer addresses and interfaces. A cache row does not prove contact, current device location, or identity. Static, proxy, and incomplete entries can occur. This is not a session log.

### What Kangal collects

Kangal reads numeric ARP and NDP output, reachability columns, and the default route. It keeps malformed rows and unmatched context rows. It then uses reverse DNS or mDNS for cached addresses; these queries send network traffic.[^1][^2]

Names are correlation evidence, not authenticated device identities. Missing reverse names do not prove that a peer has no name. Lookup failures do not remove primary cache records.

## Record kinds

The discriminator is `data.record_kind`.

### `arp_entry`

One primary IPv4 cache row, including a raw malformed row with `parse_error`.

### `ndp_entry`

One primary IPv6 cache row, including a raw malformed row with `parse_error`.

### `arp_reachability_entry`

One IPv4 reachability row without a primary match. `primary_match` is `missing`.

### `ndp_reachability_entry`

One IPv6 reachability row without a primary match. `primary_match` is `missing`.

### `default_route`

One default-route result with raw output and parsed route fields, even when no primary row matches the gateway.

### `collection_error`

A primary source failed without usable stdout. The record gives the source and error.

### `collection_status`

One collection summary. On interruption, Kangal tries to write status only when it has buffered primary or error records; output failure can prevent it.

## Data formatting

- **ARP:** parsed from BSD delimiters (`host (ip) at mac on iface ifscope [type]`); full line kept in `raw`.
- **NDP:** whitespace-split (`Neighbor Linklayer-Address Netif Expire St Flgs Prbs`); the header line is skipped; `<ipv6>%zone` neighbours are split into `ip` + `ip_zone`.
- **Reachability enrichment:** `arp -a -n -l` adds `expire_original`, `expire_interface`, `reachability_references`, and probe columns when present. `ndp -a -n -l` adds the same expiry context plus `reachability_state`, `reachability_flags`, and `reachability_probes`. Duplicate matched rows are preserved in `reachability_rows`; unmatched reachability rows emit standalone records.
- **Default gateway enrichment:** the IPv4 neighbor matching `route -n get default` is tagged with `default_gateway: true` plus the route source/interface. The route output itself emits as `default_route` with `gateway`, `route_fields`, and `route_<field>` aliases.
- **Hostname enrichment:** valid unicast addresses are deduplicated and resolved concurrently. The pass uses at most 8 workers, a 1 second deadline for each lookup, and a 5 second deadline for the full pass. A shared 8-call limit also bounds underlying macOS system-resolver work across repeated or concurrent collections. IPv6 link-local lookups include the observed interface zone. Multicast, loopback, unspecified, broadcast, and invalid addresses are not queried. A deadline, capacity limit, or resolver error leaves the primary record unchanged.

The macOS system resolver preserves the host's DNS, mDNS, VPN, and split-DNS routing. Its underlying system call does not always stop when Go's context ends. Kangal therefore keeps a resolver slot occupied until that call truly returns. The collection and its primary records still finish within their configured deadlines, but a bounded system lookup can continue in the background. If all 8 slots remain occupied, later lookups do not start a new system call and stop at their own lookup deadline.

- **MAC normalisation:** BSD tools print MACs without leading zeros (`0:0:5e:0:53:5`); valid six-octet MACs are normalised to zero-padded lowercase (`00:00:5e:00:53:05`), and `mac_raw` keeps the printed form. Malformed link-layer values keep only the raw value plus `parse_error`. `(incomplete)` entries are flagged with `incomplete: true` and carry no `mac`.
- **Derived labels:** `context_labels` summarizes analyst-facing context such as `default_gateway`, `private_ip`, `link_local_ip`, `multicast_ip`, `broadcast_mac`, `router`, or `incomplete`.

## Field reference

### `event_time`

**Source:** Collection snapshot

Collection start time for cache, route, error, and status records. This is not connection time.

### `event_time_desc`

**Source:** Derived

Cache and route records use `collection_time (live system state)`. Error and status records use `collection status at collection time`.

### `data.record_kind`

**Source:** Derived

Record classification.

### `data.protocol`

**Source:** Source selection

ipv4 or ipv6.

### `data.ip`

**Source:** ARP/NDP address

Validated neighbour IP address. Invalid addresses keep `ip_raw` instead.

### `data.ip_raw`

**Source:** ARP/NDP address

Source address text without the zone. Kept when address validation fails.

### `data.ip_zone`

**Source:** ARP/NDP address

IPv6 scope suffix after `%`, when supplied.

### `data.mac`

**Source:** ARP/NDP link-layer column

Normalised six-octet link-layer address. Not included for incomplete entries.

### `data.mac_raw`

**Source:** ARP/NDP link-layer column

Source link-layer address text. Malformed text is kept with a parse error; incomplete markers have no MAC fields.

### `data.interface`

**Source:** ARP/NDP or route output

Reported local interface.

### `data.mac_oui`

**Source:** Derived from MAC

First three octets of the normalised MAC address.

### `data.mac_type`

**Source:** Derived from MAC

MAC classification: `unicast`, `multicast`, or `broadcast`.

### `data.mac_is_broadcast`

**Source:** Derived from MAC bits

Kangal includes this field only when true.

### `data.mac_is_multicast`

**Source:** Derived from MAC bits

Kangal includes this field only when true.

### `data.mac_is_locally_administered`

**Source:** Derived from MAC bits

Kangal includes this field only when true.

### `data.hostname_resolved`

**Source:** Source row or reverse resolver

First normalised reverse name, or a name supplied by the cache source. Kangal removes the final DNS root dot. Source-supplied names are not replaced. Names can be stale or controlled by the peer or DNS administrator.

### `data.hostname_source`

**Source:** Source row or reverse resolver

`reverse_dns` for a resolver result or `arp_table` for a source-supplied name.

### `data.hostnames_resolved`

**Source:** Reverse resolver

All distinct normalised names when more than one exists.

### `data.ip_scope`

**Source:** Derived from IP

Address classification.

### `data.ip_is_loopback`

**Source:** Derived from IP

Kangal includes this field only when true.

### `data.ip_is_broadcast`

**Source:** Derived from IP

Kangal includes this field only when true.

### `data.ip_is_multicast`

**Source:** Derived from IP

Kangal includes this field only when true.

### `data.ip_is_link_local`

**Source:** Derived from IP

Kangal includes this field only when true.

### `data.ip_is_private`

**Source:** Derived from IP

Kangal includes this field only when true.

### `data.context_labels`

**Source:** Derived

Context labels; Kangal does not include this field when no label applies.

### `data.link_type`

**Source:** ARP trailing columns

Bracketed link type from the ARP source line.

### `data.flags_raw`

**Source:** ARP trailing columns

Full unparsed trailing ARP flag text.

### `data.ifscope`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.permanent`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.published`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.static`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.proxy`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.reject`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.blackhole`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.temp`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.only`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.incomplete`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.router`

**Source:** ARP/NDP flags or incomplete marker

Kangal includes this field only when the corresponding flag or marker applies.

### `data.expire`

**Source:** NDP columns

NDP expiry column text.

### `data.state`

**Source:** NDP columns

NDP reachability state letter.

### `data.flags`

**Source:** NDP columns

NDP flag column text.

### `data.state_description`

**Source:** Derived from NDP state

State description.

### `data.ndp_flags_description`

**Source:** Derived from NDP flags

Recognised router/proxy descriptions.

### `data.probes`

**Source:** NDP probe column

Parsed count.

### `data.probes_raw`

**Source:** NDP probe column

Original value only when integer conversion fails.

### `data.extra_columns`

**Source:** NDP trailing columns

Columns left after recognised fields.

### `data.default_gateway`

**Source:** Derived route match

True when primary IPv4 address matches the default gateway.

### `data.default_gateway_interface`

**Source:** Route enrichment

Interface from the default route for a matching primary IPv4 row.

### `data.default_gateway_source`

**Source:** Route enrichment

Default-route command for a matching primary IPv4 row.

### `data.default_gateway_raw`

**Source:** Route enrichment

Non-empty default-route command output for a matching primary IPv4 row.

### `data.reachability_source`

**Source:** Long ARP/NDP table

Command used for the reachability row.

### `data.reachability_raw`

**Source:** Long ARP/NDP table

Full source reachability row.

### `data.expire_original`

**Source:** Long ARP/NDP table

Original expiry column from the extended cache table.

### `data.expire_interface`

**Source:** Long ARP/NDP table

Interface expiry column from the extended cache table. It can be different from the original expiry.

### `data.reachability_mac`

**Source:** Long table link-layer column

Normalised MAC from the context row. Not included for an incomplete marker.

### `data.reachability_mac_raw`

**Source:** Long table link-layer column

Source MAC text from the context row. Not included for an incomplete marker.

### `data.reachability_mac_parse_error`

**Source:** Long table link-layer column

Context MAC validation error. Not included for an incomplete marker.

### `data.reachability_state`

**Source:** Long NDP table

State column from the extended NDP table.

### `data.reachability_flags`

**Source:** Long NDP table

Flags column from the extended NDP table.

### `data.reachability_references`

**Source:** Long table numeric columns

Parsed reference count from the extended cache table.

### `data.reachability_probes`

**Source:** Long table numeric columns

Parsed probe count from the extended cache table.

### `data.reachability_references_raw`

**Source:** Long table numeric columns

Original value only on integer conversion failure.

### `data.reachability_probes_raw`

**Source:** Long table numeric columns

Original value only on integer conversion failure.

### `data.reachability_extra_columns`

**Source:** Long table

Columns left after recognised fields.

### `data.reachability_rows`

**Source:** Derived matched rows

All matching context rows with their IP and reachability fields, optional parse error, and zero-based row index. The first row supplies convenience fields; this list keeps duplicate matches.

### `data.reachability_row_index`

**Source:** Derived

Zero-based row index.

### `data.reachability_rows[].reachability_source`

**Source:** Long ARP/NDP table

Command that supplied this matched row: `arp -a -n -l` or `ndp -a -n -l`.

### `data.reachability_rows[].reachability_raw`

**Source:** Long ARP/NDP table

Source text for this matched row, without leading or trailing whitespace.

### `data.reachability_rows[].ip_raw`

**Source:** Long ARP/NDP Neighbor column

Source IP address text for this row. For NDP, Kangal separates the `%zone` suffix into `ip_zone`.

### `data.reachability_rows[].ip`

**Source:** Long ARP/NDP Neighbor column

IP address text for this row when parsing gives a valid IP address. The value keeps the source spelling without an NDP zone suffix.

### `data.reachability_rows[].ip_zone`

**Source:** Long NDP Neighbor column

Zone suffix after `%`, when non-empty. Kangal does not include this field for ARP rows.

### `data.reachability_rows[].expire_original`

**Source:** Long ARP/NDP Expire(O) column

Original expiry text for this row. For its meaning, see [`data.expire_original`](#dataexpire_original).

### `data.reachability_rows[].expire_interface`

**Source:** Long ARP/NDP Expire(I) column

Interface expiry text for this row. For its meaning, see [`data.expire_interface`](#dataexpire_interface).

### `data.reachability_rows[].reachability_mac_raw`

**Source:** Long ARP/NDP Linklayer Address column

Source MAC text for this row. Kangal does not include this field when the source value is `(incomplete)`.

### `data.reachability_rows[].reachability_mac`

**Source:** Long ARP/NDP Linklayer Address column

Normalised MAC address for this row when parsing gives a valid MAC address. Kangal does not include this field for `(incomplete)` or invalid values.

### `data.reachability_rows[].reachability_state`

**Source:** Long NDP St column

NDP state text for this row. Kangal does not include this field for ARP rows.

### `data.reachability_rows[].reachability_flags`

**Source:** Long NDP Flgs column

NDP flag text for this row, when the first optional column is not an integer. Otherwise, that column supplies the probe count.

### `data.reachability_rows[].reachability_references`

**Source:** Long ARP Refs column

Reference count for this row when Kangal can parse the column as an integer.

### `data.reachability_rows[].reachability_references_raw`

**Source:** Long ARP Refs column

Source reference-count text for this row when integer parsing fails.

### `data.reachability_rows[].reachability_probes`

**Source:** Long ARP/NDP Prbs column

Probe count for this row when Kangal can parse the column as an integer.

### `data.reachability_rows[].reachability_probes_raw`

**Source:** Long ARP/NDP Prbs column

Source probe-count text for this row when integer parsing fails.

### `data.reachability_rows[].reachability_extra_columns`

**Source:** Long ARP/NDP row

Extra source columns after the expected columns for this row. Kangal includes this field only when there are extra columns.

### `data.reachability_rows[].reachability_mac_parse_error`

**Source:** Kangal MAC parsing

MAC validation error for this row. Kangal includes this field for an invalid MAC address, but not for `(incomplete)`.

### `data.reachability_rows[].parse_error`

**Source:** Kangal row parsing

Error text when IP, MAC, or integer parsing fails for this row. A semicolon and a space separate multiple messages.

### `data.reachability_rows[].reachability_row_index`

**Source:** Derived

Zero-based row index.

### `data.reachability_row_count`

**Source:** Derived

Matched row total; on unmatched records only when more than one row shares the key.

### `data.primary_match`

**Source:** Derived

`missing` on a context row without a primary ARP/NDP match. Its address, interface, raw row, and parsed context are kept.

### `data.default_route`

**Source:** Derived

True on a default_route record.

### `data.gateway`

**Source:** Route gateway field

Gateway when non-empty.

### `data.route_fields`

**Source:** Route output

Source route keys converted to lowercase with spaces and hyphens replaced by underscores. Values stay as source strings. Each non-empty value also has a dynamic `data.route_<field>` alias, including `data.route_gateway`, `data.route_interface`, `data.route_flags`, or `data.route_mtu` when supplied.

### `data.source`

**Source:** Command failure or unmatched context

Source command on data and error records.

### `data.error`

**Source:** Command failure or unmatched context

Primary source failure on a `collection_error` record.

### `data.raw`

**Source:** Source line and parser

Full source line, including a malformed line.

### `data.parse_error`

**Source:** Source line and parser

Source grammar or conversion failure. The raw record is kept.

### `data.arp_captured`

**Source:** Derived status

Primary ARP records parsed into memory.

### `data.ndp_captured`

**Source:** Derived status

Primary NDP records parsed into memory.

### `data.arp_emitted`

**Source:** Derived status

Primary ARP records accepted by the output callback, including malformed rows.

### `data.ndp_emitted`

**Source:** Derived status

Primary NDP records accepted by the output callback, including malformed rows.

### `data.arp_parsed`

**Source:** Derived status

Primary ARP rows without a parse error.

### `data.ndp_parsed`

**Source:** Derived status

Primary NDP rows without a parse error.

### `data.unparsed_lines`

**Source:** Derived status

Primary or context rows with parse errors.

### `data.context_enrichers`

**Source:** Derived status

Reachability/route sources with usable context.

### `data.unmatched_context_emitted`

**Source:** Derived status

Unmatched reachability records accepted by the output callback.

### `data.default_route_records_emitted`

**Source:** Derived status

Default-route records accepted by the output callback.

### `data.source_errors`

**Source:** Command results

Source command keys with string messages; Kangal does not include this field when empty.

### `data.source_warnings`

**Source:** Command results

Source command keys with string messages; Kangal does not include this field when empty.

### `data.unparsed_context_lines`

**Source:** Context parser

Source command keys with arrays of raw line strings; Kangal does not include this field when empty.

### `data.collection_interrupted`

**Source:** Context error

Context error when interrupted collection reaches status. If no primary or error record was buffered, Kangal does not try to write status.

### `data.hostname_enrichment_enabled`

**Source:** Derived status

Always true.

### `data.hostname_enrichment_candidates`

**Source:** Derived status

Number of unique lookup targets.

### `data.hostname_enrichment_attempted`

**Source:** Derived status

Number of unique targets for which Kangal tried a lookup.

### `data.hostname_enrichment_completed`

**Source:** Derived status

Resolver calls that returned before the lookup pass ended.

### `data.hostname_enrichment_resolved`

**Source:** Derived status

Unique targets that supplied a name.

### `data.hostname_records_enriched`

**Source:** Derived status

Primary records updated with a name.

### `data.hostname_ineligible_records`

**Source:** Derived status

Records with a source name or an address that Kangal does not query.

### `data.hostname_enrichment_unresolved`

**Source:** Derived status

Targets for which Kangal tried a lookup but received no name.

### `data.hostname_enrichment_timeouts`

**Source:** Derived status

Per-lookup timeouts and calls abandoned at the full-pass deadline.

### `data.hostname_enrichment_canceled`

**Source:** Derived status

Lookup calls stopped by collection cancellation.

### `data.hostname_enrichment_capacity_limited`

**Source:** Derived status

Targets that could not start a system resolver call because all shared slots were occupied.

### `data.hostname_enrichment_errors`

**Source:** Derived status

Other resolver errors.

### `data.hostname_enrichment_skipped`

**Source:** Derived status

Eligible targets whose lookup did not start.

### `data.hostname_enrichment_abandoned_in_flight`

**Source:** Derived status

Calls blocked when the full-pass deadline ended.

### `data.hostname_enrichment_duration_ms`

**Source:** Derived status

Elapsed lookup-pass time in milliseconds.

### `data.hostname_enrichment_budget_exhausted`

**Source:** Derived status

True when the full-pass deadline stopped the work.

## Example output

This illustrative selected-field excerpt omits envelope and enrichment fields. Its live provenance is unverified.

```json
{
  "module": "neighbor_cache",
  "category": "network",
  "event_time": "2026-07-01T17:00:00Z",
  "event_time_desc": "collection_time (live system state)",
  "source_path": "arp -a -n",
  "tool": "kangal",
  "data": {
    "record_kind": "arp_entry",
    "protocol": "ipv4",
    "ip": "192.168.1.1",
    "ip_scope": "private",
    "context_labels": ["private_ip", "default_gateway"],
    "mac": "00:00:5e:00:53:08",
    "mac_raw": "00:00:5e:00:53:08",
    "mac_oui": "00:00:5e",
    "mac_type": "unicast",
    "interface": "en0",
    "hostname_resolved": "gateway.local",
    "hostname_source": "reverse_dns",
    "ifscope": true,
    "link_type": "ethernet",
    "expire_original": "1m16s",
    "expire_interface": "1m12s",
    "reachability_references": 1,
    "default_gateway": true,
    "default_gateway_interface": "en0",
    "default_gateway_source": "route -n get default",
    "raw": "? (192.168.1.1) at 00:00:5e:00:53:08 on en0 ifscope [ethernet]"
  }
}
```

## References

[^1]: [Go `net.Resolver.LookupAddr` documentation](https://pkg.go.dev/net#Resolver.LookupAddr)
[^2]: [RFC 6762: Multicast DNS](https://www.rfc-editor.org/rfc/rfc6762)
