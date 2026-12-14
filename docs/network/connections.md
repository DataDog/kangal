# Network Connections

**Category**: Network<br>
**Evidence type**: live TCP/UDP socket table via `lsof`, with process executable path enrichment from `lsof` text mappings<br>
**Default paths**: N/A - read from `/usr/sbin/lsof`, not disk<br>
**Source code**: `internal/modules/network/connections.go`<br>
**Last updated**: 2026-11-20

## Description

### Evidence context

The live TCP and UDP socket table links network endpoints to processes. A listening port does not prove that a remote host can reach it. Socket state can change during collection.[^1]

### What Kangal collects

Kangal reads socket and process fields from `lsof`, then reads text mappings for the reported processes. It keeps raw fields and parse errors. This passive collection sends no network probes and captures no packets. A failed process-path lookup does not remove socket records.

## Record kinds

The discriminator is `data.record_kind`.

### `socket`

One socket file set with its process fields. Missing or malformed fields stay in the record with raw evidence and a parse error.

### `malformed_process_path`

One process-path fragment that did not parse. The record keeps `parse_error` and the raw `lsof` fields in `raw_fields`. No evidence is missing.

### `collection_error`

The socket `lsof` command failed and printed no output. The record has `source` (`lsof`), `path` (the command string) and `error`. A command failure does not mean that no sockets exist. When the command fails but prints output, Kangal parses the output and writes no `collection_error` record.

### `collection_status`

The last record of the run uses the standard fields of the [status record](../output/status-record.md). This module adds:

- `source`: the socket command string.
- `sockets_emitted`: the number of socket records written.
- `malformed_emitted`: the number of socket records written with a `parse_error`. Each record keeps its raw fields, so this count does not set `partial`.
- `malformed_process_paths_emitted`: the number of `malformed_process_path` records. Each record keeps its raw fields, so this count does not set `partial`.
- `process_paths_cached_count`: the number of processes with a cached executable path.
- `lsof_stderr`, `process_path_stderr`: the full stderr of the socket command and of the process-path command, with no cap. The key is absent when the command printed no stderr. Stderr that is not valid UTF-8 goes to the key with the `_base64` suffix, as standard base64.

The `source_errors` key of the socket command is `lsof`. The text starts with `run: `. The process-path lookup is enrichment. When it fails, Kangal writes a `source_issues` entry of kind `enrichment`, with the command string as its `path` and an error text that starts with `run: `. That issue does not set `partial`.

Command stderr also gives a `source_issues` entry of kind `stderr`, with the command string as its `path`. Its `error` text points to the stderr key, for example `12 bytes of stderr are in the status key lsof_stderr`. The issue does not hold a copy of the stderr. The stderr keys keep the full text, byte for byte.

## Data formatting

- **Process sets:** the `lsof` `p`, `c`, `u`, and `L` fields give the process ID, process name, UID, and login name. When data is available, the targeted `lsof -d txt` enrichment pass adds `process_executable_path` and `process_text_paths`. Each malformed enrichment fragment becomes a `malformed_process_path` record with its raw fields.
- **File sets:** the `f`, `a`, `t`, `P`, `n`, and `T*` fields give the file descriptor, descriptor access mode, address family, transport protocol, endpoint, and TCP/TPI metadata.
- **Raw preservation:** Kangal keeps every selected `lsof` field in `data.raw_fields`, including unknown `T*` keys.
- **Malformed records:** if a process or socket file set is present but incomplete, the module still emits it with `parse_error` and `raw_fields`.
- **Timestamp semantics:** sockets are live state, with no timestamp for each socket. `event_time` is the collection time.

## Field reference

Kangal does not include optional fields when their source or conversion condition is not met. The parser and record constructors define these fields.[^2]

### `event_time`

**Source:** Module clock

Collection start time. It is not the socket creation time.

### `event_time_desc`

**Source:** Derived

Socket and malformed process path records: `collection_time (live system state)`. Error records: `collection_time (source error)`. Status record: `collection_time (status record)`.

### `data.record_kind`

**Source:** Derived

socket, malformed_process_path, collection_error, or collection_status.

### `data.source`

**Source:** Derived

`lsof` on socket and error records. The command string on malformed process path and status records.

### `data.process_id`

**Source:** `lsof` field `p`

Parsed PID. Kangal does not include this field when the conversion fails.

### `data.process_id_raw`

**Source:** `lsof` field `p`

Original PID text, when present.

### `data.process_uid`

**Source:** `lsof` field `u`

Parsed UID. Kangal does not include this field when the conversion fails.

### `data.process_uid_raw`

**Source:** `lsof` field `u`

Original UID text, when present.

### `data.process_name`

**Source:** `lsof` field `c`

Process command name.

### `data.process_login_name`

**Source:** `lsof` field `L`

Process login name.

### `data.file_descriptor`

**Source:** `lsof` field `f`

Descriptor text.

### `data.file_descriptor_access`

**Source:** `lsof` field `a`

Descriptor access mode.

### `data.socket_address_family`

**Source:** `lsof` field `t`

Address family.

### `data.transport_protocol`

**Source:** `lsof` field `P`

Transport protocol.

### `data.socket_endpoint`

**Source:** `lsof` field `n`

Original endpoint string.

### `data.process_executable_path`

**Source:** `lsof` — txt n

First text mapping. It does not prove a verified executable.

### `data.process_executable_path_source`

**Source:** Derived

Process-path command string, when its corresponding field exists.

### `data.process_text_paths_source`

**Source:** Derived

Process-path command string, when its corresponding field exists.

### `data.process_text_paths`

**Source:** `lsof` — txt n

All reported text paths.

### `data.process_text_path_count`

**Source:** Derived

Number of text paths.

### `data.socket_kind`

**Source:** Derived from P, ST, n

Classification from the protocol, TCP state, and endpoint.

| Value | Condition |
|---|---|
| `tcp_listen` | TCP state is `LISTEN`. |
| `tcp` | TCP state is missing, even with a remote endpoint. |
| `tcp_connection` | Another TCP state and an endpoint arrow. |
| `tcp_<lowercase-state>` | Another TCP state without an endpoint arrow. |
| `udp_connected` | UDP endpoint has an arrow. |
| `udp_bound` | UDP endpoint has no arrow. |
| `socket` | Another protocol. |

### `data.local_address`

**Source:** `lsof` field `n`

Parsed address, when non-empty.

### `data.remote_address`

**Source:** `lsof` field `n`

Parsed address, when non-empty.

### `data.local_port`

**Source:** `lsof` field `n`

Parsed integer port. Kangal does not include this field for a wildcard or a failed conversion.

### `data.remote_port`

**Source:** `lsof` field `n`

Parsed integer port. Kangal does not include this field for a wildcard or a failed conversion.

### `data.local_port_raw`

**Source:** `lsof` field `n`

Non-empty source port text, including a wildcard.

### `data.remote_port_raw`

**Source:** `lsof` field `n`

Non-empty source port text, including a wildcard.

### `data.local_endpoint_raw`

**Source:** `lsof` field `n`

Unparsed endpoint side after whitespace removal.

### `data.remote_endpoint_raw`

**Source:** `lsof` field `n`

Unparsed endpoint side after whitespace removal.

### `data.connected`

**Source:** Derived from n

Whether the endpoint has an arrow. Requires a parsed local side.

### `data.open_port`

**Source:** Derived

A numeric listening TCP port or bound UDP port. It does not prove that a remote host can reach the port. Kangal does not include this field for wildcard ports or connected sockets.

### `data.open_port_raw`

**Source:** `lsof` field `n`

Original port text with open_port.

### `data.is_listening`

**Source:** Derived

True only for `tcp_listen` with a numeric local port. Otherwise, Kangal does not include this field.

### `data.local_port_role`

**Source:** Derived

Included only with a numeric local port. The values are `listening`, `bound`, `connected_local`, and `local_endpoint`. TCP connections and connected UDP sockets use `connected_local`. A TCP record without a state uses `local_endpoint`.

### `data.tcp_state`

**Source:** `lsof` — TST

TCP state, when ST has one non-empty string value.

### `data.read_queue_bytes`

**Source:** `lsof` field `TQR`

First usable integer from `QR`, in bytes.

### `data.send_queue_bytes`

**Source:** `lsof` field `TQS`

First usable integer from `QS`, in bytes.

### `data.tcp_info`

**Source:** `lsof` — T fields

Each dynamic `tcp_info` key keeps a string, integer, boolean flag, or nested object.
Repeated keys become arrays of their values. Kangal keeps unknown keys in the map.
Comma-separated subfields become nested objects with a string `raw` copy and, when needed, a `flags` array of strings.
Subfield values use the same recursive conversion. A top-level field without a usable key/value pair becomes a boolean flag.
The top-level `raw` key always holds the array of original T values.

### `data.tcp_info.raw`

**Source:** `lsof` — T fields

All original T values in order.

### `data.raw_fields`

**Source:** `lsof` — process and file sets

Contains process and file objects.

### `data.raw_fields.process`

**Source:** `lsof` — field identifiers

Dynamic identifier keys. Values are strings, or arrays of strings for repeated fields.

### `data.raw_fields.file`

**Source:** `lsof` — field identifiers

Dynamic identifier keys. Values are strings, or arrays of strings for repeated fields.

### `data.parse_error`

**Source:** Derived

Combined socket parse errors, or the process-path fragment error on a `malformed_process_path` record. Kangal does not include this field on a clean parse.

### `data.error`

**Source:** Command failure

Error record only. The stage and the command error, for example `run: /usr/sbin/lsof …: exit status 1`.

### `data.path`

**Source:** Derived

Error record only. The command string of the failed command.

## Example output

This illustrative selected-field excerpt omits envelope fields and raw source fields. No current live provenance record is available for this example.

```json
{
  "module": "network_connections",
  "category": "network",
  "event_time": "2026-07-06T10:00:00Z",
  "event_time_desc": "collection_time (live system state)",
  "source_path": "/usr/sbin/lsof -nP -w -iTCP -iUDP -F0pcLuftanPT -T fqs",
  "tool": "kangal",
  "data": {
    "record_kind": "socket",
    "source": "lsof",
    "socket_kind": "tcp_listen",
    "process_id": 1234,
    "process_id_raw": "1234",
    "process_name": "Example",
    "process_uid": 501,
    "process_uid_raw": "501",
    "process_login_name": "john.doe",
    "process_executable_path": "/Applications/Example.app/Contents/MacOS/Example",
    "process_text_paths": ["/Applications/Example.app/Contents/MacOS/Example"],
    "process_text_path_count": 1,
    "file_descriptor": "10",
    "file_descriptor_access": "u",
    "socket_address_family": "IPv4",
    "transport_protocol": "TCP",
    "socket_endpoint": "127.0.0.1:8080",
    "local_address": "127.0.0.1",
    "local_port": 8080,
    "local_port_raw": "8080",
    "open_port": 8080,
    "open_port_raw": "8080",
    "local_port_role": "listening",
    "is_listening": true,
    "tcp_state": "LISTEN",
    "read_queue_bytes": 0,
    "send_queue_bytes": 0,
    "tcp_info": {
      "raw": ["ST=LISTEN", "QR=0", "QS=0"],
      "ST": "LISTEN",
      "QR": 0,
      "QS": 0
    }
  }
}
```

## References

[^1]: [lsof manual](https://lsof.readthedocs.io/en/stable/manpage/) — field output, socket selection, and TCP/TPI options.
[^2]: [Kangal network connection parser](https://github.com/DataDog/kangal/blob/main/internal/modules/network/connections.go) — record construction, endpoint rules, and status conditions.
