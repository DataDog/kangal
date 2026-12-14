# Process

**Category**: Execution<br>
**Evidence type**: live tool output (`ps` + `lsof`)<br>
**Default paths**: N/A — read from `/bin/ps` and `/usr/sbin/lsof`, not disk<br>
**Source code**: `internal/modules/execution/process.go`<br>
**Last updated**: 2026-11-27

## Description

### Evidence context

Live process records show processes and open objects observed during collection. They do not show who launched a process, why it ran, or when a descriptor opened. Command lines can contain secrets.

### What Kangal collects

Kangal runs `ps` and `lsof` at the same time.[^1][^2] It adds descriptors only when process identities match; other lsof observations have their own records. The snapshots are bounded and non-atomic.

## Record kinds

### `process`

One process from `ps`. A matched `lsof` observation adds its working directory and file descriptors.

### `descriptor_owner`

One `lsof` observation that cannot be matched to a structured `ps` process.
The record keeps its own identity, working directory, and eligible file descriptors.

### `file_descriptor_chunk`

A linked part of a large descriptor array. Chunks keep each part a separate, searchable event.
See [Descriptor storage and overflow](#descriptor-storage-and-overflow) for the join keys.

### `parser_diagnostic`

A parser or join diagnostic for one item of `ps` or `lsof` output, or for an unterminated tail of a failed tool. `source`, `class`, and `message` identify it. When the raw value stays in a record, the diagnostic counts in [`parse_unparsed_count`](#dataparse_unparsed_count) and does not set `partial`. Two cases are different: Kangal does not keep the raw value, or the diagnostic is for the tail of a failed tool. In these cases, the diagnostic has `evidence_partial: true`, counts in [`parse_errors`](#dataparse_errors) and gets a `source_issues` entry.

### `collection_error`

One failed tool without usable output. `source` is `ps` or `lsof`, `path` is the tool path, and `error` is `<stage>: <error text>`. The stage is `ps structured`, `ps args`, or `run` (lsof). A structured `ps` snapshot without a usable row also gets this record, and the run fails.

### `collection_status`

The module writes one standard [status record](../output/status-record.md) as its last record.

This module adds:

- Processes: [`processes_listed_count`](#dataprocesses_listed_count), [`processes_emitted`](#dataprocesses_emitted), [`processes_not_in_ps_snapshot_count`](#dataprocesses_not_in_ps_snapshot_count), [`processes_ps_snapshot_truncated_count`](#dataprocesses_ps_snapshot_truncated_count), [`ps_snapshot_truncated`](#dataps_snapshot_truncated).
- Args rows: [`ps_args_rows_matched_count`](#dataps_args_rows_matched_count), [`ps_args_rows_mismatched_count`](#dataps_args_rows_mismatched_count), [`ps_args_rows_unverified_count`](#dataps_args_rows_unverified_count).
- Descriptors: [`file_descriptors_listed_count`](#datafile_descriptors_listed_count), [`socket_fds_excluded`](#datasocket_fds_excluded), [`pseudo_fds_excluded`](#datapseudo_fds_excluded), [`file_descriptors_eligible_count`](#datafile_descriptors_eligible_count), [`file_descriptors_matched_count`](#datafile_descriptors_matched_count), [`file_descriptors_mismatched_count`](#datafile_descriptors_mismatched_count), [`file_descriptors_unverified_count`](#datafile_descriptors_unverified_count), [`file_descriptors_emitted`](#datafile_descriptors_emitted), [`file_descriptors_unemitted_count`](#datafile_descriptors_unemitted_count), [`file_descriptors_inline_count`](#datafile_descriptors_inline_count), [`file_descriptors_chunked_count`](#datafile_descriptors_chunked_count), [`descriptor_chunks_emitted`](#datadescriptor_chunks_emitted), [`descriptor_sets_chunked_count`](#datadescriptor_sets_chunked_count), [`descriptor_owner_observations_emitted`](#datadescriptor_owner_observations_emitted).
- Working directories: [`working_directories_resolved_count`](#dataworking_directories_resolved_count), [`orphaned_cwd_count`](#dataorphaned_cwd_count).
- Errors: [`parse_errors`](#dataparse_errors), [`parse_unparsed_count`](#dataparse_unparsed_count).
- Invocation: [`concurrent_invocation`](#dataconcurrent_invocation).
- Tool stderr: [`lsof_stderr`](#datalsof_stderr), [`ps_stderr`](#dataps_stderr), [`ps_args_stderr`](#dataps_args_stderr).

A failed `ps` or `lsof` invocation gets an entry in `source_errors` under `ps` or `lsof`, as `<stage>: <error text>`. A failed tool that printed usable output gets this entry only, and the module parses its output. A failed tool without usable output also gets a `collection_error` record. Each line of lsof stderr becomes a `source_issues` entry of kind `stderr`. The full stderr of each tool is also in `lsof_stderr`, `ps_stderr`, and `ps_args_stderr`, with no cap. A `stderr` issue keeps the evidence, so it does not set `partial`.

## Data formatting

- Kangal parses `ps lstart` in the local time zone of the collecting host. It
  writes the value as RFC3339-nanosecond UTC in `process_start_time` and
  `event_time`. During a repeated DST hour, `ps etime` selects the occurrence
  that agrees with the snapshot time. If elapsed time cannot resolve an
  ambiguous wall time, Kangal emits the raw value and
  `process_start_time_ambiguous: true` with a diagnostic. When parsing fails,
  Kangal also keeps the original string.
- lsof descriptor values other than numeric `fd` stay strings, exactly as lsof
  reported them. Kangal omits an optional field when lsof did not supply a
  non-empty value. Source values such as `"0"` stay strings.
- `file_descriptors` is a JSON array of objects. Kangal never flattens it into
  repeated process fields, never truncates it, and never splits a descriptor
  object.
- A diagnostic `raw` value is the full source line or token. Kangal does not
  truncate it.
- JSON output changes bytes that are not valid UTF-8 to U+FFFD. Every text
  field from `ps` or `lsof` output or stderr that has such bytes also gets
  [`<field>_base64`](#datafield_base64) with the exact bytes.

**Collection and coverage**

`ps` is setuid root on macOS and normally lists every process. `lsof` is not
setuid, so an unprivileged Kangal run usually sees descriptors only for the
caller's processes. Kangal does not raise its privileges. Kangal keeps lsof
warnings and failures in `collection_status` (`source_issues` and
`source_errors`). Thus an analyst does not mistake partial descriptor coverage
for a complete host view.

Kangal excludes only TCP and UDP descriptors, because the
`network_connections` module[^3] owns those endpoint records. Unix sockets,
ICMP, raw IP, SCTP, and descriptors whose protocol is unavailable stay in the
process evidence. `socket_fds_excluded` counts the excluded TCP/UDP
descriptors. `pseudo_fds_excluded` counts non-numeric pseudo-descriptors such
as `txt`. Kangal uses `cwd` as working-directory evidence.

Both tools run with `LC_ALL=C`. Kangal does not change `TZ`, so the local
wall-clock time from `ps lstart` and the Go local-time parser use the same zone.
Darwin shows the `nobody` UID (`UINT32_MAX-1`) as signed `-2` in both tools.
The module keeps and compares that value as valid identity evidence.

When a tool fails after it writes usable stdout, the module keeps the complete
records. The parsers do not get an unterminated tail. The tail bytes go into
`raw` of a `parser_diagnostic` of class `ps_truncated_tail`,
`ps_args_truncated_tail`, or `lsof_truncated_tail`. The diagnostic has
`evidence_partial: true` because the tool failed and the rest of that line is
lost. After the final NUL-delimited field of lsof, the module accepts CR/LF as
framing. It does not count the CR/LF as truncation.

The structured and command-line `ps` snapshots also run at the same time. The
args snapshot includes effective UID and `lstart`. Kangal attaches a command
line to a structured process only when PID, effective UID, and raw start time
all match. A same-PID UID or start-time mismatch becomes an independent
args-only `process` with `association_state: mismatch`. When a PID is absent
from the structured snapshot, Kangal keeps it as an independent record with
`association_state: unverified`. The `ps_args_unjoinable_pid` diagnostic
records complete-snapshot churn and keeps the command line.

### Process and descriptor association

Use [`data.association_state`](#dataassociation_state) and [`data.association_reason`](#dataassociation_reason) to check whether process observations can be joined.

### Descriptor storage and overflow

Normally, the parent has these fields:

```json
{
  "file_descriptor_storage": "inline",
  "file_descriptor_count": 2,
  "file_descriptors": [
    {"fd": 0, "access": "r", "file_type": "CHR", "name": "/dev/null"},
    {"fd": 3, "access": "u", "file_type": "REG", "name": "/tmp/report.txt"}
  ]
}
```

The module JSON-encodes the inline parent with its final envelope, including
`collection_id`. If the result is larger than 920 KiB, the parent has these
fields instead. The 920 KiB value is not a limit on evidence. It makes each
descriptor group a separate, searchable event:

```json
{
  "file_descriptor_storage": "chunked",
  "file_descriptor_count": 484,
  "descriptor_set_id": "lsof:17",
  "descriptor_chunk_count": 2
}
```

The linked `file_descriptor_chunk` records for that set come immediately after
the parent. The set ID is unique within the collection. Join it with the
envelope `collection_id`. Each chunk has these fields:

- `descriptor_set_id`
- `owner_record_kind` (`process` or `descriptor_owner`)
- `process_id` when lsof supplied a parseable PID
- `lsof_observation_index`
- zero-based `descriptor_chunk_index`
- total `descriptor_chunk_count`
- zero-based `descriptor_start_index`
- `chunk_file_descriptor_count`
- `file_descriptors`

Chunks are contiguous and deterministic. To rebuild the complete array of the
parent, sort by `descriptor_chunk_index` and concatenate `file_descriptors`.
`descriptor_start_index` and the count fields give independent continuity
checks. Chunks do not repeat process and lsof context.

Each chunk has at least one descriptor. Kangal keeps a descriptor larger than
920 KiB whole in its own chunk. The output writer splits any large record without
loss. As with any stream, an external callback failure after emission starts
can still interrupt delivery. A callback failure stops the run immediately.
The module does not try to send a status record through the failed callback.

## Field reference

### `data.record_kind`

**Source:** Derived — Kangal record classification

Selects the schema: `process`, `descriptor_owner`,
`file_descriptor_chunk`, `parser_diagnostic`, `collection_error`, or
`collection_status`.

**process conditions**

An independent args row has no structured `ps` or `lsof` context.

**collection_error conditions**

An error record does not prove that the affected source was empty.

**collection_status conditions**

A completed run can have source errors. Then `partial` is `true`. Check `source_errors`, `source_issues`, and the counters before you interpret zero records. A failed callback can prevent the status record.

### `event_time`

**Source:** UTC timestamp selected as described below

UTC timestamp selected as described below

For a full `process`, `event_time` is the kernel-reported `ps lstart`. Kangal
parses it in the local zone of the host and normalises it to UTC. `ps etime`
disambiguates repeated DST wall times. If parsing fails,
`process_start_time_raw` keeps the source string, Kangal emits a diagnostic,
and `event_time` falls back to snapshot start. If Kangal cannot resolve a
repeated wall time, it emits one possible instant with the raw value,
`process_start_time_ambiguous: true`, and an explicit event description.
Minimal args-only processes use snapshot start. Their start-time field is
association evidence only. It is not a safely joined process time.

`descriptor_owner`, `file_descriptor_chunk`, `parser_diagnostic`,
`collection_error`, and `collection_status` use the snapshot-start time. For
`collection_status`, `event_time` is equal to `collected`. The matching
`event_time_desc` states this meaning.

The envelope `username` has these values:

- `process`: the ps real username.
- `descriptor_owner`: the lsof login.
- Chunks: the value of the parent.
- Empty when no owner is proven.

### `event_time_desc`

**Source:** Kangal description of the selected timestamp

Kangal description of the selected timestamp

### `username`

**Source:** Source username, or an empty string when no owner is known

Source username, or an empty string when no owner is known

### `data.process_id`

**Source:** `ps pid` / `lsof p`

PID at observation; omitted on an owner whose lsof PID is invalid

Victim PID when attribution is supported

All field paths below start at the record root. Fields for another record kind are not present.
Optional source fields are not present when the source did not supply the required value.

When conversion fails, Kangal omits a numeric identity field. It does not set
the field to zero. The raw token is in `<field>_raw`. One per-field
`ps_unparseable_field` diagnostic keeps the field name, occurrence count, and
first raw token.

### `data.parent_process_id`

**Source:** `ps ppid`

Parent PID at observation

### `data.real_uid`

**Source:** `ps ruid`, `uid`, `svuid`

Numeric user identities

### `data.effective_uid`

**Source:** `ps ruid`, `uid`, `svuid`

Numeric user identities

### `data.saved_uid`

**Source:** `ps ruid`, `uid`, `svuid`

Numeric user identities

### `data.real_gid`

**Source:** `ps rgid`, `gid`, `svgid`

Numeric group identities

### `data.effective_gid`

**Source:** `ps rgid`, `gid`, `svgid`

Numeric group identities

### `data.saved_gid`

**Source:** `ps rgid`, `gid`, `svgid`

Numeric group identities

### `data.real_username`

**Source:** `ps ruser`, `user`

Best-effort display labels; numeric IDs are authoritative

### `data.effective_username`

**Source:** `ps ruser`, `user`

Best-effort display labels; numeric IDs are authoritative

### `data.process_status_raw`

**Source:** `ps stat`

Exact process-state token, without normalization

### `data.process_start_time`

**Source:** `ps lstart`

RFC3339-nanosecond UTC start time

### `data.process_start_time_raw`

**Source:** `ps lstart`

Original value when parsing failed or remained ambiguous

### `data.process_start_time_ambiguous`

**Source:** derived

True when a repeated local wall time could not be resolved with elapsed time

### `data.elapsed_time`

**Source:** `ps etime`

Elapsed time in ps format

### `data.ps_comm`

**Source:** `ps comm`

Source-reported command identity, preserved verbatim; may be a path or a name and is not a verified executable path

### `data.command`

**Source:** `ps args`

Full rendered command line; may contain sensitive data

### `data.command_association_state`

**Source:** derived

Result of the identity comparison between the independent args snapshot and the structured `ps` process.

### `data.command_association_reason`

**Source:** derived

Reason for the command-association result. It identifies matched, conflicting or unavailable identity evidence.

### `data.command_contested`

**Source:** derived

More than one args row claimed the PID; first complete row retained

### `data.ps_args_effective_uid`

**Source:** `ps uid`

Parsed or raw UID evidence on an independent args-only record

### `data.ps_args_effective_uid_raw`

**Source:** `ps uid`

Parsed or raw UID evidence on an independent args-only record

### `data.ps_args_start_time_raw`

**Source:** `ps lstart`

Start-time identity evidence on an independent args-only record

### `data.lsof_observation_index`

**Source:** derived

Zero-based lsof source-block ordinal

Observation index when available

These fields appear on a `process` only when the association is `matched`.
Otherwise they appear on `descriptor_owner`. Kangal never attaches a
mismatched or unverified cwd to the same-PID ps process.

### `data.lsof_command`

**Source:** `lsof c`

Command name from the same source block

### `data.lsof_login`

**Source:** `lsof L`

Login name from the same source block

### `data.lsof_uid`

**Source:** `lsof u`

Raw UID string from the same source block

### `data.working_directory`

**Source:** `lsof cwd`

cwd resolved by lsof at snapshot time

### `data.file_descriptors_observed_at`

**Source:** derived

Snapshot-start time for cwd and descriptor observation

### `data.uid_mismatch`

**Source:** derived

True only for the explicit mismatch state

### `data.association_state`

**Source:** Derived — comparison of process identity and snapshot coverage

Result of the process-identity comparison:

- `matched`: PID is present in both snapshots, lsof's numeric UID matches the
  real or effective UID from `ps`, and lsof's command exactly matches the
  basename of `ps comm`. Kangal attaches lsof cwd and descriptors to the
  `process` record only in this state.
- `mismatch`: lsof reports a numeric UID that matches neither the real nor the
  effective UID from `ps`. The unavailable `-1` sentinel does not count. A
  same-PID args row that disagrees with the structured UID/start identity is
  also a mismatch. The observations stay separate. An lsof mismatch has
  `uid_mismatch: true`.
- `unverified`: evidence is absent or ambiguous. An lsof block becomes a
  `descriptor_owner` with no copied `ps` fields. An independent args-only
  process keeps only its PID and command line, with no structured-ps or lsof
  context.

Even `matched` is only corroboration. It is not atomic proof. The lsof join
cannot detect same-user, same-command PID reuse, because lsof supplies no
process start time. The ps-to-ps join can still miss reuse by the same UID
within the one-second resolution of `lstart`. To correlate records over time,
use `process_start_time`, not PID alone.

### `data.association_reason`

**Source:** Derived — comparison of process identity and snapshot coverage

Reason for the [association state](#dataassociation_state).

| Reason | State | Meaning |
|---|---|---|
| `pid_uid_command_match` | matched | PID, UID, and command corroborated |
| `uid_mismatch` | mismatch | lsof UID matched neither ps UID |
| `lsof_uid_unavailable` | unverified | lsof UID was absent, invalid, or `-1` |
| `ps_uid_unavailable` | unverified | a required ps UID was unparseable |
| `command_not_corroborated` | unverified | command identity was absent or unequal |
| `pid_not_in_ps_snapshot` | unverified | lsof PID was absent from the complete structured ps snapshot |
| `ps_snapshot_truncated` | unverified | PID may have been beyond salvaged ps output |
| `ps_args_pid_not_in_structured_snapshot` | unverified | a complete args row's PID was absent from the concurrent structured ps snapshot |
| `ps_args_uid_mismatch` | mismatch | a same-PID args row reported a different effective UID |
| `ps_args_start_time_mismatch` | mismatch | a same-PID args row reported a different process start wall time |
| `ps_args_identity_unavailable` | unverified | required UID identity was unparseable in one ps snapshot |
| `lsof_pid_unavailable` | unverified | lsof's PID could not be parsed; `process_id` is omitted |
| `lsof_pid_observation_ambiguous` | unverified | the PID appeared in more than one lsof source block |

### `data.file_descriptor_storage`

**Source:** Derived — descriptor storage

Storage mode for the parent descriptor set: `inline` or `chunked`. A chunked parent has no `file_descriptors` array.

### `data.file_descriptor_count`

**Source:** Derived — descriptor count

Number of descriptors in the full parent descriptor set, before division into chunks.

### `data.file_descriptors`

**Source:** Derived storage metadata plus descriptor objects from the lsof source block

`file_descriptor_storage` is `inline` or `chunked`.
`file_descriptor_count` is the exact descriptor total for the parent.
`file_descriptors` is present on an inline parent and on each chunk, but not on
a chunked parent.

Each entry in `file_descriptors` contains only descriptor evidence. Descriptor
objects do not repeat command, user identity, association, cwd, or
process-start fields.

### `data.descriptor_set_id`

**Source:** Derived — collection-local overflow linkage

These fields appear on a chunked parent and its chunks. Join
`descriptor_set_id` with the envelope `collection_id`.
`descriptor_chunk_count` states how many linked chunks must be present.

### `data.descriptor_chunk_count`

**Source:** Derived — collection-local overflow linkage

These fields appear on a chunked parent and its chunks. Join
`descriptor_set_id` with the envelope `collection_id`.
`descriptor_chunk_count` states how many linked chunks must be present.

### `data.owner_record_kind`

**Source:** Derived — overflow chunk position and ownership

Record kind of the parent. Included on each `file_descriptor_chunk`.

### `data.descriptor_chunk_index`

**Source:** Derived — overflow chunk position and ownership

These fields appear on `file_descriptor_chunk`. Together with
`descriptor_chunk_count`, they identify the parent kind, chunk order, starting
descriptor offset, and number of descriptors in the chunk.

### `data.descriptor_start_index`

**Source:** Derived — overflow chunk position and ownership

Zero-based index of the first descriptor in this chunk within the parent descriptor set. Included on each `file_descriptor_chunk`.

### `data.chunk_file_descriptor_count`

**Source:** Derived — overflow chunk position and ownership

Number of descriptors in this chunk. Included on each `file_descriptor_chunk`.

### `data.file_descriptors[].fd`

**Source:** `lsof f`

Numeric descriptor

### `data.file_descriptors[].access`

**Source:** `lsof a`

Access mode such as `r`, `w`, or `u`, when reported

### `data.file_descriptors[].file_type`

**Source:** `lsof t`

Type such as `REG`, `DIR`, `CHR`, `PIPE`, or `KQUEUE`

### `data.file_descriptors[].protocol`

**Source:** `lsof P`

Protocol such as `ICMP` or `IP`, when reported; TCP/UDP descriptors are owned by `network_connections` and excluded here

### `data.file_descriptors[].name`

**Source:** `lsof n`

Resolved object name/path as lsof reported it

### `data.file_descriptors[].size`

**Source:** `lsof s`

File size, when reported

### `data.file_descriptors[].offset`

**Source:** `lsof o`

File offset, when reported

### `data.file_descriptors[].inode`

**Source:** `lsof i`

Inode, when reported

### `data.file_descriptors[].device`

**Source:** `lsof d`

Device identifier, when reported

### `data.source`

**Source:** Derived

Failing source: `ps` or `lsof`. On `collection_error`, it is the key in `source_errors`.

### `data.class`

**Source:** Derived

Stable diagnostic category used to group the failure

### `data.message`

**Source:** Derived

Sanitised explanation without raw argv, paths, or endpoints

`parser_diagnostic` uses `source`, `class`, and a sanitised `message`. The module never puts raw host evidence into the message.
Where required, data fields keep the full raw token or line.

### `data.raw`

**Source:** Source token or line

The full malformed source line or token. It keeps the evidence, so the diagnostic counts in `parse_unparsed_count`. On a `*_truncated_tail` diagnostic, it is the unterminated tail of a failed tool, and the diagnostic counts in `parse_errors`.

### `data.<field>_base64`

**Source:** `ps` or `lsof` output or stderr

Base64 of the exact bytes of a text field that is not valid UTF-8. Kangal writes it only for such a value, next to the text field. It applies to:

- Process and owner records: `command`, `ps_comm`, `real_username`, `effective_username`, `process_status_raw`, `elapsed_time`, `process_start_time_raw`, `<field>_raw`, `ps_args_effective_uid_raw`, `ps_args_start_time_raw`, `lsof_command`, `lsof_login`, `lsof_uid`, and `working_directory`.
- Each `file_descriptors` object, also in chunk records: `name`, `file_type`, `access`, `protocol`, `size`, `offset`, `inode`, and `device`.
- `parser_diagnostic` records: `raw`.
- The status record: `lsof_stderr`, `ps_stderr`, and `ps_args_stderr`.

### `data.evidence_partial`

**Source:** Derived

`true` on a `parser_diagnostic` whose raw value is not kept and on a `*_truncated_tail` diagnostic. The status counts these records in `evidence_partial_emitted`.

### `data.<field>_raw`

**Source:** `ps` structured output

On a `process` record, the raw token of a numeric identity field that is not an integer: `parent_process_id_raw`, `real_uid_raw`, `effective_uid_raw`, `saved_uid_raw`, `real_gid_raw`, `effective_gid_raw`, or `saved_gid_raw`. The numeric field is then absent. The `ps_unparseable_field` diagnostic counts each occurrence.

### `data.field`

**Source:** Derived

Name of the field that caused this per-field diagnostic.

### `data.count`

**Source:** Derived

Number of failures counted by this per-field diagnostic.

**Collection status**

These fields are on the `collection_status` record. All of them are
Kangal-derived reconciliation or coverage metadata.

For a completed run:

- Eligible descriptors equal matched plus mismatched plus unverified descriptors.
- Emitted descriptors equal inline plus chunked descriptors.
- Unemitted descriptors equal eligible minus emitted descriptors. A completed run has zero unemitted descriptors.

`processes_not_in_ps_snapshot_count` counts unique lsof PIDs absent from a
complete structured ps snapshot. `processes_ps_snapshot_truncated_count` counts
unique lsof PIDs beyond salvaged structured ps output instead.
`orphaned_cwd_count` counts lsof source-block observations with a parseable PID
and cwd evidence, where structured ps does not have the PID. The cwd stays on
the related `descriptor_owner`.

`source_errors["ps"]`, `source_errors["lsof"]`, and the `stderr` issues
describe source coverage. A source failure with usable salvaged evidence can
still finish with `termination: completed` and `partial: true`. A structured ps
invocation with no usable process row fails even when the command exited
successfully. In that case, the module emits a `collection_error` with the
`ps structured` stage and sets `ps_snapshot_truncated: true`. The module still
salvages independent args/lsof evidence. Cancellation also stops the run.

### `data.processes_listed_count`

**Source:** Kangal record construction

Process rows accepted from structured `ps`

### `data.processes_emitted`

**Source:** Kangal record construction

Process records successfully emitted

### `data.processes_not_in_ps_snapshot_count`

**Source:** Kangal record construction

Unique lsof PIDs absent from a complete structured ps snapshot

### `data.processes_ps_snapshot_truncated_count`

**Source:** Kangal record construction

Number of unique lsof PIDs absent from a truncated structured `ps` snapshot.

### `data.ps_snapshot_truncated`

**Source:** Kangal record construction

True when the structured `ps` snapshot is truncated. Otherwise, Kangal does not include this field.

### `data.ps_args_rows_matched_count`

**Source:** Kangal record construction

Complete args rows grouped by structured-snapshot association trust

### `data.ps_args_rows_mismatched_count`

**Source:** Kangal record construction

Complete args rows grouped by structured-snapshot association trust

### `data.ps_args_rows_unverified_count`

**Source:** Kangal record construction

Complete args rows grouped by structured-snapshot association trust

### `data.file_descriptors_listed_count`

**Source:** Kangal record construction

Numeric lsof descriptors, including excluded TCP/UDP endpoints

### `data.socket_fds_excluded`

**Source:** Kangal record construction

Number of numeric TCP or UDP descriptors excluded from this module.

### `data.pseudo_fds_excluded`

**Source:** Kangal record construction

Number of non-numeric pseudo-descriptors excluded from the descriptor set.

### `data.file_descriptors_eligible_count`

**Source:** Kangal record construction

Listed numeric descriptors minus TCP/UDP descriptors owned by `network_connections`

### `data.file_descriptors_matched_count`

**Source:** Kangal record construction

Eligible descriptors grouped by association trust

### `data.file_descriptors_mismatched_count`

**Source:** Kangal record construction

Eligible descriptors grouped by association trust

### `data.file_descriptors_unverified_count`

**Source:** Kangal record construction

Eligible descriptors grouped by association trust

### `data.file_descriptors_emitted`

**Source:** Kangal record construction

Successfully emitted eligible descriptors and the exact remainder

### `data.file_descriptors_unemitted_count`

**Source:** Kangal record construction

Successfully emitted eligible descriptors and the exact remainder

### `data.file_descriptors_inline_count`

**Source:** Kangal record construction

Emitted descriptors grouped by storage shape

### `data.file_descriptors_chunked_count`

**Source:** Kangal record construction

Emitted descriptors grouped by storage shape

### `data.descriptor_chunks_emitted`

**Source:** Kangal record construction

Successfully emitted overflow chunks and complete chunked sets

### `data.descriptor_sets_chunked_count`

**Source:** Kangal record construction

Successfully emitted overflow chunks and complete chunked sets

### `data.descriptor_owner_observations_emitted`

**Source:** Kangal record construction

Successfully emitted non-matched lsof source-block parents, including owners with zero numeric descriptors

### `data.working_directories_resolved_count`

**Source:** Kangal record construction

Number of emitted parent records with an lsof working-directory value.

### `data.orphaned_cwd_count`

**Source:** Kangal record construction

Number of lsof working-directory observations whose PID is absent from the structured `ps` snapshot.

### `data.parse_errors`

**Source:** Kangal record construction

Source parse failures whose raw value is not kept, and unterminated tails of failed tools. Each diagnostic has `evidence_partial: true` and a `source_issues` entry. A value above 0 sets `partial`. A per-field diagnostic counts every occurrence.

### `data.parse_unparsed_count`

**Source:** Kangal record construction

Source parse failures whose raw value stays in a record. The raw value is in the `process` record (`<field>_raw`, `process_start_time_raw`, `ps_args_effective_uid_raw`) or in the full diagnostic `raw` value. A join that loses no value also counts here. Each one has a `parser_diagnostic` record. This counter does not set `partial`.

### `data.concurrent_invocation`

**Source:** Kangal record construction

True because the production ps and lsof invocations run concurrently

### `data.lsof_stderr`

**Source:** lsof stderr

The full stderr of the lsof run, with no cap. Kangal removes the leading and trailing white space. The key is only present when lsof printed stderr. Each line is also a `source_issues` entry of kind `stderr`.

### `data.ps_stderr`

**Source:** ps stderr (structured run)

The full stderr of the structured ps run, with no cap. Kangal removes the leading and trailing white space. The key is only present when that ps run printed stderr.

### `data.ps_args_stderr`

**Source:** ps stderr (args run)

The full stderr of the args ps run, with no cap. Kangal removes the leading and trailing white space. The key is only present when that ps run printed stderr.

### `data`

**Source:** Module output

Fields for the indicated record kind.

## Example output

A matched process with inline descriptors:

```json
{
  "module": "process",
  "category": "execution",
  "collection_id": "20260915-120000-kangal",
  "hostname": "john-mac",
  "username": "root",
  "collected": "2026-09-15T12:00:00Z",
  "event_time": "2026-09-15T11:42:17Z",
  "event_time_desc": "kernel process start time",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "process",
    "process_id": 846,
    "parent_process_id": 1,
    "real_uid": 0,
    "effective_uid": 0,
    "saved_uid": 0,
    "real_gid": 0,
    "effective_gid": 0,
    "saved_gid": 0,
    "real_username": "root",
    "effective_username": "root",
    "process_status_raw": "S",
    "process_start_time": "2026-09-15T11:42:17Z",
    "elapsed_time": "17:43",
    "ps_comm": "/usr/sbin/logd",
    "command": "/usr/sbin/logd",
    "command_association_state": "matched",
    "command_association_reason": "pid_uid_start_time_match",
    "association_state": "matched",
    "association_reason": "pid_uid_command_match",
    "lsof_observation_index": 17,
    "lsof_command": "logd",
    "lsof_login": "root",
    "lsof_uid": "0",
    "working_directory": "/",
    "file_descriptors_observed_at": "2026-09-15T12:00:00Z",
    "file_descriptor_storage": "inline",
    "file_descriptor_count": 1,
    "file_descriptors": [
      {
        "fd": 3,
        "access": "r",
        "file_type": "REG",
        "name": "/private/var/log/system.log",
        "size": "77",
        "inode": "1234567"
      }
    ]
  }
}
```

An unverified lsof block preserves its own evidence without ps context:

```json
{
  "module": "process",
  "category": "execution",
  "collection_id": "20260915-120000-kangal",
  "hostname": "john-mac",
  "username": "daemon",
  "collected": "2026-09-15T12:00:00Z",
  "event_time": "2026-09-15T12:00:00Z",
  "event_time_desc": "process descriptor snapshot start time (FD/socket creation time unavailable)",
  "tool": "kangal",
  "tool_version": "dev",
  "data": {
    "record_kind": "descriptor_owner",
    "process_id": 912,
    "association_state": "unverified",
    "association_reason": "command_not_corroborated",
    "lsof_observation_index": 18,
    "lsof_command": "worker",
    "lsof_login": "daemon",
    "lsof_uid": "1",
    "working_directory": "/private/tmp",
    "file_descriptors_observed_at": "2026-09-15T12:00:00Z",
    "file_descriptor_storage": "inline",
    "file_descriptor_count": 1,
    "file_descriptors": [
      {"fd": 4, "access": "u", "file_type": "REG", "name": "/private/tmp/job.db"}
    ]
  }
}
```

## References

[^1]: [SS64, `ps` command reference](https://ss64.com/mac/ps.html) — macOS ps fields, header suppression, and visibility behavior.
[^2]: [lsof project and man page](https://github.com/lsof-org/lsof) — `-F0` tagged-field output and field identifiers.
[^3]: [Kangal Network Connections module](../network/connections.md) — the module that owns live TCP and UDP endpoint evidence.
