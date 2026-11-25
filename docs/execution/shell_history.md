# Shell History

**Category**: Execution<br>
**Evidence type**: Bash/zsh history files + filesystem metadata<br>
**Default paths**: `~/.bash_history`, `~/.zsh_history`, `~/.bash_sessions/*.history`, `~/.bash_sessions/*.historynew`, `~/.zsh_sessions/*.history`, `~/.zsh_sessions/*.historynew`<br>
**Source code**: `internal/modules/execution/shell_history.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Bash and zsh history files contain command text from a shell.[^1][^3] An entry does not prove execution or a result. Users and processes can change or remove these files.

### What Kangal collects

Kangal reads fixed Bash and zsh history paths and Apple Terminal session files.[^6] It emits file metadata, commands and linked raw chunks for large entries. Custom `HISTFILE` paths are outside this search.[^5]

## Record kinds

The module emits exactly six `data.record_kind` values:

### `history_file`

one anchor for each collected history file, plus metadata-only anchors for sources that could not safely be read.

### `command`

one parsed entry in on-disk order; oversized text fields become bounded previews.

### `command_raw_chunk`

one exact base64 segment of an oversized command's captured source bytes.

### `excluded_entry`

One record for each path that the module does not read by design. The path is a symbolic link, a source without the expected file type, or a home directory that does not exist. `path` is the path and `reason` tells why. A symbolic link or a source of a different file type also keeps its metadata-only `history_file` anchor. A home directory that does not exist keeps its accounts: `username` when one account has the home, and `data.account_names`. An excluded path does not set `partial`.

A home that macOS protects is also excluded. When the open of a home gives EPERM, Kangal uses the rules in [Paths that macOS protects](../output/status-record.md#paths-that-macos-protects). A home with the `UF_DATAVAULT` flag is a data vault: its `reason` is "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it" and it counts in `data_vaults_excluded`. A home with no flag, when Kangal runs as root with Full Disk Access, is protected by macOS: its `reason` is "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it" and it counts in `protected_by_macos_excluded`.

For example, `/var/db/lockdown` (`_usbmuxd`) has no flag but stops root with Full Disk Access. The EPERM can come from the stat or the open of the home, or from the open of its parent directory. The record has `data.uf_datavault`, `data.read_error`, `data.skip_reason` and the accounts of the home in `username` and `data.account_names`. When Kangal did a stat of the home before the EPERM, the record also has `data.file`. When Kangal could not read the file flags, the record has `data.uf_datavault_error`, and `data.uf_datavault` is `null`. In all other cases, EPERM on a home is a read error and sets `partial`. The `history_file` record of that home then also has `data.uf_datavault_error` when Kangal could not read the file flags. To find Full Disk Access, Kangal opens `/Library/Application Support/com.apple.TCC/TCC.db` read-only one time and closes it at once. If that open fails for any reason, Kangal does not have confirmed Full Disk Access.

### `collection_error`

one record for each failed source. `source` is the source key in `source_errors` and `error` is `<stage>: <error text>`. A failed home discovery has `source: home_discovery`. A home directory or a session directory that Kangal cannot read has its path as `source` and `path`, and also keeps its metadata-only `history_file` anchor. When home discovery fails but the filesystem fallback finds homes, the run collects them and ends with `termination: completed` and `partial: true`. When the run finds no home, it ends with `termination: failed`.

### `collection_status`

The module writes one standard [status record](../output/status-record.md) as its last record, also when the run stops early.

This module adds:

- [`discovery_source`](#datadiscovery_source)
- [`homes_scanned_count`](#datahomes_scanned_count)
- [`history_files_emitted`](#datahistory_files_emitted)
- [`commands_emitted`](#datacommands_emitted)
- [`command_chunks_emitted`](#datacommand_chunks_emitted)
- [`read_errors`](#dataread_errors)
- [`integrity_errors`](#dataintegrity_errors)
- [`symlinks_excluded`](#datasymlinks_excluded)
- [`non_regular_excluded`](#datanon_regular_excluded)
- [`homes_excluded`](#datahomes_excluded)
- [`data_vaults_excluded`](#datadata_vaults_excluded-dataprotected_by_macos_excluded)
- [`protected_by_macos_excluded`](#datadata_vaults_excluded-dataprotected_by_macos_excluded)

`source_errors` has an entry under `home_discovery` when home discovery fails. It also has an entry under the path of each home or session directory that Kangal cannot read. A history file that Kangal cannot read is one item: its anchor has `evidence_partial: true`, and `source_issues` has an entry with the path.

## Data formatting

- **Bash timestamps**: a `#<epoch-seconds>` line is preserved in `timestamp_raw` and normalized into `timestamp_value` plus `event_time`. Bash uses timestamp lines to delimit multiline history entries; all physical lines until the next timestamp remain one command.[^1]
- **zsh extended history**: `EXTENDED_HISTORY` entries use `: <epoch>:<elapsed-seconds>;<command>`. The epoch becomes `timestamp_value`; duration becomes `elapsed_seconds`.[^3]
- **zsh multiline history**: zsh 5.9 joins a newline-terminated physical line when its raw final byte is `\`, replacing exactly that final backslash with a newline. The collector follows that source behavior even when several backslashes are present.[^4]
- **Raw bytes**: `raw_entry` is the readable representation. `raw_entry_base64` preserves an exact source slice when zsh metafy encoding or invalid UTF-8 would make JSON text lossy. For oversized entries, bounded `command`/`raw_entry` previews replace the full text and ordered `command_raw_chunk` records preserve every exact raw source byte.
- **Hashes**: `sha1` is lowercase hexadecimal over the complete regular file. For a clean empty file it is the SHA-1 of the empty byte slice. If a read returns useful bytes plus an error, it covers only the recovered prefix; inspect `content_partial` and `read_error` before using it as a full-file digest.
- **Times**: normalized timestamps and file times use UTC RFC3339Nano. File times are in the [file metadata object](../output/record-schema.md#file-metadata-object), which also keeps the exact `<name>_time_raw` value. Original shell epochs remain available as integer seconds. An epoch outside JSON's representable years 0000–9999 is not converted: Bash retains the line as an untimed command, while zsh retains the full entry with `parse_anomaly: malformed_extended_history`.
- **No time filtering**: timestamped and untimed entries are emitted. Untimed command and linked chunk records use the source file's modification time as a file-level timeline anchor; `timestamp_present` remains `false`, and `entry_index` preserves command order.

## Field reference

### `module`

**Source:** Derived — module registration

Always `shell_history`.

### `category`

**Source:** Derived — module registration

Always `execution`.

### `collection_id`

**Source:** Derived — collection runtime

Identifier shared by records from one Kangal invocation.

### `hostname`

**Source:** Derived — `os.Hostname()`

Host where collection ran. It may be empty when hostname lookup fails.

### `username`

**Source:** Directory Services account name

Account that has the home that Kangal inspects. Some `excluded_entry` records are for a home that does not exist or for a home that macOS protects. On these records, it is the one account that has the home. It is empty when multiple accounts share one home. One selected account would then be false attribution. It is also empty on the other `excluded_entry` records and on the `collection_error` and `collection_status` records.

### `data.account_names`

**Source:** Directory Services account names

Sorted account names associated with the inspected home. Present on home-scoped `history_file`, `command`, and `command_raw_chunk` records. Also present on the `excluded_entry` record of a home that does not exist or that macOS protects. Use this field when `username` is empty because a home is shared.

### `collected`

**Source:** Derived — module start time

UTC time captured once for the module run and shared by its records.

### `event_time`

**Source:** Derived — record-specific source

For a readable `history_file`, this is birth time when available, otherwise modification time. For a timestamped `command`, it is the shell timestamp. For an untimed `command` or linked `command_raw_chunk`, it is the source file modification time as a file-level timeline anchor rather than a command execution time. Metadata-only anchors, `excluded_entry`, `collection_error`, and `collection_status` records use collection time.

### `event_time_desc`

**Source:** Derived

States exactly how `event_time` was selected. Untimed commands and chunks use `history file modification time`.

### `source_path`

**Source:** Filesystem — source path

Path represented by the record. Empty on the `collection_status` record and on the `collection_error` record of a failed home discovery.

### `tool`

**Source:** Derived

Always `kangal`.

### `tool_version`

**Source:** Derived — build metadata

Kangal binary version string.

### `data.record_kind`

**Source:** Derived — record discriminator

One of `history_file`, `command`, `command_raw_chunk`, `excluded_entry`, `collection_error`, or `collection_status`.

### `data.source_type`

**Source:** Derived — fixed source classification

`history` identifies `~/.bash_history` or `~/.zsh_history`; `session_history` identifies finalised `*.history`; `session_history_active` identifies live `*.historynew`; `session_directory` and `home_directory` identify diagnostic anchors. The `collection_status` record has no `source_type`.

### `data.shell`

**Source:** Derived — source specification

`bash` or `zsh`. `unknown` appears only when an account home itself could not be opened.

### `data.path`

**Source:** Filesystem — inspected path

Normally the absolute path to the file or diagnostic source represented by the record. A malformed discovered home path can be preserved here on an `invalid_path` metadata-only anchor.

### `data.file`

**Source:** Filesystem — `fstat` of the read descriptor, or `fstatat` without following a link

The [file metadata object](../output/record-schema.md#file-metadata-object) of the source that the record describes. For a read history file, it is the `fstat` of the descriptor that Kangal read (source `fstat`), with `sha1` only when Kangal read the whole file. After a read that failed partway, the prefix hash is only in `data.sha1`. For a metadata-only anchor (a symbolic link, a source of a different file type, a home or session directory, or a file that Kangal could not open), it is the `fstatat` that does not follow a link (source `fstatat`). A symbolic link has its literal, unfollowed target in `symlink_target`, or the `readlinkat` error in `symlink_target_error`. On the `excluded_entry` record of a home that macOS protects, it is the `fstatat` of the home (source `fstatat`). Not present when the source could not be statted.

### `data.sha1`

**Source:** Derived — captured bytes

SHA-1 of the captured source bytes. Omitted when no bytes could be trusted as a complete or recovered partial read.

### `data.command_count`

**Source:** Derived — parsed entries

Number of parsed entries associated with this anchor. Present when Kangal captured source bytes, including zero for a clean empty file. If cancellation interrupts streaming after the anchor, Kangal can deliver fewer `command` records. Use the `commands_emitted` count of the `collection_status` record to measure delivered output.

### `data.timestamped_count`

**Source:** Derived — parsed entries

Entries carrying a shell timestamp.

### `data.untimed_count`

**Source:** Derived — parsed entries

Entries without a recoverable shell timestamp.

### `data.multiline_count`

**Source:** Derived — parsed entries

Entries reconstructed from more than one physical line or containing an encoded newline.

### `data.anomaly_count`

**Source:** Derived — parsed entries

Entries carrying `parse_anomaly`.

### `data.histtimeformat_detected`

**Source:** Bash history bytes

`true` when at least one valid Bash `#<epoch-seconds>` timestamp line was found. The name describes the on-disk timestamp convention; it does not prove the runtime value of `HISTTIMEFORMAT` at collection time.

### `data.extended_history_detected`

**Source:** zsh history bytes

`true` when at least one valid zsh `EXTENDED_HISTORY` prefix was parsed.

### `data.earliest_event`

**Source:** Derived — parsed command timestamps

Earliest recovered command timestamp in UTC RFC3339Nano. Omitted when no entry is timestamped.

### `data.latest_event`

**Source:** Derived — parsed command timestamps

Latest recovered command timestamp in UTC RFC3339Nano. Omitted when no entry is timestamped.

### `data.content_partial`

**Source:** Derived — read result

`true` when a read returned useful bytes plus an error. The recovered prefix is still hashed and parsed.

### `data.read_error`

**Source:** Derived — filesystem error

Open, stat, directory-read, or file-read error. On a partial readable file, it accompanies recovered evidence. On a metadata-only anchor, content was not read. On the `excluded_entry` record of a home that macOS protects, it is the EPERM error of the read attempt.

### `data.integrity_issues`

**Source:** Derived — pre-open/post-open stat comparison

An array of device, inode, UID, GID, type, or size differences between the pre-open and post-open metadata.
The post-open check occurs before the file read. A regular file with these differences is read.
A close error also adds an entry. These checks do not prove stability during or after the read, or prove tampering.

The `collection_status` record counts these sources in [`integrity_errors`](#dataintegrity_errors).

### `data.evidence_partial`

**Source:** Derived — acquisition result

`true` on a `history_file` anchor whose content is missing or incomplete because of an open, stat, directory-read, or file-read error. The status counts these records in `evidence_partial_emitted`. Symbolic links and sources of a different file type do not have this field.

### `data.content_not_read`

**Source:** Derived — safe-acquisition decision

`true` on metadata-only anchors. The source was not read because it was unsafe or inaccessible.

### `data.skip_reason`

**Source:** Derived — acquisition result

One of `symlink`, `non_regular`, `invalid_path`, `open_error`, `stat_error`, `read_error`, or `integrity_mismatch`. Use it with `file.object_type` and `read_error` to distinguish policy from access failure. On the `excluded_entry` record of a home that macOS protects, it is the step that gave EPERM: `open_error` or `stat_error`.

### `data.command`

**Source:** History entry bytes

Best-effort decoded command text. For zsh it is unmetafied and continuation newlines are reconstructed. When `command_truncated` is true, this is a bounded preview; exact source bytes remain in the linked chunks.

### `data.raw_entry`

**Source:** History entry bytes

Readable representation of the entry payload. Bash excludes its separate timestamp line, which remains in `timestamp_raw`. zsh retains its decoded extended-history prefix and continuation backslashes. When `raw_entry_truncated` is true, this is a bounded preview. Use `raw_entry_base64` or linked chunks for exact captured bytes.

### `data.raw_entry_base64`

**Source:** History entry bytes — base64

Base64 of the exact captured source slice when JSON text would be lossy or zsh metafy bytes differ from the decoded representation. Present only when the full value fits the command record; oversized entries use `command_raw_chunk`. For Bash, a separate timestamp line is represented by `timestamp_raw`, not this field.

### `data.command_encoding`

**Source:** Derived — UTF-8 validation

`non_utf8` when the decoded command or original source is not valid UTF-8.

### `data.content_chunked`

**Source:** Derived — per-record size guard

`true` when exact `raw_source` bytes are emitted in linked `command_raw_chunk` records.

### `data.command_bytes`

**Source:** Derived — decoded command

Original byte length of the decoded command before preview truncation. Present with `content_chunked`.

### `data.raw_entry_bytes`

**Source:** Derived — readable raw representation

Original byte length of `raw_entry` before preview truncation. Present with `content_chunked`.

### `data.raw_source_bytes`

**Source:** Captured source bytes

Total exact source-byte length represented by the chunk set. Present on the parent command and each chunk.

### `data.raw_source_sha1`

**Source:** Derived — captured entry source bytes

SHA-1 join and integrity key for the complete ordered raw chunk set.

### `data.raw_chunk_count`

**Source:** Derived — chunking

Number of linked `command_raw_chunk` records expected for this command.

**`command_raw_chunk`**

Total chunks expected for the entry. Every chunk repeats the same value.

### `data.command_truncated`

**Source:** Derived — 64 KiB preview ceiling

`true` when `command` is a bounded preview rather than the complete decoded value.

### `data.raw_entry_truncated`

**Source:** Derived — 64 KiB preview ceiling

`true` when `raw_entry` is a bounded preview rather than the complete readable representation.

### `data.entry_index`

**Source:** Derived — source order

Zero-based command order within one history file. This is the primary ordering field when timestamps are absent or collide.

### `data.line_number`

**Source:** Derived — physical source line

One-based physical line where the entry's command begins.

### `data.timestamp_present`

**Source:** Derived — parser result

Whether the entry has a recoverable shell timestamp. When `false`, `event_time` is the source file modification time and remains only a file-level timeline anchor.

### `data.timestamp_value`

**Source:** History timestamp

Original integer epoch seconds. Present on timestamped commands and orphan timestamp records.

### `data.timestamp_raw`

**Source:** Bash history timestamp line

Verbatim Bash `#<epoch>` text, including source formatting such as leading zeros or a trailing carriage return.

### `data.elapsed_seconds`

**Source:** zsh `EXTENDED_HISTORY` prefix

Command duration in seconds. Present for valid extended-history entries.

### `data.multiline`

**Source:** Derived — parser result

`true` when the entry spans physical lines or contains a reconstructed newline.

### `data.parse_anomaly`

**Source:** Derived — parser validation

Stable value describing preserved malformed evidence: `ambiguous_timestamp_line`, `trailing_timestamp_no_command`, `malformed_extended_history`, `dangling_meta`, or `dangling_continuation`.

### `data.dropped_timestamp_count`

**Source:** Derived — consecutive Bash timestamp lines

Total superseded timestamp markers observed before the effective timestamp. This remains exact even when detail arrays are capped.

### `data.dropped_timestamps_omitted`

**Source:** Derived — 512-value detail ceiling

Number of superseded timestamp values omitted from each detail array after the first 512. Their existence remains explicit; the file anchor hash still covers the captured source.

### `data.dropped_timestamps`

**Source:** Derived — consecutive Bash timestamp lines

Up to the first 512 UTC RFC3339Nano values superseded by a later consecutive timestamp before the command. Use `dropped_timestamp_count` and `dropped_timestamps_omitted` to assess any omitted detail.

### `data.dropped_timestamps_raw`

**Source:** Bash history bytes

Verbatim source text corresponding to `dropped_timestamps` in matching order, subject to the same 512-value detail ceiling.

### `data.source_file_sha1`

**Source:** Derived — parent anchor hash

Join key back to the `history_file` record's `sha1` for the captured source.

### `data.raw_chunk_index`

**Source:** Derived — chunk order

Zero-based chunk order within the entry. Reassemble in ascending order.

### `data.raw_chunk_bytes`

**Source:** Derived — captured source bytes

Decoded byte length of this chunk, at most 384 KiB.

### `data.raw_chunk_base64`

**Source:** Captured source bytes — base64

Exact source bytes for this chunk. After ordered base64 decoding and concatenation, verify the result against `raw_source_bytes` and `raw_source_sha1`.

**Collection status**

The fields below are on the `collection_status` record.

### `data.discovery_source`

**Source:** Derived — account enumeration

Normally `dscl` or `filesystem_fallback`. It can be `cancelled` or empty when cancellation occurs before discovery completes.

### `data.homes_scanned_count`

**Source:** Derived — discovered account homes

Number of substantive account-home paths considered. Conventional no-home sentinels `/var/empty` and `/dev/null` are excluded.

### `data.history_files_emitted`

**Source:** Derived — emitted anchors

Number of `history_file` records, including readable files and metadata-only home/session diagnostics.

### `data.commands_emitted`

**Source:** Derived — emitted commands

Number of `command` records delivered before termination.

### `data.command_chunks_emitted`

**Source:** Derived — emitted exact-byte chunks

Number of `command_raw_chunk` records delivered before termination. `commands_emitted` counts only parent semantic command records.

### `data.read_errors`

**Source:** Derived — acquisition failures

Count of sources with open, stat, directory-read, or file-read errors. A value above 0 sets `partial`. Symlink and non-regular policy decisions have separate counters. The module counts a home directory that does not exist in [`homes_excluded`](#datahomes_excluded).

### `data.integrity_errors`

**Source:** Derived — pre-open/post-open stat comparison

Count of sources with one or more pre-open/post-open or close integrity issues. A value above 0 sets `partial`. Inspect `integrity_issues` on each anchor. Each source also gets an entry in `source_issues`.

### `data.symlinks_excluded`

**Source:** Derived — safe-acquisition decisions

Count of symlink sources surfaced as metadata but not followed. Each one also has an `excluded_entry` record.

### `data.non_regular_excluded`

**Source:** Derived — safe-acquisition decisions

Count of non-regular sources surfaced as metadata but not read. Each one also has an `excluded_entry` record.

### `data.homes_excluded`

**Source:** Derived — discovered account homes

Count of account homes, or their parent directories, that do not exist. Directory Services can list a home path that does not exist on disk. Each one has an `excluded_entry` record. It does not set `partial`.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** Derived — discovered account homes

Counts of account homes that macOS protects. `data_vaults_excluded` counts the homes with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the homes with no flag that gave EPERM while Kangal ran as root with Full Disk Access. Each one has an `excluded_entry` record. They do not set `partial`. See [`excluded_entry`](#excluded_entry).

### `data`

**Source:** Module output

Chunk records repeat `shell`, `source_type`, `path`, `source_file_sha1`, `entry_index`, and `line_number` so they can be joined to the parent command. They share its `event_time` and `event_time_desc`.

## Retention period

Main history retention depends on shell configuration. zsh's `SAVEHIST` is the maximum number of events saved to its history file, while Bash uses its own history-size settings.[^1][^2] Apple Terminal's installed Bash/zsh support scripts periodically delete session files older than two weeks; verify the scripts on the acquired macOS version because Apple can change that implementation.[^6]

## Example output

This anonymized `history_file` record has the shape of a live non-privileged macOS collection. Values that identify the host, account, path, inode, collection, file hash or times were replaced without changing the schema or types.

```json
{
  "module": "shell_history",
  "category": "execution",
  "collection_id": "00000000-0000-4000-8000-000000000000",
  "hostname": "analyst-mac",
  "username": "analyst",
  "collected": "2026-07-24T08:30:17.000Z",
  "event_time": "2026-04-13T15:19:31.193746055Z",
  "event_time_desc": "history source creation time",
  "source_path": "/Users/analyst/.bash_history",
  "tool": "kangal",
  "tool_version": "abc123",
  "data": {
    "account_names": ["analyst"],
    "anomaly_count": 0,
    "command_count": 21,
    "earliest_event": "2026-04-13T15:19:34Z",
    "file": {
      "access_mask": 384,
      "accessed_time": "2026-07-24T08:30:16.912338Z",
      "accessed_time_raw": "1784881816.912338000",
      "birth_time": "2026-04-13T15:19:31.193746055Z",
      "birth_time_raw": "1776093571.193746055",
      "changed_time": "2026-07-17T11:20:40.657226147Z",
      "changed_time_raw": "1784287240.657226147",
      "device": 16777234,
      "flags": 0,
      "gid": 20,
      "inode": 12345678,
      "link_count": 1,
      "logical_size": 554,
      "mode": 33152,
      "modified_time": "2026-07-17T11:20:40.657226147Z",
      "modified_time_raw": "1784287240.657226147",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "analyst",
      "path": "/Users/analyst/.bash_history",
      "sha1": "0123456789abcdef0123456789abcdef01234567",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 501,
      "write_generation": null
    },
    "histtimeformat_detected": true,
    "latest_event": "2026-04-13T15:20:57Z",
    "multiline_count": 1,
    "path": "/Users/analyst/.bash_history",
    "record_kind": "history_file",
    "sha1": "0123456789abcdef0123456789abcdef01234567",
    "shell": "bash",
    "source_type": "history",
    "timestamped_count": 11,
    "untimed_count": 10
  }
}
```

A run of the same shape ends with this status record. The counts are illustrative. The example does not show the envelope. The Directory Services home paths that do not exist are in `homes_excluded`, each with an `excluded_entry` record. Each home that the account cannot read has a `collection_error` record and an entry in `source_errors`. The example shows one such home.

```json
{
  "data": {
    "command_chunks_emitted": 0,
    "commands_emitted": 2023,
    "data_vaults_excluded": 0,
    "discovery_source": "dscl",
    "evidence_partial_emitted": 1,
    "history_files_emitted": 4,
    "homes_excluded": 34,
    "homes_scanned_count": 54,
    "integrity_errors": 0,
    "non_regular_excluded": 0,
    "partial": true,
    "protected_by_macos_excluded": 0,
    "read_errors": 1,
    "record_kind": "collection_status",
    "records_emitted": 2062,
    "source_errors": {
      "/Users/other": "open_error: permission denied"
    },
    "source_issue_count": 0,
    "symlinks_excluded": 0,
    "termination": "completed"
  }
}
```

## References

[^1]: [GNU Bash 5.3 Manual Source — History Library](https://cgit.git.savannah.gnu.org/cgit/bash.git/plain/lib/readline/doc/hsuser.texi?h=bash-5.3) — Bash history files, timestamps, retention controls, and multiline-entry delimiters.
[^2]: [zsh Manual — Parameters Used By The Shell](https://zsh.sourceforge.io/Doc/Release/Parameters.html#Parameters-Used-By-The-Shell) — `HISTFILE` and `SAVEHIST` semantics.
[^3]: [zsh Manual — History Options](https://zsh.sourceforge.io/Doc/Release/Options.html#History) — `EXTENDED_HISTORY`, append behavior, and the `: <beginning time>:<elapsed seconds>;<command>` prefix.
[^4]: [zsh 5.9 `Src/hist.c` — `readhistline`](https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/hist.c#L2609-L2645) — raw trailing-backslash continuation behavior.
[^5]: [Apple Open Source — macOS zsh system `zshrc`](https://github.com/apple-oss-distributions/zsh/blob/main/zshrc) — default `${ZDOTDIR:-$HOME}/.zsh_history` and dispatch to the Terminal-specific startup script.
[^6]: [Apple Open Source — macOS Bash system `bashrc`](https://github.com/apple-oss-distributions/bash/blob/main/bashrc) and [zsh system `zshrc`](https://github.com/apple-oss-distributions/zsh/blob/main/zshrc) — dispatch to `/etc/bashrc_$TERM_PROGRAM` and `/etc/zshrc_$TERM_PROGRAM`. On macOS Terminal, the installed `bashrc_Apple_Terminal`/`zshrc_Apple_Terminal` scripts define `.bash_sessions`/`.zsh_sessions`, `*.history`/`*.historynew`, and periodic two-week expiration.
