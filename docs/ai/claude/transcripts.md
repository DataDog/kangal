# Claude Code Transcripts

**Category**: AI<br>
**Evidence type**: Claude Code CLI session transcripts (newline-delimited JSON)<br>
**Default paths**: `~/.claude/projects/<encoded-dir>/` — session transcripts, subagent transcripts, and large tool outputs written to separate files<br>
**Source code**: `internal/modules/ai/claude/transcripts.go`<br>
**Last updated**: 2026-11-25

## Description

### Evidence context

Claude Code transcripts contain prompts, responses, tool inputs and tool results.[^1] Hooks can change tool arguments or results, so transcript content alone does not prove host actions.[^6] Files can contain secrets.[^5]

### What Kangal collects

Kangal reads the fixed `.claude/projects` tree, including nested subagent transcripts, metadata and tool-result files. It keeps source fields and reports unreadable or unsupported paths. Storage moved with `CLAUDE_CONFIG_DIR` is outside this search.[^1]

## Record kinds

Kangal adds `data.record_kind`. A source-key collision moves this Kangal value to a prefixed key, as described below.

### `transcript_entry`

One transcript line with all its source fields. A line that does not parse as a JSON object has `raw_line`, `raw_line_b64`, and `parse_error` to keep the evidence.

### `subagent_metadata`

One metadata object for a subagent transcript. A decode failure keeps the raw content and an error.

### `tool_result_file`

One file that contains large tool output from Claude Code. Kangal keeps the file bytes.

### `not_collected_entry`

One path that exists but that Kangal did not collect. The path can be unreadable, a symbolic link, more than eight levels below `subagents/`, or outside the documented layouts. `data.reason` gives the cause. The record keeps the path metadata in `data.file` and the position in the session tree. Kangal writes it before the standard record for the same path.

### `excluded_entry`

One path that Kangal does not collect by design. The reasons are `symlink`, `non_regular_file`, `unrecognized_entry` and `non_user_account`. The record has `path` and `reason`. It does not set `partial`.

A path below a home that macOS protects is also an `excluded_entry`. See [Paths that macOS protects](#paths-that-macos-protects).

### Paths that macOS protects

Some reads below a home can give EPERM (`operation not permitted`). These reads are the open or stat of the home, of a directory or of a file. Kangal then uses the rules in [Paths that macOS protects](../../output/status-record.md#paths-that-macos-protects). A protected path has these records:

- the `not_collected_entry` record, with the path metadata in `data.file`;
- one `excluded_entry` record in place of the `collection_error` record.

The `excluded_entry` record has these fields:

- `reason`: `protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it`, or `protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it`.
- `read_error`: `<reason>: <error>`, for example `directory_unreadable: operation not permitted`.
- `uf_datavault`: `true` for a data vault, `false` for a path with no flag. It is `null` when Kangal could not read the file flags. Then `uf_datavault_error` gives the cause.
- `file`: the [file metadata object](../../output/record-schema.md#file-metadata-object) of the path, when Kangal could stat it.

The path is the home when the home has the `UF_DATAVAULT` flag and Kangal could not read the flags of the denied path. The record does not set `partial`, and the status record does not give the Full Disk Access instruction. The path is not in `source_read_errors` or `directory_errors`.

An EPERM on the listing of an open directory stays a `collection_error`. In all other cases, EPERM stays a `collection_error` and sets `partial`. Its record then has `uf_datavault_error` when Kangal could not read the file flags.

### `collection_error`

One path that Kangal could not read. The record has `source`, `path` and `error`. `error` starts with the reason, for example `unreadable: …`. For a home that Kangal could not find, `source` is `home_discovery` and the record has no path.

### `collection_status`

The last record of the run. The [status record](../../output/status-record.md) section gives the standard fields. This module adds the walk counters, `retention` and `note`. Each failed read has an entry in `source_errors` under its path, or under `home_discovery` when there is no path. Each directory more than eight levels below `subagents/` has a `max_subagent_depth_exceeded` issue in `source_issues`.

## Data formatting

- **Passthrough fields**: Every field in a transcript entry is copied into `data` under its original (camelCase) name. The field set varies by entry `type` and by Claude Code version; the collector imposes no schema.
- **Kangal envelope keys** use `snake_case`. Source keys can use the same names. If a source entry uses one, **the source value wins**. Kangal then moves its own value to a `kangal_`-prefixed key, and repeats the prefix if necessary. The run counts the collision in `envelope_key_collisions_count`.
- **Large integers** are decoded with `json.Number`, so token counts and identifiers are never rounded by floating-point coercion.
- **Nested structures** — `message.content` blocks (`text`, `thinking`, `tool_use`, `tool_result`, `image`), `toolUseResult` (which may be an object, a list, or a string) — are preserved with their full structure.
- **Non-UTF-8 tool-output files** additionally carry `content_b64` plus a `content_encoding_note`, because JSON encoding would otherwise replace invalid bytes with the replacement character.

**Interpretation limits**

**Cannot establish:**

- **That a recorded tool call ran as written.** A `PreToolUse` hook can silently rewrite a tool's arguments or deny the call outright, and a `PostToolUse` hook can replace the recorded output.[^6] A `tool_use` block is what the model *proposed*; only a matching result is evidence of execution, and even that may have been rewritten. Unpaired `tool_use` blocks exist and mean "requested, outcome unresolved".
- **Who authored a line.** `isMeta` entries are system-injected, not user keystrokes.
- **That collection is complete for any period.** See Retention period below.
- **The original working directory from the folder name.** The encoding is irreversible.

**Source and collection conditions**

- **Version instability**: Anthropic states the format changes between releases.[^2] Kangal captures entries verbatim, so it does not *lose* new fields. But downstream queries that use specific fields can break. Kangal does not skip unrecognised files and directories. It emits them as `not_collected_entry` and `excluded_entry` records, so a layout change shows as visible evidence.
- **Do not naively walk `parentUuid` chains**: `file-history-snapshot` entries carry a `messageId` that can collide with a real entry's `uuid`, corrupting chain traversal.[^7] The collector preserves entries exactly as written and performs no chain repair.
- **Do not sum per-entry `usage`**: an assistant turn with several content blocks is written as multiple lines that each repeat the same usage object, so naive summation overcounts tokens.
- **Session continuation**: a resumed session can open a new file whose leading entries carry the *previous* session's `sessionId`, so the filename stem and in-file `sessionId` are not guaranteed to agree.
- **Output volume**: tool results written to their own files are collected in full and can be megabytes each. This is deliberate — truncating evidence is not acceptable — but plan storage accordingly.



The directory walk stops at eight levels. A directory beyond this limit produces a `not_collected_entry` record and an issue, and counts in `subagent_dirs_skipped`. Kangal opens source files and directories descriptor-relative and without following links. It reports symlinks without reading their targets.

## Field reference

### `module`

**Source:** Kangal module

Always `claude_transcripts`.

### `category`

**Source:** Kangal module

Always `ai`.

### `collection_id`

**Source:** Collection run

Always serialised; identifies the collection run.

### `hostname`

**Source:** Host name lookup

Always serialised; empty if lookup fails.

### `username`

**Source:** Source file owner lookup

Owner name for entries, metadata and tool-result files; empty if lookup fails. Always empty for `not_collected_entry`, `excluded_entry`, `collection_error` and `collection_status`.

### `collected`

**Source:** Module start time

UTC timestamp shared by this module run.

### `event_time`

**Source:** Entry timestamp, file metadata or module start time

Timestamp selected by the rules below.

Kangal keeps the source `timestamp` value unchanged. A parsed timestamp becomes UTC `event_time`.
The parser accepts RFC3339/RFC3339Nano and a date-time string without a zone; the last form uses UTC.
Missing timestamps can occur on any entry type. Bookkeeping types are examples, not a full list.

| Record or condition | `event_time` source | Literal `event_time_desc` |
|---|---|---|
| Entry with a parseable string timestamp | Entry `timestamp` | `transcript entry timestamp` |
| Entry with missing, null or empty-string timestamp; no non-empty string `type` | Module start time | `collection time (entry has no timestamp)` |
| Same missing-timestamp case with non-empty string `type` | Module start time | `collection time (entry type "<type>" has no timestamp)`; `<type>` is the quoted source type |
| Entry with non-null, non-string timestamp | Module start time | `collection time (entry timestamp is not a string)` |
| Entry with unparseable string timestamp | Module start time | `collection time (unparseable entry timestamp)` |
| Unparseable transcript line | Module start time | `collection time (transcript line unparseable)` |
| Subagent metadata, also with unparseable content | Source file modification time | `subagent metadata file modification time` |
| Tool-result file | Source file modification time | `tool-result file modification time` |
| Not-collected entry with readable metadata | Source modification time | `source file modification time` |
| Not-collected entry without readable metadata | Module start time | `collection time (source not collected)` |
| Excluded entry | Module start time | `collection_time (excluded entry)` |
| Collection error | Module start time | `collection_time (source error)` |
| Collection status | Module start time | `collection_time (status record)` |

### `event_time_desc`

**Source:** Kangal timestamp selection

Gives the timestamp rule, not a separate event.

### `source_path`

**Source:** Source filesystem path

Missing on `collection_status`, and on `not_collected_entry` and `collection_error` when the path is empty, such as `home_unresolved`.

By default, Claude Code replaces non-alphanumeric path characters with `-` in the project directory name.
For encoded names longer than 200 characters, Claude Code truncates the name and adds a hash.
From v2.1.234, `CLAUDE_CODE_PROJECT_DIR_NAME` can set a custom name with `CLAUDE_CONFIG_DIR`.[^1]
Do not infer a unique working directory from this name. Use source `cwd` as the recorded working directory.

`integrity_issues` can contain `opened_file_dev_mismatch`, `opened_file_ino_mismatch`, `opened_file_uid_mismatch`,
`opened_file_gid_mismatch`, or `opened_file_size_mismatch`. These values identify differences before the read starts.
A size-only difference can result from an ordinary append. An identity difference needs investigation.
The checks do not show that file bytes stayed unchanged during the read.

### `tool`

**Source:** Kangal

Always `kangal`.

### `tool_version`

**Source:** Build version

Version of the collector.

### `data`

**Source:** Source content and Kangal fields

Record content; source keys vary with the application version.

Source objects can contain other keys. Kangal keeps them without a fixed schema, with nested objects and arrays.
Typical transcript keys include `type`, `uuid`, `parentUuid`, `sessionId`, `timestamp`, `cwd`, `gitBranch`, `version`,
`isSidechain`, `isMeta`, `message`, `toolUseResult`, and `agentId`. These are source values, not Kangal identity guarantees.[^2]
Metadata can contain `agentType`, `description`, `spawnDepth`, and `toolUseId`. Other source keys are also kept.

If a source key uses a Kangal name, the source value stays under that name.
Kangal adds `kangal_` repeatedly to its own key until the key is free. These rules also apply to `record_kind` and `file`.

### `data.record_kind`

**Source:** Kangal emitter

Kangal adds one of the seven record kinds above. See the collision rule.

All counters below are JSON numbers with integer values. They count the work reached before the run stopped.
Candidate-file counters do not show successful reads. Successful output counters increase only after consumer acceptance.

### `data.source_kind`

**Source:** Source position in the session tree

Entries, metadata and tool-result records only; values are listed under Record kinds.

`transcript_entry`, `subagent_metadata`, and `tool_result_file` records carry `data.source_kind`, identifying which part of the session tree they came from: `main_transcript`, `subagent_transcript`, `subagent_metadata`, or `tool_result_file`. `not_collected_entry`, `excluded_entry`, `collection_error` and `collection_status` records do not carry it.

### `data.project_dir_name`

**Source:** Project directory name

Entries, metadata and tool-result records; also `not_collected_entry` records when known. Keeps the directory name unchanged.

### `data.session_id_from_path`

**Source:** Session filename or directory

Entries, metadata and tool-result records; also `not_collected_entry` records when known. Can differ from source `sessionId`.

### `data.agent_id_from_path`

**Source:** Subagent filename

Only when the path gives an agent ID.

### `data.subagent_dir_from_path`

**Source:** Directory chain below `subagents/`

Only for nested subagent paths, for example `workflows/wf_7`.

### `data.file`

**Source:** `fstat` of the opened file, or the stat of the path

Entries, metadata, tool-result and `not_collected_entry` records. The [file metadata object](../../output/record-schema.md#file-metadata-object) of the source file. On entries, metadata and tool-result records, `source` is `fstat`: the object describes the descriptor whose bytes Kangal read. On a `not_collected_entry` record, the object describes the path without a read: `fstatat` for an entry of a directory that Kangal opened, `lstat` for a home directory path, or `fstat` of an opened directory. A symbolic link has `symlink_target`, or `symlink_target_error` when Kangal could not read the link text. When Kangal cannot read the metadata, `source` is `not_observed` and every stat value is `null`.

`modified_time` is the time of the last write to the file, not the time of each entry. Use it to sort entries that have no timestamp near their session. `birth_time` is `null` when the volume records no birth time.

### `data.integrity_issues`

**Source:** Pre-open and opened-file metadata comparison

Only when at least one comparison differs. See the limits below.

### `data.parse_error`

**Source:** JSON decoder error

Unparseable transcript lines or metadata files only.

### `data.raw_line`

**Source:** Unparseable transcript line

Printable copy without the line terminator. JSON encoding can replace invalid UTF-8 bytes.

### `data.raw_line_b64`

**Source:** Same transcript line bytes

Base64 copy for lossless recovery; accompanies `raw_line`.

### `data.raw_content`

**Source:** Unparseable metadata file

Whole file as text; JSON encoding can replace invalid UTF-8 bytes.

### `data.raw_content_b64`

**Source:** Same metadata file bytes

Base64 copy for lossless recovery; accompanies `raw_content`.

### `data.file_name`

**Source:** Tool-result filename

Tool-result records only; links the content to its source file.

### `data.content`

**Source:** Tool-result file bytes

Whole file as text. The module does not parse this content.

### `data.content_bytes`

**Source:** Tool-result byte count

Size of the content before JSON encoding.

### `data.content_b64`

**Source:** Tool-result file bytes

Only for invalid UTF-8 content; gives the source bytes as Base64.

### `data.content_encoding_note`

**Source:** Kangal encoding explanation

Accompanies `content_b64`; explains that it holds the source bytes.

### `data.reason`

**Source:** Not-collected classification

`not_collected_entry` and `excluded_entry` records. The table gives the values, the standard record that Kangal writes after the `not_collected_entry` record, and the status counter. An `_errors` or `_skipped` counter sets `partial`. An `_excluded` counter does not set `partial`.

| `data.reason` | Meaning | Standard record | Status counter |
|---|---|---|---|
| `symlink` | Kangal did not collect the link content. | `excluded_entry` | `homes_excluded` or `artifacts_excluded` |
| `non_regular_file` | Kangal did not collect a file that is not regular. | `excluded_entry` | `artifacts_excluded` |
| `unreadable` | Kangal could not read the source. | `collection_error` | `source_read_errors` |
| `unrecognized_entry` | The entry is outside the recognised layout. | `excluded_entry` | `homes_excluded` or `artifacts_excluded` |
| `directory_unreadable` | Kangal could not open or list a directory. | `collection_error` | `source_read_errors` and `directory_errors` |
| `directory_identity_mismatch` | Directory identity changed between enumeration and open. Kangal did not walk the directory. | `collection_error` | `source_read_errors` |
| `max_subagent_depth_exceeded` | Kangal did not walk a directory more than eight levels below `subagents/`. | an issue in `source_issues` | `subagent_dirs_skipped` |
| `non_user_account` | Kangal excluded a `/Users` entry such as `Shared` or `Guest`. | `excluded_entry` | `homes_excluded` |
| `home_unresolved` | Kangal could not find the home of the invoking user. | `collection_error` | `source_read_errors` |

For a path that macOS protects, the standard record is an `excluded_entry`, and the counter is `data_vaults_excluded` or `protected_by_macos_excluded`.

### `data.source`

**Source:** Kangal

`collection_error` records only. The path that Kangal could not read, or `home_discovery` when there is no path. The status `source_errors` map has an entry under the same name.

### `data.path`

**Source:** Source filesystem path

`not_collected_entry`, `excluded_entry` and `collection_error` records, when the path is not empty.

### `data.error`

**Source:** Underlying source error

On `not_collected_entry`: the underlying error, when one is available. On `collection_error`: always, as `<reason>: <error>`.

### `data.homes_scanned_count`

**Source:** Collection loop

Always; homes entered. Does not show a full scan.

### `data.homes_excluded`

**Source:** Home selection

Always; candidate homes excluded by design: `non_user_account`, `symlink` and `unrecognized_entry`. Each has a `not_collected_entry` and an `excluded_entry` record. This counter does not set `partial`.

### `data.project_dirs_count`

**Source:** Project walk

Always; project directories successfully opened.

### `data.session_dirs_count`

**Source:** Session walk

Always; session directories successfully opened.

### `data.subagent_dirs_count`

**Source:** Nested subagent walk

Always; nested directories successfully opened below `subagents/`, excluding its root.

### `data.subagent_dirs_skipped`

**Source:** Nested subagent walk

Always; directories more than eight levels below `subagents/` that Kangal did not walk. Each has a `not_collected_entry` record and an issue. A value above 0 sets `partial`.

### `data.main_transcripts_count`

**Source:** Project walk

Always; main transcript candidates encountered before read attempts.

### `data.subagent_transcripts_count`

**Source:** Subagent walk

Always; subagent transcript candidates encountered before read attempts.

### `data.subagent_metadata_count`

**Source:** Subagent walk

Always; metadata candidates encountered before read attempts.

### `data.tool_result_files_count`

**Source:** Tool-result walk

Always; non-directory candidates encountered before read attempts.

### `data.lines_read_count`

**Source:** Transcript reader

Always; lines read. Includes blank lines and a final line without a terminator.

### `data.entries_emitted`

**Source:** Accepted transcript records

Always; parsed entries plus unparseable non-blank lines. Excludes metadata and tool-result records.

### `data.lines_unparsed_count`

**Source:** Accepted raw-line records

Always; transcript lines that do not parse as one JSON object. Each record keeps the raw line, so this count does not set `partial`.

### `data.subagent_metadata_unparsed_count`

**Source:** Accepted `subagent_metadata` records with `parse_error`

Always; metadata files that do not parse as one JSON object. Each record keeps the raw content, so this count does not set `partial`.

### `data.timestamp_missing_count`

**Source:** Accepted parsed entries

Always; entries with missing, null, empty, non-string or unparseable timestamps. Excludes raw-line records.

### `data.source_read_errors`

**Source:** `collection_error` records

Always; paths that Kangal could not read. The reasons are `unreadable`, `directory_unreadable`, `directory_identity_mismatch` and `home_unresolved`. A value above 0 sets `partial`.

### `data.directory_errors`

**Source:** `collection_error` records

Always; the part of `source_read_errors` whose reason is `directory_unreadable`.

### `data.artifacts_excluded`

**Source:** `excluded_entry` records

Always; paths in the tree that Kangal did not read by design: `symlink`, `non_regular_file` and `unrecognized_entry`. This counter does not set `partial`.

### `data.data_vaults_excluded`, `data.protected_by_macos_excluded`

**Source:** `excluded_entry` records

Always, also when they are 0. Counts of paths below a home that macOS protects ([Paths that macOS protects](#paths-that-macos-protects)). `data_vaults_excluded` counts the paths with the `UF_DATAVAULT` flag. `protected_by_macos_excluded` counts the paths with no flag that gave EPERM while Kangal ran as root with Full Disk Access. These counters do not set `partial`.

### `data.envelope_key_collisions_count`

**Source:** Kangal key insertion

Always; Kangal keys moved to prefixed names in accepted content records.

### `data.retention`

**Source:** Per-home settings read

Only when a home retention observation exists. Members are listed below.

### `data.note`

**Source:** Kangal absence explanation

Only when `entries_emitted` is zero; a sentence that gives possible reasons for missing transcripts.

### `data.retention[].settings_path`

**Source:** Home path

Always; fixed `.claude/settings.json` path.

### `data.retention[].cleanup_period_days`

**Source:** `cleanupPeriodDays` or module default

Source value unchanged, without type validation; default is the integer 30. Missing when settings cannot be read or parsed.

### `data.retention[].source`

**Source:** Settings read result

Always; `settings.json`, `default (no settings.json)`, `default (cleanupPeriodDays not set)`, `unknown (settings.json unreadable)`, or `unknown (settings.json unparseable)`.

### `data.retention[].error`

**Source:** Settings read or decoder error

Only for unreadable or unparseable settings; explains the unknown value.

## Retention period

The module reads only the current home `.claude/settings.json`. Its status gives that observation or the module default of 30 days.
It does not resolve managed, project or command-line settings, and does not show the applied or historical retention period.[^4]

Claude Code cleanup has version-dependent exceptions. These include bare mode, paused sweeps, and Desktop/Cowork sessions.
Managed settings can change these exceptions.[^3] Do not use the setting read by Kangal as a full retention boundary.

`claude purge` can delete project transcripts before age-based cleanup.
Before v2.1.288, its name was `claude project purge`.[^3]
Transcript-writing controls can also leave no records. These include `CLAUDE_CODE_SKIP_PROMPT_HISTORY` and `--no-session-persistence`.[^1]

## Example output

Example excerpt of selected fields; the source run is unknown. This is not a full serialised record.
The excerpt does not include some envelope fields. The `data.file` object has the keys and value types of a live run of this version; its values are examples. No matching live status record is available.

```json
{
  "module": "claude_transcripts",
  "category": "ai",
  "event_time": "2026-01-02T03:04:05.678Z",
  "event_time_desc": "transcript entry timestamp",
  "source_path": "/Users/example/.claude/projects/-Users-example-work-repo/1f2e3d4c.jsonl",
  "username": "example",
  "data": {
    "record_kind": "transcript_entry",
    "source_kind": "main_transcript",
    "project_dir_name": "-Users-example-work-repo",
    "session_id_from_path": "1f2e3d4c",
    "type": "assistant",
    "uuid": "9a8b7c6d",
    "parentUuid": "5e4f3a2b",
    "sessionId": "1f2e3d4c",
    "timestamp": "2026-01-02T03:04:05.678Z",
    "cwd": "/Users/example/work/repo",
    "gitBranch": "main",
    "version": "2.1.223",
    "message": {
      "role": "assistant",
      "content": [
        {
          "type": "text",
          "text": "I will check the running services."
        },
        {
          "type": "tool_use",
          "id": "toolu_abc",
          "name": "Bash",
          "input": {
            "command": "launchctl list"
          }
        }
      ]
    },
    "file": {
      "access_mask": 384,
      "accessed_time": "2026-01-02T03:10:00Z",
      "accessed_time_raw": "1767323400.000000000",
      "birth_time": "2026-01-01T09:00:00Z",
      "birth_time_raw": "1767258000.000000000",
      "changed_time": "2026-01-02T03:10:00Z",
      "changed_time_raw": "1767323400.000000000",
      "device": 16777231,
      "flags": 0,
      "gid": 20,
      "inode": 158029684,
      "link_count": 1,
      "logical_size": 244021,
      "mode": 33152,
      "modified_time": "2026-01-02T03:10:00Z",
      "modified_time_raw": "1767323400.000000000",
      "object_type": "regular",
      "owner_group": "staff",
      "owner_user": "example",
      "path": "/Users/example/.claude/projects/-Users-example-work-repo/1f2e3d4c.jsonl",
      "source": "fstat",
      "stat_generation": 0,
      "uid": 501,
      "write_generation": null
    }
  }
}
```

## References

[^1]: [Manage sessions — Claude Docs](https://code.claude.com/docs/en/sessions)
[^2]: [Monitoring usage — Claude Docs](https://code.claude.com/docs/en/monitoring-usage)
[^3]: [The ~/.claude directory — Claude Docs](https://code.claude.com/docs/en/claude-directory)
[^4]: [Settings — Claude Docs](https://code.claude.com/docs/en/settings)
[^5]: [The ~/.claude directory — Claude Docs](https://code.claude.com/docs/en/claude-directory), "Transcripts and history are not encrypted at rest."
[^6]: [Hooks — Claude Docs](https://code.claude.com/docs/en/hooks)
[^7]: [anthropics/claude-code#36583](https://github.com/anthropics/claude-code/issues/36583)
