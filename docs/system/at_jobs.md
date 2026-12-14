# At Jobs

**Category**: System<br>
**Evidence type**: at job spool + output spool + at.allow/deny + `atq` + `com.apple.atrun` launchd state<br>
**Default paths**: `/private/var/at/jobs`, `/var/at/jobs`, `/usr/lib/cron/jobs`, `/private/var/at/spool`, `/var/at/spool`, `/usr/lib/cron/spool`, `/private/var/at/at.deny`, `/usr/lib/cron/at.allow`, `/usr/lib/cron/at.deny`<br>
**Source code**: `internal/modules/system/at_jobs.go`<br>
**Last updated**: 2026-11-28

## Description

### Evidence context

The `at` service stores commands for scheduled execution. Job files can exist even when `atrun` is disabled. Job spool files and transient command output are different evidence sources.[^1][^2][^3][^4] Mode bits and queue state can suggest processing. They do not prove execution or completion.[^5][^6]

### What Kangal collects

Kangal reads job and output spools, access-control files, the `atq` queue, and `atrun` state. It compares queue entries with files and keeps command failures and unmatched jobs. Kangal does not follow links when it reads content.

A source that Kangal cannot read gets a `collection_error` record and an entry in the status `source_errors`. A file whose content Kangal cannot read keeps its record, with `read_error` and `evidence_partial: true`. The module counts an absent source in `artifacts_excluded`.

Two directory paths can resolve to the same directory, for example `/var/at/jobs` and `/private/var/at/jobs`. Kangal reads that directory one time.

Empty output does not prove full queue coverage. Job bodies and command output can contain secrets.

## Record kinds

The discriminator is `data.record_kind`.

### `file`

One access-control file, spool control artifact, or output spool file.

### `job`

One job spool entry or an unmatched queue entry. For malformed filenames, Kangal emits job records with parse errors.

### `atrun_daemon`

One record per run with the `atrun` launchd state (`at_daemon`) and the `atq` command result (`atq_command_*`, `atq_invoked_at`, `atq_jobs_parsed`, `atq_unparsed_lines`, `atq_output_raw`, `atq_stderr`). Kangal writes it after the file stages. If an error or a cancellation occurs before that point, Kangal does not write the record.

### `collection_error`

One record for each source that failed. It has the [standard `collection_error` fields](../output/status-record.md). `source` is the path, `launchctl` or `atq`. `error` is `<stage>: <error text>`, for example `read_dir: open /private/var/at/jobs: permission denied`. `path` is present only for a file or a directory.

The file sources are the access-control files, the job and output spool directories, and the files in them that Kangal cannot `lstat`. The other sources are the atrun plist, the override plist, `launchctl print-disabled system` and `atq`.

These are not source failures:

- A failed `launchctl print`: launchd does not know the job when `atrun` is not loaded. The `at_daemon.error` field keeps that text.
- An atrun plist that does not decode, but whose bytes the record keeps. The status counts it in `atrun_plist_unparsed_count`.
- A failed `atq` that printed output. The status `source_errors["atq"]` has the error, and Kangal parses the output.

### `collection_status`

The last record of the run. It uses the [standard status fields](../output/status-record.md).

This module adds:

- `access_control_files_emitted`: the number of `at.allow` and `at.deny` file records.
- `spool_control_files_emitted`: the number of `.SEQ` and `.lockfile` records.
- `jobs_emitted`: the number of `job` records, file-backed and command-only.
- `output_spool_files_emitted`: the number of output spool file records.
- `artifacts_excluded`: the number of access-control files and spool directories that do not exist.
- `read_errors`: the number of files whose content Kangal could not read. Each record has `read_error` and `evidence_partial: true`.
- `at_c_command_errors`: the number of `at -c` failures on jobs that have no spool file content in the record. Each record has `at_c_command_error` and `evidence_partial: true`.
- `atrun_plist_unparsed_count`: 1 when the atrun plist does not decode, but `at_daemon.plist_read_evidence` keeps its bytes. This count does not set `partial`.

`source_errors` has one entry for each failed source. The key is the path, `atq` or `launchctl`. `source_issues` can have these kinds:

- `read`: Kangal found the file but could not read its content. The item record has `read_error`.
- `at_c`: `at -c` failed for a job with no spool file content in the record. The job record has `at_c_command_error`.
- `enrichment`: `at -c` failed for a job whose spool file content is in the record. The record keeps the spool file content, so no evidence is missing.
- `stderr`: `atq` exited 0 and wrote stderr. The `atrun_daemon` record keeps it in `atq_stderr`, so no evidence is missing. This issue does not set `partial`.

## Data formatting

- **Filename decoding (Apple):** Kangal decodes the filename with `sscanf("%c%5lx%8lx")`. The result is the queue, a 5-digit hex job ID and an 8-digit hex schedule. Example: `a0001a019bdcd2`.
- **Body parsing (phased):** Kangal parses the body in four phases. The first phase is the preamble: `#!`, `# atrun`, `# mail`, `umask`, and Apple `export VAR=value` lines with physical-line continuations. The second phase is the generated `cd … || { … }` wrapper, also with a multiline working directory. The third phase is the `OLDPWD` boilerplate after the wrapper. The last phase is the user command lines.
- **Execution state:** Kangal derives the state from the mode bits and the decoded schedule (`queued`, `queued_due`, `processed`, `processed_pending_unlink`, `not_executable`).
- **Reconciliation:** Kangal sets `seen_in_file` / `seen_in_atq` with the fingerprint `queue|job_id`. When the queue is absent, Kangal uses the POSIX fingerprint `job_id|decimal`.
- **Command enrichment:** Kangal runs `/usr/bin/atq -v` once per run and `/usr/bin/at -c` once for each job reference. Kangal records command failures and does not stop the collection. `at_c_job_ref` is the exact argument passed to `at -c`, usually the spool filename.
- **Whole reads:** Kangal reads job, control and output spool files whole. It keeps all of the `atq` and `at -c` stdout, and all of their stderr in the error text. The stderr of an `atq` run that exits 0 is in `atq_stderr`.
- **`.SEQ` control file:** Kangal tries to parse the file. The result fields are `seq_value_hex` / `seq_value_decimal` / `seq_parse_error`.

## Field reference

### `event_time`

**Source:** Derived — source timestamp selection

File-backed jobs use the decoded filename schedule, then file creation time, then modification time. Metadata-only file records use the file-time fallback. Command-only jobs use the queue schedule in the local timezone, then queue-command invocation time. The `atrun_daemon` record uses collection time.

### `event_time_desc`

**Source:** Derived — selected timestamp source

Names the source used for `event_time`.

### `data.source_type`

**Source:** Job, control, or output spool artifact and collection result

Source role: `access_control`, `job_spool_control`, `job_file`, `output_spool`, `command_only`, or `atrun_daemon`.

### `data.record_kind`

**Source:** Job, control, or output spool artifact and collection result

Record role: `file`, `job`, `atrun_daemon`, `collection_error`, or `collection_status`.

### `data.path`

**Source:** Job, control, or output spool artifact and collection result

File path. Command-only jobs and `atrun_daemon` do not have this field.

### `data.canonical_source_path`

**Source:** Job, control, or output spool artifact and collection result

Path used for deduplication. For a symlink, the field holds the link path, not the target path. Command-only jobs and `atrun_daemon` do not have this field.

### `data.job_filename`

**Source:** Job spool filename or queue output

Job file basename. Included only on file-backed jobs.

### `data.file`

**Source:** Job, control, or output spool artifact and collection result

The [file metadata object](../output/record-schema.md#file-metadata-object) of the file, from its `lstat`. Command-only jobs and `atrun_daemon` records do not have this field. `sha1` in the object is the same value as `data.sha1`, only when the opened file matched the `lstat`.

### `data.policy`

**Source:** Job, control, or output spool artifact and collection result

Access-control filename: `at.allow` or `at.deny`.

### `data.control_name`

**Source:** Job, control, or output spool artifact and collection result

Spool control basename: `.SEQ` or `.lockfile`. These are control artifacts, not jobs.

### `data.users`

**Source:** Job, control, or output spool artifact and collection result

Access-control usernames parsed from full newline-terminated entries. Null when no accepted users exist.

### `data.content_raw`, `data.content_binary`

**Source:** Job, control, or output spool artifact and collection result

All content, read with no error. `content_raw` holds valid UTF-8 text. When the bytes are not valid UTF-8, `content_base64` holds them in base64 and `content_binary` is `true`. Not included on read error.

### `data.sha1`

**Source:** Job, control, or output spool artifact and collection result

SHA-1 of all content, read with no error. Not included on read error.

### `data.read_error`

**Source:** Job, control, or output spool artifact and collection result

Read failure, link refusal, or integrity failure. On failure, the record includes content fields only when the read fails after some bytes (see `content_base64`).

### `data.content_base64`

**Source:** Job, control, or output spool artifact

All content in base64 when the bytes are not valid UTF-8 (`content_binary: true`). On a read that fails after some bytes, the bytes that Kangal read before the error (`content_truncated: true`).

### `data.content_prefix_sha1`, `data.content_original_length`, `data.content_truncated`

**Source:** Job, control, or output spool artifact and collection result

Included only when the read fails after some bytes. `content_base64` holds the bytes that Kangal read before the error, and `content_prefix_sha1` is their SHA-1. `content_original_length` is the file size from `fstat`. `content_truncated` is `true`. The record also has `evidence_partial: true`.

### `data.evidence_partial`

**Source:** Collection result

`true` when the record is missing evidence. One cause is a failed content read. Other causes are an `at -c` failure for a job with no spool file content, and an atrun plist that Kangal did not read. Other records do not include this field. A symbolic link that Kangal does not follow does not set it. The status counts these records in `evidence_partial_emitted`.

### `data.integrity_issues`

**Source:** Job, control, or output spool artifact and collection result

Included for detected link, owner, or opened-file mismatches. The field is not a full integrity assessment.

### `data.seq_value_hex`

**Source:** Job, control, or output spool artifact and collection result

Text from `.SEQ`, when read.

### `data.seq_parse_error`

**Source:** Job, control, or output spool artifact and collection result

Failure to parse `.SEQ`, when applicable.

### `data.seq_value_decimal`

**Source:** Job, control, or output spool artifact and collection result

Parsed `.SEQ` value. Not included on parse failure.

### `data.seen_in_file`

**Source:** Job, control, or output spool artifact and collection result

Whether the job has file evidence. Included on jobs.

### `data.seen_in_atq`

**Source:** Job, control, or output spool artifact and collection result

Whether the job has matching queue evidence. Included on jobs.

### `data.execution_eligible`

**Source:** Job, control, or output spool artifact and collection result

Result of selected file integrity checks. Links, multiple hardlinks, and body/file owner mismatches can fail these checks. The checks do not cover every `atrun` or execution policy.

### `data.spool_executable`

**Source:** Job, control, or output spool artifact and collection result

Whether the owner-execute mode bit is set. File-backed jobs only.

### `data.spool_processed`

**Source:** Job, control, or output spool artifact and collection result

Owner-readable without owner-execute permission. File-backed jobs only. Other software can change mode bits. The field does not prove execution.

### `data.execution_state`

**Source:** Job, control, or output spool artifact and collection result

File-backed jobs: `queued`, `queued_due`, `processed`, `processed_pending_unlink`, or `not_executable`. Kangal infers these values from the mode bits and the schedule.

### `data.queue`

**Source:** Job spool filename or queue output

Queue character decoded from the job filename.

### `data.job_id_hex`

**Source:** Job spool filename or queue output

Hexadecimal job number decoded from the filename, when available.

### `data.scheduled_minutes_hex`

**Source:** Job spool filename or queue output

Hexadecimal Unix-epoch minute count decoded from the filename, when available.

### `data.scheduled_time`

**Source:** Job spool filename or queue output

Scheduled time decoded from the filename, when available.

### `data.filename_parse_mode`

**Source:** Job spool filename or queue output

Filename decoding result, when available.

### `data.filename_trailing_suffix`

**Source:** Job spool filename or queue output

Text after the decoded filename components, when available.

### `data.filename_parse_error`

**Source:** Job spool filename or queue output

Filename decoding failure. Kangal keeps the job record.

### `data.job_id`

**Source:** Job spool filename or queue output

Decoded filename job number, when available.

### `data.scheduled_minutes`

**Source:** Job spool filename or queue output

Decoded schedule in minutes since the Unix epoch, when available.

### `data.filename_canonical`

**Source:** Job spool filename or queue output

Whether the decoded filename has canonical form. Included when filename fields are added.

### `data.uid`

**Source:** Job shell-wrapper body

User ID text from the job body, not the numeric file-owner ID. This field is absent when it is empty or unreadable.

### `data.gid`

**Source:** Job shell-wrapper body

Group ID text from the job body, not the numeric file-owner ID. This field is absent when it is empty or unreadable.

### `data.mail_to`

**Source:** Job shell-wrapper body

Mail target from the job body. This field is absent when it is empty or unreadable.

### `data.umask`

**Source:** Job shell-wrapper body

Job-body umask. This field is absent when it is empty or unreadable.

### `data.shell`

**Source:** Job shell-wrapper body

Job-body shell. This field is absent when it is empty or unreadable.

### `data.command`

**Source:** Job shell-wrapper body

Parsed job command. This field is absent when it is empty or unreadable.

### `data.mail_on_empty_output`

**Source:** Job shell-wrapper body

Included with body `mail_to`. Requests mail even without command output.

### `data.env_exports`

**Source:** Job shell-wrapper body

Body environment variable names and values. This field is absent when it is empty.

### `data.commands`

**Source:** Job shell-wrapper body

Body export statements and command lines. This field is absent when it is empty.

### `data.match_fingerprint`

**Source:** Job, control, or output spool artifact and collection result

Queue and job-ID comparison key. POSIX queue output without a queue uses the job ID. Not included without a comparison result.

### `data.source_mismatch_reason`

**Source:** Job, control, or output spool artifact and collection result

Reason that Kangal could not match the file and command evidence. An ambiguous match does not prove that the file is absent.

### `data.atq_job_id`

**Source:** `atq` output or command result

Job identifier from queue output, when available.

### `data.atq_spool_filename`

**Source:** `atq` output or command result

Full spool filename from Apple queue output, when available.

### `data.atq_run_at`

**Source:** `atq` output or command result

Scheduled time text from queue output, when available.

### `data.atq_queue`

**Source:** `atq` output or command result

Queue from command output, when available.

### `data.atq_user`

**Source:** `atq` output or command result

Account from command output, when available. When Kangal selects the record username, it prefers this account over the body-UID lookup and file ownership. The account is not authenticated attribution.

### `data.atq_status`

**Source:** `atq` output or command result

Queue state, when available. `done` comes from the queue suffix.

### `data.atq_raw_line`

**Source:** `atq` output or command result

Source queue line, when available.

### `data.atq_parse_error`

**Source:** `atq` output or command result

Queue-line parse error, when available.

### `data.atq_job_id_decimal`

**Source:** `atq` output or command result

Positive decoded queue job number, when available.

### `data.atq_candidate_file_count`

**Source:** `atq` output or command result

Number of possible file matches for an ambiguous POSIX job. Included when greater than one.

### `data.atq_command_invocation`

**Source:** `atq` output or command result

Command provenance on `atrun_daemon`, file-backed jobs and command-only jobs, when available: `/usr/bin/atq -v`.

### `data.atq_command_error`

**Source:** `atq` output or command result

Command failure on `atrun_daemon` or file-backed jobs. Command-only jobs do not copy this key. The status `source_errors["atq"]` has the same text.

### `data.atq_command_attempted`

**Source:** `atq` output or command result

`atrun_daemon` only. Always included. False when disabled or when no result exists.

### `data.atq_invoked_at`

**Source:** `atq` output or command result

Queue-command invocation time. `atrun_daemon` only. Not included when unavailable.

### `data.atq_output_raw`, `data.atq_output_raw_base64`

**Source:** `atq` output or command result

All non-empty queue-command output. `atq_output_raw` holds valid UTF-8 text. `atq_output_raw_base64` holds the bytes in base64 when they are not valid UTF-8. `atrun_daemon` only.

### `data.atq_stderr`, `data.atq_stderr_base64`

**Source:** `atq` command result

All stderr of an `atq` run that exited 0. `atq_stderr` holds valid UTF-8 text. `atq_stderr_base64` holds the bytes in base64 when they are not valid UTF-8. `atrun_daemon` only. Absent when stderr is empty or the run failed. A failed run keeps its stderr in `atq_command_error`.

### `data.atq_jobs_parsed`

**Source:** `atq` output or command result

Positive parsed-job count. `atrun_daemon` only. Not included at zero.

### `data.atq_unparsed_lines`

**Source:** `atq` output or command result

Positive unparsed-line count. `atrun_daemon` only. Not included at zero.

### `data.at_c_source`

**Source:** `at -c` command result

Job-body command source: `live_at_command_by_job_ref`, when available.

### `data.at_c_job_ref`

**Source:** `at -c` command result

Exact job argument passed to `at -c`. Kangal uses the full spool filename when it is known. Otherwise, Kangal uses the decimal job ID.

### `data.at_c_command_invocation`

**Source:** `at -c` command result

Job-body command, when available: `/usr/bin/at -c <job>`.

### `data.at_c_output`, `data.at_c_output_base64`

**Source:** `at -c` command result

All job-body command output. Can contain full commands and environment values. `at_c_output` holds valid UTF-8 text. `at_c_output_base64` holds the bytes in base64 when they are not valid UTF-8.

### `data.at_c_command_error`

**Source:** `at -c` command result

Job-body command failure, when available.

### `data.at_c_job_id`

**Source:** `at -c` command result

Positive enrichment job number, when available.

### `data.at_c_record_ineligible`

**Source:** `at -c` command result

True when the file record fails the selected checks. Not included when false.

### `data.at_daemon`

**Source:** launchd command output or daemon/override plist

Launchd and atrun state on jobs and `atrun_daemon`, when resolved.

### `data.at_daemon.loaded`

**Source:** launchd command output or daemon/override plist

Whether launchd reports the daemon as loaded. Not included when the check did not run.

### `data.at_daemon.checked`

**Source:** launchd command output or daemon/override plist

Included when `check_status` is set.

### `data.at_daemon.check_status`

**Source:** launchd command output or daemon/override plist

Result of the daemon-state check. This field is absent when it is empty.

### `data.at_daemon.state`

**Source:** launchd command output or daemon/override plist

State reported by launchd. This field is absent when it is empty.

### `data.at_daemon.source`

**Source:** launchd command output or daemon/override plist

Command or plist used for the daemon-state result. This field is absent when it is empty.

### `data.at_daemon.error`

**Source:** launchd command output or daemon/override plist

Daemon-state collection error. This field is absent when it is empty.

### `data.at_daemon.pid`

**Source:** launchd command output or daemon/override plist

Daemon process ID, when positive.

### `data.at_daemon.last_exit_status`

**Source:** launchd command output or daemon/override plist

Last daemon exit status, when available.

### `data.at_daemon.plist_disabled`

**Source:** launchd command output or daemon/override plist

Disabled state from the daemon plist. Not included when unknown.

### `data.at_daemon.runtime_disabled`

**Source:** launchd command output or daemon/override plist

Disabled state from the launchd override. Not included when unknown.

### `data.at_daemon.disabled`

**Source:** launchd command output or daemon/override plist

Combined disabled state. Not included when unknown.

### `data.at_daemon.override_plist_path`

**Source:** launchd command output or daemon/override plist

Fallback override plist path. This field is absent when it is empty.

### `data.at_daemon.override_plist_error`

**Source:** launchd command output or daemon/override plist

Fallback override plist read error. This field is absent when it is empty.

### `data.at_daemon.plist_read_evidence`

**Source:** Read of the atrun plist for the `Disabled` fallback

Present when the fallback read or parse fails. `path` identifies the file. `parse_error` gives the error. `evidence_partial` is `true` only when bytes are lost: the read failed after some bytes or kept no bytes.

When the read fails, the `atrun_daemon` record and each `job` record set `data.evidence_partial` to `true`. The status `source_errors` also has an entry under the plist path. When the plist does not decode but the container keeps all its bytes, the status counts it in `atrun_plist_unparsed_count`.

The container keeps bytes in `plist_raw_base64`: all bytes, or the bytes read before a read error. `plist_raw_original_length` gives the full byte count or the initial `Fstat` size. A finished read has `plist_raw_sha1`. A read that failed after some bytes has `plist_raw_prefix_sha1` and `plist_raw_truncated: true` instead.

The prefix hash is not a full-file hash. A concurrent change can make the initial size stale. Kangal keeps no bytes for devices and FIFOs.

Large records use [linked chunk events](../guide/output.md#large-output-records).

Source: [`at_jobs.go`](https://github.com/DataDog/kangal/blob/main/internal/modules/system/at_jobs.go)
and [`plist.go`](https://github.com/DataDog/kangal/blob/main/internal/modules/system/plist.go).

## Example output

**Example provenance:** The job excerpt is a selected-field excerpt with no live provenance record. The `atrun_daemon` and status records come from a live run on macOS, 2026-11-20.

### File-backed job excerpt

```json
{
  "module": "at_jobs",
  "category": "system",
  "source_path": "/private/var/at/jobs/a0001a019bdcd2",
  "event_time": "2021-04-27T07:46:00Z",
  "data": {
    "record_kind": "job",
    "source_type": "job_file",
    "queue": "a",
    "job_id": 26,
    "seen_in_file": true,
    "seen_in_atq": true,
    "atq_spool_filename": "a0001a019bdcd2",
    "at_c_job_ref": "a0001a019bdcd2"
  }
}
```

### `atrun_daemon` and status records

From a live run as a user that is not root, on a host with no at jobs. `atrun` is not loaded, so `launchctl print` fails and the plist gives the disabled state.

```json
{
  "module": "at_jobs",
  "category": "system",
  "event_time_desc": "atrun daemon state at collection time",
  "data": {
    "record_kind": "atrun_daemon",
    "source_type": "atrun_daemon",
    "at_daemon": {
      "disabled": true,
      "error": "exit status 113: Bad request.\nCould not find service \"com.apple.atrun\" in domain for system",
      "loaded": false,
      "plist_disabled": true,
      "source": "launchctl print system/com.apple.atrun; plist fallback /System/Library/LaunchDaemons/com.apple.atrun.plist"
    },
    "atq_command_attempted": true,
    "atq_command_invocation": "/usr/bin/atq -v",
    "atq_invoked_at": "2026-11-20T22:42:41.46386Z"
  }
}
```

```json
{
  "module": "at_jobs",
  "category": "system",
  "event_time_desc": "collection_time (status record)",
  "data": {
    "record_kind": "collection_status",
    "termination": "completed",
    "partial": false,
    "records_emitted": 2,
    "access_control_files_emitted": 1,
    "artifacts_excluded": 1,
    "at_c_command_errors": 0,
    "evidence_partial_emitted": 0,
    "jobs_emitted": 0,
    "output_spool_files_emitted": 0,
    "read_errors": 0,
    "source_issue_count": 0,
    "spool_control_files_emitted": 0
  }
}
```

## References

[^1]: [Apple `system_cmds` `at.c`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/at/at.c)
[^2]: [Apple `system_cmds` `atrun.c`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/atrun/atrun.c)
[^3]: [Apple `system_cmds` `pathnames.h`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/at/pathnames.h)
[^4]: [Apple `system_cmds` `pathnames.h` raw source](https://raw.githubusercontent.com/apple-oss-distributions/system_cmds/408bba7453608006b89772db185defbac8fe2fd0/at/pathnames.h)
[^5]: [`at(1)` macOS manual](https://keith.github.io/xcode-man-pages/at.1.html)
[^6]: [`atrun(8)` macOS manual](https://keith.github.io/xcode-man-pages/atrun.8.html)
