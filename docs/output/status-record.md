# Status record

Each module writes one `collection_status` record for each run. It is the
last record of the module. The module writes it when it completes, fails
or stops. All modules use the same standard fields from
[`collection.Status`](https://github.com/DataDog/kangal/blob/main/internal/collection/status.go).
Module pages give only the fields that the module adds.

When the writer rejects a record, the module stops and writes no status
record. A module without a status record did not finish. A missing status
record does not show that the module found no evidence.

| Field | Meaning |
|---|---|
| `termination` | `completed`: the module ran to its end. A completed run can still be partial. `cancelled`: the run stopped before the module ended. `failed`: the module returned an error. That error is in `source_errors`. |
| `partial` | `true` when some evidence is missing. Kangal sets it from the other fields. |
| `records_emitted` | The number of records before the status record. |
| `evidence_partial_emitted` | The number of records with `evidence_partial: true`. |
| `source_errors` | A map from each failed source to its error text, as `<stage>: <error>`. The key is usually a path, a tool name, a provider name or `home_discovery`. A module can also use another source name, for example `enrichment_services`. A module error with no source goes under the last source of the module, or under the module name. Present only when a source failed. |
| `source_issues` | A sample of up to 1,024 issues about single items. Each issue has `kind`, `path`, `error` and, when the issue belongs to one account, `account`. Present only when there is an issue. |
| `source_issue_count` | The number of all issues, also the issues that are not in the sample. |
| `source_issues_truncated` | `true` when the sample does not list all the issues. |

To keep the status record under the output limit of 920 KiB, Kangal
removes issues from the end of `source_issues`, and
`source_issues_truncated` and `source_issue_count` stay correct. When the
other fields alone are larger than the limit, Kangal keeps all the issues:
the output writer then splits the record into chunks.

Each other integer field is a counter. Its suffix gives its meaning:

| Suffix | Meaning | Sets `partial` |
|---|---|---|
| `_emitted` | The records of one kind that the module wrote. | No |
| `_errors` | The items that failed, for example files that Kangal could not read. | Yes, above 0 |
| `_skipped` | The items that a limit or a condition left out. | Yes, above 0 |
| `_excluded` | The items that are absent or out of scope by design. Also the paths that macOS does not let Kangal read ([Paths that macOS protects](#paths-that-macos-protects)). | No |
| `_count` | A neutral count. | No |

A measurement ends in its unit, for example `_ms` or `_bytes`. The
filesystem walker and Unified Log key sets have no suffix.

`partial` is `true` when one or more of these conditions is true:

- `termination` is not `completed`.
- A source failed.
- An `_errors` or `_skipped` counter is above 0.
- An issue loses evidence.
- A record has `evidence_partial: true`.
- Kangal cut the Unified Log `stderr` text.

These items do not set `partial`:

- An `_excluded` counter.
- An item whose raw bytes Kangal kept.
- A failed enrichment.
- A symbolic link that Kangal leaves out by design.

The issue kinds `shared_home`, `home_without_account`,
`stderr`, `reported_count_unparsed`, `enrichment`, `data_vault`,
`protected_by_macos` and `firmlink_not_present` keep the evidence.

A source that fails because the run stopped gets no `source_errors` entry.
A specific cause, for example `signal: interrupt`, goes under
`source_errors["context"]`.

All modules write two shared record kinds before the status record:

- `collection_error`: one record for each source that failed as a whole.
  It has `source` (the same key as in `source_errors`), `error` as
  `<stage>: <error>`, and `path` when there is one. A single item that
  fails keeps its own record with `evidence_partial: true`.
  A failed shared provider, a failed command that gave usable output and
  a source that failed because the run stopped also get no
  `collection_error` record.
- `excluded_entry`: one record for each path that the module found but
  does not collect by design. It has `path` and `reason`. The module counts
  it in an `_excluded` counter.

These three record kinds have the same `event_time` and `collected` time.
Usually it is the time that the module started its run. Some modules use
another time, for example the start time of a snapshot. The module page
then gives that time. Their `event_time_desc` is `collection_time (status record)`,
`collection_time (source error)` or `collection_time (excluded entry)`.

## Filesystem walker status keys

A module that reads the walker adds these keys to its status record. The
walker issues join `source_issues` and `source_issue_count`. A prepare or
walk failure goes to `source_errors["filesystem"]`.

| Key | Meaning |
|---|---|
| `source_roots` | The roots that the walker searched. |
| `source_entries` | The entries that the walker found. |
| `source_directories` | The directories that the walker read. |
| `routed_candidates` | The entries that the walker sent to this module. |
| `pruned_directories` | The directories that the walker did not enter, by design. |
| `symlinks_excluded` | The symbolic links that the walker did not follow, by design. |
| `mount_boundaries_not_descended` | The mount points that the walker did not enter, by design. |
| `firmlink_duplicates_not_descended` | The firmlink paths that the walker did not enter again, by design. |
| `data_vaults_excluded` | The data vaults that the walker or the module did not read. See [Paths that macOS protects](#paths-that-macos-protects). |
| `protected_by_macos_excluded` | The other paths that macOS protects and that the walker or the module did not read. See [Paths that macOS protects](#paths-that-macos-protects). |
| `queue_capacity` | The size of the queue between the walker and the module. |
| `backpressure_events` | The number of times that the walker waited for the module. |
| `backpressure_duration_ms` | The total time that the walker waited for the module. |

For the filesystem timeline, an issue of kind `firmlink_not_present` shows
that a `/usr/share/firmlinks` entry is not on this Mac. One side does not
exist, and the other side is a directory or also does not exist. An example
is `/AppleInternal`, where both sides do not exist. The walker still walks a
side that exists. This issue does not set `partial`. Any other error on a
firmlink side is an issue of kind `stat`, and it sets `partial`.

## Paths that macOS protects

macOS does not let root with Full Disk Access read some paths. Only an Apple
service with a special entitlement can read them. An open or a stat of such a
path gives EPERM (`operation not permitted`). Full Disk Access does not
change this result. The modules below record each of these paths at the steps
that their pages give. These paths do not set `partial`, and they do not give
the Full Disk Access instruction.

After EPERM, Kangal uses these rules:

1. The entry has the `UF_DATAVAULT` file flag (`0x80`). The path is a data
   vault. Kangal reads the flag from the listing of the parent directory,
   because a stat of the path itself also gives EPERM.
2. The entry has no `UF_DATAVAULT` flag, or Kangal could not read its flags,
   and Kangal runs as root with Full Disk Access. The path is protected by
   macOS. Some paths, for example `/private/var/db/lockdown`, have no flag,
   but root with Full Disk Access cannot read them.
3. In all other cases, EPERM stays a failure and sets `partial`. Without root
   or without Full Disk Access, the usual cause is macOS privacy control.
   A run as root with Full Disk Access can fix it.

| Item | Data vault | Protected by macOS |
|---|---|---|
| Walker issue kind in `source_issues` | `data_vault` | `protected_by_macos` |
| Status counter | `data_vaults_excluded` | `protected_by_macos_excluded` |
| `uf_datavault` on the `excluded_entry` | `true` | `false`, or `null` when the flag is not known |

These modules use the rules:

- each module that uses the filesystem walker;
- each module below. These modules open account homes or read paths below
  them. Each page gives the steps that Kangal checks.

| Area | Modules |
|---|---|
| System | [BTM Login Items](../system/btm_login_items.md), [Connected Devices](../system/connected_devices.md), [DYLD Environment](../system/dyld_environment.md), [Keychain Items](../system/keychain_items.md), [Launch Items](../system/launch_items.md), [Login Hooks](../system/login_hooks.md), [Preference Panes](../system/preference_panes.md), [Quick Look Plug-ins](../system/quicklook_plugins.md), [Shell Startup Files](../system/shell_startup_files.md), [Spotlight Importers](../system/spotlight_importers.md), [TAL Apps Relaunch](../system/tal_apps_relaunch.md), [TCC Privacy Grants](../system/tcc_grants.md) |
| Execution | [Shell History](../execution/shell_history.md) |
| AI | [Claude Code Transcripts](../ai/claude/transcripts.md), [Codex Transcripts](../ai/codex/transcripts.md) |
| Apps | [Cursor extensions](../apps/ide/cursor-extensions.md), [VS Code extensions](../apps/ide/vscode-extensions.md) |
| Browser | [Chrome Cookies](../browser/chrome/cookies.md), [Chrome Downloads](../browser/chrome/downloads.md), [Chrome Extensions](../browser/chrome/extensions.md), [Chrome History](../browser/chrome/history.md), [Chrome Notifications](../browser/chrome/notifications.md), [Safari Downloads](../browser/safari/downloads.md), [Safari Extensions](../browser/safari/extensions.md), [Safari History](../browser/safari/history.md), [Safari Notifications](../browser/safari/notifications.md) |

Kangal never applies these rules to its own staging copies or temporary
files.

These modules write each protected path as one `excluded_entry` record and
count it one time. The counters are present also when they are 0. The walker
does not enter a protected directory. The filesystem timeline also keeps the
entry record of the directory with its metadata.

The `excluded_entry` record has these fields:

- `read_error`: the text of the EPERM error. A module can add the step that
  failed before the text, as `<stage>: <error>`, for example `open: ...`.
- `uf_datavault`: the flag. It is `null` when Kangal could not read the file
  flags.
- `uf_datavault_error`: the reason that Kangal could not read the file flags.
  It is present only then.
- `file`: the [file metadata object](record-schema.md#file-metadata-object)
  of the path, when Kangal did a stat of the path before the EPERM.

When EPERM stays a failure and Kangal could not read the file flags, the
failure record also has `uf_datavault_error`.

An Endpoint Security (EDR) product that blocks a read also gives EPERM. For
root with Full Disk Access, Kangal then records the path as protected by
macOS. Compare these paths with the EDR policy of the host before you accept
this label.

[What Kangal covers](coverage.md#filesystem-walker) lists protected paths
that a live collection cannot read.

## Unified Log status keys

A module that reads the provider adds these keys to its status record. A
failed phase goes to `source_errors["unified_log"]`, for example
`"read: …"`. A reported count that is not an integer gives an issue of kind
`reported_count_unparsed`.

| Key | Meaning |
|---|---|
| `query_scope` | The query interests, separated by commas. |
| `query_end` | The end time of the query, in RFC 3339 format. |
| `invocation` | The `log` command that the provider ran. |
| `source_lines_read` | The lines that the provider read. |
| `source_entries` | The log entries that the provider decoded. |
| `source_malformed` | The lines that the provider could not decode. |
| `source_trailers` | The trailer lines from `log`. |
| `routed_lines` | The lines that the provider sent to this module. |
| `routed_entries` | The entries that the provider sent to this module. |
| `routed_malformed` | The lines that the provider could not decode and sent to this module. |
| `routed_trailers` | The trailer lines that the provider sent to this module. |
| `unroutable_malformed` | The lines that the provider could not decode or send to a module. |
| `queue_capacity` | The size of the queue between the provider and the module. |
| `backpressure_events` | The number of times that the provider waited for the module. |
| `backpressure_duration_ms` | The total time that the provider waited for the module. |
| `source_reported_count` | The count that `log` reported, only when it reported one. |
| `stderr` | The `stderr` text of `log`, only when there is some. |
| `stderr_truncated` | `true` when Kangal cut the `stderr` text. This sets `partial`. |
