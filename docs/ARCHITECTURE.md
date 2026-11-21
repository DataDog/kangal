# Architecture

Kangal plans collection before it reads source artifacts or sets up output.
During execution, modules, shared sources, and record output run together.
The diagrams show different parts of this execution. They do not show
more collection phases.

The orchestrator does planning, scheduling, and shared acquisition. Each module
parses artifacts and makes evidence records. The CLI sends records to the
selected output writer. This page gives the execution model and its evidence limits.

## Module discovery and registration

Modules register through `registry.Register` when their packages load.
The CLI resolves selected names and source groups through the registry.
Each module declares its shared resources in `Plan` and emits records through
`Stream`. A module with an empty plan can collect without shared resources.

## Planning and validation

![Planning flow from selected modules to an immutable execution plan](assets/collection-planning.svg)

Planning validates module names before it calls each selected module's `Plan`
once. It merges resource declarations, makes live-source cohorts, and validates
provider availability and concurrency.

`Plan` does no host inspection, artifact reads, subprocess work, logging, or
output work. Each module can declare at most one blocking live source:
filesystem or Unified Log. This prevents a cycle between blocking consumers.
Lazy enrichment calls do not add another live-source cohort.

## Runtime scheduling and concurrency

![Module scheduling, atomic cohort admission, and permit release during execution](assets/collection-runtime.svg)

After planning, execution sets up the collection snapshot, writer, selected
providers, and one `collection.Run`. Source preparation can run at the same time as module execution and does not use module permits.
Other modules can run while a cohort waits for source preparation.

Before execution, `collect --progress` can set an observer on the plan. The
observer does not change the modules, sources, cohorts or limits. The
scheduler only reports to it when a module or a shared source starts,
finishes or fails. The filesystem walker and the Unified Log provider also
keep a live count for it. The writer goroutine also gives each record that
it writes to the progress display (the observer). The display marks a module
as partial when its `collection_status` record has `partial: true`. It reads
the reasons from the standard status fields through `collection.PartialReasons`.
A module does not write a separate list of reasons
([status record](status-record.md)). The display writes to the terminal outside its lock. Thus, while modules run, a slow
terminal cannot slow the records or the scheduler.

The scheduler reserves capacity for a full live-source cohort before it starts any consumer. Every module keeps
its own name, status, callback, and ordinary permit. Source workers do not use module permits. A module keeps its permit through `Stream`, source
release, and result publication. Pending modules hold no permit or goroutine.

The default concurrency is 8. `--concurrency N` selects a positive limit;
`--concurrency 0` is unlimited. A positive limit below a cohort's size fails
planning. The limit applies to one collection process.

## Shared-resource data flow

One `collection.Run` supplies the snapshot, capability table, and typed resource
handles. It does not keep emitted records or source candidates.

Live sources send items through bounded consumer queues. A slow consumer
applies back-pressure. Source release detaches a consumer before the scheduler releases its module permit. An admitted module calls lazy services and waits for their results.
These calls use no other module permit.

A preparation failure does not start the source worker. Its consumers can emit
status or partial evidence from terminal summaries. A running source failure
unblocks its consumers. Final collection statistics include their failures.
Each consumer status record gives the failed provider stage in `source_errors["filesystem"]`
or `source_errors["unified_log"]` ([status record](status-record.md)).
The consumer does not write a `collection_error` record for a provider failure.

See the [planner](https://github.com/DataDog/kangal/blob/main/internal/orchestration/plan.go) and
[scheduler](https://github.com/DataDog/kangal/blob/main/internal/orchestration/execute.go) for implementation.

## Final shared-resource ownership

Providers acquire shared source data. Modules parse artifacts and
make records. A module must not start a private
fallback scan for a declared shared source.

A bounded queue does not give a fixed bound for total process memory.
Pending filesystem work, record sizes, parser state, caches, and writer buffers
also use memory. The filesystem pending-directory list is uncapped.
Status-only or error-only live output does not prove successful
parsing.

## Shared Darwin filesystem walker

![One Darwin filesystem walk reads metadata in batches and streams four bounded interest routes](assets/collection-filesystem-data.svg)

One Darwin metadata walk supplies candidates to four modules. The provider
selects roots, reads metadata, and routes entries. Each module parses artifacts
and makes evidence records.

| Module | Shared input and module responsibility |
|---|---|
| [Git hooks](execution/git_hooks.md) | Receives `.git` seeds. The module resolves Git paths and reads hooks. |
| [IDE automation](apps/ide/ide_automation.md) | Receives `hooks.json` and `tasks.json` candidates. The module reads and parses the artifacts. |
| [npm packages](packages/npm.md) | Receives package slots and local project anchors. The module reads manifests. |
| [Filesystem timeline](filesystem/filesystem_timeline.md) | Receives entry metadata and coverage failures. It does not read content or enrich entries. |

**Shared scope**

Each interest has its pruning rules. The shared walk enters a subtree if any
selected interest uses it. A narrow route does not remove entries from a broader route.
The timeline uses startup-disk scope. Mounts outside that scope and validated
duplicate firmlinks are boundary entries. The timeline does not receive their descendants,
even when another selected interest enters those subtrees.

The walker does not read file content or follow directory symlinks. Matching
links keep their metadata and available link text. Target reads must agree
with artifact semantics and use safe handling. A link observation alone does
not let a module follow the target. The module pages explain target handling.

**Metadata and coverage**

Each candidate keeps the full metadata observation. An unavailable
value is `null`; a returned zero stays zero. `getattrlistbulk` device IDs can
be different from `stat` device IDs on APFS. Each observation keeps its own device meaning.
Module content readers use their own integrity checks without replacing the
walker observation.

Each consumer summary counts all issues and gives a bounded sample of issue
descriptions. The timeline also receives every non-symlink coverage failure.
Its module emits coverage records for those failures and terminal source failures.
Symlink non-traversal alone does not make status partial.
Do not use missing coverage as proof that an artifact does not exist.

**Live collection limits**

Collection is live, not an atomic snapshot. Metadata and content can have
different observation times. Path checks cannot detect every replacement between observations.
A blocked filesystem call can delay cancellation. The pending-directory list
is uncapped even though source and consumer queues have fixed capacities.
An `all` collection includes the timeline and can produce millions of records
and multiple gigabytes.

See the [filesystem provider](https://github.com/DataDog/kangal/blob/main/internal/orchestration/filesystem_darwin.go) for acquisition and routing implementation.

## Shared Unified Log provider

The selected Unified Log interests use one process and decoder. A broad
query can supply both `unifiedlogs` and `connected_devices`; the focused module
applies its own device filter. `tcc_sudo` declares the `sudo_commands`
focused interest. Two or more distinct focused
interests share one query with an OR-combined predicate. Each focused route
receives only its own matches. Bounded queues apply back-pressure.

Malformed and oversized lines keep bounded raw evidence and diagnostics.
A combined query delivers each malformed line to every focused consumer that is
reading. On a broad query, a sudo consumer gets an ordered gap control for a
malformed line not routed to it. See the [Unified Log provider contract](https://github.com/DataDog/kangal/blob/main/ai-runbooks/references/kangal-collection-orchestration/unified-log.md).
Source counts and routed counts have different meanings. A broad or combined
trailer count is not a focused device count. The last consumer release cancels and reaps the process.
The query has no provider-specific timeout; the collection context can cancel it.

See the [Unified Log provider](https://github.com/DataDog/kangal/blob/main/internal/orchestration/unified_log_darwin.go) for query and routing implementation.

## File identity and SHA-1 enrichment

The SHA-1 service uses `Observe` to return a safe `FileReference` for a path.
Digest requests validate their own path and identity before sharing an
in-flight read or cached result. Refused links and identity changes produce
errors. Target resolution does not let later reads follow links.

SHA-1 gives correlation and integrity observations. It does not prove
authenticity. Cancellation stops reads or waits through the caller's context.
See the [SHA-1 service](https://github.com/DataDog/kangal/blob/main/internal/orchestration/sha1_darwin.go) for path and cache implementation.

## Code-signing, notarization, and bundle enrichment

Typed lazy services supply signing, notarisation, and bundle metadata.
Signing and notarisation commands share bounded subprocess capacity. Bundle metadata parsing does not use that capacity. Modules keep the full plist when they use it as evidence.

External tools reopen paths. A path can change and then change back between identity checks. A signature or policy result does not prove benign
intent. File requests can share in-flight results. Bundle commands do not share
results. Nested code or a stapled ticket can change without a change to the directory identity.

## Record output during execution

![Kangal collect record flow through a bounded channel to one configured output strategy](assets/collection-output.svg)

For `collect`, module callbacks send records through a bounded channel.
One writer goroutine adds `collection_id` and sends records to the configured
writer. A second goroutine sends the debug log records to the same writer.
Record delivery runs while modules collect. The orchestrator does not
keep the full collection. `show` writes its module's callback records directly
to stdout.

## Error isolation

A module failure does not stop other modules. Kangal sends terminal failure summaries
to each module that uses a failed shared source.
Output failures can prevent status delivery. The writer drains the record
channel after a write error and returns the error when collection completes.

## Platform guards

Darwin build guards include macOS-specific modules only on Darwin platforms.

## Collection Manifests

The CLI tries to write started and final metadata records. They give information about
requested work and known results, not proof of delivery of every evidence record.
Kangal tries the started write and a userspace flush before modules run.
Collection can continue if either fails. Errors during setup can prevent both manifests.

After execution and record draining, Kangal tries the final write with a
bounded context that does not inherit command cancellation. Output errors or
that deadline can prevent it. Final-write and writer-close errors occur too
late to change the prepared final status or its error list. This is also
true for a debug log write error: Kangal reports it when the run ends. A
flush error on the debug log file during the run can still make the run
partial.

Record counts include module records whose `Write` returned `nil`. They do not
include manifests or `kangal_debug` records. Buffered data or a later flush failure can prevent delivery
of counted records. An unresolved module name never started; it is not a failed module.
Kangal stops before collection when a name in `-m` is not a module or a
group. Thus, only a group member that is not a registered module can be
unresolved.

A started record without its final record does not prove completion.
Individual evidence records can be useful, but they do not prove full delivery.
See the [collection command](https://github.com/DataDog/kangal/blob/main/internal/cli/collect.go) for manifest fields and status selection.

## Output Strategies

File output is streaming gzip by default; `--no-compression` selects plain JSONL.
TCP uses plain JSONL. Each TCP write must finish within 30 seconds. After a
write times out, the writer stays failed and the drain stops writing. `--out` selects one file for all records. Without
`--out` or `--tcp`, Kangal makes a timestamped directory with category
subdirectories and files for each module. The directory name is
`YYYYMMDD-HHMMSS-<host>-kangal`: the UTC start time and a file-safe form of
the hostname (lowercase, no `.local`, other characters changed to `-`, at most
63 characters). Two hostnames can give the same `<host>`, so the `hostname`
field of each record keeps the exact value.

In the multi-file mode, the writer packs the directory into one uncompressed
tar archive when it closes. Then it deletes the directory. `--split-size` cuts
the tar stream into parts of a fixed byte size. `--no-archive` keeps the
directory. The writer archives only when all module files closed without an
error. If the archive step fails, the writer keeps the directory and removes
the incomplete archive files. The writer archives on Close, after the final
manifest. Thus the archive contains the final manifest, but the manifest
cannot record an archive failure. Kangal does not handle signals, so Ctrl+C
or a killed process stops Kangal before the archive step. The directory stays,
and incomplete archive files can stay next to it. Each run reserves a new
directory: if the timestamped name, or its archive, already exists, Kangal adds
a numeric suffix (`-2`, `-3`, ...). Split parts are limited to
999, so `cat <dir>.tar.*` joins them in the correct order. See
[output destinations](index.md#output-destinations) for usage.

With `--s3-upload`, the writer uploads the archive, or the `--out` file, when
it closes, with up to three attempts. It deletes the local file only when the
CRC-64/NVME checksum that S3 returns matches the file, unless `--keep-local`
is set. If the upload fails, the file stays and Kangal exits with an error.
The upload runs after the final manifest and after the debug log closes, so
the output does not record its result. With `-v`, stderr shows the result
line, and with `--progress` the summary shows it. Stderr always shows an
upload error.
Kangal removes `KANGAL_S3_PUT_URL` from its environment at startup, so the
commands it runs do not inherit the URL.

Manifests use their own file in multi-file mode. Single-file and TCP output
put manifests and module records in one stream. The writer controls routing
and child-writer closure.

The debug log uses the same writer. In multi-file mode, its records have
their own file, `collection_meta/kangal-debug.json.gz` (`kangal-debug.json`
with `--no-compression`). `collect` sends each
log line, at every level, to a queue. One goroutine writes the queue to the
writer as `kangal_debug` records, so the writer can log while it writes. The
queue keeps lines from before the writer exists. Lines that Kangal logs
while or after the writer closes are not in the output.

Kangal closes the debug log before the writer. In one stream, debug log
records can come before the started manifest and after the final manifest.

Flush boundaries let gzip readers read completed members after process
interruption. Kangal does not call `fsync` on module files; this is not a
storage durability guarantee. Before Kangal deletes the source directory, it
calls `fsync` on each archive file and on the directory that contains them. See the [writer implementations](https://github.com/DataDog/kangal/tree/main/internal/output) for encoding, compression, and output lifecycle.

### Large output records

The output writers keep each JSON line, with its newline, at or below 920 KiB.
This limit applies to collected records in TCP, plain files and gzip files.
For gzip files, the limit applies before compression.
Small records keep their existing format.

A larger record becomes one `evidence_manifest` event and linked
`evidence_chunk` events. Each chunk holds at most 192 KiB of the input JSON
bytes before base64 encoding. The chunks keep the full record, including its
header and all source fields. This output step does not parse or discard
source fields. Debug log records use the same output path, so a large one
also becomes chunks.

These fields appear in `data`:

| Field | Meaning |
|---|---|
| `record_kind` | `evidence_manifest` for the summary, or `evidence_chunk` for a part of the record. |
| `evidence_chunked` | `true` on the summary and each chunk. |
| `evidence_id` | Unique ID for this record and its chunks. |
| `record_encoding` | `json;base64`. Decode each chunk from base64 before joining its bytes. |
| `record_sha1` | SHA-1 of the input JSON record, without a newline. |
| `record_original_length` | Byte count of that JSON record, without a newline. |
| `record_chunk_count` | Number of chunks needed to build the record. |
| `record_chunk_index` | Zero-based index, present on chunks only. |
| `record_base64` | Base64 bytes for this chunk, present on chunks only. |
| `header_truncated` | `true` when Kangal decreased a repeated header string to a preview of at most 4 KiB. The chunks keep the full header. |

To build a record from its chunks:

1. Group the chunks by `evidence_id`.
2. Make sure that every index from zero to `record_chunk_count - 1` is present once.
3. Decode each `record_base64` value and join the bytes in index order.
4. Compare the joined byte count and SHA-1 with `record_original_length` and `record_sha1`.
5. Parse the joined bytes as JSON.

A failed write or cancellation can leave an incomplete chunk group.
Do not treat that group as a full record. Kangal returns the output error.
The Agent receives separate events. It does not join the chunks automatically.
Downstream searches must build large records from their chunks before they can use the fields of that record.
Module record counts count source records, not these transport events.

Source: [`jsonwriter.go`](https://github.com/DataDog/kangal/blob/main/internal/output/jsonwriter.go)
and [`tcpwriter.go`](https://github.com/DataDog/kangal/blob/main/internal/output/tcpwriter.go).

## Home discovery

Launch Items, BTM Login Items, TAL Apps Relaunch, Login Hooks, DYLD Environment,
Shell Startup Files and Connected Devices share home discovery. Module pages
define which homes they read and which discovery results they emit.

Discovery combines directory-service (`dscl`) homes with the current user's
home, `/var/root` and directories under `/Users`, except `Shared`.
It keeps partial `/Users` listings. It reads each home once and treats `/private`
aliases as one path. For a shared home, it selects the account with the lowest UID.

The account name is the first `RecordName` value. Filesystem-only homes have no
account name, except the current user's home. That home keeps its account-database
name and UID when `dscl` fails or `/Users` is unreadable. A named current-user entry
also supplies the name when the `/Users` listing finds the same home without one.

Discovery checks local home paths with `lstat` and does not follow a home symlink.
Local paths are under `/Users`, `/var/root` or `/private/var/root`, including their
`/System/Volumes/Data` forms. This comparison is case-sensitive.
Directory-service and current-user homes outside these paths pass through without
this check. Connected Devices applies a separate local-path allowlist.

A `dscl` command or decode failure and a `/Users` listing failure are whole-source
errors. For each one, the module writes a `collection_error` record and a
`source_errors` entry in its status record ([status record](status-record.md)).
Collection continues with the available homes. An empty decoded `dscl`
result is not a source failure.

The modules with discovery status use these common issue kinds:

| `kind` | Meaning |
|---|---|
| `shared_home` | Several accounts give this home. Each other account has an issue whose `account` gives its directory-service name. |
| `home_without_account` | Only the file system gives this home. No issue of this kind is reported when `dscl` fails. |
| `home_symlink` | The home path is a symlink. Discovery does not follow it. |
| `home_not_directory` | The home path is not a directory. |
| `home_unreadable` | Discovery cannot `lstat` the home path. |
| `unusable_uid` | A directory-service account has a home but no valid UID. |
| `unlisted_home_symlink` | A `/Users` entry is a symlink. Discovery does not follow it. |
| `current_user_unavailable` | The account database cannot identify the current user. The issue has an empty `path`. |

`shared_home` and `home_without_account` do not set `partial`. The other kinds do.
Module field references describe issue fields, list limits and status availability.

Source: [`launchd.go`](https://github.com/DataDog/kangal/blob/main/internal/modules/system/launchd.go).
