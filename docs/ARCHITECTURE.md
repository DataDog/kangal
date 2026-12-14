# Architecture

Kangal plans collection before it reads source artifacts or sets up output.
During execution, modules, shared sources, and record output run together.
The diagrams show different parts of this execution. They do not show
more collection phases.

The orchestrator does planning, scheduling, and shared acquisition. Each module
parses artifacts and makes evidence records. The CLI sends records to the
selected output writer. This page gives the execution model. [What Kangal covers](output/coverage.md)
gives the evidence limits.

## Module discovery and registration

Modules register through `registry.Register` when their packages load.
The CLI resolves selected names and source groups through the registry.
Kangal makes the short names from the group and category names, so a new
subcategory gets a short name automatically. See
[Short names](guide/modules-and-groups.md#short-names).
Each module declares its shared resources in `Plan` and emits records through
`Stream`. A module with an empty plan can collect without shared resources.

## Planning and validation

![Planning flow from selected modules to an immutable execution plan](assets/collection-planning.svg)

Planning validates module names. Then it calls `Plan` one time for each
selected module. It merges resource declarations, makes live-source cohorts, and validates
provider availability and concurrency.

`Plan` does no host inspection, artifact reads, subprocess work, logging, or
output work. Each module can declare at most one blocking live source:
filesystem or Unified Log. This rule prevents a cycle between blocking consumers.
Lazy enrichment calls do not add another live-source cohort.

## Runtime scheduling and concurrency

![Module scheduling, atomic cohort admission, and permit release during execution](assets/collection-runtime.svg)

After planning, execution sets up the collection snapshot, writer, selected
providers, and one `collection.Run`. Source preparation can run at the same time as module execution. It does not use module permits.
Other modules can run while a cohort waits for source preparation.

Before execution, `collect --progress` can set an observer on the plan. The
observer does not change the modules, sources, cohorts or limits. The
scheduler only reports to it when a module or a shared source starts,
finishes or fails. The filesystem walker and the Unified Log provider also
keep a live count for the observer. The writer goroutine also gives each
record that it writes to the progress display (the observer).

The display marks a module
as partial when its `collection_status` record has `partial: true`. It reads
the reasons from the standard status fields through `collection.PartialReasons`.
A module does not write a separate list of reasons
([status record](output/status-record.md)). The display writes to the
terminal outside its lock. Thus, while modules run, a slow terminal cannot
slow the records or the scheduler.

Before the scheduler starts any consumer, it reserves capacity for a full
live-source cohort. Every module keeps its own name, status, callback, and
ordinary permit. Source workers do not use module permits. A module keeps its
permit through `Stream`, source release, and result publication. Pending modules hold no permit or goroutine.

The default concurrency is 8. `--concurrency N` selects a positive limit,
and `--concurrency 0` sets no limit. Planning fails when a positive limit is
smaller than the size of a cohort. The limit applies to one collection process.

The scheduler admits the consumers of a shared live filesystem or Unified Log
provider as a complete cohort. Each module uses one ordinary slot. Pending
modules use no slot. Each selected live source has one named coordinator that
the orchestrator owns. These coordinators do not use module slots. The
filesystem coordinator owns four directory readers, and it joins them before
it returns. Each reader has a 64 KiB bulk buffer. A shared cache keeps up to
16 parent directory descriptors.

One module can declare the filesystem or Unified Log as its blocking live
source, but not both. Different modules in one collection can use the two
sources, which stay separate cohorts. Lazy SHA-1, code-signing, notarization,
and bundle services can coexist with the live source of the module. These
services do not create another cohort.

## Shared-resource data flow

One `collection.Run` supplies the snapshot, capability table, and typed resource
handles. It does not keep emitted records or source candidates.

Live sources send items through bounded consumer queues. A slow consumer
applies back-pressure. Source release detaches a consumer before the scheduler releases its module permit. An admitted module calls lazy services and waits for their results.
These calls use no other module permit.

A preparation failure does not start the source worker. Its consumers can emit
status or partial evidence from terminal summaries. A running source failure
unblocks its consumers. Final collection statistics include their failures.
When cancellation stops a source, that source is not a failed source. Its
consumers are not failed modules.
Each consumer status record gives the failed provider stage in `source_errors["filesystem"]`
or `source_errors["unified_log"]` ([status record](output/status-record.md)).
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

A blocked filesystem call can delay cancellation. The pending-directory list
is uncapped, although source and consumer queues have fixed capacities.

[Filesystem walker](output/coverage.md#filesystem-walker) gives the modules
that use the walker, its scope and its evidence limits.

See the [filesystem provider](https://github.com/DataDog/kangal/blob/main/internal/orchestration/filesystem_darwin.go) for acquisition and routing implementation.

## Shared Unified Log provider

[Unified Log provider](output/coverage.md#unified-log-provider) gives the query
scope and the evidence limits.

Bounded queues apply back-pressure. On a broad query, a sudo consumer gets an
ordered gap control for a malformed line not routed to it. See the
[Unified Log provider contract](https://github.com/DataDog/kangal/blob/main/ai-runbooks/references/kangal-collection-orchestration/unified-log.md).
The last consumer release cancels and reaps the process.

See the [Unified Log provider](https://github.com/DataDog/kangal/blob/main/internal/orchestration/unified_log_darwin.go) for query and routing implementation.

## File identity and SHA-1 enrichment

The SHA-1 service uses `Observe` to return a safe `FileReference` for a path.
Digest requests validate their own path and identity before they share an
in-flight read or cached result.

Cancellation stops reads or waits through the caller's context.
See the [SHA-1 service](https://github.com/DataDog/kangal/blob/main/internal/orchestration/sha1_darwin.go) for path and cache implementation.

[File identity and SHA-1 enrichment](output/coverage.md#file-identity-and-sha-1-enrichment)
gives the evidence limits.

## Code-signing, notarization, and bundle enrichment

Typed lazy services supply signing, notarisation, and bundle metadata.
Signing and notarisation commands share bounded subprocess capacity. Bundle
metadata parsing does not use that capacity.

File requests can share in-flight results. Bundle commands do not share
results.

[Code-signing, notarization, and bundle enrichment](output/coverage.md#code-signing-notarization-and-bundle-enrichment)
gives the evidence limits.

## Record output during execution

![Kangal collect record flow through a bounded channel to one configured output strategy](assets/collection-output.svg)

For `collect`, module callbacks send records through a bounded channel.
One writer goroutine adds `collection_id` and sends records to the configured
writer. A second goroutine sends the debug log records to the same writer.
Record delivery runs while modules collect. The orchestrator does not
keep the full collection. `show` writes the callback records of its module
directly to stdout.

## Output writer

After a TCP write or flush times out, the writer stays failed and the drain stops
writing. In multi-file mode, the writer archives on Close, after the final
manifest. The writer controls routing and child-writer closure.

The debug log uses the same writer. `collect` sends each log line, at every level, to a
queue. One goroutine writes the queue to the writer as `kangal_debug`
records, so the writer can log while it writes. The queue keeps lines from
before the writer exists. Lines that Kangal logs while or after the writer
closes are not in the output. Kangal closes the debug log before the writer.

Flush boundaries let gzip readers read completed members after process
interruption. Kangal does not call `fsync` on module files, so these boundaries do not
guarantee storage durability. Before Kangal deletes the source directory, it
calls `fsync` on each archive file and on the directory that contains them.

[Output strategies](guide/output.md#output-strategies) gives the result that
users see. See the [writer implementations](https://github.com/DataDog/kangal/tree/main/internal/output)
for encoding, compression, and output lifecycle.

## Error isolation

The writer drains the record channel after a write error and returns the
error when collection completes.

[Error isolation](output/coverage.md#error-isolation) gives the effect on
the evidence.

## Platform guards

Darwin build guards include macOS-specific modules only on Darwin platforms.
