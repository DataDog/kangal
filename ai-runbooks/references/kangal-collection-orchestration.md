# Kangal collection orchestration contract

This internal reference owns the contract between `Module.Plan`, the collection
planner, shared resource providers, `collection.Run`, and the module concurrency
limit. It is review and authoring guidance, not a public skill or command.

## Which files to read

This file holds the rules every module needs. Each shared resource's contract
is its own file; read the ones for the resources `Plan()` declares (before
coding, the approved specification's `ModulePlan` shared resource
requirements), and read an added resource's file before using it.

| `Plan()` declares | Also read |
|---|---|
| Nothing (zero-plan) | — |
| A filesystem interest | [filesystem](kangal-collection-orchestration/filesystem.md), [live-source execution](kangal-collection-orchestration/live-sources.md) |
| A Unified Log interest | [Unified Log](kangal-collection-orchestration/unified-log.md), [live-source execution](kangal-collection-orchestration/live-sources.md) |
| The SHA-1 service | [file identity and SHA-1](kangal-collection-orchestration/file-identity.md) |
| A code-signing, notarization or bundle handle | [enrichment](kangal-collection-orchestration/enrichment.md), and [file identity and SHA-1](kangal-collection-orchestration/file-identity.md) for `FileReference` and canonical paths (file-level `Inspect` and `Assess` also declare the SHA-1 service, for `Observe`) |

A change to a provider, the planner, the scheduler or CLI concurrency reads
every file, including [required validation](kangal-collection-orchestration/validation.md).

## Responsibilities

Keep the layers narrow:

- `Plan` declares every shared runtime requirement as data. It is deterministic
  and performs no host inspection, filesystem access, logging, subprocess work,
  or resource acquisition.
- The planner reads all selected plans before collection work starts, validates
  them, merges compatible requirements, rejects more than one blocking live
  source per module, identifies one consumer cohort per live source, and rejects
  an execution that cannot be scheduled safely.
- The orchestrator owns shared providers and places a small normalized
  module-name-to-plan capability table plus typed handles for declared resources
  in the run. It never stores emitted records or a full filesystem or Unified
  Log result set in the run. Module names must be non-empty and unique.
- `Stream` consumes only the snapshot and typed resources declared by its plan,
  parses evidence, and emits records through its callback.

Do not let a module request a new resource dynamically from `Stream`, start a
shared provider itself, or fall back to direct acquisition when a planned
resource is absent. A missing or undeclared resource is a deterministic error,
not permission to repeat expensive collection.

## Resource classes

The orchestrator may prepare three deliberately small resource classes:

1. **Snapshot** — immutable run metadata shared by all modules.
2. **Live shared sources** — a single Darwin filesystem walker or Unified Log
   parser streams matching candidates to the selected consumers over bounded
   channels.
3. **Lazy enrichments** — shared SHA-1, code-signing, notarization, and bundle
   metadata services perform work only when a module requests a value through
   its planned handle. Deduplicate concurrent requests and keep caches bounded;
   never substitute SHA-256 for the SHA-1 evidence contract.

The live sources do not build an in-memory full-disk catalog and do not write a
disk spool. Candidate memory is bounded by channel capacity and each consumer's
current parser state. Resource construction pre-registers one bounded consumer
queue for every selected module. `Prepare` makes or verifies those subscriptions
as ready without walking or parsing the source. Back-pressure may slow the
source to the slowest consumer; instrument that behavior instead of hiding
unbounded queues behind the handle.

Each module can declare at most one blocking live source: filesystem or Unified
Log. Lazy enrichments are synchronous requests from an admitted module, not
live sources, and can coexist with that source. A collection can still select
both live sources when different modules consume them. The planner keeps those
consumers in one separate cohort per source.

This restriction prevents a bounded-stream cycle. If one module could consume
filesystem and then Unified Log while another consumed them in the opposite
order, each source could block while it waits for a consumer that is blocked in
the other source's `Consume` call. The one-live-source rule prevents this cycle
and keeps cohort admission simple.

## Completion, failure, and cancellation

Bounded streaming is safe only when every exit releases its dependencies:

- A consumer that returns early is detached from the source before its module
  permit is released, so its channel cannot block the worker.
- A failed live source sends a terminal summary with contextual failure fields
  to every pre-registered handle and unblocks all consumers; `Consume` returns
  that summary, counters intact, with a nil error. The scheduler owns the
  provider's typed error. Dependent modules still run to report status or
  partial evidence; independent modules continue.
- Every `Consume` error return carries a zero summary: a missing callback, a
  repeated call, the callback's error, the context cause, and the
  released-handle error after `Release`.
- Callback failure and context cancellation stop further emission promptly.
- Cancellation prevents new admissions, cancels resource workers, releases
  consumer queues, drains terminal worker/module results, and releases every
  permit.
- Lazy enrichment calls honor the same context. Deduplicate in-flight work
  without holding a lock while calling external tools, and do not use an actor
  queue whose progress depends on another module permit.

The scheduler owns state transitions and error aggregation. Modules must not
wait on scheduler state or acquire module permits themselves.
