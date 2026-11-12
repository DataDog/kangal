# Live-source execution

Part of the [collection orchestration contract](../kangal-collection-orchestration.md). Read it when `Plan()` declares a live source (filesystem or Unified Log).

Treat all selected consumers of one live source as an atomic admission cohort.
One module can belong to at most one such cohort. The planner must reject a
module that declares both filesystem and Unified Log before acquisition. Do not
merge the two source cohorts. Lazy services do not create cohorts and can
coexist with the module's one blocking live source.

Resource construction registers every bounded consumer queue. Successful
source readiness means `Prepare` has verified those subscriptions; it does not
mean the source scan has started or completed. A preparation failure is also
terminal readiness only when every pre-registered handle can deliver a terminal
summary with that contextual error. Cohort start uses a scheduler-owned barrier
immediately before each module invokes `Stream`; it is not an in-`Stream`
subscription or readiness handshake. Consumer release must be concurrency-safe,
idempotent per module, and valid after `Prepare` fails or completes only
partially.

```text
resolve selected modules
          |
          v
collect every Plan() -- pure, no acquisition
          |
          v
reject multiple live sources per module; validate resources and --concurrency
          |
          v
construct each selected source: pre-register bounded consumer queues
          |
          v
Prepare each selected source concurrently: verify readiness without source reads
          |
          v
atomically reserve one ordinary module permit per cohort member
          |
          v
launch cohort goroutines -> all reach scheduler-owned Stream-call boundary
          |
          v
start each healthy selected named orchestration-owned source worker
          |
          v
let Stream calls consume bounded queues -> module parsers -> emit callbacks
          |
          v
records channel -> writer
```

Apply these invariants:

- Every consumer remains an independently named module with its own status,
  errors, callback, lifecycle, and one ordinary `--concurrency` permit.
- A module declares at most one blocking live source. Filesystem and Unified
  Log have separate cohorts; lazy services create no cohort.
- A pending consumer has no goroutine and holds no permit.
- Admit a cohort only when all of its module permits can be reserved together.
  Never partially reserve a cohort while waiting for the remaining permits.
- An admitted consumer keeps its permit from cohort launch through `Stream`,
  source detachment, module-result publication, and scheduler receipt. This
  includes time spent in a runner before it reaches the Stream-call boundary.
- With a positive concurrency limit smaller than the selected cohort, fail
  planning before starting modules, providers, output acquisition, or host work.
  A limit of `0` is unlimited.
- Start each successful live source worker only after resource construction has
  registered every queue, `Prepare` has verified readiness, and every consumer
  in that source's admitted cohort has reached the Stream-call boundary.
  Immediate producer output is safe because those queues already exist and
  bounded back-pressure stops the worker until consumers drain them.
- Run selected live-source `Prepare` calls concurrently outside the numeric
  module limit. They are explicit provider setup, not module work, and must not
  read their sources before admission.
- Treat preparation success or failure as terminal dependency readiness. Admit
  the cohort after its source readiness is terminal, do not start a failed
  source worker, and let its handles deliver terminal summaries in `Stream` so
  dependent modules can emit status or partial evidence.
- The source worker is a named, observable, orchestration-owned resource worker.
  It is outside the numeric module limit because it is not a module, but it must
  appear in plan/debug diagnostics. Do not disguise it as hidden module
  concurrency or collapse its consumers into one execution unit.
- Admit independent modules whenever their requirements are ready and permits
  are available. A pending resource cohort must not occupy module capacity.
