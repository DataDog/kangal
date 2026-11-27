# Unified Log streaming

Part of the [collection orchestration contract](../kangal-collection-orchestration.md). Read it with [Live-source execution](live-sources.md#live-source-execution).

`UnifiedLogInterestAll`, `UnifiedLogInterestConnectedDevices` and
`UnifiedLogInterestSudoCommands` use one Darwin provider. A selected module
receives only its module-bound handle through `Run.UnifiedLog(moduleName)`. An
unknown module, an undeclared interest, or an absent handle is a deterministic
error. The module must not start `/usr/bin/log`, decode a second stream,
register a late subscription, or use a direct fallback.

The provider selects one collection query. Any `all` request selects the broad
query. A focused query (`connected_devices` or `sudo_commands`) is valid only
when no selected module requests `all`. Two or more distinct focused interests
share one invocation with an OR-combined predicate (a combined query).

`UnifiedLogQuery.Scopes` lists every interest served. It has one element for a
broad query or a single focused query. For a combined query, `Scope` is the
zero value. A focused consumer receives only entries that satisfy the matcher
of its own interest. For a broad or combined query, this matcher runs on the Go
side.

macOS `log` accepts whole-second boundaries only. Derive one fixed `--end` from
`Snapshot.StartedAt()` by rounding up only when it has a fractional second. This
avoids omitting pre-snapshot evidence and adds less than one second to the fixed
boundary. Report this effective value in `UnifiedLogQuery.End`.

A single focused interest uses its own predicate:

- `connected_devices`: physical-device candidates.
- `sudo_commands`: `process == "sudo"` notices that have a `COMMAND=` segment
  or a separator-anchored TTY or PWD field, and their `(command continued)`
  parts.

A field is separator-anchored when it follows the `" : "` or `" ; "` separator
that sudo writes before it, for example `" : TTY="`. A split notice can lack
`COMMAND=` in its first part. The TTY or PWD match keeps that part.

The `log show` predicate selects only `process == "sudo"` entries that have
these markers. In a broad or combined query, the matcher runs on the Go side. It
also accepts an entry that has no `process` field and whose `processImagePath`
ends in `/sudo`.

Run `/usr/bin/log show --style ndjson --info --debug` with an absolute command path,
`HOME=/var/empty`, and the collection context. A user `.logrc` must not change
the query. Do not apply a provider-specific timeout to focused or broad
queries. Either query runs until completion or collection-context cancellation.
This prevents an internal wall-clock cutoff from discarding retained evidence
on a host where the Unified Log store takes longer to scan.

Read each NDJSON line once, bounded by the provider's 8 MiB line limit
(`unifiedLogMaxLineBytes`, a provider limit with no [BOUNDS](../kangal-module-conventions.md#bounds-limits)
row; BOUNDS lists it as a known capped reader). Decode its one
value into an object with `encoding/json/v2` and `json.DefaultOptionsV1()`,
with numbers kept as `json.Number`. This decode accepts exactly one value. On
an error or a `null` value, decode the line again with
`json.Decoder.UseNumber`. That path gives the malformed-line error texts, and a
second `Decode` on the same line must return `io.EOF`. A `null` or non-object value, a second
value or malformed trailing bytes make the line a malformed item ([ACQ-4](../kangal-module-conventions.md#acq-4-plist-and-json)'s
object rule, applied per line). Create one immutable `UnifiedLogItem` that refers to
the decoded fields and bounded raw line. Fan that item to fixed-capacity queues.
Do not clone the full decoded object or raw bytes per consumer. `Fields()` gives
the module a caller-owned top-level map, which it can change directly. `Raw()`
is a read-only view, and nested decoded values remain read-only. A module must
copy `Raw()` or a nested value before it changes that data.
An over-limit line is a malformed item that is not decoded and retains its
first 8 MiB plus exact original length and SHA-1. Never replace that evidence
hash with SHA-256.

Route every entry, trailer, and malformed item to an `all` consumer. Also route
them to the consumer of a query with one focused interest, because the query
predicate already selected the lines for that interest.

For a broad or combined query, route only that consumer's interest candidates:

- Route physical-device candidates to a connected-device consumer. This consumer
  then applies its strict forensic filter.
- Route sudo command entries and continuation parts to a sudo consumer.

One entry can satisfy both matchers and reach both consumers.

A malformed line from a broad or combined query cannot be classified for a
focused interest. A broad query routes it only to `all` consumers. On a broad
query, each consumer that lacks the `all` interest counts it as unroutable.

A combined query has no `all` consumer. A consumer is reading until the module
releases it or `Consume` returns. The provider delivers each malformed line,
unchanged, to every consumer that is reading. Each consumer keeps the raw bytes,
parse error, and truncation metadata as an unclassified source diagnostic.

Each consumer counts the line as routed malformed. A combined query sends no gap
control and counts no line as unroutable. One line can appear in several
modules. Every copy has the same `Raw()` bytes and `RawEvidence()`. Use the
line's SHA-1 to find the copies.

A consumer that is not reading does not receive the line. A consumer that is
reading can miss its copy only in these cases:

- Its `Consume` call returns before it processes the line.
- The collection is cancelled before the provider puts the copy in that
  consumer's queue.

In each case, the module reports a failure or a cancellation, as a module error
or in its status record.

On a broad query, a `sudo_commands` consumer gets one `UnifiedLogItemGap`
control for each malformed line that it does not receive. The control is at the
position of that line. The control uses the same bounded queue and comes before
any later entry. It carries no fields, raw bytes, parse error, or truncation
metadata.

The control is not a source, routed, or malformed line, so routed counters
exclude it. `UnroutableMalformed` still counts the original line once.
Back-pressure counters include its queue wait.

The control waits for queue space like any item. The provider skips it for a
consumer that stopped reading. If the collection context ends during the wait,
the provider returns the cancellation cause. `all` and device-only consumers get
no control. A sudo consumer must treat a `UnifiedLogItemGap` as a possible lost
part of every incomplete sudo notice. Treat a malformed line at its source
position the same way. Do not treat a handed-on line as a gap.

On a combined query, or a query with one focused interest, a sudo consumer
receives the malformed line itself. It keeps the line as evidence. It also marks
the state of each sudo notice that it holds as partial, as it does for a gap
control.

The broad query trailer count describes the complete source. Never expose it as
a focused device count. A query with one focused interest can keep
the predicate-specific trailer meaning. A combined query routes its trailer to no
consumer. Only the source counters describe it.

`UnifiedLogHandle.Consume` invokes one module callback serially as items arrive
and then returns its `UnifiedLogSummary`. The summary separates source-global
counters from consumer-routed counters and includes bounded-queue pressure,
stderr, and prepare/start/read/wait failure phases. `UnifiedLogHandle.Query`
reports the shared query scope, upper boundary, and invocation. The provider
returns a typed `UnifiedLogSourceError` to the scheduler. `Consume` returns the
terminal summary with a nil error. The counters stay intact and the failed
phase's field is set. Modules use the summary to emit durable status ([OUT-7](../kangal-module-conventions.md#out-7-errors-as-evidence)).
They must not return the same infrastructure error a second time. They return
handle-acquisition, callback, context, and module processing errors normally.
The scheduler marks every module that required a
failed source as failed in final collection statistics.

The producer owns terminal delivery. `Release(moduleName)` closes only an
idempotent detach signal, so it is safe while the producer is sending. Every
send selects the item queue, detach signal, and source context. The last detach
cancels and reaps `/usr/bin/log`. A terminal summary must reach every
still-attached handle while the collection context and output callback remain
usable. After collection cancellation, `Consume` returns the context cause and
need not deliver a terminal summary. The module still attempts its own status
record ([OUT-4](../kangal-module-conventions.md#out-4-terminal-status-record)). Consumers do not close shared item
queues. `Close` cancels the source, releases compact state, and must not race a
producer send with consumer-owned channel closure.
