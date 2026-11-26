# Kangal-specific review checklist

This is the compact Kangal-specific checklist loaded by `/kangal-review`. It
captures recurring module-review lessons that are specific to Kangal's forensic
collector shape: root collection from user-writable paths, durable status
contracts, deterministic collection scope, Kangal registry/schema contracts, and
domain-specific parser fixtures.

Do not use this as a separate user-facing review flow. `/kangal-review` is the
single final review entrypoint and runs this checklist alongside the forensic
completeness reviewer, the Go reviewers, and docs review. Authors read it at
write time; the authoring standard it relies on is `kangal-module-conventions.md`.

## How to use this checklist

- Resolve the changed module/docs files, then inspect each active rule below.
- Inspect same-package helpers, tests, docs, registry entries, and command
  imports when an active rule depends on context outside the changed lines.
- Run each smell with the Grep tool or targeted inspection; a smell is only a candidate,
  not a finding by itself.
- Report findings at the entry's severity (a hostile-input finding takes the
  [worst-offender rule's](#worst-offender-threats) severity instead), lowered
  to Minor when the finding has no concrete scenario (severity contract
  below), with file:line, the
  problematic snippet, why it matters, and a concrete fix.
- **Severity contract.** This is the severity rule for the `kangal-reviewer`
  lane; the Go lane uses the
  [`go-code-reviewer` rubric](../agents/go-code-reviewer.md#severity-rubric).
  Other runbooks point here.
  - Every Critical and Major finding states a concrete failure scenario on
    realistic input, the entry, contract or worst-offender threat (W1–W5) it
    violates, whether it is `in-delta` (code the change adds or modifies,
    relative to the merge base with `origin/main`, including uncommitted and
    untracked work) or `pre-existing`, and every instance of the pattern.
  - Without a concrete scenario, a finding is Minor.
  - Section D test-fixture entries are Critical or Major only when the
    finding names the production defect the weak test lets ship; otherwise
    they are Minor.
  - A hit from the deterministic checks (CHECKS in
    `kangal-module-conventions.md`) is a candidate; its severity is that of
    the entry it maps to. A hit that maps only to a conventions rule is rated
    by that rule's owner: CHK-6 under this contract, CHK-3 (ACQ-9) under the
    `go-code-reviewer` rubric.
  - This contract rates the rules `kangal-reviewer` owns. ACQ-9, NAME and TEST
    findings follow the `go-code-reviewer` rubric, except findings that are
    entries C1, C4 or D1–D4.
  - A change the fix skill's
    [Invariants](../skills/kangal-implement-fix/SKILL.md#invariants) reserve
    for the user that neither the specification nor a decision ID approves is
    Major (a decision ID approves it only when the user made that decision: a
    decision-log row whose `source` is `user`, or a row of the fix ledger's
    "Decisions" table): in full and fix reviews when an approved specification exists;
    otherwise only in a fix review, on fix lines.
    In a fix review, so is an out-of-surface edit with no scope-change row.
    Both are an explicit exception to the scenario rule, because an
    unapproved or unreviewed behavior change would reach readiness;
    `kangal-reviewer` rates them.
  - LANG findings: the severity of a confirmed STE violation or local LANG
    violation in new or changed text within the
    [author scope](kangal-writing-standards.md#author-scope) depends on
    where the text is:
    - Major in `docs/` pages and in the PR title and body. This is an
      exception to the scenario rule and the docs wording rule below.
    - Minor, and it does not block, in all other text: for example CLI
      output and help text, error and log messages, module descriptions,
      issue text, code comments, runbooks and review reports.

    Cite the applicable rule and location. A duplicate language rule outside
    its owner is a LANG violation, rated by where it is. Record usage that you are not sure about as an incomplete check.
    Do not report it as a confirmed violation. Use the
    [resolution policy](../commands/kangal-review.md#resolution-policy).
  - Docs findings: Major for a failed `mkdocs build --strict` or runbook test
    suite, a broken link,
    a documented field the module cannot emit, a Kangal-defined emitted field
    or a source container's key or verbatim statement left undocumented, a
    wrong `event_time` description, or a module page with no
    References section, each an explicit exception to the scenario rule;
    otherwise Minor.
  - A finding on a `kangal-reviewer` conventions rule with no entry here:
    Major with a concrete scenario on realistic input, Critical only through a
    worst-offender threat ([rules](#worst-offender-threats)), otherwise Minor.
- Prefer the named in-repo sibling when one is listed. If no sibling is listed,
  describe the concrete fix without inventing one.
- Keep severity policy in this file. Orchestration text says that findings are
  rated by `kangal-reviewer` under the severity contract, and does not
  summarize it.

## Ownership boundary

This file owns only recurring Kangal-specific mechanism rules. Do not add broad
silent-evidence-loss, dynamic-parsing, timestamp (A9 covers only JSON
encodability), read-only source-integrity,
logging-level, generic Go test-style, or documentation-drift rules here:

- `kangal-forensic-completeness-reviewer` owns broad evidence preservation,
  complete parsing, faithful values, timestamps, and source read-only integrity.
- `go-code-reviewer` enforces the logging policy (ACQ-9 in
  `kangal-module-conventions.md`).
- The Go lane (`go-testing-reviewer`) owns generic test style, helper usage,
  assertions, and failure-message quality.
- The `/kangal-review` docs reviewer owns analyst usability and docs/code drift.

This checklist does own Kangal's `ModulePlan`, typed-resource, and live-cohort
admission invariants. The `go-concurrency-reviewer` owns goroutine, channel,
lock and race mechanics; cancellation semantics (ACQ-8, OUT-4) belong to this
lane.

The parser-test entries below are intentionally narrower: they name Kangal
artifact realities and recurring fixture blind spots that a generic Go test
reviewer cannot infer from test style alone.

## Provenance

The checklist is based on prior module reviews and improvements to the pre-PR
review process. Keep historical coverage logs in private review artifacts, not
in this runtime review reference.

## A. Kangal collection contracts

**A1 - Missing collection status / counter record** - *Critical*
- **Smell:** a missing, extra, hand-built or log-only status record: an exit
  path where the callback remains usable does not end in `st.Finish`, a
  record bypasses `st.Emit`, a hand-built status or helper record (CHK-7,
  CHK-8), or counters only in a log line.
- **Why:** "ran and found nothing" is indistinguishable from "never ran."
- **Fix:** use the status helper as
  [OUT-4](kangal-module-conventions.md#out-4-terminal-status-record) says;
  `statustest` finds most of these defects. Cancellation and
  callback-rejection behaviour is not A1: a defect there is an OUT-4 finding
  (Major with a concrete scenario).

**A2 - Shared-helper return value discarded** - *Major*
- **Smell:** a package helper returns `[]types.Record`, but the caller relies only
  on side effects and ignores returned records.
- **Why:** future helper records can be silently lost by the caller.
- **Fix:** consume the returned records, or make the helper contract explicitly
  side-effect-only.

**A3 - Plan and runtime resource use disagree** - *Major*
- **Smell:** `Plan` performs host work, omits a resource consumed by `Stream`,
  declares a set that depends on runtime state, or a module
  silently performs direct acquisition when a typed run handle is unavailable.
- **Why:** the planner cannot merge work, validate execution before acquisition,
  or guarantee one shared source when the declaration is incomplete or
  bypassed.
- **Fix:** make `Plan` a pure, exact declaration; access only its typed resources
  through `Run`; treat missing or undeclared resources as errors; and remove
  duplicate acquisition and fallback paths. Follow
  `ai-runbooks/references/kangal-collection-orchestration.md`.

**A4 - Hidden source concurrency or partial live-cohort admission** - *Major*
- **Smell:** a module starts a shared source worker; several consumers are
  collapsed into one permit or execution unit; the scheduler reserves only part
  of a cohort; a module declares both blocking live sources; a pending consumer
  owns a goroutine or permit; resource
  construction does not pre-register every bounded consumer queue; source
  `Prepare` does not verify those subscriptions; the worker starts before
  all admitted goroutines reach the scheduler-owned pre-`Stream` boundary; or a
  positive limit smaller than the cohort is not rejected before acquisition;
  or a preparation failure silently drops dependent modules instead of sending
  terminal failure summaries through their handles and admitting them for
  status/partial output.
- **Why:** hidden work defeats the user-visible concurrency limit, and partial
  admission can deadlock bounded live streams while unscheduled consumers cannot
  run. Two blocking `Consume` calls in one module can also create a cycle when
  modules enter filesystem and Unified Log consumption in different orders.
- **Fix:** reject a module that declares both filesystem and Unified Log. Form
  one separate cohort per live source; lazy services create no cohort and can
  coexist with that source. Atomically admit the complete cohort with one
  ordinary module permit per visible consumer; keep pending consumers
  goroutine- and permit-free; have
  resource construction register queues and `Prepare` verify them without
  reading the source; wait for every admitted goroutine at the scheduler-owned
  Stream-call boundary; then start one named
  orchestration-owned worker per healthy selected source outside the numeric
  module limit. Reject oversized cohorts during planning. Treat preparation
  failure as terminal readiness, start no failed worker, and let dependent
  modules consume the terminal failure summary. Do not introduce a spool,
  module-side readiness handshake, or execution unit.

**A5 - Shared Unified Log contract bypassed or mislabeled** - *Major*
- **Smell:** a Unified Log consumer starts its own `/usr/bin/log` process, keeps a
  direct-run fallback or module-local parser seam, mutates shared item data,
  reports a broad query trailer as a focused count, or emits the provider
  error as a `collection_error` or returns it again after it emitted terminal
  status. Dropped malformed or truncated evidence is OUT-5, OUT-6 or OUT-7,
  rated in `kangal-reviewer` pass 1.
- **Why:** the source is read or decoded more than once, queue memory and
  lifecycle are no longer centrally bounded, shared values can race, and
  completeness counters can make a false forensic claim.
- **Fix:** declare the narrowest `UnifiedLogInterest`, use only
  `Run.UnifiedLog(moduleName)`, treat `Raw()` and nested decoded values as
  read-only, process items during `Consume`, and emit source-global and routed
  counters with their exact query scope.
  Let the provider return one typed source error to the scheduler; modules must
  not return that provider-owned phase error a second time. Handle-acquisition,
  callback, context, and module-processing errors still return normally. Follow
  the orchestration contract's [Unified Log streaming](kangal-collection-orchestration/unified-log.md#unified-log-streaming).

**A6 - Shared filesystem contract bypassed or incomplete** - *Major*
- **Smell:** a filesystem consumer starts `filepath.Walk`/`WalkDir`, keeps a
  direct scan fallback, subscribes inside `Stream`, waits for a complete
  catalog, retains file bytes in the provider, applies one interest's pruning
  to every route, follows directory symlinks, omits part of the shared walker observation from a
  candidate record, delegates artifact parsing to the walker, retains an
  unbounded issue-path list, reports source-global counts as module-routed
  counts, matches every `package.json` instead of npm package-layout entries,
  relies on npm candidate order, skips a structurally installed package because
  its parent did not declare it, rebuilds a full npm package graph, or lets a
  manifest key replace collector-owned discovery or integrity evidence. It also
  includes a module that silently drops or privately expands a non-directory
  direct npm scope container, or claims that a package-link manifest read covers
  nested packages below the unwalked target. For a timeline consumer, it also
  includes entering unrelated mounts, repeating validated Data-side firmlink
  subtrees, suppressing an unverified firmlink path, calling `stat` or an
  enrichment for every entry, treating a bulk `FSOPT_RETURN_REALDEV` physical-device value
  and a logical APFS device value from `stat` as an identity mismatch, or
  describing a live walk as an atomic historical timeline. It also includes a
  consumer that emits the provider-owned `FilesystemSourceError` as a
  `collection_error` or returns it again after it emitted terminal status
  (OUT-7). Dropped symlink, permission or coverage-failure records (including
  failures past the 1,024-detail status sample) are OUT-7, rated in
  `kangal-reviewer` pass 1; a walker issue missing from `source_issues` is
  OUT-4.
- **Why:** the disk is walked more than once, memory can grow with disk size,
  slow consumers can deadlock a late subscription, a narrow route can hide
  evidence from a broad route, and collection status can claim coverage that
  the source did not achieve. A bad timeline scope can also block on a network
  mount, double millions of records, or silently omit unique Data paths.
- **Fix:** declare the exact `FilesystemInterest`, use only
  `Run.Filesystem(moduleName)`, and consume the pre-registered bounded route
  inline. Match and prune by the union of selected interest policies, route each
  candidate immediately, keep candidates metadata-only, retain internal field
  availability, and put the complete walker observation in every candidate
  record. Every supported metadata key must be present; `null` means
  unavailable and zero remains a valid value. Do not emit separate availability
  lists. Keep safe file reads, before/after checks, parsing, and SHA-1 over owned
  bytes in the module. Do not follow directory symlinks in the provider. Surface
  matching symlink and non-regular entries without reading targets there. An npm
  module can resolve a package-slot symlink only through explicit bounded safe
  handling that retains the original observation. Attempt only its target
  manifest. Mark every routed package link partial with
  `target_packages_unexpanded=true`, and count it in
  `unexpanded_package_links_emitted`, unless its target is in a pnpm store
  that the walker routes; do not privately walk the target subtree. Never
  drop a pnpm store link: one whose fresh link text resolves to a routed
  store package gets a compact non-partial record. Decide that from the
  kernel resolution of the fresh link text, not from a lexical clean.
  Never follow a symlinked npm `node_modules` anchor: describe the link
  (fresh `lstat` and `readlink`, one resolution and an `lstat` of the result),
  read the project manifest, and count it as `_excluded`, not partial. A
  non-directory package-slot entry other than a scope container is an
  `excluded_entry`, not a package record. Match npm local
  `node_modules` anchors and structural package slots without parsing manifests
  in the provider. Route a non-directory direct scope container once, but do not
  enter or resolve it. The npm module must retain its complete observation in a
  partial record, report that child package names are unavailable, and count it
  in `scope_containers_emitted`. Any later scope expansion belongs in explicit
  central-provider policy, not a private module walk. Include undeclared nested
  installed packages on real traversed paths, classify from root/path without
  arrival-order dependence, and use bounded context or a safe on-demand lookup
  for `installed_by`. Keep
  the complete decoded object in
  `data.manifest`. npm's existing top-level mirror is a preserved deviation
  (`kangal-module-conventions.md`); do not reuse it in another module. Emit exact
  source/routed totals with a bounded diagnostic prefix. Keep root discovery
  and the queued Darwin bulk walk in the source `Run`; `Plan` and `Prepare`
  perform no disk I/O. For the timeline route, derive mount and firmlink scope
  once, keep excluded boundaries as candidates, suppress only validated
  duplicates, stream every non-symlink coverage failure, and keep the module
  metadata-only. The module must emit as it consumes, keep no full catalog,
  perform no per-entry repair or enrichment, and document the live/non-atomic
  and high-output limits. Compare device values only after accounting for
  `FSOPT_RETURN_REALDEV` and the metadata source. Follow the orchestration
  contract's [Darwin filesystem streaming](kangal-collection-orchestration/filesystem.md#darwin-filesystem-streaming).

**A7 - Shared file identity or SHA-1 contract bypassed** - *Major*
- **Smell:** a module declares or needs path-based verified whole-file SHA-1
  enrichment but reopens/hashes the path locally, constructs a `FileReference`
  from unchecked metadata, lexically cleans away path components, follows a
  symlink to retry a refused request, hides `FileSymlinkError` or
  `FileIntegrityError`, or adds its own digest cache or worker.
- **Why:** bypassing `Run.SHA1`, `SHA1Handle.Observe`, and
  `SHA1Handle.Digest` loses per-caller path validation, stable identity
  coalescing, bounded cache ownership, and deterministic integrity evidence.
- **Fix:** declare `LazyServiceSHA1`; obtain the typed handle through
  `Run.SHA1(moduleName)`; start with the `FileReference` returned by `Observe`,
  preserve its observed path/identity when retaining analyst-facing path or
  symlink metadata, and pass it to `Digest`; surface typed failures; and leave
  identity, hashing, coalescing, and cache ownership to the shared service.
  SHA-1 over bytes already acquired for parsing, bounded raw evidence,
  truncation accounting, or an artifact-specific pre/post comparison stays
  local and must not trigger a duplicate service read. The whole-file SHA-1
  of a known capped reader's over-limit artifact follows
  [BOUNDS artifact retention](kangal-module-conventions.md#bounds-limits); a
  defect there is not an A7 finding. Follow the orchestration contract's
  [file identity and SHA-1 enrichment](kangal-collection-orchestration/file-identity.md#file-identity-and-sha-1-enrichment).

**A8 - Shared artifact enrichment bypassed** - *Major*
- **Smell:** a module declares or needs code-signing, notarization, or bundle
  `Info.plist` data that is not primary module evidence. The module starts
  `codesign`/`spctl`, reads `Contents/Info.plist`, or owns a
  path-keyed/process-wide enrichment cache itself.
- **Why:** the bypass repeats subprocess or plist work, loses bounded
  collection-scoped cache ownership, and can reuse a result after the path
  identifies a different artifact.
- **Fix:** declare the exact lazy services, obtain the typed handles from
  `Run`, and pass the safe `FileReference` or canonical bundle path required by
  that handle. Keep full plist parsing local only when the plist is primary
  module evidence. Do not add a fallback when a planned handle is unavailable.

**A9 - Record can exceed the encoded-size limit or fail to encode** - *Major*
- **Smell:**
  - a record can carry raw or retained content (several capped fields, raw
    text plus its base64, a long log line, a joined value copied onto many
    records) with no check of its encoded size;
  - a value that `encoding/json` rejects can reach the record: a `time.Time`
    built from an artifact integer (`time.Unix` and its variants) with no
    check that the year is within 0–9999, or a float that can be NaN or ±Inf
    (SQLite `REAL`, a plist real, or a JSON number the module converts to
    `float64`).
- **Why:** a record over the streamed-record limit is rejected or cut
  downstream (W3). A record that fails to encode is dropped by the writer,
  while the status record still counts it (W4). Either way, its evidence is
  lost without a marker, and a forged value can hide exactly the row an
  analyst needs.
- **Fix:**
  - Measure the encoded JSON line against the record limit in BOUNDS
    (`kangal-module-conventions.md`). Over the limit, chunk the content
    (OUT-6), and count it in the status record. A9 rates only a missing or
    wrong size check; a defect in the chunk or omission shape is OUT-6 or
    BOUNDS, rated in `kangal-reviewer` pass 1. A bounded preview with the
    complete length and SHA-1 (OUT-5) applies only to values BOUNDS caps;
    artifact bytes follow the BOUNDS rules for artifacts. `plugin_records.go` shows the
    chunking mechanism; use the OUT-6 key names rather than its
    `chunk_index`.
  - Apply [OUT-2](kangal-module-conventions.md#out-2-event-time) to times and
    non-finite floats (the FIELD stand-in rule inside a source structure). A9
    rates only a value that can make its record fail to
    encode; any other OUT-2 defect is rated by the OUT-2 owner.

## B. Privileged-read and symlink security

Kangal runs as root against user-writable paths. Reads and subprocess inputs from
those paths are substitution targets.

### Worst-offender threats

Kangal parses artifacts on compromised hosts. It must surface the right level
of information, but it cannot defend every possible attack path. These are
the threats every module always defends:

- **W1 Path substitution.** A symlink or file swap between listing and
  reading (B1, B3).
- **W2 Artifact values steering privileged work.** A path, binary or tool
  chosen from artifact content (B4, B5).
- **W3 Resource exhaustion.** Artifact count driving unbounded memory, CPU
  or subprocesses, or a record past the encoded-size limit (A9, B6). The size
  of an artifact file is not W3: Kangal reads the evidence whole and the
  output writer splits large records into linked chunk records (BOUNDS no
  read limit). Size limits
  apply only to data that is not evidence (BOUNDS).
- **W4 Evidence hidden or misclassified.** Parser confusion, forged record
  boundaries, truncation without a marker, a forged value that makes its
  record fail to encode (A9), or a non-execution presented as an execution.
- **W5 Misattribution.** A wrong identity, or a wrong join between artifacts.

Rules:

- A hostile-input finding needs one of W1–W5 with a concrete scenario on
  realistic input. It is Critical when that threat is exploitable on realistic
  input with no mitigation present; otherwise it is Major. This rule sets the
  severity of such a finding, whatever the label of the entry it cites.
- Any other hostile-input case is a residual. It is documented in the module
  docs and does not block. An attacker who can plant hostile files can
  usually delete the evidence too, so defenses beyond this list add little
  forensic value.
- When hardening and evidence completeness conflict, preserve, mark and
  surface the evidence rather than reject it.

The approved specification records which threats apply to the artifact,
their mitigations, and the accepted residuals. The bounds policy in
`kangal-module-conventions.md` (BOUNDS) defines the limits used against W3.
The BOUNDS list of known capped readers holds caps that are follow-ups. Do not
raise them again as findings.

**B1 - No `O_NOFOLLOW` plus post-open identity check** - *Major*
- **Smell:** `os.Open` or `os.ReadFile` on a user-writable path; a read that
  misses an ACQ-2 safety step (`O_NOFOLLOW`, the ancestor walk when an
  ancestor is user-writable, or the post-open `Fstat` type and baseline
  check); or ACQ-3 staging without a no-follow open, an `O_EXCL` copy, or a surfaced
  sidecar-copy failure. Missing `O_CLOEXEC` or `O_NONBLOCK` is B2.
- **Why:** an attacker can swap a directory or file between enumeration and read,
  redirecting Kangal's elevated access.
- **Not a smell:** a whole read of an artifact file with no read limit. That
  is the BOUNDS rule.
- **Fix:** apply ACQ-2 (ACQ-3 for staging) in `kangal-module-conventions.md`;
  mirror `openPathUsing` in `plugin_bundles.go` for direct artifact reads. Planned SHA-1 enrichment uses the shared file-identity
  service instead of another module-local open/hash path.

**B2 - Missing `O_CLOEXEC` or `O_NONBLOCK` on low-level opens** - *Minor*
- **Smell:** a `syscall` or `unix` `Open`/`Openat` without `O_CLOEXEC` or
  `O_NONBLOCK` (ACQ-2).
- **Why:** a concurrent subprocess can inherit the descriptor, and a blocking
  open of a FIFO can stall the module.
- **Fix:** add the missing flag.

**B3 - Symlinked entries skipped or followed unsafely** - *Major*
- **Smell:** `ent.IsDir()` hides a symlinked artifact, or lexical containment
  (`filepath.Clean`, `Rel`) is checked on an unresolved path.
- **Why:** a symlink can be the artifact the OS dispatches on, but blindly
  following it under root can escape the intended boundary.
- **Fix:** never silently skip symlinked entries. Emit symlink metadata and
  integrity signals; resolve and collect targets only when artifact semantics
  require it and the resolved target is handled through explicit safe-read
  checks. Never resolve a refused shared SHA-1 request implicitly; explicitly
  observe any semantically required target as a new path while retaining the
  original symlink evidence.

**B4 - Untrusted artifact value steers a privileged operation** - *Major*
- **Smell:** a plist/env/artifact value such as `CFBundleExecutable`, `HISTFILE`,
  or a URL-derived path flows into `filepath.Join`, hashing, signing checks, or
  another privileged operation.
- **Why:** attacker-controlled metadata can make Kangal attribute a trusted file
  to an untrusted artifact.
- **Fix:** validate and contain the value before use; reject path separators,
  traversal, and out-of-boundary targets.

**B5 - `$PATH`-resolved tool in a root collector** - *Major*
- **Smell:** `exec.Command("kmutil", ...)`, `exec.Command("spctl", ...)`, or a
  similar command without an absolute path.
- **Why:** a poisoned `PATH` can decide what Kangal reports.
- **Fix:** pin absolute system paths such as `/usr/bin/dscl` and
  `/usr/bin/kmutil`; code signing and notarization go through their shared
  handles (A8), never a direct `codesign` or `spctl` call.

**B6 - Unbounded attacker-driven subprocess fan-out** - *Major*
- **Smell:** the collector spawns a code-signing or notarization subprocess
  outside the shared handle, or any other tool once per artifact with no
  dedup or cap.
- **Why:** an attacker who plants many artifacts can force many root subprocesses.
- **Fix:** use the shared code-signing or notarization handle. File requests
  coalesce before they acquire the collection-scoped subprocess gate, retain
  bounded compact results, and use the caller's context. Bundle command calls
  use the same gate but do not share results because one directory identity
  cannot represent all nested content. For those tools, do not add a
  module-owned cache, queue, worker, or second semaphore. A tool no shared
  handle covers runs at most once per distinct input identity in the run and
  stops at its BOUNDS per-run value, counting the rest as skipped in the
  status record.

**B7 - Limit outside the bounds policy** - *Major per the severity contract when an approved specification exists, or on a fix line in a fix review; otherwise Minor*
- **Smell:** a new size, depth, count or time limit of a kind with no row in
  the bounds policy (BOUNDS in `kangal-module-conventions.md`), or with a
  value other than its row's, that neither a declared exception in the
  approved specification nor a user decision ID (severity contract) approves;
  a new read or parse cap on an artifact file (BOUNDS no read limit); or a
  custom depth or nesting pre-parser for JSON or plist.
- **Why:** each invented limit creates a new edge (what is cut, how it is
  marked, counted and tested) that the next review attacks.
- **Fix:** use the policy value, or record the exception and its reason in
  the specification (in a fix without one, a user decision ID). Read an
  artifact file whole and gate parsing with the real decoder's errors only.

## C. Determinism and schema stability

**C1 - Env/flag/config behavior knob changes what is collected** - *Critical*
- **Smell:** `os.Getenv("KANGAL_*")`, `t.Setenv("KANGAL_*")` backed by production
  path logic, a flag, or a config value replaces default search paths, injects
  fixture roots, or disables a collection step.
- **Why:** user-controlled configuration can narrow forensic scope on the host.
- **Fix:** bake in deterministic collection behavior. For tests, use an
  ACQ-8 seam; do not add a user-facing knob.

**C2 - Unnormalized Kangal-defined `Data` key names** - *Minor*
- **Smell:** Kangal-defined `Data` keys use PascalCase or mixed case.
- **Why:** emitted schemas become inconsistent across modules.
- **Fix:** apply FIELD in `kangal-module-conventions.md`: Kangal-defined keys
  are `snake_case`; source keys keep their spelling.

**C3 - Cross-module emitted-record schema coupling** - *Major*
- **Smell:** one module calls another module's `Stream` and parses
  `Record.Data` with hard-coded string keys.
- **Why:** an upstream emitted-schema change silently breaks the consumer.
- **Fix:** share typed helpers/constants or derive from the original artifact
  directly instead of another module's output schema.

**C4 - Legacy `Collect` adapter bypasses the run contract** - *Major*
- **Smell:** any concrete module exposes `Collect`, any test calls it, or a test
  invokes `Stream` with a run that does not contain the module's exact declared
  plan.
- **Why:** a second execution path bypasses orchestrator planning and can make
  tests pass with missing metadata or services that production always supplies.
- **Fix:** keep `Plan` and `Stream` as the only module execution contract.
  Delete every concrete `Collect` adapter. Invoke tests through `Stream` with a
  non-nil run that contains the exact module plan, snapshot metadata, and each
  declared typed service (TEST-2's missing-handle test is the one exception).
  Install the exact empty plan for a zero-plan module; do not use an unplanned
  synthetic run.

## D. Domain-specific parser fixtures

**D1 - Self-referential CRC / round-trip test** - *Critical*
- **Smell:** tests build fixtures with the same encoder or CRC helper the parser
  is supposed to verify.
- **Why:** direction, coverage, or endian bugs can cancel out and pass tests while
  real files fail.
- **Fix:** add a golden vector from an independent source, such as captured real
  bytes or a value computed outside the tested function.

**D2 - Binary plist path untested** - *Major*
- **Smell:** plist tests use only XML fixtures while production artifacts are
  commonly `bplist00`.
- **Fix:** add a binary-plist fixture that exercises the production decode path.

**D3 - Multi-block / boundary / empty-container contract untested** - *Major*
- **Smell:** parser tests cover only simple sub-block fixtures and not block
  boundaries, empty containers, or malformed tails.
- **Fix:** add table-driven tests for geometry, boundary, and empty-vs-error
  contracts.

**D4 - Source-language parser completeness untested** - *Major*
- **Smell:** a regex or hand-rolled parser for a source language, such as shell
  startup syntax, lacks tests for awkward grammar constructs.
- **Why:** missed grammar silently under-collects startup or execution
  evidence.
- **Fix:** add table-driven grammar cases and emit diagnostics for unsupported
  constructs instead of dropping them.

## E. Repo conventions and module conformance

**E1 - `Category()` is not the top-level source category** - *Major*
- **Smell:** a nested module returns its immediate package name, such as
  `"chrome"` or `"ide"`, instead of the first component under `internal/modules`.
- **Fix:** `Category()` returns the top-level source category: `activity`,
  `ai`, `apps`, `browser`, `cloud`, `communication`, `edr`, `execution`,
  `filesystem`, `identity`, `logs`, `network`, `packages`, or `system`.
  Nested packages such as `browser/chrome` and `apps/ide` are subcategories.
  They are groups for `-m`, but `Category()` keeps the top-level value.

**E2 - Registration incomplete** - *Major*
- **Smell:** the module has `registry.Register` but is not blank-imported in
  `cmd/kangal/modules.go`, or the reverse.
- **Fix:** keep both registration and the darwin blank import complete and
  alphabetized.

**E3 - Cross-cutting group membership encoded on the module** - *Major*
- **Smell:** a module defines `DefaultTriage()`, comments describe per-module
  triage membership, or a persistence-relevant module is not represented in the
  appropriate static group in `internal/registry/registry.go`.
- **Fix:** keep cross-cutting groups such as `triage` and
  `forensic/persistence` centralized in `internal/registry/registry.go`, and
  verify them through resolved registry group membership tests. Do not re-add
  per-module triage methods.

**E4 - Missing darwin build tag** - *Major*
- **Smell:** a module file lacks `//go:build darwin`.
- **Fix:** add the build tag to module files.

**E5 - Package-local helpers re-derived or bypassed** - *Minor*
- **Smell:** a module reimplements a package helper that meets the conventions
  and is not a listed known deviation, for file metadata, hashing, safe DB copy, binary
  formatting, or record building when its package already has helpers.
- **Fix:** reuse the package's compliant helper (for example `sha1Sum` in
  `system/shared.go`) instead of adding cross-module helper packages or one-off
  copies. Never reuse a helper listed as a known deviation in
  `kangal-module-conventions.md`.
