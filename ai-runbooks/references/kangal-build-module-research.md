# Kangal Module-Building Working Contracts

This reference defines the working-artifact schemas used by
`/kangal-build-module`, `kangal-artifact-researcher`, and
`kangal-host-inspector`. It is not a standalone skill or command.

## Data Handling

Working artifacts live under `.kangal/` in the dedicated module worktree and
remain Git-ignored. They must be sanitized and may contain decisions,
citations, field names, generic paths, and sample-safe metadata.

Never store raw host data, real usernames, hostnames, private paths, tokens,
browser history, shell history, raw sensitive artifact contents, exact private
command arguments, or raw live output under the repository.

Use two storage locations, plus the one exception below:

1. the isolated worktree, whose ignored `.kangal/` directory contains only
   sanitized planning artifacts and validation notes; and
2. one mode-`0700` session directory created with `mktemp -d` under
   `/private/tmp` (at the start of `kangal-build-module` Phase 2), containing
   all sensitive temporary material for the run:
   exact paths and argv when they must be retained, raw JSON output,
   comparison exports, temporary artifact copies, and diagnostics.

The only other location is the transient root-owned `<ROOT_DIR>` of a
privileged run ([Workflow-Built Kangal Binary](#workflow-built-kangal-binary)),
removed at the end of that run.

Do not create a state tree, evidence hierarchy, or location map. Refer to the
external directory in sanitized live-test notes only by an opaque session ID.
Use placeholders such as `${SOURCE_PATH}`, `${KANGAL_BINARY}`, and
`${OUTPUT_DIR}` in retained command summaries.

Keep the session directory until live validation, comparison, documentation,
review, and handoff finish. When the run ends (after handoff, or at any
earlier stop), ask once for cleanup approval. On
approval, remove the complete session directory and report what was deleted.
Preserve the implementation worktree until its diff is committed, copied, or
explicitly discarded. If the session directory disappears before resume, mark
the related live evidence `unavailable`; do not claim it remains inspectable.

Use these confidence values:

- `high`: confirmed by authoritative documentation, upstream source, or direct
  schema observation;
- `medium`: supported by established research or multiple consistent sources;
- `low`: plausible but unresolved and therefore a ledger question or caveat.

## Preflight Snapshot

```md
# Kangal Module Build Preflight

- Module name:
- Caller branch:
- Caller HEAD:
- Caller status summary:
- Base ref:
- Base commit:
- Worktree: `.`
- Feature branch:
- Initial worktree status:
```

## Question Ledger

```md
| id | source | question | why it matters | tentative default | options | blocking |
|----|--------|----------|----------------|-------------------|---------|----------|
```

Rules:

- Give each entry a stable ID such as `EXT-01`, `HOST-01`, or `SPEC-01`.
- Mark a question blocking when its answer changes evidence scope, source
  reality, emitted semantics, privilege/safety requirements, or testable success
  criteria.
- Apply tentative defaults only after recording a non-blocking decision.

## Research Brief

```md
# Research Brief: <artifact>

## Findings
- `EVID-01` [confidence: high|medium|low] <finding> — <citation/provenance>;
  observed at: <time when applicable>

## Candidate Sources
- <primary or companion source, default path, and scope>
- <shared-resource fit, including whether file identity/SHA-1 enrichment is
  required and which source-supported conclusion it enables>

## Fields and Schema
- <field/table/key, type, meaning, timestamp behavior, and citation>

## Comparison Sources
- <tool, command, or query for read-only cross-checking>

## Credible Strategies
- `STRAT-01`: <same forensic need, source strategy, proposed record kinds,
  meaningful enrichment, source-supported conclusions linked to evidence IDs
  and necessary enrichment, residual evidence risk, concrete delivery-cost
  causes, and comparison method> — evidence: `EVID-01`
- <include every materially distinct credible option; describe implementations
  of the same source strategy as variants>

## Viable v1
- <smaller viable v1 when a higher-cost strategy exists, including deferred
  enrichment and residual risk>

## Caveats
- <version, retention, interpretation, or privilege caveat>

## Existing Kangal Coverage
- <overlap result and inspected module paths>

## Ledger Entries
| id | source | question | why it matters | tentative default | options | blocking |
|----|--------|----------|----------------|-------------------|---------|----------|
```

## Host Inspection Brief

```md
# Host Inspection Brief: <artifact>

## Observed Artifacts
- <sanitized artifact identity, observation method and time, and presence result>

## Strategy Feasibility
- <locally observed feasibility for each candidate strategy, including
  privilege/access effects, PoC feasibility, and residual risk>

## Permissions
- <ownership, access, root, or Full Disk Access note>

## Schema and Metadata
- <sample-safe schema, version, file type, and companion-source note>

## Live-Test Outlook
- <expected data, status-only, or access-error behavior>

## Proposed Command
- Purpose: <read-only feasibility or comparison purpose>
- Privilege: none, or one or both of user-executed-sudo and Full Disk Access
  (`sudo` alone does not grant Full Disk Access)
- Executable: <trusted pinned absolute path>
- Executable verification: <expected and resolved path, owner/mode, and
  version or digest when available>
- Sanitized argv:
  - <one complete argument with private values replaced by placeholders such as
    ${SOURCE_PATH} or ${OUTPUT_DIR}; no shell syntax>
- Dynamic argument checks: <approved source/output boundary and validation for
  each path or selector>
- Capture mode: none|tool-owned|stdout
- Output file: none|${OUTPUT_DIR}/OUTPUT_NAME
- External session ID: <opaque `/private/tmp` session basename>
- User rendering: <sanitized rendering; exact private argv belongs only in the
  external session directory when retention is required>

## Residual Risk
- <absence, access, schema, or representativeness risk>

## Ledger Entries
| id | source | question | why it matters | tentative default | options | blocking |
|----|--------|----------|----------------|-------------------|---------|----------|
```

Host inspection and live tests run on the developer's own trusted machine.
These rules keep untrusted artifact content from steering a command; they do
not close the race window between a check and the read. A proposed command is structured data, never an
externally supplied shell string. The retained Host Inspection Brief contains only sanitized argv. If
exact private argv must survive beyond in-memory execution, store its structured
form in the single external session directory, never in `.kangal/`. Pin the
absolute executable to an approved OS or vendor location (sole exception, the
location-pin exception:
[Workflow-Built Kangal Binary](#workflow-built-kangal-binary)), resolve and
verify its identity, and, for a privileged command, require that it is
root-owned and not writable by the invoking user, group, or others. Record
the resolved path, owner/mode, and version or digest when available. Validate
every dynamic path or selector against the approved source and output
boundaries, and preserve each value as exactly one argv element.

Render only from the transient verified exact structure. Quote every executable
and argv value as one POSIX single-quoted literal, encoding an embedded single quote as
`'"'"'`; add no unquoted dynamic text. For user-executed privilege, the only
prefix is the separately verified `/usr/bin/sudo` followed by `--`. Prohibit
`eval`, shell wrappers such as `sh -c`, interpolation or substitution,
pipelines, chaining, globs, and unresolved environment variables. A
privileged command never uses its own output flag: it writes to stdout (`-o -`
where the tool needs it) under the stdout-redirect rule. The one exception is
the Workflow-Built Kangal Binary run, whose `-o` targets only its root-owned
`<ROOT_DIR>`. An unprivileged command may use its own output flag.

When a trusted tool is stdout-only, or the command is privileged, keep capture
outside argv and allow exactly
one generated stdout redirect. Its target must be a direct child of the external
session directory with a fixed basename matching
`^[A-Za-z0-9][A-Za-z0-9._-]*$`, pre-created as a mode-`0600` regular file,
owned by the expected user or root, and revalidated as non-symlink immediately
before execution. Render the verified command normally, then append exactly one
unquoted `>` operator and the single-quoted fixed output path. This operator is
generated by the workflow and is the only permitted shell syntax; never accept
it from research or user input. Prohibit append, stdin, stderr, and
combined-output redirects. If these constraints cannot be met, stop and request
a different bounded method.

### Workflow-Built Kangal Binary

The location-pin exception for privileged commands: the installed binary is
root-owned (step 3) but not in an approved OS or vendor location. It is valid
only after the step-4 digest check passes, and covers only the Kangal binary
this workflow built: no other executable outside an approved location runs
under `sudo`, and never `go` or `make`. Root-owned system
tools may still run under user-executed `sudo` per the command proposal rules
above. The agent proposes and the user executes. No privileged command writes
to, or executes from, a path the user can write to; step 3 only reads the
built binary, and step 4 verifies the installed copy:

1. At build time, record the binary's SHA-256 (`/usr/bin/shasum -a 256`) in
   `.kangal/live-test-notes.md`, naming the binary `${KANGAL_BINARY}` as the
   Live Evidence placeholder rule requires.
2. `/usr/bin/sudo -- /bin/mkdir -m 0700 '<ROOT_DIR>'`, where `<ROOT_DIR>` is
   a new `/private/tmp/kangal-<session-id>` (root-owned in a sticky directory,
   so no other user can replace it). `mkdir` fails if it exists; stop then.
   Records about `<ROOT_DIR>` are the run's own artifacts: exclude them from
   comparisons and say so in the receipt.
3. `/usr/bin/sudo -- /usr/bin/install -o root -g wheel -m 0555 '${KANGAL_BINARY}' '<ROOT_DIR>/kangal'`.
4. `/usr/bin/sudo -- /usr/bin/shasum -a 256 '<ROOT_DIR>/kangal'`. The user
   confirms the digest matches step 1 before going on; on a mismatch, stop and
   rebuild.
5. `/usr/bin/sudo -- '<ROOT_DIR>/kangal' collect … -o '<ROOT_DIR>/<file>'`.
6. `/usr/bin/sudo -- /bin/cat '<ROOT_DIR>/<file>' > '${OUTPUT_DIR}/<file>'`,
   with the redirect target prepared as in the stdout-redirect rule above.
   Root only reads its own file; the user's unprivileged shell writes the
   copy. Then `/usr/bin/sudo -- /bin/rm -r '<ROOT_DIR>'`.

## Module Specification

Use this schema for both `.kangal/module-spec.draft.md` and
`.kangal/module-spec.approved.md`.

```md
# Module Spec: <module-name>

- Status: draft|approved
- Base ref:
- Base commit:

## Identity
- Module name:
- Category:
- Package path:
- Registry group path:
- Static registry groups: <`triage`, `forensic/persistence` or another static
  group in `internal/registry/registry.go` (pitfall E3), or none>

## Source
- Artifact owner:
- Default paths:
- Scope:
- Privilege requirements:
- Data source type:
- Primary source:
- Companion sources:

## Collection Contract
The single owner of emitted fields and record kinds. Name every field with the
FIELD vocabulary in `kangal-module-conventions.md`.

| emitted field or record | source mapping | type/shape | analyst meaning | caveat |
|-------------------------|----------------|------------|-----------------|--------|

- Record kinds (OUT-3): <every `record_kind`, including `collection_status`,
  `collection_error` (OUT-7, with each source and its `source_errors` key),
  `excluded_entry` (OUT-4, with each reason) and `evidence_chunk` (OUT-6)
  when used>
- Status-record fields and counters (OUT-4): <the standard fields that
  `collection.Status` writes (`termination`, `partial`, `records_emitted`,
  `evidence_partial_emitted`, `source_issue_count` always; `source_errors`
  (OUT-7), `source_issues` and `source_issues_truncated` when the module can
  emit them); the `kangal-implement-module` template's counters
  (`artifacts_excluded`, `unparsed_count`, `parse_errors`, `read_errors`,
  `chunks_emitted`) unless the module removes them; for a
  per-user module the ACQ-6 counters (`accounts_excluded`,
  `homes_excluded`); for a shared-source consumer, OUT-4's walker or Unified
  Log key set; plus its own, each with a FIELD counter suffix>
- Timestamps (OUT-8): <each source timestamp with its epoch and unit>
- Enums and bitfields (OUT-8): <each raw code with its `_label` source, or none>
- Oversize content: <each value or artifact that can exceed a BOUNDS limit and
  its handling (OUT-5, OUT-6, the BOUNDS over-limit rule), with the keys it
  emits (for a Unified Log consumer the template's `raw_line*`, `entry_*`,
  `evidence_chunked`, `evidence_id` and chunk keys), or none>
- Subprocess tools (ACQ-5, pitfalls B5/B6): <each absolute tool path, BOUNDS
  timeout and invocation count, or none>
- Users and homes (ACQ-6): <not per-user, or per-user (with the ACQ-6 status
  keys above and its `shared_home` and `home_without_account` issue kinds)
  plus every `dscl` attribute beyond the ACQ-6 defaults>

- `ModulePlan` shared resource requirements:
- Blocking live source: <none, filesystem, or Unified Log; never declare both
  for one module>
- Live-source interest and consumer cohort: <one cohort for the selected live
  source; lazy services do not create a cohort>
- Filesystem flow: <none, or exact interest →
  `Run.Filesystem(moduleName)` → immediate candidate matching/routing → inline
  module parsing → emitted use; include roots, interest-specific pruning,
  complete walker observations with every supported metadata key and `null`
  for unavailable values, emission of that complete observation on every
  candidate record, module-owned safe reads, integrity checks, parsing, and
  SHA-1 over owned bytes, provider-level symlink non-traversal, explicit bounded
  module target handling only when artifact semantics require it, non-regular
  handling, bounded queue and back-pressure, source/routed/status counters,
  source failure behavior, and a statement that no module-owned walk, complete
  catalog, spool, or fallback is retained>
- Unified Log flow: <none, or exact interest →
  `Run.UnifiedLog(moduleName)` → item routing/filtering → emitted use; include
  broad-vs-focused query scope, source/routed counter meaning, malformed and
  over-limit evidence, and terminal failure behavior>
- Lazy enrichment requirements:
- Shared file identity/SHA-1 flow: <none, or `Run.SHA1(moduleName)` →
  `SHA1Handle.Observe(ctx, path)` → `FileReference` →
  `SHA1Handle.Digest(ctx, reference)` → emitted use>
- Code-signing flow: <none, or `Run.CodeSign(moduleName)` → safe file
  reference/bundle target → `Inspect`/`InspectBundle` → emitted use>
- Notarization flow: <none, or `Run.Notarization(moduleName)` → safe target +
  execute/kext assessment kind → `Assess`/`AssessBundle` → emitted use>
- Bundle metadata flow: <none, or `Run.Bundle(moduleName)` → absolute canonical
  bundle path → safe executable reference → emitted use>
- Symlink, integrity-mismatch, and cancellation evidence for that flow:
- Module-owned direct acquisition: <none, or exact artifact-specific work outside shared-resource scope>
- `event_time` source (OUT-2, OUT-8): <the chosen source timestamp and why,
  or `collection_time (<reason>)`>
- Status/partial/error records: see Record kinds and Status-record fields above
- Malformed/unsupported behavior:
- Read-only and symlink handling:
- Unsupported behavior:

## Gate 1 Strategy Decision
- Selected strategy:
- Rejected alternatives:
- Decision IDs:
- Approved v1:
- Deferred enrichment:
- Must-have evidence: <evidence, forensic purpose, and consequence if absent>
- Record kinds: see Collection Contract
- Enrichment:
- Source-supported conclusions:

| conclusion | supporting evidence IDs | necessary enrichment | source record and unproven attribution |
|------------|-------------------------|----------------------|----------------------------------------|
| <forensic question or conclusion> | <EVID-01> | <decoded/joined/contextual field or none> | <what the source recorded and what actor attribution remains unproven> |

- PoC targets: <representative record, must-have evidence, key enrichment,
  preservation check, highest-risk invariant>
- Residual-risk decisions:

| decision ID | evidence-loss or misleading-evidence risk | result | consequence |
|-------------|--------------------------------------------|--------|-------------|
| DEC-RISK-01 | <risk> | accept\|reject | <accepted limitation or rejected strategy> |

## Threat, Bounds and Scope
- Applicable worst-offender threats (W1–W5 in `kangal-common-pitfalls.md`):

| threat | how it applies to this artifact | mitigation in the selected strategy | accepted residual (decision ID) |
|--------|----------------------------------|-------------------------------------|----------------------------------|

- Limits (from BOUNDS in `kangal-module-conventions.md`):

| limit | value | policy value or exception | reason for an exception |
|-------|-------|---------------------------|-------------------------|

- First scope and deferrals: recorded as `Approved v1` (the smallest version
  that answers the approved need) and `Deferred enrichment` above.

## Decision Log
The single append-only record of decisions. Append every decision when it is
made (interview, conversation, build, or fix round), including residual-risk
results (by their `DEC-RISK` ID) and naming, limit and scope choices. The
`Decisions` section cites these IDs instead of restating them. `source` is
`user` (with the question asked) for a decision the user made, or `self` for
one the workflow made.

| decision ID | date | decision | reason | source |
|-------------|------|----------|--------|--------|

## Validation
- Unit test cases:
- Live-test command:
- Cross-check source/tool:
- Success criteria:
- Parsing-completeness requirement:

## Decisions
- Resolved blocking questions:
- Implementation-affecting accepted defaults:
- Out of scope:
- Rejected or unsound premises:
- Residual risks:

## Documentation
- Analyst value:
- What the evidence can prove:
- What the evidence can suggest:
- What the evidence cannot prove:
- Caveats:
- References:
```

An approved specification must have no unresolved blocking ledger entries and
must define testable success criteria. Observed source truth overrides the
specification.

## Specification Interview

Use the question ledger to conduct an interview rather than asking the user to
review the raw draft unaided. For each blocking decision, present:

- the question.
- the evidence and confidence supporting the current understanding;
- why the answer changes collection or evidentiary meaning;
- concrete options and their consequences;
- a recommendation only when evidence supports one.

Ask at most three related questions per round. Record each answer in the draft,
then finish with a summary of the source, emitted
records, timestamp meaning, required access, evidentiary value, uncertainty,
and validation plan.

## Workflow-Owned Files

```md
# Workflow-Owned Files

## Create
- `<exact repository-relative file path>`

## Modify
- `<exact repository-relative file path>` — <reason>

## Delete
- `<exact repository-relative file path>` — <reason and replacement, if any>

## Excluded Existing Changes
- <path and preservation note>
```

Do not edit a listed target when it already contains changes outside this
workflow.

### Git change-set reconciliation

The repository's observed changes are authoritative. The workflow-owned file
inventory declares expected ownership but cannot define or narrow the actual
change set.

Before PoC, validation, live evidence, review, resume, and handoff, compute the
unique repository-relative paths from:

- the branch diff from `base_commit` through `HEAD`, including both sides of a
  rename;
- staged changes;
- unstaged changes, including deletions; and
- untracked, non-ignored files.

Use Git's NUL-delimited output so whitespace or quoting cannot change path
identity. Reconcile every observed path against the exact `Create`, `Modify`,
`Delete`, and `Excluded Existing Changes` entries. Stop if a path is unclassified.
An excluded path must have been present in the caller or resumed-worktree snapshot
before the workflow began and must remain untouched by the workflow; otherwise
stop and ask the user to resolve ownership.

Build the final `/kangal-review` target list from the observed Git paths,
excluding only verified pre-existing changes. This prevents an incomplete
model-maintained inventory from hiding a changed file from review.

## Live-Test Notes

```md
# Live-Test Notes: <module-name>

Every line is written by `kangal-live-test-module` except where noted.

- External session ID:
- Implementation identity: <the `kangal_snapshot` tree the binary was built from>
- Evidence validity: current|stale|unavailable (`current` only under the
  Review and Fix Handoff evidence-validity rule; affected checks; invalidation
  reason, none when current; `kangal-implement-fix` also sets it: Step 2,
  Steps 4–5 for a scope change, and Step 6; `kangal-build-module` sets
  `unavailable` when the session directory is gone on resume, Data Handling)
- Sanitized Kangal command:
- Privilege/FDA context:
- Data records observed:
- Status/error records observed:
- Emitted keys: for each record kind, every key path under `data` as a JSON
  Pointer, recursively (nested source keys included, `/*` for any list
  element, for example `/manifest/scripts/*`), with its JSON type and no
  values; a dynamic or variable key is written as a pattern
  (`/manifest/<script name>`). The docs
  lane's source for emitted fields.
- Example provenance: for each documented example record, the live record
  kind it was anonymized from, or `fixture` with the user decision ID
  (written by `kangal-document-module`)
- Binary digest: SHA-256 of `${KANGAL_BINARY}` used for the privileged run
- Parsing completeness: complete|gaps found|not verified (a partial run is
  never `complete`)
- Cross-check result:
- Synthetic documentation fallback: not needed|rejected|approved (written by
  the skill that asks the user: `kangal-build-module` Phase 3 in a build, or
  in a standalone run the skill that asks; `not needed` outside a build is
  written by `kangal-live-test-module`)
- User decision: <the decision ID of that answer>, or `none` when no question
  was asked (same writer)
- Residual risk: <each check not verified and why; for `gaps found`, each
  gap's cause (code defect or partial-run coverage)>
```

## Review and Fix Handoff

Pass this manifest at the initial review (the first full `/kangal-review`;
an early slice review is not it), into fixing, and from fixing to final review
and handoff. Derive it from the existing ownership inventory, Git change
set, specification, fix ledger, and live-test notes; no separate state file is
needed. Context artifacts remain sanitized and ignored, not tracked targets.

- Original targets: exact reconciled paths supplied to the initial review.
- Fix-added targets: paths brought into scope during fixes (tests, shared
  helpers, docs, runbooks).
- Removed targets: deleted, renamed or reverted paths, with reason and
  replacement; never silently dropped.
- Reconciled targets: the final Git change set (deletions, both rename sides),
  accounting for every original and fix-added target; a deletion stays a target.
- Approved specification: path and approved amendments, or not applicable.
- Decision log: decision IDs, distinguishing user risk acceptance from deferral.
- Fix ledger: every finding with disposition, evidence and decision
  references.
- Scope changes: each out-of-surface change with its entry, reason and
  approval (`self: <reason>` or a decision ID).
- Decisions: the ledger's "Decisions" table when there is no specification,
  or not applicable.
- Live receipts: sanitized notes, commands, results, comparison and
  completeness conclusions, session ID; or explicitly none.
- Evidence validity: each live receipt's implementation identity, and
  current/stale/unavailable per affected check or receipt, with the
  invalidation reason.

A fix that changes acquisition, parsing, enrichment or output invalidates the
checks and live conclusions that depend on it, even if tests pass: mark them
`stale` when the surface is declared and on each scope change whose edit
remains in the tree. Mark one
`current` only after a recorded rerun against the changed implementation (it
may fail), or `unavailable` with the reason and residual risk; the fix
skill does one or the other for every stale entry before the final review.
A live receipt, with its comparison and completeness conclusions, is `current` only when `kangal_fix_diff "<its Implementation identity>" --name-only` (with ai-runbooks/scripts/kangal-checks.sh sourced) lists no changed path outside `docs/`, `ai-runbooks/` and `mkdocs.yml`; exit 2 means not current. Any other change makes it `stale`, whether or not the fix touched what it checked. A non-live check (unit tests, build) is `current` when rerun on the current `kangal_snapshot`. Module docs written after the live test invalidate neither.

Evidence state never closes a finding
([closure rules](../skills/kangal-implement-fix/SKILL.md#the-fix-ledger)); stale
affected evidence blocks readiness.

## Final Readiness

```md
# Final Readiness: <module-name>

- Readiness: blocked|review-ready|merge-candidate
- Basis:
- Blocking conditions:
- Evidence limitations:
- Review status:
```

Classification rules:

First apply the
[fix-ledger closure rules](../skills/kangal-implement-fix/SKILL.md#the-fix-ledger):
an unresolved finding (`open`, `unverified`, or `escalated` awaiting the
user) or a stale check or receipt classifies `blocked`.

- `blocked` when a specification question is unresolved; a unit test, build
  or `/kangal-review` failed or could not execute; Kangal could not run at
  all, or a Kangal run failed from a code defect; or comparison/completeness
  work found a known defect or a code-defect gap. Each gap's cause is in
  Live-Test Notes "Residual risk"; a partial run (`kangal-build-module`
  Phase 3: no root, Full Disk Access, output space, or completion) and its
  coverage gaps are an evidence limitation.
- `review-ready` when executable validation and `/kangal-review` pass with no
  known failure, but live evidence, independent comparison, or parsing
  completeness cannot be concluded because the artifact is absent on the
  host, or evidence is `unavailable`, inaccessible, status/error-only, from a
  partial run, or unrepresentative. That is an evidence limitation, not a
  validation failure.
- `merge-candidate` only after a data-bearing live run whose evidence is
  `current` ([evidence validity](#review-and-fix-handoff)), completed
  independent comparison, verified parsing completeness, passing required
  validation, and a passing `/kangal-review`.

The classification reports workflow evidence; it never replaces human approval
or repository merge policy.
